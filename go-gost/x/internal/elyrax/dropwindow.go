// 掉包窗口探测(借鉴 tsubasa 的 qbreak 思想):部分线路的中间设备
// 会按 UDP 载荷长度区间静默丢包。QUIC 载体支持连接级 DATAGRAM,
// 因此在建连后发起端发一批不同长度的探测数据报,应答端原样回显,
// 发起端按「哪些长度没收到回显」定位黑洞窗口,并通过流上报帧
// 同步给对端(双方各自记日志)。规避策略见 PROTOCOL.md 第 8 节。
package elyrax

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"time"
)

// 帧类型:0x06 窗口探测数据报、0x07 窗口探测回显数据报、
// 0x08 窗口上报(流帧,发起端 → 应答端)。
const (
	FrameWinProbe  = 6
	FrameWinEcho   = 7
	FrameWinReport = 8
)

// 探测参数:从 96B 起到 1440B,步长 32;每档 2 枚;回显收集 2s。
const (
	winProbeStart   = 96
	winProbeEnd     = 1440
	winProbeStep    = 32
	winProbeMarkers = 2
	winCollectTime  = 2 * time.Second
	// 连续至少 3 档无回显才认定为窗口(过滤单档抖动)。
	winMinRun = 3
)

// datagramCarrier 是支持连接级数据报的载体(当前仅 QUIC)。
type datagramCarrier interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// buildWinMarker 构造一枚窗口探测/回显数据报:
// [typ | 2B BE 长度档 | 2B BE 序号 | 填充至长度档]。探测与回显
// 长度一致,过滤设备无法区分二者。
func buildWinMarker(typ byte, size, seq int) []byte {
	p := make([]byte, size)
	p[0] = typ
	binary.BigEndian.PutUint16(p[1:3], uint16(size))
	binary.BigEndian.PutUint16(p[3:5], uint16(seq))
	return p
}

// ProbeDropWindow 在发起端扫描黑洞窗口。仅在载体支持 DATAGRAM 时
// 可用(QUIC);返回 [low, high] 载荷长度窗口(含边界)与是否发现。
func (c *Conn) ProbeDropWindow(ctx context.Context) (low, high int, found bool, err error) {
	dc, ok := c.Conn.(datagramCarrier)
	if !ok {
		return 0, 0, false, errors.New("elyrax: 当前载体不支持掉包窗口探测(仅 QUIC)")
	}
	return probeDropWindow(ctx, dc)
}

// probeDropWindow 是扫描核心(独立出来便于测试直接注入载体)。
func probeDropWindow(ctx context.Context, dc datagramCarrier) (low, high int, found bool, err error) {
	// 数据报未协商(EnableDatagrams 关闭)时 SendDatagram 报错。
	if err := dc.SendDatagram(buildWinMarker(FrameWinProbe, winProbeStart, 0)); err != nil {
		return 0, 0, false, err
	}
	// 清掉这条试验探针的回显,避免与正式扫描混淆。
	drainDatagrams(ctx, dc, time.Second)

	sizes := make([]int, 0, (winProbeEnd-winProbeStart)/winProbeStep+1)
	for s := winProbeStart; s <= winProbeEnd; s += winProbeStep {
		sizes = append(sizes, s)
	}
	for _, s := range sizes {
		for seq := 0; seq < winProbeMarkers; seq++ {
			if ctx.Err() != nil {
				return 0, 0, false, ctx.Err()
			}
			if err := dc.SendDatagram(buildWinMarker(FrameWinProbe, s, seq)); err != nil {
				return 0, 0, false, err
			}
		}
	}
	echoes := make(map[int]int, len(sizes))
	collectCtx, cancel := context.WithTimeout(ctx, winCollectTime)
	defer cancel()
	for {
		d, err := dc.ReceiveDatagram(collectCtx)
		if err != nil {
			break // 超时或关闭
		}
		if len(d) < 5 || d[0] != FrameWinEcho {
			continue
		}
		size := int(binary.BigEndian.Uint16(d[1:3]))
		echoes[size]++
	}

	// 连续无回显档位 ≥ winMinRun 且上方有界 = 窗口;
	// 一直延伸到扫描上限的连续无回显(起始档之后)也报(上方无界)。
	low, high, found = 0, 0, false
	runStart := -1
	for i, s := range sizes {
		ok := echoes[s] > 0
		if ok {
			if runStart >= 0 && i-runStart >= winMinRun {
				low, high = sizes[runStart], sizes[i-1]
				found = true
			}
			runStart = -1
			continue
		}
		if runStart < 0 {
			runStart = i
		}
	}
	if runStart >= 0 && runStart > 0 && len(sizes)-runStart >= winMinRun {
		low, high = sizes[runStart], sizes[len(sizes)-1]
		found = true
	}
	return low, high, found, nil
}

// drainDatagrams 丢弃时间窗内到达的数据报(清场用)。
func drainDatagrams(ctx context.Context, dc datagramCarrier, d time.Duration) {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	for {
		if _, err := dc.ReceiveDatagram(cctx); err != nil {
			return
		}
	}
}

// reportDropWindow 通过流帧把探测结果同步给应答端。
func (c *Conn) reportDropWindow(low, high int) {
	p := make([]byte, 4)
	binary.BigEndian.PutUint16(p[0:2], uint16(low))
	binary.BigEndian.PutUint16(p[2:4], uint16(high))
	if err := c.writeFrame(FrameWinReport, p); err != nil {
		log.Printf("elyrax: 掉包窗口上报失败: %v", err)
	}
}

// startWinEcho 在应答端启动回显循环(载体支持数据报时由 NewConn
// 调用):收到窗口探测数据报即回显同长度数据报。连接关闭时
// ReceiveDatagram 报错,循环自然退出。
func (c *Conn) startWinEcho(dc datagramCarrier) {
	go func() {
		for {
			d, err := dc.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			if len(d) < 5 || d[0] != FrameWinProbe {
				continue
			}
			size := int(binary.BigEndian.Uint16(d[1:3]))
			seq := int(binary.BigEndian.Uint16(d[3:5]))
			if size < 1 || size > 2000 {
				continue
			}
			_ = dc.SendDatagram(buildWinMarker(FrameWinEcho, size, seq))
		}
	}()
}

// probeDropWindowAsync 在 QUIC 建连后后台执行一次窗口扫描并记录
// 结果;发现窗口时通过流上报帧同步给应答端。
func (c *Conn) probeDropWindowAsync() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	low, high, found, err := c.ProbeDropWindow(ctx)
	switch {
	case err != nil:
		log.Printf("elyrax: 掉包窗口探测不可用: %v", err)
	case found:
		c.mu.Lock()
		c.dropWindow = [2]int{low, high}
		c.hasDropWindow = true
		c.mu.Unlock()
		log.Printf("elyrax: 检测到 UDP 掉包窗口 [%d,%d] 字节(载荷):此路径存在按包长过滤,建议切换 tcp/ws 传输",
			low, high)
		RecordTelemetry(c.Route, "drop-window", fmt.Sprintf("detected window [%d,%d] payload bytes; switch to tcp/ws recommended", low, high))
		c.reportDropWindow(low, high)
	default:
		log.Printf("elyrax: 掉包窗口探测完成,未发现按包长过滤")
		RecordTelemetry(c.Route, "drop-window", "clean (no size filtering detected)")
	}
}

// DropWindow 返回探测到的掉包窗口与是否发现(供诊断/上报)。
func (c *Conn) DropWindow() (low, high int, found bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropWindow[0], c.dropWindow[1], c.hasDropWindow
}
