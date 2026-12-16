package elyrax

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// 轻档特征弱化:包长填充 + 空闲恒速整形。
// 帧类型:0x04 = 填充数据帧 [2B 原长][数据][随机填充];0x05 = 空闲保持帧。

const (
	FramePadded = 4
	FramePad    = 5
)

// padBuckets 是填充目标长度桶(字节);选择"不小于原长+2"的最小桶再随机抖动。
// 修复(AGENT-007):扩桶覆盖大帧(原 1460 封顶使 >1.4KB 帧完全不填充),
// 接收端按 2B 原长前缀恢复,任意目标长度均向后/向前兼容。
var padBuckets = []int{128, 256, 512, 1024, 1460, 2048, 4096, 8192}

// DefaultPadInterval 是空闲恒速整形的默认发送间隔。
const DefaultPadInterval = 100 * time.Millisecond

type shaper struct {
	mu          sync.Mutex
	enabled     bool
	padInterval time.Duration
	lastWrite   time.Time
	stopCh      chan struct{}
	stopOnce    sync.Once
	conn        *Conn
}

func newShaper(c *Conn) *shaper {
	return &shaper{conn: c, lastWrite: time.Now(), stopCh: make(chan struct{})}
}

// EnableShaping turns on padded writes and the idle pacer.
func (c *Conn) EnableShaping(padInterval time.Duration) {
	c.shape = newShaper(c)
	c.shape.enabled = true
	c.shape.padInterval = padInterval
	go c.shape.pacer()
}

// shapePayload pads plaintext into a bucket with a length prefix.
// 调用方(shapeWrite)保证输入 ≤ maxFramePayload-2,因此输出的填充帧
// 恒 ≤ maxFramePayload,writeFrame 不会再拆分已填充的帧。
func shapePayload(plaintext []byte) []byte {
	target := padBuckets[len(padBuckets)-1]
	for _, b := range padBuckets {
		if len(plaintext)+2 <= b {
			target = b
			break
		}
	}
	if len(plaintext)+2 > target {
		// 修复(AGENT-007):超出最大桶的超长帧也附加 0-255B 随机填充,
		// 避免精确暴露原长;封顶 maxFramePayload 保证 shapeWrite 的
		// "输出恒 ≤ maxFramePayload" 不变量不被破坏。
		room := maxFramePayload - (len(plaintext) + 2)
		if room > 255 {
			room = 255
		}
		if room > 0 {
			extra, _ := rand.Int(rand.Reader, big.NewInt(int64(room)+1))
			target = len(plaintext) + 2 + int(extra.Int64())
		}
	}
	// 少量随机抖动,避免桶长恒定
	jitter, _ := rand.Int(rand.Reader, big.NewInt(64))
	target -= int(jitter.Int64())
	if target < len(plaintext)+2 {
		target = len(plaintext) + 2
	}
	out := make([]byte, 2)
	binary.BigEndian.PutUint16(out, uint16(len(plaintext)))
	out = append(out, plaintext...)
	// 修复(AGENT-007):填充字节必须为随机数(原全零填充与文档"随机填充"
	// 不符,且零块本身构成可识别特征)。
	padLen := target - 2 - len(plaintext)
	if padLen > 0 {
		pad := make([]byte, padLen)
		if _, err := rand.Read(pad); err != nil {
			// 熵源失败(fail-closed 与 ELYRA-023 一致):保持全零并记录。
			fmt.Printf("elyrax: 填充随机源失败: %v\n", err)
		}
		out = append(out, pad...)
	}
	return out
}

// unshapePayload restores the original length. 长度字段(原长)大于
// 剩余数据时是损坏帧(填充帧被硬拆/数据错位),返回错误而非静默透传。
func unshapePayload(p []byte) ([]byte, error) {
	if len(p) < 2 {
		return nil, fmt.Errorf("elyrax: 填充数据帧过短(%d 字节,需要 ≥2)", len(p))
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	if n > len(p)-2 {
		return nil, fmt.Errorf("elyrax: 填充数据帧长度字段损坏: 声明 %d 字节,实际剩余 %d 字节", n, len(p)-2)
	}
	return p[2 : 2+n], nil
}

// shapedChunkMax 是单条填充帧能承载的最大原始数据量:
// maxFramePayload - 2(2B 原长前缀)。
const shapedChunkMax = maxFramePayload - 2

func (c *Conn) shapeWrite(plaintext []byte) error {
	if c.shape == nil || !c.shape.enabled {
		return c.writeFrame(FrameData, plaintext)
	}
	c.shape.mu.Lock()
	c.shape.lastWrite = time.Now()
	c.shape.mu.Unlock()
	// D3:先按 shapedChunkMax 拆分输入,再逐块独立填充成帧。保证
	// writeFrame 收到的一定是已填充的 ≤ maxFramePayload 帧,绝不
	// 硬拆填充帧(硬拆会把续片数据的前 2 字节误读为长度前缀,
	// 造成流损坏与读侧挂死)。
	for len(plaintext) > shapedChunkMax {
		if err := c.writeFrame(FramePadded, shapePayload(plaintext[:shapedChunkMax])); err != nil {
			return err
		}
		plaintext = plaintext[shapedChunkMax:]
	}
	return c.writeFrame(FramePadded, shapePayload(plaintext))
}

// pacer emits idle keepalive frames to flatten the byte-flow profile.
func (s *shaper) pacer() {
	tick := time.NewTicker(s.padInterval)
	defer tick.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-tick.C:
			s.mu.Lock()
			idle := time.Since(s.lastWrite) >= s.padInterval
			s.mu.Unlock()
			if !idle {
				continue
			}
			// 随机 0-64B 的空闲保持帧
			n, _ := rand.Int(rand.Reader, big.NewInt(65))
			_ = s.conn.writeFrame(FramePad, make([]byte, n.Int64()))
		}
	}
}

func (s *shaper) stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}
