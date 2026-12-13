// 带内逐跳状态帧(借鉴 tsubasa 的 STATUS):每跳的监听侧连接定期
// 把本跳的流量计数与 RTT 沿上游方向发送;上一跳收到后 hop+1 继续
// 向上游转发,入口侧最终看到整条链每一跳的实时状态(代理日志)。
package elyrax

import (
	"encoding/binary"
	"log"
	"net"
	"sync"
	"time"
)

// FrameStatus 是逐跳状态帧:0x09。
const FrameStatus = 9

// DefaultStatusInterval 是每跳状态帧的默认发送间隔。
const DefaultStatusInterval = 10 * time.Second

// 帧格式:[1B hop][4B BE sentBytes][4B BE recvBytes][4B BE rttMs]
func buildStatusPayload(hop int, sent, recv, rttMs uint64) []byte {
	p := make([]byte, 13)
	p[0] = byte(hop)
	binary.BigEndian.PutUint32(p[1:5], uint32(sent&0xFFFFFFFF))
	binary.BigEndian.PutUint32(p[5:9], uint32(recv&0xFFFFFFFF))
	binary.BigEndian.PutUint32(p[9:13], uint32(rttMs))
	return p
}

type hopStatus struct {
	Hop     int
	Sent    uint64
	Recv    uint64
	RTTMs   uint64
	Updated time.Time
}

// statusMu 保护 statusUpstream 与 lastStatus。
type statusState struct {
	mu       sync.Mutex
	upstream *Conn
	last     hopStatus
	hasLast  bool
}

// StartStatusLoop 以 interval 为周期向上游发送本跳状态帧
// (hop=0)。监听侧(每跳的应答方)调用;连接关闭后循环退出。
func (c *Conn) StartStatusLoop(interval time.Duration) {
	if interval <= 0 {
		interval = DefaultStatusInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if c.isClosed() {
					return
				}
				sent, recv := c.sess.Counters()
				rttMs := uint64(c.RTT() / time.Millisecond)
				if err := c.writeFrame(FrameStatus, buildStatusPayload(0, sent, recv, rttMs)); err != nil {
					return
				}
			}
		}
	}()
}

// ForwardStatusTo 把本连接收到的状态帧逐跳转发到上游连接
// (中继 handler 调用;上游非 elyrax 连接时静默失效)。
func (c *Conn) ForwardStatusTo(upstream net.Conn) {
	uc, ok := upstream.(*Conn)
	if !ok || uc == nil {
		return
	}
	c.status.mu.Lock()
	c.status.upstream = uc
	c.status.mu.Unlock()
}

// handleStatusFrame 处理一条状态帧:记录 + 日志 + 逐跳转发。
func (c *Conn) handleStatusFrame(plain []byte) {
	if len(plain) < 14 {
		return
	}
	st := hopStatus{
		Hop:     int(plain[1]),
		Sent:    uint64(binary.BigEndian.Uint32(plain[2:6])),
		Recv:    uint64(binary.BigEndian.Uint32(plain[6:10])),
		RTTMs:   uint64(binary.BigEndian.Uint32(plain[10:14])),
		Updated: time.Now(),
	}
	c.status.mu.Lock()
	c.status.last = st
	c.status.hasLast = true
	up := c.status.upstream
	c.status.mu.Unlock()

	log.Printf("elyrax: 链路逐跳状态 hop=%d sent=%d recv=%d rtt=%dms [conn=%p route=%s]",
		st.Hop, st.Sent, st.Recv, st.RTTMs, c, c.Route)
	originAddr := ""
	if ra := c.RemoteAddr(); ra != nil {
		if h, _, err := net.SplitHostPort(ra.String()); err == nil {
			originAddr = h
		} else {
			originAddr = ra.String()
		}
	}
	RecordHopTelemetry(c.Route, st.Hop, c.connID, st.Sent, st.Recv, st.RTTMs, originAddr)

	if up != nil {
		// hop+1 后沿上游继续转发
		forward := append([]byte{}, plain...)
		forward[1]++
		if err := up.writeFrame(FrameStatus, forward[1:]); err != nil {
			return
		}
	}
}

// LastStatus 返回最近收到的逐跳状态。
func (c *Conn) LastStatus() (hopStatus, bool) {
	c.status.mu.Lock()
	defer c.status.mu.Unlock()
	return c.status.last, c.status.hasLast
}
