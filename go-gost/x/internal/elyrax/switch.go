package elyrax

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Payload envelope for the switching layer:
//
//	[1B type][payload]
//
//	type 0 = data, 1 = probe request, 2 = probe reply(后 8B = 发送方时间戳 ms)
const (
	FrameData  = 0
	FrameProbe = 1
	FrameReply = 2
)

// PairConn owns two transport conns (TCP + UDP/KCP) speaking the SAME
// session (identical keys/counters). Each direction independently picks
// its sending transport from quality probes; the receive side reads from
// both and feeds the shared session, so a switch never breaks the stream.
type PairConn struct {
	mu      sync.Mutex
	a, b    *Conn // active / standby(可变)
	active  *Conn
	metrics [2]*linkQuality
	quit    chan struct{}
	once    sync.Once

	// OnQuality 每个监控周期回调一次,参数 = active 链路的连续丢包数。
	// 供拨号器记录近期链路质量,指导下一次建连是否启用 FEC。
	OnQuality func(loss int)

	readCh  chan []byte
	readErr error
	pending []byte

	// lastRx 记录最近一次收到任意有效帧的时间(UnixNano),
	// 供池取用前的活性判断(监控探测每秒都会刷新)。
	lastRx atomic.Int64
}

type linkQuality struct {
	mu      sync.Mutex
	rtt     time.Duration
	loss    int // 连续未应答探测数
	score   int
	activeS bool
}

// NewPairConn builds the switching pair; both conns must share a session.
// 活跃路偏好 TCP(健康链路上 TCP 时延更低;KCP 保留为备用路,
// 活跃路变坏时由监控切回)。
func NewPairConn(a, b *Conn) *PairConn {
	active := a
	if a != nil && b != nil && !a.IsTCP() && b.IsTCP() {
		active = b
	}
	p := &PairConn{
		a:       a,
		b:       b,
		active:  active,
		metrics: [2]*linkQuality{{activeS: true}, {}},
		readCh:  make(chan []byte, 64),
		quit:    make(chan struct{}),
	}
	go p.readLoop(a)
	if b != nil {
		go p.readLoop(b)
	}
	go p.monitor()
	return p
}

// Links returns the number of attached transport links.
func (p *PairConn) Links() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	if p.a != nil {
		n++
	}
	if p.b != nil && p.b != p.a {
		n++
	}
	return n
}

// AddLink attaches the standby transport after establishment.
// 附加的是 TCP 且当前活跃路不是 TCP 时,把活跃路让给 TCP。
func (p *PairConn) AddLink(c *Conn) {
	p.mu.Lock()
	if p.b == nil {
		p.b = c
		go p.readLoop(c)
		if c.IsTCP() && p.active != nil && !p.active.IsTCP() {
			p.active = c
		}
	}
	p.mu.Unlock()
}

// ActiveIsTCP reports whether the current sending link is TCP.
func (p *PairConn) ActiveIsTCP() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active != nil && p.active.IsTCP()
}

func (p *PairConn) Read(dst []byte) (int, error) {
	p.mu.Lock()
	if len(p.pending) > 0 {
		n := copy(dst, p.pending)
		p.pending = p.pending[n:]
		p.mu.Unlock()
		return n, nil
	}
	p.mu.Unlock()
	select {
	case buf := <-p.readCh:
		n := copy(dst, buf)
		p.mu.Lock()
		if n < len(buf) {
			p.pending = buf[n:]
		}
		p.mu.Unlock()
		return n, nil
	case <-p.quit:
		return 0, p.readErr
	}
}

func (p *PairConn) Write(b []byte) (int, error) {
	p.mu.Lock()
	conn := p.active
	p.mu.Unlock()
	if _, err := conn.Write(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *PairConn) Close() error {
	p.once.Do(func() {
		close(p.quit)
		p.a.Close()
		if p.b != nil && p.b != p.a {
			p.b.Close()
		}
	})
	return nil
}

func (p *PairConn) LocalAddr() net.Addr  { return p.a.LocalAddr() }
func (p *PairConn) RemoteAddr() net.Addr { return p.a.RemoteAddr() }
func (p *PairConn) SetDeadline(t time.Time) error {
	p.a.SetDeadline(t)
	if p.b != nil && p.b != p.a {
		p.b.SetDeadline(t)
	}
	return nil
}
func (p *PairConn) SetReadDeadline(t time.Time) error {
	p.a.SetReadDeadline(t)
	if p.b != nil && p.b != p.a {
		p.b.SetReadDeadline(t)
	}
	return nil
}
func (p *PairConn) SetWriteDeadline(t time.Time) error {
	p.a.SetWriteDeadline(t)
	if p.b != nil && p.b != p.a {
		p.b.SetWriteDeadline(t)
	}
	return nil
}

// readLoop feeds decrypted payloads into the shared queue.
// 主路读失败 → 整个 Pair 失效关闭;备用路读失败 → 静默摘除该路,
// 不影响主路流(修复:备用 KCP 异常曾连带关闭活跃 TCP 流)。
func (p *PairConn) readLoop(c *Conn) {
	for {
		buf := make([]byte, 32*1024)
		n, err := c.Read(buf)
		if err != nil {
			p.mu.Lock()
			if c == p.active {
				p.mu.Unlock()
				p.readErr = err
				p.Close()
				return
			}
			if p.b == c {
				p.b = nil
			}
			p.mu.Unlock()
			return
		}
		p.lastRx.Store(time.Now().UnixNano())
		if n == 0 {
			continue
		}
		select {
		case p.readCh <- append([]byte{}, buf[:n]...):
		case <-p.quit:
			return
		}
	}
}

// Touch marks the pair as freshly alive (建池完成时调用,避免新连接
// 尚未收到首个探测应答前被误判失效)。
func (p *PairConn) Touch() {
	p.lastRx.Store(time.Now().UnixNano())
}

// Healthy reports liveness: a valid frame arrived within timeout.
// 空闲池连接的监控每秒双向探测,lastRx 会持续刷新;对端死亡后
// readLoop 报错并关闭(quit),lastRx 停更 → 判为失效。
func (p *PairConn) Healthy(timeout time.Duration) bool {
	select {
	case <-p.quit:
		return false
	default:
	}
	last := p.lastRx.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) < timeout
}

// monitor probes both links and switches the active one when the active
// link degrades for 3 consecutive samples (迟滞防抖).
func (p *PairConn) monitor() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	badStreak := 0
	for {
		select {
		case <-p.quit:
			return
		case <-tick.C:
			p.mu.Lock()
			links := [2]*Conn{p.a, p.b}
			active := p.active
			p.mu.Unlock()
			for _, c := range links {
				if c != nil {
					c.sendProbe()
				}
			}
			p.mu.Lock()
			if p.b == nil {
				p.mu.Unlock()
				continue
			}
			ar, al := active.quality()
			standby := p.a
			if active == p.a {
				standby = p.b
			}
			br, bl := standby.quality()
			if p.OnQuality != nil {
				p.OnQuality(al)
			}
			aBad := al > 2 || ar > 500*time.Millisecond
			bGood := bl == 0 && br < 500*time.Millisecond
			if aBad && bGood {
				badStreak++
			} else {
				badStreak = 0
			}
			if badStreak >= 3 {
				p.active = standby
				badStreak = 0
			}
			p.mu.Unlock()
		}
	}
}

var _ = errors.New
