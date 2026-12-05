package elyrax

import (
	"crypto/rand"
	"encoding/binary"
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
var padBuckets = []int{128, 256, 512, 1024, 1460}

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
func shapePayload(plaintext []byte) []byte {
	target := padBuckets[len(padBuckets)-1]
	for _, b := range padBuckets {
		if len(plaintext)+2 <= b {
			target = b
			break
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
	out = append(out, make([]byte, target-2-len(plaintext))...)
	return out
}

// unshapePayload restores the original length.
func unshapePayload(p []byte) []byte {
	if len(p) < 2 {
		return p
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	if n > len(p)-2 {
		return p
	}
	return p[2 : 2+n]
}

func (c *Conn) shapeWrite(plaintext []byte) error {
	if c.shape == nil || !c.shape.enabled {
		return c.writeFrame(FrameData, plaintext)
	}
	c.shape.mu.Lock()
	c.shape.lastWrite = time.Now()
	c.shape.mu.Unlock()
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
