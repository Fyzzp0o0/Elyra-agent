package elyrax

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// windowLink 模拟带按包长过滤的「网络」:两端各一个接收队列,
// 载荷长度落在 [dropLo, dropHi] 内的数据报在任一方向都被静默丢弃
// (过滤只作用于发送动作,不进入对端队列)。
type windowLink struct {
	mu     sync.Mutex
	queues map[*windowEnd][][]byte
	dropLo int
	dropHi int
	closed bool
}

type windowEnd struct {
	link *windowLink
}

func newWindowLink(dropLo, dropHi int) (*windowEnd, *windowEnd) {
	l := &windowLink{dropLo: dropLo, dropHi: dropHi, queues: map[*windowEnd][][]byte{}}
	a, b := &windowEnd{link: l}, &windowEnd{link: l}
	l.queues[a] = [][]byte{}
	l.queues[b] = [][]byte{}
	return a, b
}

func (e *windowEnd) SendDatagram(p []byte) error {
	l := e.link
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("closed")
	}
	if l.dropLo > 0 && len(p) >= l.dropLo && len(p) <= l.dropHi {
		return nil // 静默丢弃
	}
	// 找到对端队列
	for end := range l.queues {
		if end != e {
			l.queues[end] = append(l.queues[end], append([]byte{}, p...))
			break
		}
	}
	return nil
}

func (e *windowEnd) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	l := e.link
	for {
		l.mu.Lock()
		if len(l.queues[e]) > 0 {
			p := l.queues[e][0]
			l.queues[e] = l.queues[e][1:]
			l.mu.Unlock()
			return p, nil
		}
		if l.closed {
			l.mu.Unlock()
			return nil, errors.New("closed")
		}
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (l *windowLink) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
}

func TestProbeDropWindowDetectsWindow(t *testing.T) {
	// 过滤窗口:载荷 320..560 被丢(模拟 Mkcloud 公网入向实锤窗口)。
	a, b := newWindowLink(320, 560)

	// 应答端:回显循环
	responder := &Conn{}
	responder.startWinEcho(b)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	low, high, found, err := probeDropWindow(ctx, a)
	if err != nil {
		t.Fatalf("ProbeDropWindow: %v", err)
	}
	if !found {
		t.Fatal("expected window found, got none")
	}
	// 步长 32 的档位里,320..560 都会无回显(320,352,...,544);
	// 允许边界误差 ±16。
	if low < 320-16 || low > 320+16 || high < 560-16 || high > 560+16 {
		t.Fatalf("window = [%d,%d], want ≈ [320,560]", low, high)
	}
	a.link.close()
}

func TestProbeDropWindowCleanPath(t *testing.T) {
	a, b := newWindowLink(0, 0) // 无过滤
	responder := &Conn{}
	responder.startWinEcho(b)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, _, found, err := probeDropWindow(ctx, a)
	if err != nil {
		t.Fatalf("ProbeDropWindow: %v", err)
	}
	if found {
		t.Fatal("clean path must not report a window")
	}
	a.link.close()
}
