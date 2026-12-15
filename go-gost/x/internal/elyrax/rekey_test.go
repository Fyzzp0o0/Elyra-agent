package elyrax

import (
	"fmt"
	"testing"
	"time"
)

// 回归 D1:rekey × 防重放窗口冲突(旧实现:轮换后首帧计数器 0..N
// 被旧窗口高水位 ≥1024 判为 ErrReplay,任一方向传输 ≥1GiB 后断链)。

// TestRekeyWithNonEmptyReplayWindow:先交换 ≥1024 帧让接收窗口
// max ≥ 1024,再推满字节预算触发轮换,断言轮换后下一帧正常解封、
// 旧窗口不影响新 nonce 空间。
func TestRekeyWithNonEmptyReplayWindow(t *testing.T) {
	i, r := testSessions(t)
	// 交换 1200 帧:接收窗口 max ≥ 1024(真实断链场景的窗口状态)
	for n := 0; n < 1200; n++ {
		f := i.Seal([]byte{byte(n)})
		if _, err := r.Open(f); err != nil {
			t.Fatalf("pre-traffic frame %d: %v", n, err)
		}
	}
	// 推满字节预算:两侧同时到达轮换边界(对称触发)
	i.sendMu.Lock()
	i.sentBytes = RekeyBytes
	i.sendMu.Unlock()
	r.recvMu.Lock()
	r.recvBytes = RekeyBytes
	r.recvMu.Unlock()

	f := i.Seal([]byte("after-rekey"))
	got, err := r.Open(f)
	if err != nil {
		t.Fatalf("轮换后首帧被旧窗口拒绝: %v", err)
	}
	if string(got) != "after-rekey" {
		t.Fatalf("payload mismatch after rekey: %q", got)
	}
	// 轮换后连续多帧也应正常解封
	for n := 0; n < 5; n++ {
		msg := fmt.Sprintf("post-%d", n)
		f := i.Seal([]byte(msg))
		got, err := r.Open(f)
		if err != nil {
			t.Fatalf("post-rekey frame %d: %v", n, err)
		}
		if string(got) != msg {
			t.Fatalf("post-rekey frame %d mismatch: %q", n, got)
		}
	}
}

// TestIdleRekeyAfterTraffic:30min 空闲轮换(注入 lastSend/lastRecv),
// 此前窗口非空,断言空闲轮换后首帧正常解封。
func TestIdleRekeyAfterTraffic(t *testing.T) {
	i, r := testSessions(t)
	for n := 0; n < 1200; n++ {
		f := i.Seal([]byte{byte(n)})
		if _, err := r.Open(f); err != nil {
			t.Fatalf("pre-traffic frame %d: %v", n, err)
		}
	}
	// 注入 30min 空闲:两侧 lastSend/lastRecv 拨回过去
	past := time.Now().Add(-IdleRekeyAfter - time.Minute)
	i.sendMu.Lock()
	i.lastSend = past
	i.sendMu.Unlock()
	r.recvMu.Lock()
	r.lastRecv = past
	r.recvMu.Unlock()

	f := i.Seal([]byte("after-idle-rekey"))
	got, err := r.Open(f)
	if err != nil {
		t.Fatalf("空闲轮换后首帧被旧窗口拒绝: %v", err)
	}
	if string(got) != "after-idle-rekey" {
		t.Fatalf("payload mismatch after idle rekey: %q", got)
	}
}

// TestRekeyMidStreamBothDirections:双向都在窗口非空时轮换,轮换
// 边界两侧各自再发多帧,双向一致。
func TestRekeyMidStreamBothDirections(t *testing.T) {
	i, r := testSessions(t)
	exchange := func(tag string, n int) {
		t.Helper()
		for k := 0; k < n; k++ {
			msg := fmt.Sprintf("%s-%d", tag, k)
			f := i.Seal([]byte(msg))
			got, err := r.Open(f)
			if err != nil {
				t.Fatalf("%s forward frame %d: %v", tag, k, err)
			}
			if string(got) != msg {
				t.Fatalf("%s forward frame %d mismatch: %q", tag, k, got)
			}
			rmsg := fmt.Sprintf("%s-back-%d", tag, k)
			rf := r.Seal([]byte(rmsg))
			rgot, err := i.Open(rf)
			if err != nil {
				t.Fatalf("%s reverse frame %d: %v", tag, k, err)
			}
			if string(rgot) != rmsg {
				t.Fatalf("%s reverse frame %d mismatch: %q", tag, k, rgot)
			}
		}
	}
	exchange("pre", 1100) // 双向窗口 max 都 ≥ 1024

	// 双向同时推满字节预算
	i.sendMu.Lock()
	i.sentBytes = RekeyBytes
	i.sendMu.Unlock()
	r.recvMu.Lock()
	r.recvBytes = RekeyBytes
	r.recvMu.Unlock()
	r.sendMu.Lock()
	r.sentBytes = RekeyBytes
	r.sendMu.Unlock()
	i.recvMu.Lock()
	i.recvBytes = RekeyBytes
	i.recvMu.Unlock()

	exchange("post", 200) // 轮换边界两侧继续双向通信
}

// TestRekeyNonceSpaceFresh:轮换后密钥不同、计数器归零、接收窗口
// 清空(新密钥 + 新计数器 = 全新 nonce 空间)。
func TestRekeyNonceSpaceFresh(t *testing.T) {
	i, r := testSessions(t)

	i.sendMu.Lock()
	oldSendKey := i.sendKey
	i.sendCtr = 7
	i.sentBytes = 100
	i.rollKey(true)
	if i.sendCtr != 0 || i.sentBytes != 0 {
		t.Fatalf("发送侧轮换后计数器应归零: ctr=%d bytes=%d", i.sendCtr, i.sentBytes)
	}
	if i.sendKey == oldSendKey {
		t.Fatal("发送侧轮换后密钥未变化")
	}
	i.sendMu.Unlock()

	r.recvMu.Lock()
	oldRecvKey := r.recvKey
	r.recvCtr = 7
	r.recvBytes = 100
	r.recvWindow.mark(42) // 旧窗口非空
	r.rollKey(false)
	if r.recvCtr != 0 || r.recvBytes != 0 {
		t.Fatalf("接收侧轮换后计数器应归零: ctr=%d bytes=%d", r.recvCtr, r.recvBytes)
	}
	if r.recvKey == oldRecvKey {
		t.Fatal("接收侧轮换后密钥未变化")
	}
	if r.recvWindow.max != 0 || len(r.recvWindow.seen) != 0 {
		t.Fatal("接收侧轮换后防重放窗口未重置")
	}
	r.recvMu.Unlock()
}
