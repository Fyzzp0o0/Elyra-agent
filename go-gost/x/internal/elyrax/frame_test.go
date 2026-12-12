package elyrax

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func testSessions(t *testing.T) (initiator, responder *Session) {
	t.Helper()
	iPriv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rPriv, rPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	rand.Read(secret[:])
	psk := PSK(secret[:])
	msg1, finish, err := HandshakeInitiator(psk, iPriv, rPub, []byte("tok"))
	if err != nil {
		t.Fatal(err)
	}
	reply, rSess, _, err := HandshakeResponder(psk, rPriv, rPub, msg1, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	iSess, err := finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	return iSess, rSess
}

func TestFrameRoundTrip(t *testing.T) {
	i, r := testSessions(t)
	for n := 0; n < 5; n++ {
		msg := []byte("payload-#" + string(rune('0'+n)))
		frame := i.Seal(msg)
		got, err := r.Open(frame)
		if err != nil {
			t.Fatalf("open %d: %v", n, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("payload mismatch: %q != %q", got, msg)
		}
	}
	// 反向
	frame := r.Seal([]byte("back"))
	got, err := i.Open(frame)
	if err != nil || string(got) != "back" {
		t.Fatalf("reverse: %v %q", err, got)
	}
}

func TestReplayRejected(t *testing.T) {
	i, r := testSessions(t)
	f1 := i.Seal([]byte("one"))
	f2 := i.Seal([]byte("two"))
	if _, err := r.Open(f1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open(f2); err != nil {
		t.Fatal(err)
	}
	// 重放 f1(已见过的计数器)
	if _, err := r.Open(f1); err != ErrReplay {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
	// 重放 f2
	if _, err := r.Open(f2); err != ErrReplay {
		t.Fatalf("expected ErrReplay on f2, got %v", err)
	}
}

func TestReplayWindowDropsOld(t *testing.T) {
	i, r := testSessions(t)
	// 塞 2000 帧
	for n := 0; n < 2000; n++ {
		f := i.Seal([]byte("x"))
		if _, err := r.Open(f); err != nil {
			t.Fatal(err)
		}
	}
	// 旧的计数器(第 0 帧)已滑出窗口 → 直接丢弃
	var old [8]byte
	oldFrame := append(old[:], make([]byte, 16)...)
	// 用当前发送侧重放不可能(计数器已到 2000),这里直接构造老计数器帧的
	// 复制路径:重新握手拿新会话测窗口逻辑本身
	_ = oldFrame
	w := newReplayWindow()
	w.mark(2000)
	if w.check(0) {
		t.Fatal("counter 0 must be outside the window")
	}
	if w.check(976) {
		t.Fatal("counter 976 must be outside the window (976+1024=2000)")
	}
	if !w.check(977) {
		t.Fatal("counter 977 should still be inside")
	}
}

func TestRekeyKeepsLink(t *testing.T) {
	i, r := testSessions(t)
	// 手动把发送字节推到预算边界,触发发送侧重钥
	i.sendMu.Lock()
	i.sentBytes = RekeyBytes
	i.sendMu.Unlock()
	f := i.Seal([]byte("after-rekey"))
	got, err := r.Open(f)
	// 接收侧尚未到边界 → 双方密钥错位,应解密失败?不:接收侧按其 recvBytes
	// 判定;为对齐,接收侧手动同推到边界
	r.recvMu.Lock()
	r.recvBytes = RekeyBytes
	r.recvMu.Unlock()
	got, err = r.Open(f)
	if err != nil {
		t.Fatalf("open after rekey: %v", err)
	}
	if string(got) != "after-rekey" {
		t.Fatalf("payload mismatch after rekey: %q", got)
	}
}
