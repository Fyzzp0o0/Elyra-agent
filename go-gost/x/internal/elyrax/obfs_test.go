package elyrax

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// pairSessions 构造一对方向相反的会话(发起方 k1 发/k2 收,响应方
// 相反),模拟握手 split 的结果。
func pairSessions(t *testing.T) (initiator, responder *Session) {
	t.Helper()
	var k1, k2 [keySize]byte
	for i := range k1 {
		k1[i] = byte(i + 1)
		k2[i] = byte(i + 101)
	}
	return newSession(k1, k2), newSession(k2, k1)
}

func TestObfsRoundtrip(t *testing.T) {
	initiator, responder := pairSessions(t)
	initiator.EnableObfs()
	responder.EnableObfs()

	msg := []byte("obfs-test-payload")
	sealed := initiator.Seal(msg)
	// 无混淆时首帧帧头 = 计数器 0 + 长度(全零+明文长度);混淆后
	// 帧头被异或,不应等于明文帧头。
	if bytes.Equal(sealed[:10], make([]byte, 10)) {
		t.Fatal("obfs 开启后帧头仍是明文(全零)")
	}
	// 长度字段不再是明文长度
	if binary.LittleEndian.Uint16(sealed[8:10]) == uint16(len(msg)) {
		t.Fatal("obfs 开启后长度字段仍为明文")
	}

	fr := append([]byte{}, sealed...)
	responder.UnmaskHeader(fr[:10])
	out, err := responder.Open(fr)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(out, msg) {
		t.Fatalf("payload = %q, want %q", out, msg)
	}

	// 双向多帧:流密钥按帧序推进,连续帧也能正确解密
	for i := 0; i < 5; i++ {
		sealed := initiator.Seal([]byte{byte(i)})
		fr := append([]byte{}, sealed...)
		responder.UnmaskHeader(fr[:10])
		out, err := responder.Open(fr)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if len(out) != 1 || out[0] != byte(i) {
			t.Fatalf("frame %d payload mismatch: %v", i, out)
		}
	}
}

func TestObfsMismatchFails(t *testing.T) {
	initiator, responder := pairSessions(t)
	initiator.EnableObfs() // 仅一侧开启

	sealed := initiator.Seal([]byte{'x'})
	fr := append([]byte{}, sealed...)
	responder.UnmaskHeader(fr[:10])
	if _, err := responder.Open(fr); err == nil {
		t.Fatal("单侧开启 obfs 时必须认证失败")
	}
}

func TestObfsOffKeepsPlainHeader(t *testing.T) {
	initiator, responder := pairSessions(t)
	sealed := initiator.Seal([]byte{'y'})
	// 不开混淆:帧头 = 明文计数器(全零)+ 明文长度(类型+数据=2)
	if !bytes.Equal(sealed[:8], make([]byte, 8)) {
		t.Fatal("未开启 obfs 时计数器不应被混淆")
	}
	if binary.LittleEndian.Uint16(sealed[8:10]) != 1 {
		t.Fatal("未开启 obfs 时长度字段应为明文 1")
	}
	fr := append([]byte{}, sealed...)
	responder.UnmaskHeader(fr[:10])
	if _, err := responder.Open(fr); err != nil {
		t.Fatalf("Open: %v", err)
	}
}
