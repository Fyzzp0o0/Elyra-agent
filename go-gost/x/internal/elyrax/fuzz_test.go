package elyrax

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// deterministicPair 构造一对方向相反的确定性会话(与 pairSessions
// 同密钥),供 fuzz 种子生成使用(无 *testing.T)。
func deterministicPair() (initiator, responder *Session) {
	var k1, k2 [keySize]byte
	for i := range k1 {
		k1[i] = byte(i + 1)
		k2[i] = byte(i + 101)
	}
	return newSession(k1, k2), newSession(k2, k1)
}

// FuzzOpen:随机字节喂 Session.Open(含已建立会话),只允许返回
// error/ErrReplay,不允许 panic。
func FuzzOpen(f *testing.F) {
	i, r := deterministicPair()
	i.EnableObfs()
	r.EnableObfs()
	valid := append([]byte{}, i.Seal([]byte{FrameData, 'h', 'i'})...)
	r.UnmaskHeader(valid[:10])
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x02, 0x03})
	f.Add(bytes.Repeat([]byte{0x00}, 26))
	f.Add(bytes.Repeat([]byte{0xFF}, 300))
	f.Fuzz(func(t *testing.T, data []byte) {
		i, r := pairSessions(t)
		i.EnableObfs()
		r.EnableObfs()
		// 已建立会话:先交换一帧合法流量,窗口/计数器进入非零状态
		seed := append([]byte{}, i.Seal([]byte{FrameData, 'x'})...)
		r.UnmaskHeader(seed[:10])
		if _, err := r.Open(seed); err != nil {
			t.Fatalf("seed frame: %v", err)
		}
		frame := append([]byte{}, data...)
		r.UnmaskHeader(frame) // 短输入安全
		_, _ = r.Open(frame)  // 只允许返回错误,不允许 panic
	})
}

// FuzzHandshakeResponder:随机 msg1(长度/内容)喂 HandshakeResponder,
// 不 panic。
func FuzzHandshakeResponder(f *testing.F) {
	secret := []byte("fuzz-secret-fuzz-secret-fuzz-se")
	respPriv := RouteFromSecret(secret)
	_, respPub, err := GenerateKeyPair(respPriv)
	if err != nil {
		f.Fatal(err)
	}
	psk := PSK(secret)
	f.Add(make([]byte, 160))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 160))
	f.Add(bytes.Repeat([]byte{0x00}, 64))
	f.Fuzz(func(t *testing.T, msg1 []byte) {
		_, _, _, _ = HandshakeResponder(psk, respPriv, respPub, msg1, BuildPayload("fuzz", nil))
	})
}

// FuzzParsePayload:随机载荷喂 parsePayload,成功时 route/token 必须
// 满足布局约束。
func FuzzParsePayload(f *testing.F) {
	f.Add(BuildPayload("fuzz", make([]byte, 32)))
	f.Add([]byte(nil))
	f.Add(make([]byte, 64))
	f.Add(make([]byte, 63))
	f.Add([]byte{1, 0, 0, 0, 20, 'a'})
	f.Fuzz(func(t *testing.T, p []byte) {
		route, token, err := parsePayload(p)
		if err == nil {
			if len(route) > maxRouteLen {
				t.Fatalf("route len %d > %d", len(route), maxRouteLen)
			}
			if len(token) != 32 {
				t.Fatalf("token len %d", len(token))
			}
		}
	})
}

// FuzzHandlePlain:随机帧明文喂 handlePlain。种子覆盖 D2/D5 场景
// ({0x01}/{0x02} 短帧、0x03 未知类型、损坏填充帧)。
func FuzzHandlePlain(f *testing.F) {
	f.Add([]byte{0x01})
	f.Add([]byte{0x02})
	f.Add([]byte{0x03})
	f.Add([]byte{0x00})
	f.Add([]byte{0x02, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x01, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x04, 0x00, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0x04, 0x00, 0x10, 'a'})
	f.Add([]byte{0x05})
	f.Add([]byte{0x08, 0, 0, 0, 0})
	f.Add([]byte{0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Add([]byte{0xFF})
	f.Fuzz(func(t *testing.T, plain []byte) {
		c := &Conn{Conn: deadConn{}, sess: newSession([keySize]byte{1}, [keySize]byte{2}), Route: "fuzz", connID: 1}
		_, _, _ = c.handlePlain(plain) // 不 panic 即可;错误帧应返回 error
	})
}

// FuzzReadFrame:net.Pipe + 随机流喂 readFrame 定界/解密,deadline
// 兜底防挂死。
func FuzzReadFrame(f *testing.F) {
	i, _ := deterministicPair()
	valid := append([]byte{}, i.Seal([]byte{FrameData, 'h', 'i'})...)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xAB}, 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, r := pairSessions(t)
		c1, c2 := net.Pipe()
		conn := &Conn{Conn: c1, sess: r, Route: "fuzz", connID: newConnID()}
		go func() {
			_, _ = c2.Write(data)
			_ = c2.Close()
		}()
		_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
		for {
			if _, err := conn.readFrame(); err != nil {
				break
			}
		}
		_ = conn.Close()
	})
}
