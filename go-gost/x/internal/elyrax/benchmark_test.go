package elyrax

// 性能基准(整改计划书 5.2):帧层加密/解密、防重放、探测往返与完整握手。
// 运行:
//   cd go-gost/x && go test -bench . -benchmem -run '^$' ./internal/elyrax/
// 对比必须使用一致的硬件、Go 版本与网络环境(本地 loopback)。

import (
	"crypto/rand"
	"net"
	"testing"
	"time"
)

func benchmarkSealOpen(b *testing.B, size int) {
	var secret [32]byte
	rand.Read(secret[:])
	psk := PSK(secret[:])

	privI, _, err := GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	respStatic := RouteFromSecret(secret[:])
	respPub, err := StaticPublic(respStatic)
	if err != nil {
		b.Fatal(err)
	}
	msg1, finish, err := HandshakeInitiator(psk, privI, respPub, BuildPayload("bench", make([]byte, 32)))
	if err != nil {
		b.Fatal(err)
	}
	payload := BuildPayload("bench", nil)
	msg2, sessR, _, err := HandshakeResponder(psk, respStatic, respPub, msg1, payload)
	if err != nil {
		b.Fatal(err)
	}
	sessI, err := finish(msg2)
	if err != nil {
		b.Fatal(err)
	}

	plain := make([]byte, size)
	rand.Read(plain)
	frame := sessI.Seal(plain)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sealed := sessI.Seal(plain)
		if _, err := sessR.Open(sealed); err != nil {
			b.Fatal(err)
		}
		_ = frame
	}
}

func BenchmarkSealOpen128(b *testing.B)   { benchmarkSealOpen(b, 128) }
func BenchmarkSealOpen1460(b *testing.B)  { benchmarkSealOpen(b, 1460) }
func BenchmarkSealOpen65535(b *testing.B) { benchmarkSealOpen(b, 65535) }

// BenchmarkConnRoundtrip 测连接级往返:net.Pipe + 探帧 + 数据帧。
func BenchmarkConnRoundtrip(b *testing.B) {
	var secret [32]byte
	rand.Read(secret[:])
	payload := BuildPayload("bench", nil)
	srvSide, cliSide := net.Pipe()
	defer srvSide.Close()

	errCh := make(chan *Conn, 1)
	go func() {
		c, err := NewConn(srvSide, secret[:], "bench", payload)
		errCh <- c
		_ = err
	}()
	c, err := DialElyraX(cliSide, secret[:], "bench", payload)
	if err != nil {
		b.Fatal(err)
	}
	srv := <-errCh
	if srv == nil {
		b.Fatal("server handshake failed")
	}

	data := make([]byte, 1460)
	rand.Read(data)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1460)
		for i := 0; i < b.N; i++ {
			if _, err := srv.Read(buf); err != nil {
				return
			}
		}
	}()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(data); err != nil {
			b.Fatal(err)
		}
	}
	<-done
}

// BenchmarkPing 测池探活路径(探测帧往返)。
func BenchmarkPing(b *testing.B) {
	var secret [32]byte
	rand.Read(secret[:])
	srvSide, cliSide := net.Pipe()
	defer srvSide.Close()

	go func() {
		c, err := NewConn(srvSide, secret[:], "bench", BuildPayload("bench", nil))
		if err != nil {
			return
		}
		defer c.Close()
		// 服务端持续读取:Read 内部消化探帧并自动应答。
		buf := make([]byte, 256)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()
	c, err := DialElyraX(cliSide, secret[:], "bench", BuildPayload("bench", nil))
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := c.Ping(time.Second); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReplayWindow 测防重放窗口检查吞吐。
func BenchmarkReplayWindow(b *testing.B) {
	w := newReplayWindow()
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c := uint64(i)
		if !w.check(c) {
			b.Fatal("unexpected replay")
		}
		w.mark(c)
	}
}
