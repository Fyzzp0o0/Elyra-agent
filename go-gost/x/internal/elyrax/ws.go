// WebSocket 传输内胆:同一套 ElyraX 握手+帧层跑在 ws/wss 上。
// 用 gobwas/ws 在原始 TCP 连接上完成升级握手(无需 net/http),
// 数据面为二进制帧流:写侧经 wsutil writer 成帧,读侧解析帧
// 提取负载字节,双向适配为 net.Conn。
package elyrax

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

const (
	wsPath = "/elyrax"

	// maxWSFrameLength caps a single WS message carrying ElyraX frame bytes.
	// Defense-in-depth on top of the gobwas/ws ≥1.5.0 fix for GO-2026-6940.
	maxWSFrameLength = 4 << 20 // 4 MiB
)

// DialWS 拨 ws/wss 并完成 ElyraX 握手。tlsMode:"wss" 时先套 TLS。
// wss 分支也经 tls.Dialer.DialContext 绑定 ctx(此前 tls.DialWithDialer
// 不感知 ctx,黑洞地址上 TCP 建连可挂到系统超时)。
func DialWS(ctx context.Context, addr string, secret []byte, route, tlsMode string) (*Conn, error) {
	var raw net.Conn
	var err error
	nd := &net.Dialer{}
	if tlsMode == "wss" {
		raw, err = (&tls.Dialer{
			NetDialer: nd,
			Config:    &tls.Config{InsecureSkipVerify: true},
		}).DialContext(ctx, "tcp", addr)
	} else {
		raw, err = nd.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	scheme := "ws"
	if tlsMode == "wss" {
		scheme = "wss"
	}
	u, _ := url.Parse(scheme + "://" + addr + wsPath)
	br, _, err := ws.Dialer{}.Upgrade(raw, u)
	if err != nil {
		raw.Close()
		return nil, err
	}
	// 拨号方恒为 WS 客户端(与 TLS 无关):读服务端未掩码帧。
	sc := newWSConn(raw, br, true)
	_ = sc.SetDeadline(time.Now().Add(5 * time.Second))
	c, err := DialElyraX(sc, secret, route, BuildPayload(route, nil))
	if err != nil {
		sc.Close()
		return nil, err
	}
	_ = sc.SetDeadline(time.Time{})
	return c, nil
}

// UpgradeWS 在监听器接受的原始 TCP/TLS 连接上完成 ws 升级,返回
// 适配后的 net.Conn(尚未做 ElyraX 握手)。tlsMode:"wss" 时先做
// TLS 服务端握手(自签名证书,与 QUIC 共用)。
func UpgradeWS(raw net.Conn, tlsMode string) (net.Conn, error) {
	// slowloris 防护:升级(TLS/ws)阶段设 deadline,tls.Conn 的
	// Handshake 同样受底层 deadline 约束;升级完成后清除,后续
	// ElyraX 握手由 NewConn 再设自己的 deadline。
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	out := raw
	if tlsMode == "wss" {
		tlsCfg, err := quicServerTLS()
		if err != nil {
			raw.Close()
			return nil, err
		}
		tlsConn := tls.Server(raw, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		out = tlsConn
	}
	if _, err := ws.Upgrade(out); err != nil {
		out.Close()
		return nil, err
	}
	_ = out.SetDeadline(time.Time{})
	// 监听方恒为 WS 服务端(与 TLS 无关):读客户端掩码帧。
	return newWSConn(out, nil, false), nil
}

// wsStreamConn 把 ws 二进制帧流适配为 net.Conn。
type wsStreamConn struct {
	raw     net.Conn
	client  bool // 客户端帧需掩码
	rbuf    *bufio.Reader
	pending []byte

	rmu sync.Mutex
	wmu sync.Mutex
}

func newWSConn(raw net.Conn, br *bufio.Reader, client bool) *wsStreamConn {
	return &wsStreamConn{raw: raw, rbuf: br, client: client}
}

func (c *wsStreamConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	rd := io.Reader(c.raw)
	if c.rbuf != nil {
		rd = c.rbuf
		c.rbuf = nil
	}
	var r *wsutil.Reader
	if c.client {
		// WS 客户端(StateClientSide)读服务端未掩码帧。
		r = wsutil.NewClientSideReader(rd)
	} else {
		// WS 服务端(StateServerSide)读客户端掩码帧。
		r = wsutil.NewServerSideReader(rd)
	}
	for {
		hdr, err := r.NextFrame()
		if err != nil {
			return 0, err
		}
		switch hdr.OpCode {
		case ws.OpBinary, ws.OpText, ws.OpContinuation:
			// 纵深防御(配合 gobwas/ws ≥1.5.0 的 GO-2026-6940 修复):对端
			// 声明的帧长若超过上限,立即报协议错误断开,避免无界分配。
			// ElyraX 帧最大 0xFFFE+10B 头+16B tag,单条 WS 消息最多携带
			// 一次写调用的字节,4MiB 上限远大于任何合法消息。
			if hdr.Length > maxWSFrameLength {
				return 0, fmt.Errorf("elyrax: ws 帧过长 (%d > %d)", hdr.Length, maxWSFrameLength)
			}
			if hdr.Length > int64(len(p)) {
				c.pending = make([]byte, hdr.Length-int64(len(p)))
				n := 0
				if _, err := io.ReadFull(r, p); err != nil {
					return 0, err
				}
				n = len(p)
				if _, err := io.ReadFull(r, c.pending); err != nil {
					return 0, err
				}
				return n, nil
			}
			return io.ReadFull(r, p[:hdr.Length])
		case ws.OpPing:
			_ = wsutil.WriteMessage(c.raw, ws.StateServerSide, ws.OpPong, nil)
		case ws.OpPong, ws.OpClose:
			// 忽略 pong;close 由底层 read 错误处理
			_ = r.Discard()
		default:
			_ = r.Discard()
		}
	}
}

func (c *wsStreamConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var err error
	if c.client {
		err = wsutil.WriteClientBinary(c.raw, p)
	} else {
		err = wsutil.WriteServerBinary(c.raw, p)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsStreamConn) Close() error {
	c.wmu.Lock()
	if c.client {
		_ = wsutil.WriteMessage(c.raw, ws.StateClientSide, ws.OpClose, nil)
	} else {
		_ = wsutil.WriteMessage(c.raw, ws.StateServerSide, ws.OpClose, nil)
	}
	c.wmu.Unlock()
	return c.raw.Close()
}

func (c *wsStreamConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *wsStreamConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *wsStreamConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *wsStreamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *wsStreamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
