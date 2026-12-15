package elyrax

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Metadata keys pushed by the panel to the agent runtime.
const (
	MetadataSecretKey = "elyrax.secret"
	MetadataRouteKey  = "elyrax.route"
)

// RouteFromSecret derives the responder static key from the shared tunnel
// secret: every node holding the secret derives the same static pair, so
// any hop node can terminate the tunnel (load-balancing friendly).
func RouteFromSecret(secret []byte) (static [32]byte) {
	out := hash(secret, []byte("elyrax-static"))
	copy(static[:], out[:])
	// X25519 要求私钥 clamping;HKDF 输出的前 32 字节直接作私钥使用
	// (curve25519.X25519 内部会做 clamping)。
	return
}

// StaticPublic returns the public half of a static private key.
func StaticPublic(priv [32]byte) (pub [32]byte, err error) {
	b, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	copy(pub[:], b)
	return
}

// Conn wraps a net.Conn with the ElyraX frame session.
type Conn struct {
	net.Conn
	sess   *Session
	Route  string
	Token  []byte // 32B 会话令牌(双传输配对)
	buf    []byte // 解封后的读缓冲
	closed atomic.Bool

	mu        sync.Mutex
	writeMu   sync.Mutex
	rtt       time.Duration
	probeLoss int

	// 掉包窗口探测结果(发起端测得,应答端由上报帧同步)。
	dropWindow    [2]int
	hasDropWindow bool

	// 带内逐跳状态(见 status.go)。
	status statusState
	// connID 标识连接(遥测聚合用)。
	connID uint32

	shape *shaper
}

// payloadSize keeps both handshake messages fixed-length (less
// fingerprint, trivial framing).
const payloadSize = 64

// maxRouteLen 是握手载荷中路由标识的字节上限(载荷布局:
// [1B version][4B BE 路由长度][路由 ≤27B][填充至 offset 32])。
const maxRouteLen = 27

// maxFramePayload 是单帧明文(帧类型字节 + 数据)上限:长度字段为
// uint16,总长 ≤ 0xFFFF,因此明文上限为 0xFFFE。shapeWrite 先按
// maxFramePayload-2 拆分输入再逐块填充,writeFrame 保证收到的都是
// 已填充的 ≤ maxFramePayload 帧,绝不硬拆填充帧。
const maxFramePayload = 0xFFFE

// handshakeTimeout 是服务端握手(读 msg1 / ws 升级)的全局超时,
// slowloris 防护:慢连接不能无限占住每连接一个 goroutine 与 fd。
// 包内 var 供测试缩短(Go 测试默认包内串行,手动 save/restore 安全)。
var handshakeTimeout = 10 * time.Second

func BuildPayload(route string, token []byte) []byte {
	// 超长 route 在入口(DialElyraX/NewConn)已被拒绝;此处兜底截断,
	// 防止字节溢出到 token 区(offset 32)并保持长度字段与内容一致。
	if len(route) > maxRouteLen {
		route = route[:maxRouteLen]
	}
	p := make([]byte, payloadSize)
	p[0] = 1 // version
	binary.BigEndian.PutUint32(p[1:5], uint32(len(route)))
	copy(p[5:], route)
	copy(p[32:], token) // 32B session token(offset 32)
	return p
}

func parsePayload(p []byte) (route string, token []byte, err error) {
	if len(p) < payloadSize || p[0] != 1 {
		return "", nil, errors.New("elyrax: 载荷格式错误")
	}
	rlen := binary.BigEndian.Uint32(p[1:5])
	if rlen > maxRouteLen || int(rlen)+5 > 32 {
		return "", nil, errors.New("elyrax: 路由标识过长")
	}
	route = string(p[5 : 5+rlen])
	token = p[32:64]
	return
}

// NewConn upgrades an existing connection: read the first handshake
// message, respond, and wrap both directions in AEAD frames.
func NewConn(raw net.Conn, secret []byte, route string, payload []byte) (*Conn, error) {
	if len(route) > maxRouteLen {
		raw.Close()
		return nil, fmt.Errorf("elyrax: 路由标识过长: %d 字节(上限 %d)", len(route), maxRouteLen)
	}
	// slowloris 防护:读 msg1 前设握手 deadline,全部成功后清除
	// (QUIC 流与 ws 适配连接均支持 SetDeadline)。
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	// 服务端(响应方);msg1 固定长度 = 32(e) + 48(静态密文) + 16+64(载荷密文)
	msg1 := make([]byte, 32+48+16+payloadSize)
	if _, err := readFull(raw, msg1); err != nil {
		raw.Close()
		return nil, fmt.Errorf("elyrax: read handshake: %w", err)
	}
	staticPriv := RouteFromSecret(secret)
	_, staticPub, err := GenerateKeyPair(staticPriv)
	if err != nil {
		raw.Close()
		return nil, err
	}
	psk := PSK(secret)
	// 响应方回复载荷固定 64B
	if len(payload) != payloadSize {
		payload = BuildPayload(route, nil)
	}
	reply, sess, initPayload, err := HandshakeResponder(psk, staticPriv, staticPub, msg1, payload)
	if err != nil {
		raw.Close()
		return nil, err
	}
	// 校验发起方载荷里的路由标识
	initRoute, initToken, err := parsePayload(initPayload)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if initRoute != route {
		raw.Close()
		return nil, errors.New("elyrax: 路由标识不匹配")
	}
	if _, err := raw.Write(reply); err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	c := &Conn{Conn: raw, sess: sess, Route: route, Token: initToken, connID: newConnID()}
	if dc, ok := raw.(datagramCarrier); ok {
		c.startWinEcho(dc)
	}
	return c, nil
}

// DialElyraX performs the initiator side of the handshake over an already
// connected transport and returns the wrapped Conn.
func DialElyraX(raw net.Conn, secret []byte, route string, payload []byte) (*Conn, error) {
	if len(route) > maxRouteLen {
		raw.Close()
		return nil, fmt.Errorf("elyrax: 路由标识过长: %d 字节(上限 %d)", len(route), maxRouteLen)
	}
	// 响应方静态公钥由共享 secret 派生
	respStatic := RouteFromSecret(secret)
	respPub, err := StaticPublic(respStatic)
	if err != nil {
		raw.Close()
		return nil, err
	}
	initPriv, _, err := GenerateKey()
	if err != nil {
		raw.Close()
		return nil, err
	}
	// 载荷固定 64B;reply 固定 32 + 16 + 64
	if len(payload) != payloadSize {
		raw.Close()
		return nil, errors.New("elyrax: 载荷长度必须为 64B")
	}
	psk := PSK(secret)
	msg1, finish, err := HandshakeInitiator(psk, initPriv, respPub, payload)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := raw.Write(msg1); err != nil {
		raw.Close()
		return nil, err
	}
	reply := make([]byte, 32+16+payloadSize)
	if _, err := readFull(raw, reply); err != nil {
		raw.Close()
		return nil, fmt.Errorf("elyrax: read reply: %w", err)
	}
	sess, err := finish(reply)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &Conn{Conn: raw, sess: sess, Route: route, connID: newConnID()}, nil
}

// Read decrypts the next data frame (probe/reply frames are handled
// internally and never surface to the caller).
func (c *Conn) Read(p []byte) (int, error) {
	for {
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			return n, nil
		}
		plain, err := c.readFrame()
		if err != nil {
			return 0, err
		}
		if len(plain) == 0 {
			continue
		}
		data, handled, herr := c.handlePlain(plain)
		if herr != nil {
			// D2/D5:协议错误(短探测帧、未知帧类型、损坏填充帧)——
			// 记日志 + 遥测,关闭连接,错误返回给上层。
			log.Printf("elyrax: 协议错误,关闭连接: %v [conn=%p route=%s]", herr, c, c.Route)
			RecordTelemetry(c.Route, "protocol-error", herr.Error())
			_ = c.Close()
			return 0, herr
		}
		if handled {
			if len(data) > 0 {
				c.buf = append([]byte{}, data...)
			}
			continue
		}
		c.buf = append([]byte{}, plain[1:]...)
	}
}

// handlePlain 分发一条解封后的帧:
//   - (data, true, nil):帧已内部消化(data 可入缓冲);
//   - (nil, false, nil):数据帧,由调用方处理;
//   - err != nil:协议错误(空帧、短探测/应答帧、损坏的填充帧、未知
//     帧类型),调用方必须记日志/遥测、关闭连接并把错误返回上层。
//
// Read 与 Ping 共用,保证空闲连接上也能处理状态/窗口上报帧。
func (c *Conn) handlePlain(plain []byte) ([]byte, bool, error) {
	if len(plain) == 0 {
		return nil, true, errors.New("elyrax: 空帧(无帧类型字节)")
	}
	switch plain[0] {
	case FrameData:
		return nil, false, nil // 数据帧
	case FrameProbe:
		if len(plain) < 9 {
			return nil, true, fmt.Errorf("elyrax: 探测帧过短(%d 字节,需要 ≥9)", len(plain))
		}
		reply := make([]byte, 9)
		reply[0] = FrameReply
		copy(reply[1:], plain[1:9])
		_ = c.writeFrame(FrameReply, reply[1:])
		return nil, true, nil
	case FramePadded:
		data, err := unshapePayload(plain[1:])
		if err != nil {
			return nil, true, fmt.Errorf("elyrax: 填充数据帧损坏: %w", err)
		}
		return data, true, nil
	case FramePad:
		return nil, true, nil // 空闲保持帧,丢弃
	case FrameReply:
		if len(plain) < 9 {
			return nil, true, fmt.Errorf("elyrax: 探测应答帧过短(%d 字节,需要 ≥9)", len(plain))
		}
		sent := int64(binary.BigEndian.Uint64(plain[1:9]))
		rtt := time.Since(time.UnixMilli(sent))
		c.mu.Lock()
		if rtt > 0 && rtt < 10*time.Second {
			c.rtt = (c.rtt + rtt) / 2
		}
		c.probeLoss = 0
		c.mu.Unlock()
		return nil, true, nil
	case FrameStatus:
		c.handleStatusFrame(plain)
		return nil, true, nil
	case FrameWinReport:
		if len(plain) >= 5 {
			c.mu.Lock()
			c.dropWindow = [2]int{
				int(binary.BigEndian.Uint16(plain[1:3])),
				int(binary.BigEndian.Uint16(plain[3:5])),
			}
			c.hasDropWindow = true
			c.mu.Unlock()
			log.Printf("elyrax: 对端检测到 UDP 掉包窗口 [%d,%d] 字节(载荷):此路径 QUIC 包长受限",
				c.dropWindow[0], c.dropWindow[1])
			RecordTelemetry(c.Route, "drop-window", fmt.Sprintf("peer detected window [%d,%d] payload bytes", c.dropWindow[0], c.dropWindow[1]))
		}
		return nil, true, nil
	default:
		// D5:未知帧类型(如 0x03,或误入流载体的 0x06/0x07)不再
		// 静默透传,按协议错误显式拒绝。
		return nil, true, fmt.Errorf("elyrax: 未知帧类型 0x%02x", plain[0])
	}
}

func (c *Conn) readFrame() ([]byte, error) {
	header := make([]byte, 10)
	if _, err := readFull(c.Conn, header); err != nil {
		return nil, err
	}
	// obfs 开启时帧头是混淆的:先解出明文长度,再按长度定界读
	// 帧体(否则读到的长度是密文,帧边界错乱)。
	c.sess.UnmaskHeader(header[:10])
	plainLen := int(binary.LittleEndian.Uint16(header[8:10]))
	// 长度字段为 uint16,plainLen ≤ 0xFFFF(65535)恒成立,旧版
	// >64KB 检查是死代码。长度 0 的帧(无明文)合法,由 Open/Read
	// 按其语义处理。
	body := make([]byte, plainLen+tagSize)
	if _, err := readFull(c.Conn, body); err != nil {
		return nil, err
	}
	frame := append(append([]byte{}, header...), body...)
	return c.sess.Open(frame)
}

// Write seals one data frame (envelope type 0;shaping 开启时走填充帧)。
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.shapeWrite(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Conn) writeFrame(typ byte, p []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// 帧格式的明文长度为 2 字节(最大 65535)。调用方(如 relay 连接器
	// 把请求头与首块 64KB 数据合并)可能一次写入 > 65535 字节,超过
	// 的部分会在 uint16 截断,接收方按截断长度取密文 → MAC 认证失败
	// (生产上行测速的根因)。这里把超长写入按线格式上限拆成多个
	// 独立帧,每帧各占一个计数器,接收方逐帧解密,流字节不变。
	// 长度字段记录的是「帧类型字节 + 明文」的总长,上限 0xFFFF;
	// 因此明文上限为 0xFFFE,否则 1+len 溢出截断。
	for len(p) > maxFramePayload {
		frame := make([]byte, 1, 1+maxFramePayload)
		frame[0] = typ
		frame = append(frame, p[:maxFramePayload]...)
		if err := c.writeAll(c.sess.Seal(frame)); err != nil {
			return err
		}
		p = p[maxFramePayload:]
	}
	frame := make([]byte, 1, 1+len(p))
	frame[0] = typ
	frame = append(frame, p...)
	return c.writeAll(c.sess.Seal(frame))
}

// sendProbe emits a probe frame, accounts a loss tick and returns the
// embedded timestamp (used to match its reply).
func (c *Conn) sendProbe() int64 {
	now := time.Now().UnixMilli()
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, uint64(now))
	_ = c.writeFrame(FrameProbe, ts)
	c.mu.Lock()
	c.probeLoss++
	c.mu.Unlock()
	return now
}

// Ping sends one probe and waits for its reply. It runs before a pooled
// connection is handed to a user stream, so no other reader is active.
func (c *Conn) Ping(timeout time.Duration) error {
	ts := c.sendProbe()
	_ = c.Conn.SetReadDeadline(time.Now().Add(timeout))
	defer c.Conn.SetReadDeadline(time.Time{})
	for {
		plain, err := c.readFrame()
		if err != nil {
			return err
		}
		if len(plain) == 0 {
			continue
		}
		if plain[0] != FrameReply {
			// 空闲/探测期间的其它帧(状态、窗口上报、填充)一并
			// 处理,数据帧入缓冲等取用后再读。
			data, handled, herr := c.handlePlain(plain)
			if herr != nil {
				log.Printf("elyrax: 协议错误,关闭连接: %v [conn=%p route=%s]", herr, c, c.Route)
				RecordTelemetry(c.Route, "protocol-error", herr.Error())
				_ = c.Close()
				return herr
			}
			if handled && len(data) > 0 {
				c.buf = append([]byte{}, data...)
			}
			continue
		}
		if len(plain) < 9 {
			err := fmt.Errorf("elyrax: 探测应答帧过短(%d 字节,需要 ≥9)", len(plain))
			log.Printf("elyrax: 协议错误,关闭连接: %v [conn=%p route=%s]", err, c, c.Route)
			RecordTelemetry(c.Route, "protocol-error", err.Error())
			_ = c.Close()
			return err
		}
		replied := int64(binary.BigEndian.Uint64(plain[1:9]))
		if replied == ts {
			return nil
		}
	}
}

func (c *Conn) writeAll(b []byte) error {
	for len(b) > 0 {
		n, err := c.Conn.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	if c.shape != nil {
		c.shape.stop()
	}
	return c.Conn.Close()
}

func (c *Conn) SetDeadline(t time.Time) error { return c.Conn.SetDeadline(t) }

// newConnID 生成随机连接标识(遥测聚合用)。
func newConnID() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.LittleEndian.Uint32(b[:])
}

// isClosed 报告连接是否已关闭(状态循环退出用)。
func (c *Conn) isClosed() bool {
	return c.closed.Load()
}

// RTT 返回连接的实时往返延迟:Linux 上优先读内核 TCP 平滑
// RTT(TCP_INFO,无需探测),否则回退最近一次探测帧测量(0=未知)。
func (c *Conn) RTT() time.Duration {
	if rtt, ok := tcpInfoRTT(c.Conn); ok && rtt > 0 {
		return rtt
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rtt
}
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

func readFull(r net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := r.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, errors.New("elyrax: short read")
		}
	}
	return total, nil
}

// GenerateKeyPair 由私钥派生公钥(测试与运行时共用)。
func GenerateKeyPair(priv [32]byte) (key [32]byte, pub [32]byte, err error) {
	key = priv
	b, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	copy(pub[:], b)
	return
}
