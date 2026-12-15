package elyrax

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// RekeyBytes is the per-direction byte budget after which the session key
// is rolled (deterministic: both sides roll at the same boundary).
// 帧类型(数据 / 探测请求 / 探测应答);填充帧见 shape.go。
const (
	FrameData  = 0
	FrameProbe = 1
	FrameReply = 2
)

const RekeyBytes = 1 << 30 // 1 GiB

// IdleRekeyAfter triggers a rekey on the next frame after a quiescent
// period, per direction.
const IdleRekeyAfter = 30 * time.Minute

// ReplayWindowSize is the sliding anti-replay window in frames.
const ReplayWindowSize = 1024

// Frame layout: [8B counter][2B plaintext length][ciphertext || 16B tag].
// The AEAD nonce is 0x00000000 || counter (96 bit), derived like
// WireGuard's; the 2B length lets a stream transport delimit frames.
type Session struct {
	sendKey, recvKey [keySize]byte
	sendCipher       cipher.AEAD
	recvCipher       cipher.AEAD

	// 收发方向各自独立加锁:高吞吐下两个方向不再互相排队
	// (此前单锁导致上行加密与下行解密串行)。
	sendMu     sync.Mutex
	sendCtr    uint64
	sentBytes  uint64
	lastSend   time.Time
	obfsSend   *obfsStream
	recvMu     sync.Mutex
	recvCtr    uint64
	recvBytes  uint64
	lastRecv   time.Time
	recvWindow *replayWindow
	obfsRecv   *obfsStream
}

func newSession(sendKey, recvKey [keySize]byte) *Session {
	s := &Session{
		sendKey:    sendKey,
		recvKey:    recvKey,
		recvWindow: newReplayWindow(),
		lastSend:   time.Now(),
		lastRecv:   time.Now(),
	}
	s.sendCipher = newAEAD(s.sendKey)
	s.recvCipher = newAEAD(s.recvKey)
	return s
}

// Seal encrypts one frame. Rekey happens before sealing when the byte
// budget or the idle timer demands it.
// Counters 返回本会话两个方向已处理的明文字节数(状态帧用)。
func (s *Session) Counters() (sent, recv uint64) {
	s.sendMu.Lock()
	sent = s.sentBytes
	s.sendMu.Unlock()
	s.recvMu.Lock()
	recv = s.recvBytes
	s.recvMu.Unlock()
	return
}

func (s *Session) Seal(plaintext []byte) []byte {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.sentBytes >= RekeyBytes || time.Since(s.lastSend) > IdleRekeyAfter {
		s.rollKey(true)
	}
	var nonce [nonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], s.sendCtr)
	out := s.sendCipher.Seal(nil, nonce[:], plaintext, nil)
	frame := make([]byte, 10, 10+len(out))
	binary.LittleEndian.PutUint64(frame, s.sendCtr)
	binary.LittleEndian.PutUint16(frame[8:], uint16(len(plaintext)))
	s.obfsSend.mask(frame[:10])
	frame = append(frame, out...)
	s.sendCtr++
	s.sentBytes += uint64(len(plaintext))
	s.lastSend = time.Now()
	return frame
}

// ErrReplay is returned when a frame's counter falls outside the window or
// repeats (anti-replay).
var ErrReplay = errors.New("elyrax: 重放帧被丢弃")

// UnmaskHeader 对 10 字节帧头做混淆解除(obfs 开启时)。
// 读取侧必须先调用本方法拿到明文长度,才能定界帧体。
func (s *Session) UnmaskHeader(hdr []byte) {
	if len(hdr) < 10 {
		return
	}
	s.recvMu.Lock()
	s.obfsRecv.mask(hdr[:10])
	s.recvMu.Unlock()
}

// Open decrypts one frame(帧头须已由 UnmaskHeader 解混淆)并执行
// 防重放窗口。
func (s *Session) Open(frame []byte) ([]byte, error) {
	if len(frame) < 10+tagSize {
		return nil, errors.New("elyrax: 帧过短")
	}
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	// D1:先判定轮换再查防重放窗口。轮换边界帧本身已在发送方的新
	// 密钥下密封(发送方在 Seal 前轮换),接收方必须在解密前完成
	// 同一次轮换;rollKey 会同步重置接收窗口(新密钥 + 新计数器 =
	// 全新 nonce 空间),新计数器从 0 开始,旧窗口的高水位不再影响。
	if s.recvBytes >= RekeyBytes || time.Since(s.lastRecv) > IdleRekeyAfter {
		s.rollKey(false)
	}
	counter := binary.LittleEndian.Uint64(frame[:8])
	if !s.recvWindow.check(counter) {
		return nil, ErrReplay
	}
	plainLen := int(binary.LittleEndian.Uint16(frame[8:10]))
	if len(frame) != 10+plainLen+tagSize {
		return nil, errors.New("elyrax: 帧长度字段不符")
	}
	var nonce [nonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	plain, err := s.recvCipher.Open(nil, nonce[:], frame[10:], nil)
	if err != nil {
		return nil, fmt.Errorf("elyrax: frame auth failed (frame counter=%d, session recvCtr=%d, hdrLen=%d): %w",
			counter, s.recvCtr, plainLen, err)
	}
	s.recvWindow.mark(counter)
	if counter >= s.recvCtr {
		s.recvCtr = counter + 1
	}
	s.recvBytes += uint64(len(plain))
	s.lastRecv = time.Now()
	return plain, nil
}

// rollKey derives the next key for one direction from the current one.
// Both sides derive identically because the trigger conditions are
// symmetric (byte counters and frame cadence).
func (s *Session) rollKey(send bool) {
	var k1, k2 [keySize]byte
	if send {
		out, _ := hkdf.Key(sha256.New, s.sendKey[:], nil, "elyrax-rekey", 64)
		copy(k1[:], out[:32])
		copy(k2[:], out[32:])
		s.sendKey = k1
		s.sendCipher = newAEAD(s.sendKey)
		s.sendCtr = 0
		s.sentBytes = 0
	} else {
		out, _ := hkdf.Key(sha256.New, s.recvKey[:], nil, "elyrax-rekey", 64)
		copy(k1[:], out[:32])
		copy(k2[:], out[32:])
		s.recvKey = k1
		s.recvCipher = newAEAD(s.recvKey)
		s.recvCtr = 0
		s.recvBytes = 0
		// D1:轮换时接收方向防重放窗口同步重置。旧密钥下的帧在新
		// 密钥下必然认证失败,无需保留窗口;若不重置,旧窗口高水位
		// (≥1024)会把新密钥 epoch 的计数器 0..N 全部判为重放。
		s.recvWindow = newReplayWindow()
	}
	_ = k2
}

type replayWindow struct {
	max  uint64
	seen map[uint64]bool
}

func newReplayWindow() *replayWindow {
	return &replayWindow{seen: make(map[uint64]bool, ReplayWindowSize*2)}
}

func (w *replayWindow) check(c uint64) bool {
	if c+ReplayWindowSize <= w.max {
		return false // too old
	}
	if c <= w.max && w.seen[c] {
		return false // duplicate
	}
	return true
}

func (w *replayWindow) mark(c uint64) {
	w.seen[c] = true
	if c > w.max {
		w.max = c
	}
	// prune entries older than the window
	for k := range w.seen {
		if k+ReplayWindowSize <= w.max {
			delete(w.seen, k)
		}
	}
}

func newAEAD(key [keySize]byte) cipher.AEAD {
	aead, err := newAEADErr(key)
	if err != nil {
		panic(err)
	}
	return aead
}
