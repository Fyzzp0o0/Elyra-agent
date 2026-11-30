// Package secure implements the PortForwardGo Secure/SecureX tunnel
// wire codec: the framed-AEAD stream (TCP) and the handshake/auth packets.
// The byte-level format was verified against live captures (see
// docs/p0-protocol-verification.md).
//
// Frame layout (both directions):
//
//		[4B len ^ perm(counter)][12B nonce][ciphertext][16B tag]
//
//	  - the 4B length field XORs the body length (little-endian) with a
//	    byte-permutation of the per-direction 32-bit counter: perm = {2,0,3,1}
//	    over the counter's big-endian bytes.
//	  - nonce[0] bit7 is the direction bit: client->server = 0,
//	    server->client = 1, set before Seal.
//	  - the AEAD AAD is the per-direction counter (big-endian), incremented
//	    after every frame. The counter is implicit (never sent).
//	  - plaintext is chunked to at most MaxChunkSize (4096) bytes per frame.
package secure

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// MaxChunkSize is the plaintext chunk size the reference implementation
// uses per frame.
const MaxChunkSize = 4096

// headerLen is the length of the obfuscated length prefix.
const headerLen = 4

// perm maps output byte positions to the counter byte they XOR with:
// out[i] = ctrBE[perm[i]] ^ lenLE[i].
var perm = [4]int{2, 0, 3, 1}

// Config carries the AEAD and entropy source for a Stream.
type Config struct {
	AEAD         cipher.AEAD
	Rand         io.Reader // nonce source; defaults to crypto/rand.Reader
	MaxChunkSize int       // defaults to MaxChunkSize
}

// Stream is a framed-AEAD byte stream over a connection, with independent
// per-direction counters and nonce direction bits.
type Stream struct {
	conn     net.Conn
	aead     cipher.AEAD
	rand     io.Reader
	chunk    int
	isClient bool

	mu sync.Mutex // serializes Write (counter + interleaved writes)

	readMu sync.Mutex // serializes Read (counter + interleaved reads)

	rctr uint32
	wctr uint32

	// pending holds plaintext already decoded from a frame but not yet
	// returned to the caller (a frame may exceed the read buffer).
	pending []byte
}

// NewStream wraps conn with the verified Secure/SecureX framing.
// isClient selects the direction bit: clients send bit7=0 and expect
// bit7=1 on received frames; servers the reverse.
func NewStream(conn net.Conn, cfg Config, isClient bool) *Stream {
	chunk := cfg.MaxChunkSize
	if chunk <= 0 {
		chunk = MaxChunkSize
	}
	rd := cfg.Rand
	if rd == nil {
		rd = rand.Reader
	}
	return &Stream{
		conn:     conn,
		aead:     cfg.AEAD,
		rand:     rd,
		chunk:    chunk,
		isClient: isClient,
	}
}

// encodeHeader obfuscates the frame body length with the direction counter.
func encodeHeader(bodyLen int, ctr uint32) [headerLen]byte {
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], ctr)
	var lenLE [4]byte
	binary.LittleEndian.PutUint32(lenLE[:], uint32(bodyLen))
	var out [headerLen]byte
	for i := 0; i < headerLen; i++ {
		out[i] = ctrBE[perm[i]] ^ lenLE[i]
	}
	return out
}

// decodeHeader reverses encodeHeader and returns the body length.
func decodeHeader(hdr [headerLen]byte, ctr uint32) int {
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], ctr)
	var lenLE [4]byte
	for i := 0; i < headerLen; i++ {
		lenLE[i] = hdr[i] ^ ctrBE[perm[i]]
	}
	return int(binary.LittleEndian.Uint32(lenLE[:]))
}

// Write splits p into frames of at most MaxChunkSize bytes, each
// encrypted with a fresh random nonce and the direction counter as AAD.
func (s *Stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := len(p)
		if chunk > s.chunk {
			chunk = s.chunk
		}
		if err := s.writeFrame(p[:chunk]); err != nil {
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

func (s *Stream) writeFrame(pt []byte) error {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		return err
	}
	if s.isClient {
		nonce[0] &^= 0x80
	} else {
		nonce[0] |= 0x80
	}
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], s.wctr)
	ct := s.aead.Seal(nil, nonce, pt, ctrBE[:])

	body := make([]byte, 0, len(nonce)+len(ct))
	body = append(body, nonce...)
	body = append(body, ct...)

	hdr := encodeHeader(len(body), s.wctr)
	if _, err := s.conn.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := s.conn.Write(body); err != nil {
		return err
	}
	s.wctr++
	return nil
}

// ErrDirection is returned when a received frame's nonce direction bit
// does not match the stream role.
var ErrDirection = errors.New("secure: wrong nonce direction")

// Read decodes frames and returns plaintext. A plaintext larger than p
// is buffered internally and returned over subsequent calls.
func (s *Stream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if len(s.pending) == 0 {
		pt, err := s.readFrame()
		if err != nil {
			return 0, err
		}
		if len(pt) == 0 {
			return 0, io.EOF
		}
		s.pending = pt
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *Stream) readFrame() ([]byte, error) {
	var hdr [headerLen]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return nil, err
	}
	bodyLen := decodeHeader(hdr, s.rctr)
	if bodyLen < 0 || bodyLen > 1<<24 {
		return nil, errors.New("secure: invalid frame length")
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(s.conn, body); err != nil {
		return nil, err
	}
	ns := s.aead.NonceSize()
	overhead := ns + s.aead.Overhead()
	if len(body) < overhead {
		return nil, errors.New("secure: short frame")
	}
	nonce := body[:ns]
	expectOne := s.isClient // client receives server frames (bit7=1)
	if (nonce[0]&0x80 != 0) != expectOne {
		return nil, ErrDirection
	}
	var ctrBE [4]byte
	binary.BigEndian.PutUint32(ctrBE[:], s.rctr)
	pt, err := s.aead.Open(nil, nonce, body[ns:], ctrBE[:])
	if err != nil {
		return nil, err
	}
	s.rctr++
	return pt, nil
}

// net.Conn passthrough so a Stream can be used wherever the underlying
// connection was expected.

func (s *Stream) Close() error { return s.conn.Close() }

func (s *Stream) LocalAddr() net.Addr { return s.conn.LocalAddr() }

func (s *Stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *Stream) SetDeadline(t time.Time) error { return s.conn.SetDeadline(t) }

func (s *Stream) SetReadDeadline(t time.Time) error { return s.conn.SetReadDeadline(t) }

func (s *Stream) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }
