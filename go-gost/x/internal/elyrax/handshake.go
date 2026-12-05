// Package elyrax implements the ElyraX tunnel protocol: Noise IKpsk2
// handshake (X25519 + PSK) with ChaCha20-Poly1305, counter nonces with a
// replay window, and connection-local rekey. It replaces Secure/SecureX.
package elyrax

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// Protocol is the registry name.
const Protocol = "elyrax"

const (
	keySize   = 32
	nonceSize = 12
	tagSize   = 16
)

var protocolName = []byte("Noise_IKpsk2_25519_ChaChaPoly_SHA256")

// CipherState / SymmetricState per the Noise specification (IKpsk2).
type symmetricState struct {
	ck [keySize]byte
	h  [keySize]byte
}

func hash(data ...[]byte) (out [32]byte) {
	h := sha256.New()
	for _, d := range data {
		h.Write(d)
	}
	h.Sum(out[:0])
	return
}

func hmacHash(key, data []byte) [32]byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func hkdfKey(chainingKey, ikm []byte) ([32]byte, [32]byte, [32]byte) {
	out, err := hkdf.Key(sha256.New, ikm, chainingKey, "", 96)
	if err != nil {
		panic(err)
	}
	var k1, k2, k3 [32]byte
	copy(k1[:], out[:32])
	copy(k2[:], out[32:64])
	copy(k3[:], out[64:96])
	return k1, k2, k3
}

func (ss *symmetricState) mixHash(data []byte) {
	ss.h = hash(ss.h[:], data)
}

func (ss *symmetricState) mixKey(ikm []byte) {
	k1, _, _ := hkdfKey(ss.ck[:], ikm)
	ss.ck = k1
}

// initializeSymmetric mixes the PSK into the symmetric state.
func (ss *symmetricState) initializeSymmetric(psk []byte) {
	ss.ck = hash(protocolName)
	ss.h = hash(protocolName)
	// MixKeyAndHash(ck, psk):h = HMAC-HASH(h, temp_h)
	k1, k2, _ := hkdfKey(ss.ck[:], psk)
	ss.ck = k1
	ss.h = hmacHash(ss.h[:], k2[:])
}

func (ss *symmetricState) encryptAndHash(plaintext []byte) []byte {
	k1, k2, k3 := hkdfKey(ss.ck[:], nil)
	ss.ck = k1
	ss.h = hmacHash(ss.h[:], k2[:])
	c, err := chacha20poly1305.New(k3[:])
	if err != nil {
		panic(err)
	}
	var nonce [nonceSize]byte
	out := c.Seal(nil, nonce[:], plaintext, ss.h[:]) // AD = 当前 h
	ss.h = hash(ss.h[:], out)                        // MixHash(ciphertext)
	return out
}

func (ss *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	k1, k2, k3 := hkdfKey(ss.ck[:], nil)
	ss.ck = k1
	ss.h = hmacHash(ss.h[:], k2[:])
	c, err := chacha20poly1305.New(k3[:])
	if err != nil {
		return nil, err
	}
	var nonce [nonceSize]byte
	plain, err := c.Open(nil, nonce[:], ciphertext, ss.h[:]) // AD = 当前 h
	if err != nil {
		return nil, ErrPSKMismatch
	}
	ss.h = hash(ss.h[:], ciphertext)
	return plain, nil
}

// split derives the two session key pairs. Noise 约定:发起方 k1=发送、
// k2=接收;响应方相反(否则双方都用 k1 加密)。
func (ss *symmetricState) split(initiator bool) *Session {
	k1, k2, _ := hkdfKey(ss.ck[:], nil)
	if initiator {
		return newSession(k1, k2)
	}
	return newSession(k2, k1)
}

// ErrPSKMismatch means the two sides used different tunnel secrets.
var ErrPSKMismatch = errors.New("elyrax: PSK 不匹配(隧道密钥不一致)")

// GenerateKey creates a fresh X25519 static key pair.
func GenerateKey() (priv, pub [32]byte, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return
	}
	pubBytes, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	copy(pub[:], pubBytes)
	return
}

// PSK derives the handshake pre-shared key from the tunnel secret.
func PSK(secret []byte) [32]byte {
	return hash(secret, []byte("elyrax-psk"))
}

// HandshakeInitiator builds message 1 and returns the responder's reply
// processing function.
func HandshakeInitiator(psk, initPriv, respPub [32]byte, payload []byte) (message1 []byte, finish func(reply []byte) (*Session, error), err error) {
	var ss symmetricState
	ss.initializeSymmetric(psk[:])
	ss.mixHash(respPub[:]) // pre-message s

	// 临时密钥对(Noise e)
	ephPriv, ephPub, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}

	// e
	ss.mixHash(ephPub[:])
	// es = DH(e_i, rs)
	es, err := curve25519.X25519(ephPriv[:], respPub[:])
	if err != nil {
		return nil, nil, err
	}
	ss.mixKey(es)
	// s (encrypted static pub,静态密钥由 initPriv 表示)
	staticPub, err := curve25519.X25519(initPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	sealedStatic := ss.encryptAndHash(staticPub)
	// ss = DH(is, rs)
	ssDH, err := curve25519.X25519(initPriv[:], respPub[:])
	if err != nil {
		return nil, nil, err
	}
	ss.mixKey(ssDH)
	sealedPayload := ss.encryptAndHash(payload)

	message1 = append(append(append([]byte{}, ephPub[:]...), sealedStatic...), sealedPayload...)

	finish = func(reply []byte) (*Session, error) {
		if len(reply) < 32+16 {
			return nil, errors.New("elyrax: 握手响应过短")
		}
		r := &symmetricState{ck: ss.ck, h: ss.h}
		re := reply[:32]
		r.mixHash(re)
		// ee = DH(e_i, e_r)
		ee, err := curve25519.X25519(ephPriv[:], re)
		if err != nil {
			return nil, err
		}
		r.mixKey(ee)
		// se = DH(s_i, e_r)
		se, err := curve25519.X25519(initPriv[:], re)
		if err != nil {
			return nil, err
		}
		r.mixKey(se)
		if _, err := r.decryptAndHash(reply[32:]); err != nil {
			return nil, err
		}
		return r.split(true), nil
	}
	return message1, finish, nil
}

// HandshakeResponder processes message 1 and builds the reply.
func HandshakeResponder(psk, respPriv, respPub [32]byte, message1 []byte, payload []byte) (reply []byte, session *Session, initPayload []byte, err error) {
	if len(message1) < 32+32+16+16 {
		return nil, nil, nil, errors.New("elyrax: 握手消息过短")
	}
	var ss symmetricState
	ss.initializeSymmetric(psk[:])
	ss.mixHash(respPub[:]) // pre-message s

	ie := message1[:32]
	c1 := message1[32 : 32+32+16]
	c2 := message1[32+32+16:]

	ss.mixHash(ie)
	es, err := curve25519.X25519(respPriv[:], ie)
	if err != nil {
		return nil, nil, nil, err
	}
	ss.mixKey(es)
	isPadded, err := ss.decryptAndHash(c1)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(isPadded) < keySize {
		return nil, nil, nil, ErrPSKMismatch
	}
	is := isPadded[:keySize]
	ssDH, err := curve25519.X25519(respPriv[:], is)
	if err != nil {
		return nil, nil, nil, err
	}
	ss.mixKey(ssDH)
	decPayload, err := ss.decryptAndHash(c2)
	if err != nil {
		return nil, nil, nil, err
	}

	// message 2: e, ee, se(临时密钥对独立生成)
	ephPriv, ephPub, err := GenerateKey()
	if err != nil {
		return nil, nil, nil, err
	}
	r := &symmetricState{ck: ss.ck, h: ss.h}
	r.mixHash(ephPub[:])
	// ee = DH(e_r, e_i)
	ee, err := curve25519.X25519(ephPriv[:], ie)
	if err != nil {
		return nil, nil, nil, err
	}
	r.mixKey(ee)
	// se = DH(e_r, s_i)
	se, err := curve25519.X25519(ephPriv[:], is)
	if err != nil {
		return nil, nil, nil, err
	}
	r.mixKey(se)
	sealedPayload := r.encryptAndHash(payload)

	reply = append(append([]byte{}, ephPub[:]...), sealedPayload...)
	return reply, r.split(false), decPayload, nil
}
