package elyrax

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestHandshakeRoundTrip(t *testing.T) {
	initPriv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	respPriv, respPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	psk := PSK(secret[:])

	initPayload := []byte("elyrax-session-token-0123456789abcdef")
	respPayload := []byte("ok")

	msg1, finish, err := HandshakeInitiator(psk, initPriv, respPub, initPayload)
	if err != nil {
		t.Fatal(err)
	}
	reply, respSession, _, err := HandshakeResponder(psk, respPriv, respPub, msg1, respPayload)
	if err != nil {
		t.Fatal(err)
	}
	initSession, err := finish(reply)
	if err != nil {
		t.Fatal(err)
	}

	// 双方导出的密钥交叉一致
	if !bytes.Equal(initSession.sendKey[:], respSession.recvKey[:]) {
		t.Fatal("send/recv key mismatch (i→r)")
	}
	if !bytes.Equal(initSession.recvKey[:], respSession.sendKey[:]) {
		t.Fatal("send/recv key mismatch (r→i)")
	}

	// 加密往返
	nonce := make([]byte, nonceSize)
	ct := respSession.sendCipher.Seal(nil, nonce, []byte("hello"), nil)
	pt, err := initSession.recvCipher.Open(nil, nonce, ct, nil)
	if err != nil || string(pt) != "hello" {
		t.Fatalf("decrypt failed: %v %q", err, pt)
	}
}

func TestHandshakePSKMismatch(t *testing.T) {
	initPriv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	respPriv, respPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var a, b [32]byte
	rand.Read(a[:])
	rand.Read(b[:])

	msg1, _, err := HandshakeInitiator(PSK(a[:]), initPriv, respPub, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := HandshakeResponder(PSK(b[:]), respPriv, respPub, msg1, []byte("y")); err == nil {
		t.Fatal("expected PSK mismatch error")
	}
}

func TestHandshakeRejectsShortMessage(t *testing.T) {
	_, _, _, err := HandshakeResponder([32]byte{}, [32]byte{}, [32]byte{}, []byte("short"), nil)
	if err == nil {
		t.Fatal("expected error for short message")
	}
}

func TestPSKDeterministic(t *testing.T) {
	a := PSK([]byte("secret-1"))
	b := PSK([]byte("secret-1"))
	c := PSK([]byte("secret-2"))
	if a != b {
		t.Fatal("PSK must be deterministic")
	}
	if a == c {
		t.Fatal("PSK must differ per secret")
	}
}
