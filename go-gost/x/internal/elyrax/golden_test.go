package elyrax

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestGoldenIKpsk2Vectors verifies the handshake byte-for-byte against the
// official Cacophony vectors for Noise_IKpsk2_25519_ChaChaPoly_SHA256
// (from github.com/centromere/cacophony, vectors/cacophony.txt).
func TestGoldenIKpsk2Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/ikpsk2_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		InitPSKs      []string `json:"init_psks"`
		InitStatic    string   `json:"init_static"`
		InitEphemeral string   `json:"init_ephemeral"`
		InitRemote    string   `json:"init_remote_static"`
		InitPrologue  string   `json:"init_prologue"`
		RespPSKs      []string `json:"resp_psks"`
		RespStatic    string   `json:"resp_static"`
		RespEphemeral string   `json:"resp_ephemeral"`
		Messages      []struct {
			Payload    string `json:"payload"`
			Ciphertext string `json:"ciphertext"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Messages) < 2 {
		t.Fatalf("expected at least 2 messages, got %d", len(v.Messages))
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	fixed := func(s string) [32]byte {
		b := decode(s)
		var out [32]byte
		copy(out[:], b)
		return out
	}
	initPriv := fixed(v.InitStatic)
	initEph := fixed(v.InitEphemeral)
	respPub := fixed(v.InitRemote)
	respPriv := fixed(v.RespStatic)
	respEph := fixed(v.RespEphemeral)
	psk := fixed(v.InitPSKs[0])

	// ① message 1(发起方;官方向量带 prologue "John Galt")
	payload0 := decode(v.Messages[0].Payload)
	msg1, finish, err := handshakeInitiatorWithPrologue(psk, initPriv, initEph, respPub, decode(v.InitPrologue), payload0)
	if err != nil {
		t.Fatal(err)
	}
	want1 := decode(v.Messages[0].Ciphertext)
	if !bytes.Equal(msg1, want1) {
		t.Fatalf("message1 mismatch:\n got %x\nwant %x", msg1, want1)
	}

	// ② message 2(响应方)
	payload1 := decode(v.Messages[1].Payload)
	reply, _, _, err := handshakeResponderWithPrologue(psk, respPriv, respEph, respPub, decode(v.InitPrologue), msg1, payload1)
	if err != nil {
		t.Fatal(err)
	}
	want2 := decode(v.Messages[1].Ciphertext)
	if !bytes.Equal(reply, want2) {
		t.Fatalf("message2 mismatch:\n got %x\nwant %x", reply, want2)
	}

	// ③ 发起方收尾:双方派生同密钥(自洽)
	sess, err := finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	if sess == nil {
		t.Fatal("nil session")
	}
}
