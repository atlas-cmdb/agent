package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

// Shared with Atlas (src/lib/server/services/agents.service/seal.test.ts): both implementations must agree.
var vector = struct {
	agentPrivate, ephemeralPrivate, nonce []byte
	plaintext, agentPublic, sealed        string
}{
	agentPrivate:     bytes.Repeat([]byte{1}, 32),
	ephemeralPrivate: bytes.Repeat([]byte{2}, 32),
	nonce:            bytes.Repeat([]byte{3}, 12),
	plaintext:        `{"username":"admin","password":"secret"}`,
	agentPublic:      "pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=",
	sealed:           "v1.zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk=.AwMDAwMDAwMDAwMD.fmtUOrp4T5dqEe8hhjKfaJLAtwY625gPpqzW7hctpHwfNpMq8OjnbP54hdyMqRDfkzqscsGiBwc=",
}

func TestVector(t *testing.T) {
	agent, _ := ecdh.X25519().NewPrivateKey(vector.agentPrivate)
	if got := base64.StdEncoding.EncodeToString(agent.PublicKey().Bytes()); got != vector.agentPublic {
		t.Fatalf("agent public key %s", got)
	}
	eph, _ := ecdh.X25519().NewPrivateKey(vector.ephemeralPrivate)
	sealed, err := SealWith([]byte(vector.plaintext), agent.PublicKey(), eph, vector.nonce)
	if err != nil || sealed != vector.sealed {
		t.Fatalf("sealed %s (%v)", sealed, err)
	}
	plain, err := Open(vector.sealed, agent)
	if err != nil || string(plain) != vector.plaintext {
		t.Fatalf("opened %q (%v)", plain, err)
	}
}

func TestOnlyRecipientOpens(t *testing.T) {
	agent, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	sealed, _ := SealWith([]byte(`{"community":"public"}`), agent.PublicKey(), eph, nonce)
	if _, err := Open(sealed, other); err == nil {
		t.Fatal("another agent opened the credential")
	}
	parts := strings.Split(sealed, ".")
	body, _ := base64.StdEncoding.DecodeString(parts[3])
	body[0] ^= 1
	parts[3] = base64.StdEncoding.EncodeToString(body)
	if _, err := Open(strings.Join(parts, "."), agent); err == nil {
		t.Fatal("tampered value opened")
	}
	if _, err := Open("v2."+strings.Join(parts[1:], "."), agent); err != ErrUnsupported {
		t.Fatal("unknown version accepted")
	}
}
