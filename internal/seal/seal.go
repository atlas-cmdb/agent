// Package seal opens credentials Atlas sealed to this agent's X25519 key.
//
//	eph    = ephemeral X25519 key pair (chosen by Atlas)
//	shared = X25519(eph.private, agent.public)
//	key    = HKDF-SHA256(shared, salt = eph.public ‖ agent.public, info = "atlas-agent-credential-v1", 32)
//	sealed = "v1." b64(eph.public) "." b64(nonce) "." b64(AES-256-GCM(key, nonce, plaintext) ‖ tag)
//
// Atlas implements the same in src/lib/server/services/agents.service/seal.ts; both test the same vector.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const Info = "atlas-agent-credential-v1"

var ErrUnsupported = errors.New("unsupported sealed value")

func deriveKey(shared, ephPublic, recipient []byte) ([]byte, error) {
	salt := append(append([]byte{}, ephPublic...), recipient...)
	return hkdf.Key(sha256.New, shared, salt, Info, 32)
}

func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealWith encrypts with an explicit ephemeral key and nonce (tests and the shared vector only).
func SealWith(plaintext []byte, recipient *ecdh.PublicKey, ephemeral *ecdh.PrivateKey, nonce []byte) (string, error) {
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return "", err
	}
	ephPublic := ephemeral.PublicKey().Bytes()
	key, err := deriveKey(shared, ephPublic, recipient.Bytes())
	if err != nil {
		return "", err
	}
	gcm, err := aead(key)
	if err != nil {
		return "", err
	}
	body := gcm.Seal(nil, nonce, plaintext, nil)
	enc := base64.StdEncoding.EncodeToString
	return strings.Join([]string{"v1", enc(ephPublic), enc(nonce), enc(body)}, "."), nil
}

// Open decrypts a sealed value with the agent's private key.
func Open(sealed string, private *ecdh.PrivateKey) ([]byte, error) {
	parts := strings.Split(sealed, ".")
	if len(parts) != 4 || parts[0] != "v1" {
		return nil, ErrUnsupported
	}
	dec := base64.StdEncoding.DecodeString
	ephPublic, err := dec(parts[1])
	if err != nil {
		return nil, ErrUnsupported
	}
	nonce, err := dec(parts[2])
	if err != nil {
		return nil, ErrUnsupported
	}
	body, err := dec(parts[3])
	if err != nil {
		return nil, ErrUnsupported
	}
	eph, err := ecdh.X25519().NewPublicKey(ephPublic)
	if err != nil {
		return nil, ErrUnsupported
	}
	shared, err := private.ECDH(eph)
	if err != nil {
		return nil, err
	}
	key, err := deriveKey(shared, ephPublic, private.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	gcm, err := aead(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrUnsupported
	}
	return gcm.Open(nil, nonce, body, nil)
}
