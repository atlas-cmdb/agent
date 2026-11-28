package client

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Identity is what `register` leaves in the state directory: the agent's keys (private halves
// never leave this machine) and the Atlas it belongs to.
type Identity struct {
	URL            string `json:"url"`
	AgentID        string `json:"agent_id"`
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`

	Signing    ed25519.PrivateKey `json:"-"`
	Encryption *ecdh.PrivateKey   `json:"-"`
}

const (
	stateFile      = "agent.json"
	signingFile    = "signing.key"
	encryptionFile = "encryption.key"
)

// NewKeys generates the signing (ed25519) and encryption (X25519) keys.
func NewKeys() (ed25519.PrivateKey, *ecdh.PrivateKey, error) {
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	return signing, encryption, err
}

func PublicSigningKey(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func PublicEncryptionKey(key *ecdh.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func writeSecret(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

// Save writes the identity; it refuses to overwrite an existing registration.
func (id *Identity) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, stateFile)); err == nil {
		return fmt.Errorf("%s already holds a registered agent; use another --state or remove it", dir)
	}
	enc := base64.StdEncoding.EncodeToString
	if err := writeSecret(filepath.Join(dir, signingFile), []byte(enc(id.Signing.Seed())+"\n")); err != nil {
		return err
	}
	if err := writeSecret(filepath.Join(dir, encryptionFile), []byte(enc(id.Encryption.Bytes())+"\n")); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(id, "", "  ")
	return writeSecret(filepath.Join(dir, stateFile), append(data, '\n'))
}

func readKey(path string, size int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(string(trimSpace(data)))
	if err != nil || len(raw) != size {
		return nil, fmt.Errorf("%s is not a valid key", path)
	}
	return raw, nil
}

func trimSpace(data []byte) []byte {
	for len(data) > 0 && (data[len(data)-1] == '\n' || data[len(data)-1] == '\r' || data[len(data)-1] == ' ') {
		data = data[:len(data)-1]
	}
	return data
}

// LoadIdentity reads a registered agent from the state directory.
func LoadIdentity(dir string) (*Identity, error) {
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no registered agent in %s: run `atlas-agent register` first", dir)
	}
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, fmt.Errorf("%s: %w", stateFile, err)
	}
	seed, err := readKey(filepath.Join(dir, signingFile), ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	id.Signing = ed25519.NewKeyFromSeed(seed)
	rawEncryption, err := readKey(filepath.Join(dir, encryptionFile), 32)
	if err != nil {
		return nil, err
	}
	if id.Encryption, err = ecdh.X25519().NewPrivateKey(rawEncryption); err != nil {
		return nil, err
	}
	if id.AgentID == "" || id.URL == "" {
		return nil, fmt.Errorf("%s is incomplete", stateFile)
	}
	return &id, nil
}
