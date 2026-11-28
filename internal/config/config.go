// Package config reads atlas-agent.toml: the local policy and local credentials. The file is
// owned by the customer; Atlas never changes it.
package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"

	"github.com/BurntSushi/toml"

	"github.com/atlas-cmdb/agent/internal/policy"
)

type Config struct {
	Policy policy.Policy `toml:"policy"`
	// Credentials referenced by name from jobs ("local:<name>" in Atlas); they never leave here.
	Credentials map[string]map[string]any `toml:"credentials"`
}

var kinds = map[string][]string{
	"basic":          {"username", "password"},
	"bearer":         {"token"},
	"header":         {"name", "value"},
	"snmp-community": {"community"},
	"snmp-v3":        {"user"},
}

var credentialName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// Load reads the file; a missing file yields the default policy, which allows nothing.
func Load(path string) (*Config, error) {
	cfg := &Config{Credentials: map[string]map[string]any{}}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if err := cfg.Policy.Compile(); err != nil {
		return nil, err
	}
	for name, credential := range cfg.Credentials {
		if !credentialName.MatchString(name) {
			return nil, fmt.Errorf("credential %q: name must be lowercase letters, digits, . _ -", name)
		}
		kind, _ := credential["kind"].(string)
		required, ok := kinds[kind]
		if !ok {
			return nil, fmt.Errorf("credential %q: kind must be basic, bearer, header, snmp-community or snmp-v3", name)
		}
		for _, field := range required {
			if value, _ := credential[field].(string); value == "" {
				return nil, fmt.Errorf("credential %q: %s is required", name, field)
			}
		}
	}
	return cfg, nil
}

func (c *Config) CredentialNames() []string {
	names := make([]string, 0, len(c.Credentials))
	for name := range c.Credentials {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Credential returns a local credential's kind and value (without the kind field).
func (c *Config) Credential(name string) (string, map[string]any, bool) {
	credential, ok := c.Credentials[name]
	if !ok {
		return "", nil, false
	}
	value := map[string]any{}
	for key, v := range credential {
		if key != "kind" {
			value[key] = v
		}
	}
	kind, _ := credential["kind"].(string)
	return kind, value, true
}
