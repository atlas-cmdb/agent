package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "atlas-agent.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	cfg, err := Load(write(t, `
[policy]
actions = ["net.ping", "redfish.get"]
allow_cidrs = ["10.20.0.0/16"]
deny_cidrs = ["10.20.99.0/24"]
max_concurrency = 2

[credentials.bmc]
kind = "basic"
username = "root"
password = "calvin"
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Policy.AllowsAction("redfish.get") || cfg.Policy.MaxConcurrency != 2 || cfg.Policy.MaxHostsPerJob != 1024 {
		t.Fatalf("policy %+v", cfg.Policy)
	}
	kind, value, ok := cfg.Credential("bmc")
	if !ok || kind != "basic" || value["password"] != "calvin" || value["kind"] != nil {
		t.Fatalf("credential %s %v", kind, value)
	}
}

func TestMissingFileAllowsNothing(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.toml"))
	if err != nil || len(cfg.Policy.Actions) != 0 || len(cfg.CredentialNames()) != 0 {
		t.Fatalf("%+v %v", cfg, err)
	}
}

func TestInvalid(t *testing.T) {
	for content, want := range map[string]string{
		"[policy]\nallow_cidrs = [\"10.0.0.0/33\"]":           "not an IP address or CIDR",
		"[credentials.x]\nkind = \"ssh\"":                     "kind must be",
		"[credentials.x]\nkind = \"basic\"\nusername = \"a\"": "password is required",
		"[credentials.Bad]\nkind = \"bearer\"\ntoken = \"t\"": "lowercase",
		"[policy\n": "atlas-agent.toml",
	} {
		if _, err := Load(write(t, content)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", content, err)
		}
	}
}
