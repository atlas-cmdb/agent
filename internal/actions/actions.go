// Package actions is the agent's fixed catalog. Each action validates its own parameters
// (schemas/<action>.v1.json), checks every target against the local policy and streams
// results through Env. There is no shell and no way to run anything else.
package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/atlas-cmdb/agent/internal/policy"
)

// Env is what an action gets from the runner.
type Env struct {
	Policy *policy.Policy
	// Credential is the opened credential value (sealed by Atlas or from the local config).
	Credential map[string]any
	// CredentialKind is basic | bearer | header | snmp-community | snmp-v3 (empty without one).
	CredentialKind string
	Emit           func(result any)
	Log            func(format string, args ...any)
}

type Action struct {
	Name    string
	Version int
	Run     func(ctx context.Context, params json.RawMessage, env *Env) (summary map[string]any, err error)
}

var registry = map[string]Action{}

func register(action Action) { registry[action.Name] = action }

func Get(name string) (Action, bool) {
	action, ok := registry[name]
	return action, ok
}

// Supported lists action names and versions, as reported to Atlas.
func Supported() map[string]int {
	out := map[string]int{}
	for name, action := range registry {
		out[name] = action.Version
	}
	return out
}

func Names() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// decode parameters strictly: unknown fields are an error, like Atlas' schemas.
func decode(params json.RawMessage, into any) error {
	if len(bytes.TrimSpace(params)) == 0 {
		params = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("invalid parameters: %w", err)
	}
	return nil
}

func clamp(value, min, max, fallback int) int {
	if value == 0 {
		return fallback
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

func credentialString(env *Env, key string) string {
	if env.Credential == nil {
		return ""
	}
	value, _ := env.Credential[key].(string)
	return value
}

// Register adds an action at build time (tests use it for controllable fakes).
func Register(action Action) { register(action) }

// Unregister removes an action (tests only).
func Unregister(name string) { delete(registry, name) }
