package actions

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The schemas are generated from Atlas' catalog (src/lib/server/services/agents.service/catalog.ts); the agent
// must implement exactly those actions and versions.
func TestSchemasMatchCatalog(t *testing.T) {
	files, _ := filepath.Glob("../../schemas/*.json")
	seen := map[string]bool{}
	for _, file := range files {
		base := strings.TrimSuffix(filepath.Base(file), ".json")
		name, version, _ := strings.Cut(base, ".v")
		data, err := os.ReadFile(file)
		var schema map[string]any
		if err != nil || json.Unmarshal(data, &schema) != nil || schema["type"] != "object" {
			t.Fatalf("%s is not a JSON object schema", file)
		}
		action, ok := Get(name)
		if !ok || fmt.Sprint(action.Version) != version {
			t.Errorf("schema %s has no matching action", base)
		}
		seen[name] = true
	}
	for _, name := range Names() {
		if !strings.HasPrefix(name, "test.") && !seen[name] {
			t.Errorf("action %s has no schema", name)
		}
	}
}
