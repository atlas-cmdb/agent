package actions

import (
	"os"
	"testing"

	"github.com/atlas-cmdb/agent/internal/policy"
)

// Real ICMP against loopback: ATLAS_AGENT_ICMP_TEST=1 go test -run TestLivePing ./internal/actions
// (needs net.ipv4.ping_group_range covering this user, or CAP_NET_RAW).
func TestLivePing(t *testing.T) {
	if os.Getenv("ATLAS_AGENT_ICMP_TEST") == "" {
		t.Skip("set ATLAS_AGENT_ICMP_TEST=1")
	}
	r := &recorder{}
	env := r.env(t, policy.Policy{AllowCIDRs: []string{"127.0.0.0/8", "::1/128"}}, "", nil)
	summary, err := run(t, "net.ping", `{"targets":["127.0.0.1","127.0.0.2/31","::1"],"count":2,"timeout_ms":500}`, env)
	if err != nil || summary["online"] != 4 {
		t.Fatalf("summary %v (%v) results %v", summary, err, r.results)
	}
}
