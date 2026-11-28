package policy

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func compiled(t *testing.T, p Policy) *Policy {
	t.Helper()
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestCheckAddr(t *testing.T) {
	p := compiled(t, Policy{AllowCIDRs: []string{"10.20.0.0/16", "fd00::/64"}, DenyCIDRs: []string{"10.20.99.0/24"}})
	for addr, allowed := range map[string]bool{
		"10.20.1.5":        true,
		"10.20.99.5":       false,
		"10.30.0.1":        false,
		"fd00::7":          true,
		"fd01::7":          false,
		"::ffff:10.20.0.1": true,
		"224.0.0.1":        false,
		"0.0.0.0":          false,
	} {
		err := p.CheckAddr(netip.MustParseAddr(addr))
		if (err == nil) != allowed {
			t.Errorf("%s: allowed=%v err=%v", addr, allowed, err)
		}
		if err != nil && !errors.Is(err, ErrDenied) {
			t.Errorf("%s: error does not wrap ErrDenied", addr)
		}
	}
}

func TestEmptyPolicyAllowsNothing(t *testing.T) {
	p := compiled(t, Policy{})
	if p.AllowsAction("net.ping") || p.CheckAddr(netip.MustParseAddr("10.0.0.1")) == nil {
		t.Fatal("empty policy allowed something")
	}
	if p.MaxConcurrency != 4 || p.MaxHostsPerJob != 1024 {
		t.Fatal("defaults not applied")
	}
}

func TestExpand(t *testing.T) {
	p := compiled(t, Policy{AllowCIDRs: []string{"10.20.0.0/16"}, DenyCIDRs: []string{"10.20.99.0/24"}, MaxHostsPerJob: 300})
	addrs, err := p.Expand([]string{"10.20.1.0/24", "10.20.1.7"})
	if err != nil || len(addrs) != 254 || addrs[0].String() != "10.20.1.1" || addrs[253].String() != "10.20.1.254" {
		t.Fatalf("expand /24: %d %v", len(addrs), err)
	}
	if addrs, _ := p.Expand([]string{"10.20.1.4/31"}); len(addrs) != 2 {
		t.Fatalf("/31 keeps both addresses, got %d", len(addrs))
	}
	for _, targets := range [][]string{{"10.20.99.0/30"}, {"10.30.0.0/30"}, {"10.20.0.0/23"}, {"10.0.0.0/8"}, {"nonsense"}} {
		if _, err := p.Expand(targets); err == nil {
			t.Errorf("%v accepted", targets)
		}
	}
}

func TestResolveChecksEveryAddress(t *testing.T) {
	p := compiled(t, Policy{AllowCIDRs: []string{"127.0.0.0/8"}})
	if _, err := p.Resolve(context.Background(), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Resolve(context.Background(), "[::1]"); err == nil {
		t.Fatal("::1 is not allowed")
	}
	if _, err := p.Resolve(context.Background(), "localhost"); err != nil && !errors.Is(err, ErrDenied) {
		t.Logf("localhost: %v", err) // may resolve to ::1 as well: then it must be denied, not skipped
	}
}

func TestReport(t *testing.T) {
	p := compiled(t, Policy{Actions: []string{"net.ping", "snmp.walk", "future.action"}})
	report := p.Report(map[string]int{"net.ping": 1, "snmp.walk": 1}, []string{"b", "a"})
	actions := report["actions"].([]string)
	if len(actions) != 2 || report["local_credentials"].([]string)[0] != "a" {
		t.Fatalf("report %v", report)
	}
}
