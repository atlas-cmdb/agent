// Package policy is the customer-controlled limit on what this agent does, whatever Atlas asks:
// which actions may run, which networks they may touch, and how much at once. It is enforced
// on every connection, after DNS resolution, so a name cannot smuggle a target past it.
package policy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Policy struct {
	Actions        []string `toml:"actions" json:"actions"`
	AllowCIDRs     []string `toml:"allow_cidrs" json:"allow_cidrs"`
	DenyCIDRs      []string `toml:"deny_cidrs" json:"deny_cidrs"`
	MaxConcurrency int      `toml:"max_concurrency" json:"max_concurrency"`
	MaxHostsPerJob int      `toml:"max_hosts_per_job" json:"max_hosts_per_job"`
	// VerifyTLS makes https actions verify certificates (BMCs mostly ship self-signed ones).
	VerifyTLS bool `toml:"verify_tls" json:"verify_tls"`

	allow, deny []netip.Prefix
	resolver    *net.Resolver
}

var ErrDenied = errors.New("denied by the agent's policy")

// Compile validates the policy and fills defaults. An empty policy allows nothing.
func (p *Policy) Compile() error {
	if p.MaxConcurrency <= 0 {
		p.MaxConcurrency = 4
	}
	if p.MaxHostsPerJob <= 0 {
		p.MaxHostsPerJob = 1024
	}
	parse := func(values []string) ([]netip.Prefix, error) {
		var prefixes []netip.Prefix
		for _, value := range values {
			prefix, err := ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("policy: %q is not an IP address or CIDR", value)
			}
			prefixes = append(prefixes, prefix)
		}
		return prefixes, nil
	}
	var err error
	if p.allow, err = parse(p.AllowCIDRs); err != nil {
		return err
	}
	if p.deny, err = parse(p.DenyCIDRs); err != nil {
		return err
	}
	if p.resolver == nil {
		p.resolver = net.DefaultResolver
	}
	return nil
}

// ParsePrefix accepts an address (as a single-host prefix) or a CIDR, normalised.
func ParsePrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netip.Prefix{}, err
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// SetResolver replaces DNS resolution (tests).
func (p *Policy) SetResolver(resolver *net.Resolver) { p.resolver = resolver }

func (p *Policy) AllowsAction(action string) bool { return slices.Contains(p.Actions, action) }

// CheckAddr allows an address only inside an allowed network and outside every denied one.
func (p *Policy) CheckAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%s: %w", addr, ErrDenied)
	}
	for _, deny := range p.deny {
		if deny.Contains(addr) {
			return fmt.Errorf("%s is in a denied network: %w", addr, ErrDenied)
		}
	}
	for _, allow := range p.allow {
		if allow.Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("%s is outside the allowed networks: %w", addr, ErrDenied)
}

// Resolve a host name or literal and require every address to be allowed.
func (p *Policy) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, p.CheckAddr(addr)
	}
	addrs, err := p.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	for i, addr := range addrs {
		addrs[i] = addr.Unmap()
		if err := p.CheckAddr(addrs[i]); err != nil {
			return nil, fmt.Errorf("%s resolves to %w", host, err)
		}
	}
	return addrs, nil
}

// Expand targets (addresses and CIDRs) into addresses, all allowed, at most MaxHostsPerJob.
// For IPv4 networks larger than /31 the network and broadcast addresses are skipped.
func (p *Policy) Expand(targets []string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, target := range targets {
		prefix, err := ParsePrefix(target)
		if err != nil {
			return nil, fmt.Errorf("invalid target %q", target)
		}
		hostBits := prefix.Addr().BitLen() - prefix.Bits()
		if hostBits > 20 {
			return nil, fmt.Errorf("%s is too large", target)
		}
		count := 1 << hostBits
		if len(out)+count > p.MaxHostsPerJob+2 {
			return nil, fmt.Errorf("targets exceed the agent's limit of %d hosts per job", p.MaxHostsPerJob)
		}
		addr := prefix.Addr()
		for i := 0; i < count; i, addr = i+1, addr.Next() {
			if prefix.Addr().Is4() && hostBits > 1 && (i == 0 || i == count-1) {
				continue
			}
			if err := p.CheckAddr(addr); err != nil {
				return nil, err
			}
			if !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
	}
	if len(out) > p.MaxHostsPerJob {
		return nil, fmt.Errorf("targets exceed the agent's limit of %d hosts per job", p.MaxHostsPerJob)
	}
	return out, nil
}

// DialContext resolves, checks and dials exactly the checked address: use it for every
// outgoing connection of an action (HTTP transports included, so redirects are checked too).
func (p *Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("invalid port %q", port)
	}
	addrs, err := p.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var last error
	for _, addr := range addrs {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// Report is what the agent tells Atlas, so Atlas can refuse impossible jobs early.
func (p *Policy) Report(supported map[string]int, localCredentials []string) map[string]any {
	actions := []string{}
	for _, action := range p.Actions {
		if _, ok := supported[action]; ok {
			actions = append(actions, action)
		}
	}
	slices.Sort(localCredentials)
	return map[string]any{
		"actions":           actions,
		"allow_cidrs":       nonNil(p.AllowCIDRs),
		"deny_cidrs":        nonNil(p.DenyCIDRs),
		"max_concurrency":   p.MaxConcurrency,
		"max_hosts_per_job": p.MaxHostsPerJob,
		"verify_tls":        p.VerifyTLS,
		"local_credentials": nonNil(localCredentials),
	}
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
