package actions

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

func init() {
	register(Action{Name: "net.tcp_probe", Version: 1, Run: runTCPProbe})
	register(Action{Name: "net.arp_table", Version: 1, Run: runARP})
	register(Action{Name: "dns.lookup", Version: 1, Run: runDNS})
}

// ---- net.tcp_probe: can a TCP connection be opened? -------------------------------------

func runTCPProbe(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		Hosts     []string `json:"hosts"`
		Ports     []int    `json:"ports"`
		TimeoutMs int      `json:"timeout_ms"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if len(params.Hosts) == 0 || len(params.Hosts) > 256 || len(params.Ports) == 0 || len(params.Ports) > 64 {
		return nil, errors.New("hosts: 1 to 256, ports: 1 to 64")
	}
	if len(params.Hosts)*len(params.Ports) > env.Policy.MaxHostsPerJob*4 {
		return nil, errors.New("too many host and port combinations for one job")
	}
	timeout := time.Duration(clamp(params.TimeoutMs, 100, 30000, 1000)) * time.Millisecond
	var open, done int
	var mu sync.Mutex
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for _, host := range params.Hosts {
		for _, port := range params.Ports {
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid port %d", port)
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(host string, port int) {
				defer wg.Done()
				defer func() { <-sem }()
				result := map[string]any{"host": host, "port": port, "open": false}
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				start := time.Now()
				conn, err := env.Policy.DialContext(dialCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
				if err == nil {
					result["open"] = true
					result["latency_ms"] = float64(time.Since(start).Microseconds()) / 1000
					result["address"] = conn.RemoteAddr().String()
					conn.Close()
				} else {
					result["error"] = err.Error()
				}
				mu.Lock()
				done++
				if err == nil {
					open++
				}
				mu.Unlock()
				env.Emit(result)
			}(host, port)
		}
	}
	wg.Wait()
	return map[string]any{"probes": done, "open": open}, ctx.Err()
}

// ---- net.arp_table: the agent host's neighbour table ------------------------------------

var arpFile = "/proc/net/arp"

func runARP(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" && arpFile == "/proc/net/arp" {
		return nil, fmt.Errorf("net.arp_table is not supported on %s yet", runtime.GOOS)
	}
	file, err := os.Open(arpFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries, err := parseARP(file, env)
	return map[string]any{"entries": entries}, err
}

func parseARP(reader io.Reader, env *Env) (int, error) {
	scanner := bufio.NewScanner(reader)
	entries := 0
	for line := 0; scanner.Scan(); line++ {
		fields := strings.Fields(scanner.Text())
		if line == 0 || len(fields) < 6 {
			continue // header
		}
		// IP address, HW type, Flags, HW address, Mask, Device
		addr, flags, mac, device := fields[0], fields[2], fields[3], fields[5]
		if mac == "00:00:00:00:00:00" || flags == "0x0" {
			continue // incomplete
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		// only neighbours inside the allowed networks are reported
		if parsed, ok := netipFrom(ip); !ok || env.Policy.CheckAddr(parsed) != nil {
			continue
		}
		env.Emit(map[string]any{"ip": addr, "mac": strings.ToLower(mac), "device": device, "flags": flags})
		entries++
	}
	return entries, scanner.Err()
}

// ---- dns.lookup ------------------------------------------------------------------------

var resolver = net.DefaultResolver

func runDNS(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		Names []string `json:"names"`
		Type  string   `json:"type"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if len(params.Names) == 0 || len(params.Names) > 100 {
		return nil, errors.New("names: 1 to 100")
	}
	kind := strings.ToUpper(params.Type)
	if kind == "" {
		kind = "A"
	}
	resolved := 0
	for _, name := range params.Names {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		values, err := lookup(ctx, kind, name)
		result := map[string]any{"name": name, "type": kind, "values": values}
		if err != nil {
			result["error"] = err.Error()
			result["values"] = []string{}
		} else {
			resolved++
		}
		env.Emit(result)
	}
	return map[string]any{"names": len(params.Names), "resolved": resolved}, nil
}

func lookup(ctx context.Context, kind, name string) ([]string, error) {
	switch kind {
	case "A", "AAAA":
		network := "ip4"
		if kind == "AAAA" {
			network = "ip6"
		}
		addrs, err := resolver.LookupNetIP(ctx, network, name)
		out := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			out = append(out, addr.Unmap().String())
		}
		return out, err
	case "CNAME":
		cname, err := resolver.LookupCNAME(ctx, name)
		return []string{cname}, err
	case "MX":
		records, err := resolver.LookupMX(ctx, name)
		out := make([]string, 0, len(records))
		for _, record := range records {
			out = append(out, fmt.Sprintf("%d %s", record.Pref, record.Host))
		}
		return out, err
	case "TXT":
		return resolver.LookupTXT(ctx, name)
	case "PTR":
		return resolver.LookupAddr(ctx, name)
	}
	return nil, fmt.Errorf("unsupported record type %s", kind)
}
