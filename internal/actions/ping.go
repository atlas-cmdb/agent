package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// net.ping: ICMP echo to addresses and networks. Uses unprivileged ICMP sockets where the OS
// allows them (Linux: net.ipv4.ping_group_range), raw sockets otherwise (root / CAP_NET_RAW).

type PingResult struct {
	IP          string   `json:"ip"`
	Online      bool     `json:"online"`
	Transmitted int      `json:"transmitted"`
	Received    int      `json:"received"`
	PacketLoss  float64  `json:"packet_loss"`
	MinMs       *float64 `json:"min_ms,omitempty"`
	AvgMs       *float64 `json:"avg_ms,omitempty"`
	MaxMs       *float64 `json:"max_ms,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Pinger sends one echo and returns the round trip (replaceable in tests).
type Pinger func(ctx context.Context, addr netip.Addr, seq int, timeout time.Duration) (time.Duration, error)

var pinger Pinger = icmpPing

const pingParallel = 64

func init() {
	register(Action{Name: "net.ping", Version: 1, Run: runPing})
}

func runPing(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		Targets   []string `json:"targets"`
		Count     int      `json:"count"`
		TimeoutMs int      `json:"timeout_ms"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if len(params.Targets) == 0 || len(params.Targets) > 64 {
		return nil, errors.New("targets: 1 to 64 addresses or networks")
	}
	count := clamp(params.Count, 1, 10, 3)
	timeout := time.Duration(clamp(params.TimeoutMs, 100, 30000, 1000)) * time.Millisecond
	addrs, err := env.Policy.Expand(params.Targets)
	if err != nil {
		return nil, err
	}
	env.Log("pinging %d address(es), %d packet(s) each", len(addrs), count)

	var online, done int
	var mu sync.Mutex
	sem := make(chan struct{}, pingParallel)
	var wg sync.WaitGroup
	for _, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(addr netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			result := pingHost(ctx, addr, count, timeout)
			mu.Lock()
			done++
			if result.Online {
				online++
			}
			mu.Unlock()
			env.Emit(result)
		}(addr)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return map[string]any{"addresses": done, "online": online}, nil
}

func pingHost(ctx context.Context, addr netip.Addr, count int, timeout time.Duration) PingResult {
	result := PingResult{IP: addr.String(), Transmitted: count}
	var rtts []float64
	for seq := 0; seq < count && ctx.Err() == nil; seq++ {
		rtt, err := pinger(ctx, addr, seq, timeout)
		if err != nil {
			if result.Error == "" && !isTimeout(err) {
				result.Error = err.Error()
			}
			continue
		}
		rtts = append(rtts, float64(rtt.Microseconds())/1000)
	}
	result.Received = len(rtts)
	result.Online = result.Received > 0
	result.PacketLoss = math.Round(float64(count-result.Received)/float64(count)*1000) / 10
	if len(rtts) > 0 {
		lo, hi, sum := rtts[0], rtts[0], 0.0
		for _, v := range rtts {
			lo, hi, sum = math.Min(lo, v), math.Max(hi, v), sum+v
		}
		avg := math.Round(sum/float64(len(rtts))*1000) / 1000
		result.MinMs, result.AvgMs, result.MaxMs = &lo, &avg, &hi
		result.Error = ""
	}
	return result
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout() || errors.Is(err, os.ErrDeadlineExceeded)
}

func listen(v4 bool) (*icmp.PacketConn, bool, error) {
	network, raw, address := "udp6", "ip6:ipv6-icmp", "::"
	if v4 {
		network, raw, address = "udp4", "ip4:icmp", "0.0.0.0"
	}
	if conn, err := icmp.ListenPacket(network, address); err == nil {
		return conn, true, nil
	}
	conn, err := icmp.ListenPacket(raw, address)
	if err != nil {
		return nil, false, fmt.Errorf("cannot open an ICMP socket (allow unprivileged ICMP or run with CAP_NET_RAW): %w", err)
	}
	return conn, false, nil
}

func icmpPing(ctx context.Context, addr netip.Addr, seq int, timeout time.Duration) (time.Duration, error) {
	v4 := addr.Is4()
	conn, datagram, err := listen(v4)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	// a cancelled job must not wait for the packet's timeout: closing the socket ends the read
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	id := os.Getpid() & 0xffff
	var kind icmp.Type = ipv4.ICMPTypeEcho
	proto := 1
	if !v4 {
		kind, proto = ipv6.ICMPTypeEchoRequest, 58
	}
	message := icmp.Message{Type: kind, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("atlas-agent")}}
	payload, err := message.Marshal(nil)
	if err != nil {
		return 0, err
	}
	var dst net.Addr = &net.IPAddr{IP: addr.AsSlice()}
	if datagram {
		dst = &net.UDPAddr{IP: addr.AsSlice()}
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	start := time.Now()
	if _, err := conn.WriteTo(payload, dst); err != nil {
		return 0, err
	}
	buffer := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			return 0, err
		}
		reply, err := icmp.ParseMessage(proto, buffer[:n])
		if err != nil {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || (reply.Type != ipv4.ICMPTypeEchoReply && reply.Type != ipv6.ICMPTypeEchoReply) {
			continue
		}
		// datagram sockets get their own id from the kernel; raw sockets see every reply
		if !datagram && (echo.ID != id || echo.Seq != seq) {
			continue
		}
		if peerAddr := peerIP(peer); peerAddr != addr.Unmap() {
			continue
		}
		return time.Since(start), nil
	}
}

func peerIP(peer net.Addr) netip.Addr {
	switch p := peer.(type) {
	case *net.UDPAddr:
		addr, _ := netip.AddrFromSlice(p.IP)
		return addr.Unmap()
	case *net.IPAddr:
		addr, _ := netip.AddrFromSlice(p.IP)
		return addr.Unmap()
	}
	return netip.Addr{}
}
