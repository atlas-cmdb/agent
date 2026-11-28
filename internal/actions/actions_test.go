package actions

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/atlas-cmdb/agent/internal/policy"
)

type recorder struct {
	mu      sync.Mutex
	results []map[string]any
	log     []string
}

func (r *recorder) env(t *testing.T, p policy.Policy, kind string, credential map[string]any) *Env {
	t.Helper()
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	return &Env{
		Policy:         &p,
		CredentialKind: kind,
		Credential:     credential,
		Emit: func(result any) {
			data, _ := json.Marshal(result)
			var m map[string]any
			_ = json.Unmarshal(data, &m)
			r.mu.Lock()
			r.results = append(r.results, m)
			r.mu.Unlock()
		},
		Log: func(format string, args ...any) { r.log = append(r.log, format) },
	}
}

func run(t *testing.T, name string, params string, env *Env) (map[string]any, error) {
	t.Helper()
	action, ok := Get(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return action.Run(ctx, json.RawMessage(params), env)
}

var local = policy.Policy{AllowCIDRs: []string{"127.0.0.0/8"}}

func TestCatalogIsComplete(t *testing.T) {
	want := []string{"dns.lookup", "http.request", "net.arp_table", "net.ping", "net.tcp_probe", "redfish.get", "snmp.get", "snmp.walk"}
	if got := strings.Join(Names(), ","); got != strings.Join(want, ",") {
		t.Fatalf("catalog %s", got)
	}
}

func TestUnknownParametersAreRejected(t *testing.T) {
	r := &recorder{}
	if _, err := run(t, "net.tcp_probe", `{"hosts":["127.0.0.1"],"ports":[1],"shell":"rm -rf /"}`, r.env(t, local, "", nil)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestPing(t *testing.T) {
	original := pinger
	defer func() { pinger = original }()
	pinger = func(_ context.Context, addr netip.Addr, seq int, _ time.Duration) (time.Duration, error) {
		if addr.String() == "10.20.1.2" || (addr.String() == "10.20.1.1" && seq == 1) {
			return 0, &net.OpError{Op: "read", Err: errTimeout{}}
		}
		return time.Duration(seq+1) * time.Millisecond, nil
	}
	r := &recorder{}
	env := r.env(t, policy.Policy{AllowCIDRs: []string{"10.20.0.0/16"}}, "", nil)
	summary, err := run(t, "net.ping", `{"targets":["10.20.1.0/30"],"count":3}`, env)
	if err != nil || summary["addresses"] != 2 || summary["online"] != 1 {
		t.Fatalf("summary %v (%v)", summary, err)
	}
	sort.Slice(r.results, func(i, j int) bool { return r.results[i]["ip"].(string) < r.results[j]["ip"].(string) })
	if r.results[0]["online"] != true || r.results[0]["received"] != 2.0 || r.results[0]["packet_loss"] != 33.3 {
		t.Fatalf("host 1: %v", r.results[0])
	}
	if r.results[1]["online"] != false || r.results[1]["error"] != nil {
		t.Fatalf("host 2: %v", r.results[1])
	}
	if _, err := run(t, "net.ping", `{"targets":["10.30.0.1"]}`, env); !errors.Is(err, policy.ErrDenied) {
		t.Fatalf("outside target: %v", err)
	}
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

func TestTCPProbe(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	open := listener.Addr().(*net.TCPAddr).Port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()

	r := &recorder{}
	summary, err := run(t, "net.tcp_probe", `{"hosts":["127.0.0.1","10.1.1.1"],"ports":[`+itoa(open)+`,`+itoa(closedPort)+`],"timeout_ms":500}`, r.env(t, local, "", nil))
	if err != nil || summary["probes"] != 4 || summary["open"] != 1 {
		t.Fatalf("summary %v (%v)", summary, err)
	}
	for _, result := range r.results {
		if result["host"] == "10.1.1.1" && !strings.Contains(result["error"].(string), "outside the allowed networks") {
			t.Fatalf("denied host was not refused by policy: %v", result)
		}
	}
}

func itoa(n int) string {
	return strings.TrimSpace(strings.Repeat(" ", 0) + json.Number(jsonInt(n)).String())
}
func jsonInt(n int) string { data, _ := json.Marshal(n); return string(data) }

func TestARP(t *testing.T) {
	r := &recorder{}
	env := r.env(t, policy.Policy{AllowCIDRs: []string{"192.168.50.0/24"}}, "", nil)
	table := `IP address       HW type     Flags       HW address            Mask     Device
192.168.50.1     0x1         0x2         AA:BB:CC:00:11:22     *        eth0
192.168.50.9     0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.0.1         0x1         0x2         aa:bb:cc:00:11:33     *        eth1
`
	count, err := parseARP(strings.NewReader(table), env)
	if err != nil || count != 1 || r.results[0]["mac"] != "aa:bb:cc:00:11:22" || r.results[0]["device"] != "eth0" {
		t.Fatalf("arp %d %v (%v)", count, r.results, err)
	}
}

func TestDNS(t *testing.T) {
	r := &recorder{}
	summary, err := run(t, "dns.lookup", `{"names":["127.0.0.1"],"type":"A"}`, r.env(t, local, "", nil))
	if err != nil || summary["resolved"] != 1 || r.results[0]["values"].([]any)[0] != "127.0.0.1" {
		t.Fatalf("dns %v %v (%v)", summary, r.results, err)
	}
	if _, err := run(t, "dns.lookup", `{"names":["x"],"type":"AXFR"}`, r.env(t, local, "", nil)); err != nil {
		t.Fatalf("unsupported type should be a per-name error, got %v", err)
	}
	if r.results[1]["error"] == nil {
		t.Fatal("AXFR was not refused")
	}
}

func TestHTTPRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://10.9.9.9/elsewhere", http.StatusFound)
			return
		}
		w.Header().Set("x-seen", r.Method+" "+r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()
	r := &recorder{}
	env := r.env(t, local, "bearer", map[string]any{"token": "t0k"})
	if _, err := run(t, "http.request", `{"method":"POST","url":"`+server.URL+`/x","body":"hi"}`, env); err != nil {
		t.Fatal(err)
	}
	result := r.results[0]
	if result["status"] != 200.0 || result["body"] != "hello" || result["headers"].(map[string]any)["x-seen"] != "POST Bearer t0k" {
		t.Fatalf("result %v", result)
	}
	if _, err := run(t, "http.request", `{"url":"`+server.URL+`/redirect"}`, env); err != nil || r.results[1]["status"] != 302.0 {
		t.Fatalf("redirect must be returned, not followed: %v %v", r.results[1], err)
	}
	if _, err := run(t, "http.request", `{"url":"http://10.9.9.9/"}`, env); !errors.Is(err, policy.ErrDenied) {
		t.Fatalf("outside host: %v", err)
	}
	if _, err := run(t, "http.request", `{"url":"file:///etc/passwd"}`, env); err == nil {
		t.Fatal("file URL accepted")
	}
	if _, err := run(t, "http.request", `{"url":"`+server.URL+`","headers":{"Host":"evil"}}`, env); err == nil {
		t.Fatal("Host header accepted")
	}
}

func TestHTTPRequestHeaderCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-seen", r.Header.Get("Authorization"))
	}))
	defer server.Close()
	r := &recorder{}
	env := r.env(t, local, "header", map[string]any{"name": "Authorization", "value": "Token token=abc"})
	if _, err := run(t, "http.request", `{"url":"`+server.URL+`/api/v1/tickets"}`, env); err != nil {
		t.Fatal(err)
	}
	if seen := r.results[0]["headers"].(map[string]any)["x-seen"]; seen != "Token token=abc" {
		t.Fatalf("header credential not applied: %v", seen)
	}
	for _, bad := range []map[string]any{{"name": "Host", "value": "x"}, {"name": "X-A", "value": "a\r\nb: c"}} {
		if _, err := run(t, "http.request", `{"url":"`+server.URL+`"}`, r.env(t, local, "header", bad)); err == nil {
			t.Fatalf("invalid header credential %v accepted", bad)
		}
	}
	if _, err := run(t, "http.request", `{"url":"`+server.URL+`"}`, r.env(t, local, "snmp-community", map[string]any{"community": "public"})); err == nil {
		t.Fatal("an snmp credential must not be ignored by http.request")
	}
}

func TestRedfish(t *testing.T) {
	bmc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); user != "root" || pass != "calvin" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("content-type", "application/json")
		switch r.URL.Path {
		case "/redfish/v1/Systems":
			_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/1"},{"@odata.id":"/etc/passwd"}]}`))
		case "/redfish/v1/Systems/1":
			_, _ = w.Write([]byte(`{"Name":"web-1","PowerState":"On","Status":{"Health":"OK"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer bmc.Close()
	endpoint := strings.TrimPrefix(bmc.URL, "https://")
	r := &recorder{}
	env := r.env(t, local, "basic", map[string]any{"username": "root", "password": "calvin"})
	summary, err := run(t, "redfish.get", `{"endpoint":"`+endpoint+`","paths":["/redfish/v1/Systems"],"expand_members":true}`, env)
	if err != nil || summary["fetched"] != 2 {
		t.Fatalf("summary %v (%v)", summary, err)
	}
	if body := r.results[1]["body"].(map[string]any); body["Name"] != "web-1" {
		t.Fatalf("member %v", r.results[1])
	}
	strict := r.env(t, policy.Policy{AllowCIDRs: []string{"127.0.0.0/8"}, VerifyTLS: true}, "basic", map[string]any{"username": "root", "password": "calvin"})
	if _, err := run(t, "redfish.get", `{"endpoint":"`+endpoint+`","paths":["/redfish/v1/Systems"]}`, strict); err == nil {
		t.Fatal("self-signed certificate accepted with verify_tls")
	}
	if _, err := run(t, "redfish.get", `{"endpoint":"`+endpoint+`","paths":["/admin"]}`, env); err == nil {
		t.Fatal("non-Redfish path accepted")
	}
	if _, err := run(t, "redfish.get", `{"endpoint":"`+endpoint+`","paths":["/redfish/v1/Systems"]}`, r.env(t, local, "", nil)); err == nil {
		t.Fatal("ran without a credential")
	}
}

// fakeSNMP answers GET and GETBULK for a small table, v2c community "public".
func fakeSNMP(t *testing.T, table map[string]any) (int, func()) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	oids := make([]string, 0, len(table))
	for oid := range table {
		oids = append(oids, oid)
	}
	sort.Slice(oids, func(i, j int) bool { return oidLess(oids[i], oids[j]) })
	variable := func(oid string) gosnmp.SnmpPDU {
		switch value := table[oid].(type) {
		case string:
			return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(value)}
		case int:
			return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: value}
		}
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject}
	}
	go func() {
		buffer := make([]byte, 65535)
		decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "public", Logger: gosnmp.NewLogger(nil)}
		for {
			n, peer, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			request, err := decoder.SnmpDecodePacket(buffer[:n])
			if err != nil || request.Community != "public" {
				continue
			}
			response := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "public", PDUType: gosnmp.GetResponse, RequestID: request.RequestID}
			for _, v := range request.Variables {
				name := "." + strings.TrimPrefix(v.Name, ".")
				if request.PDUType == gosnmp.GetRequest {
					response.Variables = append(response.Variables, variable(name))
					continue
				}
				// GETBULK: the next rows after name
				for _, oid := range oids {
					if oidLess(name, oid) && len(response.Variables) < int(request.MaxRepetitions) {
						response.Variables = append(response.Variables, variable(oid))
					}
				}
				if len(response.Variables) == 0 {
					response.Variables = append(response.Variables, gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView})
				}
			}
			data, err := response.MarshalMsg()
			if err == nil {
				_, _ = conn.WriteTo(data, peer)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, func() { conn.Close() }
}

func oidLess(a, b string) bool {
	pa, pb := strings.Split(strings.Trim(a, "."), "."), strings.Split(strings.Trim(b, "."), ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			if len(pa[i]) != len(pb[i]) {
				return len(pa[i]) < len(pb[i])
			}
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

func TestSNMP(t *testing.T) {
	port, stop := fakeSNMP(t, map[string]any{
		".1.3.6.1.2.1.1.5.0":     "switch-1",
		".1.3.6.1.2.1.2.2.1.2.1": "eth0",
		".1.3.6.1.2.1.2.2.1.2.2": "eth1",
		".1.3.6.1.2.1.2.2.1.5.1": 1000,
	})
	defer stop()
	r := &recorder{}
	env := r.env(t, local, "snmp-community", map[string]any{"community": "public"})
	if _, err := run(t, "snmp.get", `{"target":"127.0.0.1","port":`+jsonInt(port)+`,"oids":["1.3.6.1.2.1.1.5.0"]}`, env); err != nil {
		t.Fatal(err)
	}
	if r.results[0]["value"] != "switch-1" {
		t.Fatalf("get %v", r.results[0])
	}
	summary, err := run(t, "snmp.walk", `{"target":"127.0.0.1","port":`+jsonInt(port)+`,"root_oid":"1.3.6.1.2.1.2.2.1.2"}`, env)
	if err != nil || summary["rows"] != 2 || r.results[1]["value"] != "eth0" || r.results[2]["value"] != "eth1" {
		t.Fatalf("walk %v %v (%v)", summary, r.results, err)
	}
	if _, err := run(t, "snmp.get", `{"target":"10.1.1.1","oids":["1.3.6"]}`, env); !errors.Is(err, policy.ErrDenied) {
		t.Fatalf("outside target: %v", err)
	}
	if _, err := run(t, "snmp.get", `{"target":"127.0.0.1","oids":["1.3.6; rm"]}`, env); err == nil {
		t.Fatal("invalid OID accepted")
	}
	if _, err := run(t, "snmp.get", `{"target":"127.0.0.1","oids":["1.3.6"]}`, r.env(t, local, "", nil)); err == nil {
		t.Fatal("ran without a credential")
	}
}
