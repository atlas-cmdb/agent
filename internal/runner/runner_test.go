package runner

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atlas-cmdb/agent/internal/actions"
	"github.com/atlas-cmdb/agent/internal/client"
	"github.com/atlas-cmdb/agent/internal/config"
	"github.com/atlas-cmdb/agent/internal/policy"
	"github.com/atlas-cmdb/agent/internal/seal"
)

// fakeAtlas serves the agent protocol and checks every request's JWT like Atlas does.
type fakeAtlas struct {
	t       *testing.T
	key     ed25519.PublicKey
	mu      sync.Mutex
	queue   []client.Job
	chunks  map[string][]client.Chunk
	done    map[string]map[string]any
	reports []client.Report
	cancel  map[string]bool
	revoked bool
	events  chan string
}

func newFake(t *testing.T, key ed25519.PublicKey) (*fakeAtlas, *httptest.Server) {
	f := &fakeAtlas{t: t, key: key, chunks: map[string][]client.Chunk{}, done: map[string]map[string]any{},
		cancel: map[string]bool{}, events: make(chan string, 8)}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	return f, server
}

func (f *fakeAtlas) verify(r *http.Request, body []byte) error {
	token, ok := strings.CutPrefix(r.Header.Get("authorization"), "AtlasAgent ")
	if !ok {
		return fmt.Errorf("no agent token")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("malformed token")
	}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if !ed25519.Verify(f.key, []byte(parts[0]+"."+parts[1]), signature) {
		return fmt.Errorf("bad signature")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iss, Aud, Htm, Htu, Bh string
		Iat, Exp               int64
	}
	_ = json.Unmarshal(raw, &claims)
	sum := sha256.Sum256(body)
	switch {
	case claims.Iss != "agent-1" || claims.Aud != client.Audience:
		return fmt.Errorf("issuer/audience")
	case claims.Htm != r.Method || claims.Htu != r.URL.Path:
		return fmt.Errorf("request binding %s %s", claims.Htm, claims.Htu)
	case claims.Bh != hex.EncodeToString(sum[:]):
		return fmt.Errorf("body hash")
	case claims.Exp-claims.Iat > 60:
		return fmt.Errorf("lifetime")
	}
	return nil
}

func (f *fakeAtlas) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if err := f.verify(r, body); err != nil {
		f.t.Errorf("%s: %v", r.URL.Path, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	revoked := f.revoked
	f.mu.Unlock()
	if revoked {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"agent revoked"}`))
		return
	}
	path := r.URL.Path
	switch {
	case path == "/api/v1/agents/events":
		w.Header().Set("content-type", "text/event-stream")
		w.(http.Flusher).Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case id := <-f.events:
				fmt.Fprintf(w, "event: cancel\ndata: {\"job_id\":%q}\n\n", id)
				w.(http.Flusher).Flush()
			}
		}
	case path == "/api/v1/agents/jobs/claim":
		var report client.Report
		_ = json.Unmarshal(body, &report)
		f.mu.Lock()
		f.reports = append(f.reports, report)
		jobs := f.queue
		f.queue = nil
		f.mu.Unlock()
		if len(jobs) == 0 {
			select {
			case <-r.Context().Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jobs": jobs})
	case strings.HasSuffix(path, "/chunks"):
		id := strings.Split(path, "/")[5] // /api/v1/agents/jobs/<id>/…
		var chunk client.Chunk
		_ = json.Unmarshal(body, &chunk)
		f.mu.Lock()
		f.chunks[id] = append(f.chunks[id], chunk)
		cancel := f.cancel[id]
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"cancel": cancel})
	case strings.HasSuffix(path, "/complete"):
		id := strings.Split(path, "/")[5] // /api/v1/agents/jobs/<id>/…
		var result map[string]any
		_ = json.Unmarshal(body, &result)
		f.mu.Lock()
		f.done[id] = result
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeAtlas) enqueue(job client.Job) {
	f.mu.Lock()
	f.queue = append(f.queue, job)
	f.mu.Unlock()
}

func (f *fakeAtlas) wait(t *testing.T, id string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		done, ok := f.done[id]
		f.mu.Unlock()
		if ok {
			return done
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish", id)
	return nil
}

func (f *fakeAtlas) results(id string) []any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []any
	for _, chunk := range f.chunks[id] {
		out = append(out, chunk.Results...)
	}
	return out
}

func start(t *testing.T, p policy.Policy) (*fakeAtlas, *Runner, chan error, context.CancelFunc) {
	t.Helper()
	signing, encryption, _ := client.NewKeys()
	fake, server := newFake(t, signing.Public().(ed25519.PublicKey))
	id := &client.Identity{URL: server.URL, AgentID: "agent-1", Signing: signing, Encryption: encryption}
	api, err := client.New(id, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Policy: p, Credentials: map[string]map[string]any{
		"lab-token": {"kind": "bearer", "token": "local-secret"},
	}}
	r := &Runner{Client: api, Config: cfg, Identity: id, Version: "test"}
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() { errs <- r.Run(ctx) }()
	t.Cleanup(cancel)
	return fake, r, errs, cancel
}

// echo emits its credential kind and the token it received, then blocks until cancelled when asked.
func init() {
	actions.Register(actions.Action{Name: "test.echo", Version: 1, Run: func(ctx context.Context, params json.RawMessage, env *actions.Env) (map[string]any, error) {
		var p struct {
			Block bool `json:"block"`
			Rows  int  `json:"rows"`
		}
		_ = json.Unmarshal(params, &p)
		env.Log("echo started")
		env.Emit(map[string]any{"kind": env.CredentialKind, "token": env.Credential["token"]})
		for i := 0; i < p.Rows; i++ {
			env.Emit(map[string]any{"row": i})
		}
		if p.Block {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return map[string]any{"rows": p.Rows + 1}, nil
	}})
}

var allowEcho = policy.Policy{Actions: []string{"test.echo", "dns.lookup"}, AllowCIDRs: []string{"127.0.0.0/8"}}

func TestRunsJobWithSealedCredential(t *testing.T) {
	fake, r, _, _ := start(t, allowEcho)
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	sealed, _ := seal.SealWith([]byte(`{"token":"sealed-secret"}`), r.Identity.Encryption.PublicKey(), eph, nonce)
	fake.enqueue(client.Job{ID: "j1", Action: "test.echo", Version: 1, Params: json.RawMessage(`{"rows":1200}`),
		TimeoutSeconds: 30, Credential: &client.Credential{Kind: "bearer", Sealed: sealed}})

	done := fake.wait(t, "j1")
	if done["status"] != "succeeded" || done["summary"].(map[string]any)["rows"] != 1201.0 {
		t.Fatalf("complete %v", done)
	}
	results := fake.results("j1")
	first := results[0].(map[string]any)
	if len(results) != 1201 || first["token"] != "sealed-secret" || first["kind"] != "bearer" {
		t.Fatalf("%d results, first %v", len(results), first)
	}
	fake.mu.Lock()
	seqs := []int{}
	for _, chunk := range fake.chunks["j1"] {
		seqs = append(seqs, chunk.Seq)
	}
	report := fake.reports[0]
	fake.mu.Unlock()
	for i, seq := range seqs {
		if seq != i {
			t.Fatalf("chunk sequence %v", seqs)
		}
	}
	if len(seqs) < 3 {
		t.Fatalf("1201 results should be split into chunks, got %d", len(seqs))
	}
	for _, chunk := range fake.chunks["j1"] {
		if len(chunk.Results) > flushResults {
			t.Fatalf("chunk of %d results", len(chunk.Results))
		}
	}
	if report.Actions["test.echo"] != 1 || report.Actions["net.ping"] != 0 || report.Version != "test" {
		t.Fatalf("report %+v", report)
	}
	if names := report.Policy["local_credentials"].([]any); len(names) != 1 || names[0] != "lab-token" {
		t.Fatalf("local credentials reported %v", report.Policy["local_credentials"])
	}
}

func TestLocalCredentialAndRefusals(t *testing.T) {
	fake, _, _, _ := start(t, allowEcho)
	fake.enqueue(client.Job{ID: "local", Action: "test.echo", Version: 1, Credential: &client.Credential{Local: "lab-token"}})
	fake.enqueue(client.Job{ID: "missing", Action: "test.echo", Version: 1, Credential: &client.Credential{Local: "nope"}})
	fake.enqueue(client.Job{ID: "badseal", Action: "test.echo", Version: 1, Credential: &client.Credential{Kind: "bearer", Sealed: "v1.AAAA.AAAA.AAAA"}})
	fake.enqueue(client.Job{ID: "denied", Action: "net.ping", Version: 1, Params: json.RawMessage(`{"targets":["127.0.0.1"]}`)})
	fake.enqueue(client.Job{ID: "newer", Action: "test.echo", Version: 2})
	fake.enqueue(client.Job{ID: "target", Action: "dns.lookup", Version: 1, Params: json.RawMessage(`{"names":["127.0.0.1"],"bogus":1}`)})

	for id, want := range map[string]string{
		"missing": "no local credential",
		"badseal": "could not be opened",
		"denied":  "not allowed by the agent's policy",
		"newer":   "does not support test.echo v2",
		"target":  "invalid parameters",
	} {
		done := fake.wait(t, id)
		if done["status"] != "failed" || !strings.Contains(done["error"].(string), want) {
			t.Errorf("%s: %v", id, done)
		}
	}
	if done := fake.wait(t, "local"); done["status"] != "succeeded" {
		t.Fatalf("local %v", done)
	}
	if first := fake.results("local")[0].(map[string]any); first["token"] != "local-secret" {
		t.Fatalf("local credential %v", first)
	}
}

func TestCancelThroughEventsAndChunks(t *testing.T) {
	fake, _, _, _ := start(t, allowEcho)
	fake.enqueue(client.Job{ID: "sse", Action: "test.echo", Version: 1, Params: json.RawMessage(`{"block":true}`), TimeoutSeconds: 60})
	time.Sleep(500 * time.Millisecond)
	fake.events <- "sse"
	if done := fake.wait(t, "sse"); done["status"] != "failed" || done["error"] != "cancelled" {
		t.Fatalf("sse cancel %v", done)
	}

	fake.mu.Lock()
	fake.cancel["chunk"] = true
	fake.mu.Unlock()
	fake.enqueue(client.Job{ID: "chunk", Action: "test.echo", Version: 1, Params: json.RawMessage(`{"block":true}`), TimeoutSeconds: 60})
	if done := fake.wait(t, "chunk"); done["error"] != "cancelled" {
		t.Fatalf("chunk cancel %v", done)
	}
}

func TestTimeout(t *testing.T) {
	fake, _, _, _ := start(t, allowEcho)
	fake.enqueue(client.Job{ID: "slow", Action: "test.echo", Version: 1, Params: json.RawMessage(`{"block":true}`), TimeoutSeconds: 1})
	if done := fake.wait(t, "slow"); !strings.Contains(fmt.Sprint(done["error"]), "timed out") {
		t.Fatalf("timeout %v", done)
	}
}

func TestRevokedAgentStops(t *testing.T) {
	fake, _, errs, _ := start(t, allowEcho)
	fake.mu.Lock()
	fake.revoked = true
	fake.mu.Unlock()
	select {
	case err := <-errs:
		if err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("run ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runner kept going after revocation")
	}
}
