// Package client talks to Atlas. Every connection is opened by the agent (no inbound ports):
// HTTPS requests signed with the agent's own key, plus a server-sent event stream for nudges.
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	Audience      = "atlas-agent"
	tokenLifetime = 50 * time.Second
)

// Error is a non-2xx answer from Atlas.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("atlas: %d %s", e.Status, e.Message) }

// Permanent errors mean retrying will not help (revoked agent, bad request).
func (e *Error) Permanent() bool {
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || e.Status == http.StatusNotFound
}

type Client struct {
	base   *url.URL
	id     *Identity
	http   *http.Client
	stream *http.Client
	now    func() time.Time
}

// NewHTTPClient honours HTTPS_PROXY / NO_PROXY for corporate networks.
func NewHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	return &http.Client{Timeout: timeout, Transport: transport}
}

func ParseURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid Atlas URL %q", raw)
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("the Atlas URL must use https (use --allow-http only for local development)")
	}
	return u, nil
}

func New(id *Identity, allowHTTP bool) (*Client, error) {
	base, err := ParseURL(id.URL, allowHTTP)
	if err != nil {
		return nil, err
	}
	return &Client{base: base, id: id, http: NewHTTPClient(45 * time.Second), stream: NewHTTPClient(0), now: time.Now}, nil
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// Token is the per-request JWT: issuer = agent id, bound to method, path and body hash.
func (c *Client) Token(method, path string, body []byte) string {
	now := c.now()
	sum := sha256.Sum256(body)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": c.id.AgentID,
		"aud": Audience,
		"iat": now.Unix(),
		"exp": now.Add(tokenLifetime).Unix(),
		"htm": method,
		"htu": path,
		"bh":  hex.EncodeToString(sum[:]),
		"jti": b64(nonce),
	})
	signing := b64(header) + "." + b64(claims)
	return signing + "." + b64(ed25519.Sign(c.id.Signing, []byte(signing)))
}

func (c *Client) endpoint(path string) string {
	return c.base.String() + path
}

func (c *Client) do(ctx context.Context, method, path string, payload, out any) error {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("content-type", "application/json")
	request.Header.Set("user-agent", "atlas-agent")
	request.Header.Set("authorization", "AtlasAgent "+c.Token(method, c.base.Path+path, body))
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if response.StatusCode >= 300 {
		var problem struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &problem)
		if problem.Error == "" {
			problem.Error = http.StatusText(response.StatusCode)
		}
		return &Error{Status: response.StatusCode, Message: problem.Error}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Register exchanges a one-time token for an identity (no agent key exists on the server yet).
func Register(ctx context.Context, base *url.URL, token, name string, tags []string, id *Identity, version, platform string) error {
	payload, _ := json.Marshal(map[string]any{
		"token":          token,
		"name":           name,
		"tags":           tags,
		"signing_key":    PublicSigningKey(id.Signing),
		"encryption_key": PublicEncryptionKey(id.Encryption),
		"version":        version,
		"platform":       platform,
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String()+"/api/v1/agents/register", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("content-type", "application/json")
	response, err := NewHTTPClient(30 * time.Second).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var result struct {
		AgentID        string `json:"agent_id"`
		OrganizationID string `json:"organization_id"`
		Name           string `json:"name"`
		Error          string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
	if response.StatusCode != http.StatusCreated {
		return &Error{Status: response.StatusCode, Message: result.Error}
	}
	id.URL, id.AgentID, id.OrganizationID, id.Name = base.String(), result.AgentID, result.OrganizationID, result.Name
	return nil
}

// Credential as delivered with a job: sealed to this agent, or the name of a local one.
type Credential struct {
	Kind   string `json:"kind,omitempty"`
	Sealed string `json:"sealed,omitempty"`
	Local  string `json:"local,omitempty"`
}

type Job struct {
	ID             string          `json:"id"`
	Action         string          `json:"action"`
	Version        int             `json:"version"`
	Params         json.RawMessage `json:"params"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	Credential     *Credential     `json:"credential,omitempty"`
}

type Report struct {
	Version string         `json:"version"`
	Actions map[string]int `json:"actions"`
	Policy  map[string]any `json:"policy"`
	Max     int            `json:"max"`
	Wait    int            `json:"wait"`
}

// Claim reports version, actions and policy (the heartbeat) and long-polls for jobs.
func (c *Client) Claim(ctx context.Context, report Report) ([]Job, error) {
	var result struct {
		Jobs []Job `json:"jobs"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/agents/jobs/claim", report, &result)
	return result.Jobs, err
}

type Chunk struct {
	Seq     int      `json:"seq"`
	Results []any    `json:"results,omitempty"`
	Log     []string `json:"log,omitempty"`
}

// SendChunk uploads results and log lines; it also renews the job's lease.
func (c *Client) SendChunk(ctx context.Context, jobID string, chunk Chunk) (cancel bool, err error) {
	var result struct {
		Cancel bool `json:"cancel"`
	}
	err = c.do(ctx, http.MethodPost, "/api/v1/agents/jobs/"+url.PathEscape(jobID)+"/chunks", chunk, &result)
	return result.Cancel, err
}

func (c *Client) Complete(ctx context.Context, jobID, status string, summary map[string]any, failure string) error {
	payload := map[string]any{"status": status}
	if summary != nil {
		payload["summary"] = summary
	}
	if failure != "" {
		payload["error"] = failure
	}
	return c.do(ctx, http.MethodPost, "/api/v1/agents/jobs/"+url.PathEscape(jobID)+"/complete", payload, nil)
}

// Event from the server-sent event stream.
type Event struct {
	Type  string
	JobID string
}

// Events streams nudges until the context ends or the stream drops (the caller reconnects).
func (c *Client) Events(ctx context.Context, handle func(Event)) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/api/v1/agents/events"), nil)
	if err != nil {
		return err
	}
	request.Header.Set("accept", "text/event-stream")
	request.Header.Set("authorization", "AtlasAgent "+c.Token(http.MethodGet, c.base.Path+"/api/v1/agents/events", nil))
	response, err := c.stream.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return &Error{Status: response.StatusCode, Message: "event stream refused"}
	}
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 64<<10), 64<<10)
	var event Event
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if event.Type != "" {
				handle(event)
			}
			event = Event{}
		case strings.HasPrefix(line, "event:"):
			event.Type = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			var data struct {
				JobID string `json:"job_id"`
			}
			_ = json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &data)
			event.JobID = data.JobID
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return io.EOF
}
