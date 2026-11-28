package actions

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// http.request and redfish.get. Every connection goes through the policy's dialer (resolved and
// checked); redirects are not followed but returned, so a redirect cannot leave the policy.

const (
	// one result must fit in an upload chunk (1 MB at Atlas), base64 included
	maxResponseBytes = 512 << 10
	maxRequestBytes  = 1 << 20
)

func init() {
	// v2: header credentials
	register(Action{Name: "http.request", Version: 2, Run: runHTTP})
	register(Action{Name: "redfish.get", Version: 1, Run: runRedfish})
}

func httpClient(env *Env, timeout time.Duration) *http.Client {
	transport := &http.Transport{
		DialContext:         env.Policy.DialContext,
		Proxy:               nil, // targets are inside the customer network, never via a proxy
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !env.Policy.VerifyTLS, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// authorize applies the job's credential. A kind this action cannot apply is an error, so a
// request never goes out without the authentication the job asked for.
func authorize(request *http.Request, env *Env) error {
	switch env.CredentialKind {
	case "":
	case "basic":
		request.SetBasicAuth(credentialString(env, "username"), credentialString(env, "password"))
	case "bearer":
		request.Header.Set("Authorization", "Bearer "+credentialString(env, "token"))
	case "header":
		name, value := credentialString(env, "name"), credentialString(env, "value")
		if name == "" || forbiddenHeaders[strings.ToLower(name)] || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("the header credential is invalid")
		}
		request.Header.Set(name, value)
	default:
		return fmt.Errorf("a %s credential cannot be used here", env.CredentialKind)
	}
	return nil
}

func readLimited(body io.Reader) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	if len(data) > maxResponseBytes {
		return data[:maxResponseBytes], true, err
	}
	return data, false, err
}

var forbiddenHeaders = map[string]bool{"host": true, "content-length": true, "transfer-encoding": true, "connection": true}

func runHTTP(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		Method    string            `json:"method"`
		URL       string            `json:"url"`
		Headers   map[string]string `json:"headers"`
		Body      *string           `json:"body"`
		TimeoutMs int               `json:"timeout_ms"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	method := strings.ToUpper(params.Method)
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil, fmt.Errorf("method %s is not allowed", method)
	}
	target, err := url.Parse(params.URL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
		return nil, errors.New("url must be an http(s) URL without credentials")
	}
	var body io.Reader
	if params.Body != nil {
		if len(*params.Body) > maxRequestBytes {
			return nil, errors.New("body is larger than 1 MB")
		}
		body = strings.NewReader(*params.Body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	for name, value := range params.Headers {
		if forbiddenHeaders[strings.ToLower(name)] {
			return nil, fmt.Errorf("header %s cannot be set", name)
		}
		request.Header.Set(name, value)
	}
	request.Header.Set("User-Agent", "atlas-agent")
	if err := authorize(request, env); err != nil {
		return nil, err
	}
	response, err := httpClient(env, time.Duration(clamp(params.TimeoutMs, 100, 60000, 10000))*time.Millisecond).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, truncated, err := readLimited(response.Body)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{}
	for name, values := range response.Header {
		headers[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	result := map[string]any{"status": response.StatusCode, "headers": headers, "truncated": truncated}
	if utf8.Valid(data) {
		result["body"] = string(data)
	} else {
		result["body"] = base64.StdEncoding.EncodeToString(data)
		result["encoding"] = "base64"
	}
	env.Emit(result)
	return map[string]any{"status": response.StatusCode, "bytes": len(data)}, nil
}

// ---- redfish.get ------------------------------------------------------------------------

const maxRedfishMembers = 200

func validRedfishPath(path string) bool {
	return strings.HasPrefix(path, "/redfish/") && !strings.Contains(path, "..") && !strings.ContainsAny(path, "?#\\ ")
}

func runRedfish(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		Endpoint      string   `json:"endpoint"`
		Paths         []string `json:"paths"`
		ExpandMembers bool     `json:"expand_members"`
		TimeoutMs     int      `json:"timeout_ms"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if env.CredentialKind != "basic" {
		return nil, errors.New("redfish.get needs a basic credential")
	}
	if params.Endpoint == "" || strings.ContainsAny(params.Endpoint, "/?#@ ") {
		return nil, errors.New("endpoint must be host or host:port")
	}
	if len(params.Paths) == 0 || len(params.Paths) > 50 {
		return nil, errors.New("paths: 1 to 50")
	}
	for _, path := range params.Paths {
		if !validRedfishPath(path) {
			return nil, fmt.Errorf("invalid Redfish path %q", path)
		}
	}
	client := httpClient(env, time.Duration(clamp(params.TimeoutMs, 100, 60000, 10000))*time.Millisecond)
	fetched := 0
	get := func(path string) (map[string]any, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+params.Endpoint+path, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("OData-Version", "4.0")
		if err := authorize(request, env); err != nil {
			return nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		data, _, err := readLimited(response.Body)
		if err != nil {
			return nil, err
		}
		fetched++
		result := map[string]any{"path": path, "status": response.StatusCode}
		var document map[string]any
		if json.Unmarshal(data, &document) == nil {
			result["body"] = document
		}
		env.Emit(result)
		return document, nil
	}
	failed := 0
	for _, path := range params.Paths {
		document, err := get(path)
		if err != nil {
			failed++
			env.Emit(map[string]any{"path": path, "error": err.Error()})
			continue
		}
		if !params.ExpandMembers {
			continue
		}
		members, _ := document["Members"].([]any)
		for i, member := range members {
			if i >= maxRedfishMembers || ctx.Err() != nil {
				break
			}
			entry, _ := member.(map[string]any)
			memberPath, _ := entry["@odata.id"].(string)
			if !validRedfishPath(memberPath) {
				continue
			}
			if _, err := get(memberPath); err != nil {
				failed++
				env.Emit(map[string]any{"path": memberPath, "error": err.Error()})
			}
		}
	}
	if fetched == 0 && failed > 0 {
		return nil, fmt.Errorf("%s did not answer", params.Endpoint)
	}
	return map[string]any{"fetched": fetched, "failed": failed}, ctx.Err()
}
