# TinTa Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the TinTa Phase 1 relay backbone — a refactored GAS thin-forwarder mesh (5 deployments) pointing to a Go relay service on UpCloud, tunneled through Cloudflare (CF-B), so Iranian clients can access the open internet via HTTPS to `script.google.com`.

**Architecture:** Multiple Google Apps Script deployments act as censorship-resistant ingress; each validates the client key, swaps it for the VPS key, and forwards the full request JSON to a Go relay service. The Go service runs on an UpCloud VPS behind a Cloudflare outbound tunnel (zero open ports). All HTTP proxying, SSRF protection, and rate limiting live in the Go service — no GAS quotas, no GAS timeouts on the proxy path.

**Tech Stack:** Go 1.21 (standard library only, no external deps), Docker Compose, Cloudflare Tunnel (`cloudflared`), Google Apps Script (ES5 JavaScript)

---

## File Map

```
tinta/
├── gas/
│   └── code.gs                  ← MODIFY: replace proxy logic with thin forwarder
├── relay/
│   ├── go.mod                   ← CREATE: Go module definition
│   ├── types.go                 ← CREATE: request/response structs
│   ├── ssrf.go                  ← CREATE: SSRF protection
│   ├── ssrf_test.go             ← CREATE: SSRF tests
│   ├── ratelimit.go             ← CREATE: global rate limiter
│   ├── ratelimit_test.go        ← CREATE: rate limiter tests
│   ├── fetcher.go               ← CREATE: outbound HTTP fetch
│   ├── fetcher_test.go          ← CREATE: fetcher tests
│   ├── handler.go               ← CREATE: /relay and /health handlers
│   ├── handler_test.go          ← CREATE: handler tests
│   ├── main.go                  ← CREATE: server wiring, env, entrypoint
│   └── Dockerfile               ← CREATE: multi-stage Docker build
├── deploy/
│   ├── docker-compose.yml       ← CREATE: tinta-relay + cloudflared services
│   ├── .env.example             ← CREATE: env var template
│   └── Makefile                 ← CREATE: up/down/logs/health targets
└── docs/
    └── superpowers/
        ├── specs/2026-04-30-tinta-phase1-design.md   ← EXISTS (reference only)
        └── plans/2026-04-30-tinta-phase1.md          ← this file
```

---

### Task 1: Repository and Go module setup

**Files:**
- Create: `relay/go.mod`
- Create: `relay/types.go`

- [ ] **Step 1: Initialize git repository**

From `e:/My apps/TinTa`:
```bash
git init
git add docs/ gas/ CLAUDE.md MEMORY.md
git commit -m "chore: initial commit — spec and existing GAS relay"
```

- [ ] **Step 2: Initialize Go module**

```bash
mkdir relay
cd relay
go mod init tinta/relay
```

Expected: `relay/go.mod` created with:
```
module tinta/relay

go 1.21
```

- [ ] **Step 3: Create types.go**

Create `relay/types.go`:
```go
package main

// RelayRequest is the JSON payload sent by GAS to /relay.
// Single mode: populate m, u, h, b, ct, r.
// Batch mode: populate q; m/u/h/b/ct/r are ignored.
type RelayRequest struct {
	Key         string            `json:"k"`
	Version     int               `json:"v,omitempty"`
	RequestID   string            `json:"rid,omitempty"`
	Method      string            `json:"m,omitempty"`
	URL         string            `json:"u,omitempty"`
	Headers     map[string]string `json:"h,omitempty"`
	Body        string            `json:"b,omitempty"`
	ContentType string            `json:"ct,omitempty"`
	Follow      *bool             `json:"r,omitempty"`
	Batch       []BatchItem       `json:"q,omitempty"`
}

// BatchItem is one entry in a batch request.
type BatchItem struct {
	Method      string            `json:"m,omitempty"`
	URL         string            `json:"u,omitempty"`
	Headers     map[string]string `json:"h,omitempty"`
	Body        string            `json:"b,omitempty"`
	ContentType string            `json:"ct,omitempty"`
	Follow      *bool             `json:"r,omitempty"`
}

// RelayResponse is returned for a single request.
// On success: Status, Headers, Body are set. On error: Error is set.
type RelayResponse struct {
	Status  int               `json:"s,omitempty"`
	Headers map[string]string `json:"h,omitempty"`
	Body    string            `json:"b,omitempty"`
	Error   string            `json:"e,omitempty"`
}

// BatchResponse wraps multiple RelayResponse results.
type BatchResponse struct {
	Results []RelayResponse `json:"q"`
}
```

- [ ] **Step 4: Commit**

```bash
cd relay && go build ./...   # should succeed (no .go files with main yet)
cd ..
git add relay/
git commit -m "feat: init Go module and protocol types"
```

---

### Task 2: SSRF Protection

**Files:**
- Create: `relay/ssrf.go`
- Create: `relay/ssrf_test.go`

- [ ] **Step 1: Write failing tests**

Create `relay/ssrf_test.go`:
```go
package main

import "testing"

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.0.1", true},
		{"192.168.255.255", true},
		{"127.0.0.1", true},
		{"127.255.255.255", true},
		{"169.254.0.1", true},
		{"169.254.169.254", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"93.184.216.34", false},
		{"not-an-ip", true}, // unparseable = block
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			if got := isPrivateIP(tc.ip); got != tc.want {
				t.Errorf("isPrivateIP(%q) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestIsSSRFTarget(t *testing.T) {
	cases := []struct {
		rawURL string
		want   bool
	}{
		{"http://10.0.0.1/admin", true},
		{"https://192.168.1.1/", true},
		{"http://127.0.0.1:8080", true},
		{"http://169.254.169.254/latest/meta-data", true},
		{"https://example.com", false},
		{"https://google.com/path?q=1", false},
		{"https://93.184.216.34/", false},
		{"not-a-url", true},    // malformed = block
		{"", true},             // empty = block
	}
	for _, tc := range cases {
		t.Run(tc.rawURL, func(t *testing.T) {
			if got := isSSRFTarget(tc.rawURL); got != tc.want {
				t.Errorf("isSSRFTarget(%q) = %v, want %v", tc.rawURL, got, tc.want)
			}
		})
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

```bash
cd relay
go test ./... -run TestIsPrivateIP -v
```
Expected: `FAIL — undefined: isPrivateIP`

- [ ] **Step 3: Implement ssrf.go**

Create `relay/ssrf.go`:
```go
package main

import (
	"net"
	"net/url"
)

var privateRanges []*net.IPNet

func init() {
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	for _, cidr := range cidrs {
		_, network, _ := net.ParseCIDR(cidr)
		privateRanges = append(privateRanges, network)
	}
}

// isPrivateIP returns true if ipStr parses as an IP in a private/loopback range.
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	for _, network := range privateRanges {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// isSSRFTarget returns true if rawURL should be blocked.
// Blocks: malformed URLs, empty URLs, URLs whose host is a private IP.
// Hostnames (non-IP) are not resolved — DNS rebinding protection is Phase 2.
func isSSRFTarget(rawURL string) bool {
	if rawURL == "" {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return true
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil {
		// hostname, not an IP — allow (DNS rebinding protection is Phase 2)
		return false
	}
	return isPrivateIP(host)
}
```

- [ ] **Step 4: Run tests — verify they pass**

```bash
cd relay
go test ./... -run "TestIsPrivateIP|TestIsSSRFTarget" -v
```
Expected: all PASS

- [ ] **Step 5: Commit**

```bash
cd ..
git add relay/ssrf.go relay/ssrf_test.go
git commit -m "feat: SSRF protection — block private/loopback IP targets"
```

---

### Task 3: Rate Limiter

**Files:**
- Create: `relay/ratelimit.go`
- Create: `relay/ratelimit_test.go`

- [ ] **Step 1: Write failing tests**

Create `relay/ratelimit_test.go`:
```go
package main

import (
	"testing"
	"time"
)

func TestRateLimiter_AllowsUnderLimit(t *testing.T) {
	lim := NewRateLimiter(5, time.Minute)
	for i := 0; i < 5; i++ {
		if !lim.Allow() {
			t.Fatalf("expected Allow()=true on call %d", i+1)
		}
	}
}

func TestRateLimiter_BlocksOverLimit(t *testing.T) {
	lim := NewRateLimiter(3, time.Minute)
	lim.Allow()
	lim.Allow()
	lim.Allow()
	if lim.Allow() {
		t.Fatal("expected Allow()=false after limit exhausted")
	}
}

func TestRateLimiter_ResetsAfterWindow(t *testing.T) {
	lim := NewRateLimiter(1, 50*time.Millisecond)
	lim.Allow() // exhaust
	if lim.Allow() {
		t.Fatal("expected false before window reset")
	}
	time.Sleep(60 * time.Millisecond)
	if !lim.Allow() {
		t.Fatal("expected true after window reset")
	}
}

func TestRateLimiter_ConcurrentSafe(t *testing.T) {
	lim := NewRateLimiter(1000, time.Minute)
	done := make(chan struct{})
	for i := 0; i < 100; i++ {
		go func() {
			lim.Allow()
			done <- struct{}{}
		}()
	}
	for i := 0; i < 100; i++ {
		<-done
	}
	// no race condition = test passes (run with -race to verify)
}
```

- [ ] **Step 2: Run tests — verify they fail**

```bash
cd relay
go test ./... -run "TestRateLimiter" -v
```
Expected: `FAIL — undefined: NewRateLimiter`

- [ ] **Step 3: Implement ratelimit.go**

Create `relay/ratelimit.go`:
```go
package main

import (
	"sync"
	"time"
)

// RateLimiter is a fixed-window counter. Safe for concurrent use.
type RateLimiter struct {
	mu      sync.Mutex
	count   int
	limit   int
	window  time.Duration
	resetAt time.Time
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		limit:   limit,
		window:  window,
		resetAt: time.Now().Add(window),
	}
}

// Allow returns true if the request is within the rate limit.
func (r *RateLimiter) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Now().After(r.resetAt) {
		r.count = 0
		r.resetAt = time.Now().Add(r.window)
	}
	if r.count >= r.limit {
		return false
	}
	r.count++
	return true
}
```

- [ ] **Step 4: Run tests — verify they pass**

```bash
cd relay
go test ./... -run "TestRateLimiter" -race -v
```
Expected: all PASS, no race conditions

- [ ] **Step 5: Commit**

```bash
cd ..
git add relay/ratelimit.go relay/ratelimit_test.go
git commit -m "feat: fixed-window rate limiter, 500 req/min global"
```

---

### Task 4: Outbound Fetcher

**Files:**
- Create: `relay/fetcher.go`
- Create: `relay/fetcher_test.go`

- [ ] **Step 1: Write failing tests**

Create `relay/fetcher_test.go`:
```go
package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchURL_GetSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("hello"))
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if result.Status != 200 {
		t.Errorf("expected status 200, got %d", result.Status)
	}
	decoded, err := base64.StdEncoding.DecodeString(result.Body)
	if err != nil {
		t.Fatalf("body is not valid base64: %v", err)
	}
	if string(decoded) != "hello" {
		t.Errorf("expected body 'hello', got %q", string(decoded))
	}
}

func TestFetchURL_PostWithBody(t *testing.T) {
	var received []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	bodyB64 := base64.StdEncoding.EncodeToString([]byte(`{"test":true}`))
	result := fetchURL(BatchItem{
		Method:      "POST",
		URL:         srv.URL,
		Body:        bodyB64,
		ContentType: "application/json",
	}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if string(received) != `{"test":true}` {
		t.Errorf("expected forwarded body, got %q", string(received))
	}
}

func TestFetchURL_BadURL(t *testing.T) {
	result := fetchURL(BatchItem{Method: "GET", URL: "not-a-url"}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url, got %q", result.Error)
	}
}

func TestFetchURL_EmptyURL(t *testing.T) {
	result := fetchURL(BatchItem{Method: "GET", URL: ""}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url, got %q", result.Error)
	}
}

func TestFetchURL_InvalidBase64Body(t *testing.T) {
	result := fetchURL(BatchItem{
		Method: "POST",
		URL:    "https://example.com",
		Body:   "!!!not-valid-base64!!!",
	}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url for invalid base64 body, got %q", result.Error)
	}
}

func TestFetchURL_SkipsHopByHopHeaders(t *testing.T) {
	var receivedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{
		Method: "GET",
		URL:    srv.URL,
		Headers: map[string]string{
			"X-Custom":       "keep-me",
			"Connection":     "drop-me",
			"Content-Length": "drop-me",
		},
	}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if receivedHeaders.Get("X-Custom") != "keep-me" {
		t.Error("expected X-Custom header to be forwarded")
	}
	if receivedHeaders.Get("Connection") != "" {
		t.Error("expected Connection header to be stripped")
	}
}

func TestFetchURL_NoFollowRedirect(t *testing.T) {
	redirected := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
		} else {
			redirected = true
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()

	f := false
	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL, Follow: &f}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if result.Status != http.StatusFound {
		t.Errorf("expected 302, got %d", result.Status)
	}
	if redirected {
		t.Error("expected redirect NOT to be followed")
	}
}

func TestFetchURL_ResponseHeadersForwarded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-From-Server", "yes")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL}, &http.Client{})

	if result.Headers["X-From-Server"] != "yes" {
		t.Errorf("expected X-From-Server header in response, got %v", result.Headers)
	}
}

func TestFetchURL_SchemeValidation(t *testing.T) {
	// Only http:// and https:// are allowed
	result := fetchURL(BatchItem{Method: "GET", URL: "ftp://example.com/file"}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url for ftp scheme, got %q", result.Error)
	}
}

func TestFetchURL_ResponseBodyBase64Encoded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte{0x00, 0x01, 0x02, 0xFF}) // binary data
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	decoded, err := base64.StdEncoding.DecodeString(result.Body)
	if err != nil {
		t.Fatalf("body is not valid base64: %v", err)
	}
	if !strings.HasPrefix(string(decoded), "\x00\x01\x02\xFF") {
		t.Error("expected binary body preserved through base64 round-trip")
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

```bash
cd relay
go test ./... -run "TestFetchURL" -v
```
Expected: `FAIL — undefined: fetchURL`

- [ ] **Step 3: Implement fetcher.go**

Create `relay/fetcher.go`:
```go
package main

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	requestTimeout  = 25 * time.Second
	maxResponseSize = 10 * 1024 * 1024 // 10 MB
)

// skipRequestHeaders are hop-by-hop headers that must not be forwarded.
var skipRequestHeaders = map[string]bool{
	"host":                true,
	"connection":          true,
	"content-length":      true,
	"transfer-encoding":   true,
	"proxy-connection":    true,
	"proxy-authorization": true,
	"te":                  true,
}

// fetchURL executes a single outbound HTTP request and returns the relay response.
// It does NOT check for SSRF — the caller (handler) is responsible for that.
// client is injected so tests can pass a plain &http.Client{} without timeout noise.
func fetchURL(item BatchItem, client *http.Client) RelayResponse {
	if item.URL == "" ||
		(!strings.HasPrefix(item.URL, "http://") && !strings.HasPrefix(item.URL, "https://")) {
		return RelayResponse{Error: "bad_url"}
	}

	var bodyReader io.Reader
	if item.Body != "" {
		decoded, err := base64.StdEncoding.DecodeString(item.Body)
		if err != nil {
			return RelayResponse{Error: "bad_url"}
		}
		bodyReader = strings.NewReader(string(decoded))
	}

	method := strings.ToUpper(item.Method)
	if method == "" {
		method = "GET"
	}

	req, err := http.NewRequest(method, item.URL, bodyReader)
	if err != nil {
		return RelayResponse{Error: "bad_url"}
	}

	for k, v := range item.Headers {
		if !skipRequestHeaders[strings.ToLower(k)] {
			req.Header.Set(k, v)
		}
	}
	if item.ContentType != "" {
		req.Header.Set("Content-Type", item.ContentType)
	}

	// Apply timeout and redirect policy
	effectiveClient := &http.Client{
		Timeout: client.Timeout,
	}
	if effectiveClient.Timeout == 0 {
		effectiveClient.Timeout = requestTimeout
	}
	if item.Follow != nil && !*item.Follow {
		effectiveClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	resp, err := effectiveClient.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Timeout() {
			return RelayResponse{Error: "timeout"}
		}
		return RelayResponse{Error: "upstream_error"}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return RelayResponse{Error: "upstream_error"}
	}

	respHeaders := make(map[string]string)
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}

	return RelayResponse{
		Status:  resp.StatusCode,
		Headers: respHeaders,
		Body:    base64.StdEncoding.EncodeToString(body),
	}
}
```

- [ ] **Step 4: Run tests — verify they pass**

```bash
cd relay
go test ./... -run "TestFetchURL" -v
```
Expected: all PASS

- [ ] **Step 5: Commit**

```bash
cd ..
git add relay/fetcher.go relay/fetcher_test.go
git commit -m "feat: outbound HTTP fetcher with redirect control and base64 I/O"
```

---

### Task 5: HTTP Handlers

**Files:**
- Create: `relay/handler.go`
- Create: `relay/handler_test.go`

- [ ] **Step 1: Write failing tests**

Create `relay/handler_test.go`:
```go
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHealthHandler_Returns200AndOK(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	healthHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if resp["status"] != "ok" {
		t.Errorf("expected {status:ok}, got %v", resp)
	}
}

func TestRelayHandler_RejectNonPost(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	req := httptest.NewRequest(http.MethodGet, "/relay", nil)
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestRelayHandler_RejectBadJSON(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewBufferString("not-json"))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "bad_url" {
		t.Errorf("expected bad_url, got %q", resp.Error)
	}
}

func TestRelayHandler_RejectWrongKey(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("correct-key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "wrong-key", Method: "GET", URL: "https://example.com"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "unauthorized" {
		t.Errorf("expected unauthorized, got %q", resp.Error)
	}
}

func TestRelayHandler_BlocksSSRFTarget(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "key", Method: "GET", URL: "http://192.168.1.1/admin"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	// Handler returns 200 with error in body (relay protocol, not HTTP status)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 envelope, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "ssrf_blocked" {
		t.Errorf("expected ssrf_blocked, got %q", resp.Error)
	}
}

func TestRelayHandler_RateLimitExceeded(t *testing.T) {
	lim := NewRateLimiter(0, time.Minute) // limit=0, always exceeded
	h := relayHandler("key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "key", Method: "GET", URL: "https://example.com"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "quota_exceeded" {
		t.Errorf("expected quota_exceeded, got %q", resp.Error)
	}
}

func TestRelayHandler_SingleRequestSuccess(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer target.Close()

	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "key", Method: "GET", URL: target.URL})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if resp.Status != 200 {
		t.Errorf("expected relay status 200, got %d", resp.Status)
	}
}

func TestRelayHandler_BatchRequest(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("batch-ok"))
	}))
	defer target.Close()

	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	req_body, _ := json.Marshal(RelayRequest{
		Key: "key",
		Batch: []BatchItem{
			{Method: "GET", URL: target.URL},
			{Method: "GET", URL: target.URL},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(req_body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var resp BatchResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 batch results, got %d", len(resp.Results))
	}
	for i, r := range resp.Results {
		if r.Error != "" {
			t.Errorf("batch item %d: unexpected error %q", i, r.Error)
		}
		if r.Status != 200 {
			t.Errorf("batch item %d: expected status 200, got %d", i, r.Status)
		}
	}
}

func TestRelayHandler_BatchSSRFBlockedPerItem(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer target.Close()

	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	req_body, _ := json.Marshal(RelayRequest{
		Key: "key",
		Batch: []BatchItem{
			{Method: "GET", URL: target.URL},           // ok
			{Method: "GET", URL: "http://10.0.0.1/"},   // ssrf
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(req_body))
	w := httptest.NewRecorder()
	h(w, req)

	var resp BatchResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}
	if resp.Results[0].Error != "" {
		t.Errorf("item 0: expected success, got error %q", resp.Results[0].Error)
	}
	if resp.Results[1].Error != "ssrf_blocked" {
		t.Errorf("item 1: expected ssrf_blocked, got %q", resp.Results[1].Error)
	}
}
```

- [ ] **Step 2: Run tests — verify they fail**

```bash
cd relay
go test ./... -run "TestHealthHandler|TestRelayHandler" -v
```
Expected: `FAIL — undefined: healthHandler, relayHandler`

- [ ] **Step 3: Implement handler.go**

Create `relay/handler.go`:
```go
package main

import (
	"encoding/json"
	"net/http"
	"sync"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// relayHandler returns an http.HandlerFunc that validates auth, checks SSRF,
// and dispatches to fetchURL (single or batch).
func relayHandler(vpsKey string, lim *RateLimiter, client *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			json.NewEncoder(w).Encode(RelayResponse{Error: "bad_url"})
			return
		}

		if !lim.Allow() {
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(RelayResponse{Error: "quota_exceeded"})
			return
		}

		var req RelayRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(RelayResponse{Error: "bad_url"})
			return
		}

		if req.Key != vpsKey {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(RelayResponse{Error: "unauthorized"})
			return
		}

		// Batch mode
		if len(req.Batch) > 0 {
			results := make([]RelayResponse, len(req.Batch))
			var wg sync.WaitGroup
			for i, item := range req.Batch {
				wg.Add(1)
				go func(idx int, b BatchItem) {
					defer wg.Done()
					if isSSRFTarget(b.URL) {
						results[idx] = RelayResponse{Error: "ssrf_blocked"}
						return
					}
					results[idx] = fetchURL(b, client)
				}(i, item)
			}
			wg.Wait()
			json.NewEncoder(w).Encode(BatchResponse{Results: results})
			return
		}

		// Single mode
		if isSSRFTarget(req.URL) {
			json.NewEncoder(w).Encode(RelayResponse{Error: "ssrf_blocked"})
			return
		}
		item := BatchItem{
			Method:      req.Method,
			URL:         req.URL,
			Headers:     req.Headers,
			Body:        req.Body,
			ContentType: req.ContentType,
			Follow:      req.Follow,
		}
		json.NewEncoder(w).Encode(fetchURL(item, client))
	}
}
```

- [ ] **Step 4: Run tests — verify they pass**

```bash
cd relay
go test ./... -v
```
Expected: all PASS (all tasks so far)

- [ ] **Step 5: Commit**

```bash
cd ..
git add relay/handler.go relay/handler_test.go
git commit -m "feat: /relay and /health handlers with auth, SSRF, rate limiting, batch"
```

---

### Task 6: Main Server

**Files:**
- Create: `relay/main.go`

- [ ] **Step 1: Create main.go**

Create `relay/main.go`:
```go
package main

import (
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	vpsKey := os.Getenv("VPS_KEY")
	if vpsKey == "" {
		log.Fatal("VPS_KEY environment variable is required")
	}

	lim := NewRateLimiter(500, time.Minute)

	client := &http.Client{Timeout: requestTimeout}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", healthHandler)
	mux.HandleFunc("/relay", relayHandler(vpsKey, lim, client))

	addr := ":8080"
	log.Printf("tinta-relay listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
```

- [ ] **Step 2: Build and run locally**

```bash
cd relay
VPS_KEY=test-key go run .
```
Expected output: `tinta-relay listening on :8080`  
In another terminal:
```bash
curl http://localhost:8080/health
```
Expected: `{"status":"ok"}`

Stop with Ctrl+C.

- [ ] **Step 3: Run full test suite**

```bash
cd relay
go test ./... -race -v
```
Expected: all PASS, no race conditions

- [ ] **Step 4: Commit**

```bash
cd ..
git add relay/main.go
git commit -m "feat: wire main server — VPS_KEY env, 500 req/min rate limit"
```

---

### Task 7: Dockerfile

**Files:**
- Create: `relay/Dockerfile`

- [ ] **Step 1: Create Dockerfile**

Create `relay/Dockerfile`:
```dockerfile
FROM golang:1.21-alpine AS builder
WORKDIR /app
COPY go.mod ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o tinta-relay .

FROM scratch
COPY --from=builder /app/tinta-relay /tinta-relay
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
EXPOSE 8080
ENTRYPOINT ["/tinta-relay"]
```

- [ ] **Step 2: Build the Docker image**

```bash
cd relay
docker build -t tinta-relay:latest .
```
Expected: build succeeds, final image ~7MB

- [ ] **Step 3: Run and test the image**

```bash
docker run --rm -e VPS_KEY=test-key -p 8080:8080 tinta-relay:latest
```
In another terminal:
```bash
curl http://localhost:8080/health
```
Expected: `{"status":"ok"}`

Stop with Ctrl+C.

- [ ] **Step 4: Commit**

```bash
cd ..
git add relay/Dockerfile
git commit -m "feat: multi-stage Dockerfile, scratch base, ~7MB image"
```

---

### Task 8: Docker Compose and Environment

**Files:**
- Create: `deploy/docker-compose.yml`
- Create: `deploy/.env.example`
- Create: `deploy/Makefile`

- [ ] **Step 1: Create docker-compose.yml**

Create `deploy/docker-compose.yml`:
```yaml
services:
  tinta-relay:
    build:
      context: ../relay
      dockerfile: Dockerfile
    image: tinta-relay:latest
    restart: unless-stopped
    environment:
      - VPS_KEY=${VPS_KEY}
    ports:
      - "127.0.0.1:8080:8080"
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://localhost:8080/health || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3

  cloudflared:
    image: cloudflare/cloudflared:latest
    restart: unless-stopped
    command: tunnel --no-autoupdate run
    environment:
      - TUNNEL_TOKEN=${CF_TUNNEL_TOKEN}
    depends_on:
      tinta-relay:
        condition: service_healthy
```

- [ ] **Step 2: Create .env.example**

Create `deploy/.env.example`:
```
# Copy this file to .env and fill in real values.
# Generate VPS_KEY with: openssl rand -hex 32
VPS_KEY=

# From Cloudflare Zero Trust > Tunnels > your tunnel > token
CF_TUNNEL_TOKEN=
```

- [ ] **Step 3: Create Makefile**

Create `deploy/Makefile`:
```makefile
.PHONY: up down logs health build

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f

health:
	curl -sf http://localhost:8080/health && echo " — OK" || echo " — UNREACHABLE"

build:
	docker compose build
```

- [ ] **Step 4: Smoke test compose locally**

```bash
cd deploy
cp .env.example .env
# Edit .env: set VPS_KEY=local-test-key (CF_TUNNEL_TOKEN can be blank for now)
make up
make health
```
Expected: `{"status":"ok"} — OK`

```bash
make down
```

- [ ] **Step 5: Commit**

```bash
cd ..
git add deploy/
git commit -m "feat: Docker Compose deploy — tinta-relay + cloudflared, Makefile targets"
```

---

### Task 9: Refactor GAS Script

**Files:**
- Modify: `gas/code.gs` (replace entire file)

- [ ] **Step 1: Generate a new AUTH_KEY**

On your local machine:
```bash
openssl rand -base64 24 | tr -d '=/+'
```
Save the output. This replaces `"rEZa_J00N"`.

- [ ] **Step 2: Replace gas/code.gs**

Replace the entire contents of `gas/code.gs` with:
```javascript
/**
 * TinTa GAS Relay — thin forwarder
 *
 * This script validates the client key, swaps it for the VPS key,
 * and forwards the full request JSON to the VPS relay service.
 * All HTTP proxying happens on the VPS — not here.
 *
 * Script Properties required (Project Settings > Script Properties):
 *   VPS_URL  — full URL of the /relay endpoint, e.g. https://relay.example.com/relay
 *   VPS_KEY  — 64-char hex token shared with the VPS relay service
 *
 * Protocol: see docs/superpowers/specs/2026-04-30-tinta-phase1-design.md §6
 */

// Replace with your generated AUTH_KEY (openssl rand -base64 24 | tr -d '=/+')
var AUTH_KEY = "REPLACE_WITH_YOUR_AUTH_KEY";

function doPost(e) {
  try {
    var req = JSON.parse(e.postData.contents);

    if (req.k !== AUTH_KEY) {
      return _json({ e: "unauthorized" });
    }

    var props = PropertiesService.getScriptProperties();
    var vpsUrl = props.getProperty("VPS_URL");
    var vpsKey = props.getProperty("VPS_KEY");

    if (!vpsUrl || !vpsKey) {
      return _json({ e: "vps_unreachable" });
    }

    // Swap client key for VPS key before forwarding.
    req.k = vpsKey;

    var opts = {
      method: "post",
      contentType: "application/json",
      payload: JSON.stringify(req),
      muteHttpExceptions: true,
      validateHttpsCertificates: true,
    };

    var resp;
    try {
      resp = UrlFetchApp.fetch(vpsUrl, opts);
    } catch (fetchErr) {
      return _json({ e: "vps_unreachable" });
    }

    return ContentService
      .createTextOutput(resp.getContentText())
      .setMimeType(ContentService.MimeType.JSON);

  } catch (err) {
    return _json({ e: String(err) });
  }
}

function doGet(e) {
  return HtmlService.createHtmlOutput(
    "<!DOCTYPE html><html><head><title>My App</title></head>" +
    '<body style="font-family:sans-serif;max-width:600px;margin:40px auto">' +
    "<h1>Welcome</h1><p>This application is running normally.</p>" +
    "</body></html>"
  );
}

function _json(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
```

- [ ] **Step 3: Set AUTH_KEY in the file**

Edit line 18 of `gas/code.gs`. Replace `REPLACE_WITH_YOUR_AUTH_KEY` with the value you generated in Step 1.

- [ ] **Step 4: Commit**

```bash
git add gas/code.gs
git commit -m "feat: GAS thin forwarder — reads VPS_URL+VPS_KEY from Script Properties"
```

---

### Task 10: End-to-End Smoke Test

This task is a manual runbook. No code is written here — this is verification.

**Preconditions:** UpCloud VPS provisioned with Docker installed, Cloudflare account exists.

- [ ] **Step 1: Generate production secrets**

On your local machine:
```bash
openssl rand -base64 24 | tr -d '=/+'   # AUTH_KEY — note this down
openssl rand -hex 32                    # VPS_KEY — note this down
```

- [ ] **Step 2: Create Cloudflare Tunnel**

1. Go to `dash.cloudflare.com` → Zero Trust → Networks → Tunnels → Create a tunnel
2. Name: `tinta-relay`
3. Choose: Cloudflared
4. Copy the tunnel token (`eyJ...`) — this is `CF_TUNNEL_TOKEN`
5. Public Hostname: add a hostname, e.g. `relay.yourdomain.com`  
   Service: `http://tinta-relay:8080`
6. Save the tunnel

- [ ] **Step 3: Deploy to VPS**

SSH into your UpCloud VPS, then:
```bash
git clone <your-repo-url> tinta
cd tinta/deploy
cp .env.example .env
```

Edit `.env` (fill in real values):
```
VPS_KEY=<your-64-char-hex>
CF_TUNNEL_TOKEN=<your-cloudflare-tunnel-token>
```

```bash
make up
make health
```
Expected: `{"status":"ok"} — OK`

- [ ] **Step 4: Test the tunnel endpoint from your local machine**

```bash
curl https://relay.yourdomain.com/health
```
Expected: `{"status":"ok"}`

- [ ] **Step 5: Deploy one GAS script and configure it**

1. Go to `script.google.com` → New project → paste `gas/code.gs` contents
2. Save. Click Deploy → New deployment → Web app
   - Execute as: Me
   - Who has access: Anyone
3. Copy the Deployment ID and the web app URL
4. Go to Project Settings → Script Properties → Add properties:
   - `VPS_URL` → `https://relay.yourdomain.com/relay`
   - `VPS_KEY` → your 64-char hex key
5. Save

- [ ] **Step 6: Smoke test the full relay chain**

From your local machine:
```bash
curl -X POST "https://script.google.com/macros/s/<DEPLOYMENT_ID>/exec" \
  -H "Content-Type: application/json" \
  -d '{
    "k": "<AUTH_KEY>",
    "v": 1,
    "rid": "smoke-test-001",
    "m": "GET",
    "u": "https://httpbin.org/get"
  }'
```
Expected response (JSON with `s`, `h`, `b` fields):
```json
{"s":200,"h":{...},"b":"<base64>"}
```

Decode the body to verify:
```bash
echo "<base64-value>" | base64 -d | python3 -m json.tool
```
Expected: httpbin.org's JSON response showing the request metadata.

- [ ] **Step 7: Deploy remaining 4 GAS scripts**

Repeat Step 5 four more times, each with a different Google account. Each script gets the same:
- Source code (gas/code.gs with your AUTH_KEY)
- Script Properties: `VPS_URL` and `VPS_KEY`

Collect all 5 Deployment IDs.

- [ ] **Step 8: Set up uptime monitoring**

1. Go to `uptimerobot.com` → Add New Monitor
2. Type: HTTPS
3. URL: `https://relay.yourdomain.com/health`
4. Friendly name: tinta-relay
5. Alert contact: your email
6. Interval: 5 minutes
7. Save

- [ ] **Step 9: Final commit**

```bash
git add .
git commit -m "docs: Phase 1 complete — GAS mesh + VPS relay deployed and smoke tested"
```

---

## Self-Review Summary

**Spec coverage check:**

| Spec Section | Covered By |
|---|---|
| GAS thin forwarder | Task 9 |
| GAS Script Properties for VPS_URL + VPS_KEY | Task 9 |
| Multi-account mesh | Task 10 Steps 5+7 |
| Go relay service | Tasks 4–7 |
| `/relay` endpoint with JSON protocol | Task 5 |
| `/health` endpoint | Task 5 |
| Auth validation (VPS_KEY) | Task 5 |
| SSRF protection | Task 2 |
| Rate limit 500 req/min global | Tasks 3, 6 |
| Max response 10MB | Task 4 |
| Request timeout 25s | Task 4 |
| Error codes (all 7) | Tasks 4–5 |
| Batch mode parallel execution | Task 5 |
| CF-B Cloudflare Tunnel | Task 8 |
| Docker Compose, no open ports | Task 8 |
| `.env.example` | Task 8 |
| Makefile targets | Task 8 |
| Protocol v field + rid field | Types in Task 1 |
| Key generation instructions | Tasks 9+10 |
| Uptime monitoring | Task 10 Step 8 |

All spec requirements are covered.
