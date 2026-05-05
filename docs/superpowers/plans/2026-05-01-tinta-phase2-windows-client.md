# TinTa Phase 2 — Windows Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `tinta-client.exe` — a Windows app that intercepts HTTP/HTTPS/SOCKS5 traffic, encodes it as TinTa protocol JSON, and forwards it through the GAS mesh to bypass Iranian censorship.

**Architecture:** Single Go binary; all components run as goroutines. HTTP proxy on :8080 and SOCKS5 on :1080 intercept traffic, MITM TLS for HTTPS, encode to TinTa JSON, dispatch through an endpoint manager that tracks health via EWMA latency and fires hedge requests after 4 s. UI is systray + WebView2 status window backed by a local HTTP status API.

**Tech Stack:** Go 1.21, `github.com/getlantern/systray`, `github.com/jchv/go-webview2`, `golang.org/x/sys/windows/registry`, `github.com/google/uuid`, standard library for everything else.

> ⚠️ **C compiler required:** `systray` and `go-webview2` both use CGo. On Windows install [TDM-GCC](https://jmeubank.github.io/tdm-gcc/) or [MSYS2 mingw-w64](https://www.msys2.org/). Verify with `gcc --version` before Task 1.

---

## File Map

```
client/
  windows/
    main.go           task 13 — wiring: start goroutines, graceful shutdown, first-launch flow
    config.go         task 1  — Config struct, LoadConfig, DefaultConfig, ConfigPath
    config_test.go    task 1
    encoder.go        task 2  — TintaRequest/Response structs, BuildTintaRequest, WriteTintaResponse
    encoder_test.go   task 2
    endpoint.go       tasks 3+4 — Endpoint state machine, EWMA, selection, hedging, retest
    endpoint_test.go  tasks 3+4
    mitm.go           task 5  — CA cert generation, per-domain cert cache, TLS config
    mitm_test.go      task 5
    certstore.go      task 6  — install/remove CA cert via certutil.exe (Windows only)
    proxy_http.go     task 7  — HTTP proxy :8080, CONNECT + plain HTTP
    proxy_http_test.go task 7
    proxy_socks5.go   task 8  — SOCKS5 proxy :1080, handshake + stream sniffing
    proxy_socks5_test.go task 8
    sysproxy.go       task 9  — Windows registry read/write for HTTP system proxy
    ui.go             task 10 — status HTTP server (/  + /status), WebView2 window
    ui_test.go        task 10
    tray.go           task 11 — systray icon, menu, icon state
    go.mod
    ui/
      index.html      task 10
      app.js          task 10
      style.css       task 10
    assets/
      tray_connected.ico      task 11
      tray_disconnected.ico   task 11
      tray_error.ico          task 11
```

---

## Task 1: Project scaffold + config loader

**Files:**
- Create: `client/windows/go.mod`
- Create: `client/windows/config.go`
- Create: `client/windows/config_test.go`
- Create: `client/windows/main.go` (stub)

- [ ] **Step 1: Create directory structure**

```bash
mkdir -p "e:/My apps/TinTa/client/windows/ui"
mkdir -p "e:/My apps/TinTa/client/windows/assets"
```

- [ ] **Step 2: Create `client/windows/go.mod`**

```
module tinta-client

go 1.21

require (
	github.com/getlantern/systray v1.2.2
	github.com/google/uuid v1.6.0
	github.com/jchv/go-webview2 v0.0.0-20221223143126-dc24628cff73
	golang.org/x/sys v0.15.0
)
```

Run from `client/windows/`:
```bash
go mod tidy
```

Expected: `go.sum` created, no errors.

- [ ] **Step 3: Create `client/windows/main.go` (stub)**

```go
package main

func main() {}
```

- [ ] **Step 4: Create `client/windows/config.go`**

```go
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Config struct {
	AuthKey         string   `json:"auth_key"`
	Endpoints       []string `json:"endpoints"`
	HTTPPort        int      `json:"http_port"`
	SOCKS5Port      int      `json:"socks5_port"`
	SetSystemProxy  bool     `json:"set_system_proxy"`
	HedgeDelayMs    int      `json:"hedge_delay_ms"`
	RetestIntervalS int      `json:"retest_interval_s"`
	RequestTimeoutS int      `json:"request_timeout_s"`
}

func DefaultConfig() Config {
	return Config{
		HTTPPort:        8080,
		SOCKS5Port:      1080,
		SetSystemProxy:  true,
		HedgeDelayMs:    4000,
		RetestIntervalS: 300,
		RequestTimeoutS: 25,
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if cfg.AuthKey == "" {
		return cfg, fmt.Errorf("auth_key is required")
	}
	if len(cfg.Endpoints) == 0 {
		return cfg, fmt.Errorf("at least one endpoint is required")
	}
	return cfg, nil
}

func ConfigPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "config.json"
	}
	return filepath.Join(filepath.Dir(exe), "config.json")
}
```

- [ ] **Step 5: Create `client/windows/config_test.go`**

```go
package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig_Valid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	os.WriteFile(path, []byte(`{"auth_key":"k","endpoints":["https://e.com"]}`), 0644)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AuthKey != "k" {
		t.Errorf("auth_key: got %q want %q", cfg.AuthKey, "k")
	}
	if cfg.HTTPPort != 8080 {
		t.Errorf("http_port default: got %d want 8080", cfg.HTTPPort)
	}
	if cfg.RequestTimeoutS != 25 {
		t.Errorf("request_timeout_s default: got %d want 25", cfg.RequestTimeoutS)
	}
}

func TestLoadConfig_DefaultsOverridable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	os.WriteFile(path, []byte(`{"auth_key":"k","endpoints":["https://e.com"],"http_port":9090,"hedge_delay_ms":2000}`), 0644)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPPort != 9090 {
		t.Errorf("http_port override: got %d want 9090", cfg.HTTPPort)
	}
	if cfg.HedgeDelayMs != 2000 {
		t.Errorf("hedge_delay_ms override: got %d want 2000", cfg.HedgeDelayMs)
	}
	if cfg.SOCKS5Port != 1080 {
		t.Errorf("socks5_port should stay default 1080, got %d", cfg.SOCKS5Port)
	}
}

func TestLoadConfig_MissingAuthKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	os.WriteFile(path, []byte(`{"endpoints":["https://e.com"]}`), 0644)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for missing auth_key")
	}
}

func TestLoadConfig_NoEndpoints(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	os.WriteFile(path, []byte(`{"auth_key":"k"}`), 0644)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for empty endpoints")
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	_, err := LoadConfig("/nonexistent/config.json")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}
```

- [ ] **Step 6: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run TestLoadConfig -v
```

Expected: 5 tests PASS.

- [ ] **Step 7: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): scaffold + config loader"
```

---

## Task 2: TinTa encoder

**Files:**
- Create: `client/windows/encoder.go`
- Create: `client/windows/encoder_test.go`

- [ ] **Step 1: Write the failing test**

Create `client/windows/encoder_test.go`:

```go
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildTintaRequest_GET(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://example.com/path", nil)
	r.Header.Set("User-Agent", "TestBrowser/1.0")
	r.Header.Set("Connection", "keep-alive") // hop-by-hop, must be stripped

	req, err := BuildTintaRequest("mykey", r, "http://example.com/path")
	if err != nil {
		t.Fatal(err)
	}
	if req.K != "mykey" {
		t.Errorf("K: got %q want %q", req.K, "mykey")
	}
	if req.V != 1 {
		t.Errorf("V: got %d want 1", req.V)
	}
	if req.M != "GET" {
		t.Errorf("M: got %q want GET", req.M)
	}
	if req.U != "http://example.com/path" {
		t.Errorf("U: got %q", req.U)
	}
	if req.B != "" {
		t.Errorf("B: expected empty for GET, got %q", req.B)
	}
	if !req.R {
		t.Error("R: expected true")
	}
	if req.RID == "" {
		t.Error("RID: must not be empty")
	}
	if _, ok := req.H["User-Agent"]; !ok {
		t.Error("User-Agent header should be forwarded")
	}
	if _, ok := req.H["Connection"]; ok {
		t.Error("Connection is hop-by-hop and must be stripped")
	}
}

func TestBuildTintaRequest_POST_WithBody(t *testing.T) {
	body := strings.NewReader("hello=world")
	r, _ := http.NewRequest("POST", "https://api.example.com/", body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	req, err := BuildTintaRequest("k", r, "https://api.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if req.M != "POST" {
		t.Errorf("M: got %q want POST", req.M)
	}
	// base64("hello=world") = "aGVsbG89d29ybGQ="
	if req.B != "aGVsbG89d29ybGQ=" {
		t.Errorf("B: got %q want aGVsbG89d29ybGQ=", req.B)
	}
}

func TestMarshalUnmarshalRoundtrip(t *testing.T) {
	req := TintaRequest{K: "k", V: 1, RID: "abc", M: "GET", U: "https://x.com", H: map[string]string{}, B: "", R: true}
	data, err := MarshalTintaRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure required fields are present
	s := string(data)
	for _, field := range []string{`"k"`, `"v"`, `"rid"`, `"m"`, `"u"`, `"r"`} {
		if !strings.Contains(s, field) {
			t.Errorf("marshalled JSON missing field %s", field)
		}
	}
}

func TestUnmarshalTintaResponse_Success(t *testing.T) {
	data := []byte(`{"s":200,"h":{"Content-Type":"text/html"},"b":"aGVsbG8="}`)
	resp, err := UnmarshalTintaResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	if resp.S != 200 {
		t.Errorf("S: got %d want 200", resp.S)
	}
	if resp.H["Content-Type"] != "text/html" {
		t.Errorf("H Content-Type: got %q", resp.H["Content-Type"])
	}
	if resp.B != "aGVsbG8=" {
		t.Errorf("B: got %q", resp.B)
	}
}

func TestUnmarshalTintaResponse_Error(t *testing.T) {
	data := []byte(`{"e":"quota_exceeded"}`)
	resp, err := UnmarshalTintaResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	if resp.E != "quota_exceeded" {
		t.Errorf("E: got %q want quota_exceeded", resp.E)
	}
}

func TestWriteTintaResponse_Success(t *testing.T) {
	resp := TintaResponse{S: 200, H: map[string]string{"X-Test": "yes"}, B: "aGVsbG8="}
	w := httptest.NewRecorder()
	if err := WriteTintaResponse(w, resp); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 {
		t.Errorf("status code: got %d want 200", w.Code)
	}
	if w.Body.String() != "hello" {
		t.Errorf("body: got %q want hello", w.Body.String())
	}
	if w.Header().Get("X-Test") != "yes" {
		t.Error("X-Test header not set")
	}
}

func TestWriteTintaResponse_SSRFError(t *testing.T) {
	resp := TintaResponse{E: "ssrf_blocked"}
	w := httptest.NewRecorder()
	WriteTintaResponse(w, resp)
	if w.Code != http.StatusForbidden {
		t.Errorf("ssrf_blocked: expected 403, got %d", w.Code)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run TestBuildTintaRequest -v 2>&1 | head -5
```

Expected: FAIL — `BuildTintaRequest` undefined.

- [ ] **Step 3: Create `client/windows/encoder.go`**

```go
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

type TintaRequest struct {
	K   string            `json:"k"`
	V   int               `json:"v"`
	RID string            `json:"rid"`
	M   string            `json:"m"`
	U   string            `json:"u"`
	H   map[string]string `json:"h"`
	B   string            `json:"b"`
	R   bool              `json:"r"`
}

type TintaResponse struct {
	S int               `json:"s"`
	H map[string]string `json:"h"`
	B string            `json:"b"`
	E string            `json:"e,omitempty"`
}

func BuildTintaRequest(authKey string, r *http.Request, targetURL string) (TintaRequest, error) {
	headers := make(map[string]string)
	for k, v := range r.Header {
		if !hopByHopHeaders[k] {
			headers[k] = strings.Join(v, ", ")
		}
	}

	var bodyB64 string
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return TintaRequest{}, fmt.Errorf("read request body: %w", err)
		}
		bodyB64 = base64.StdEncoding.EncodeToString(body)
	}

	return TintaRequest{
		K:   authKey,
		V:   1,
		RID: uuid.New().String(),
		M:   r.Method,
		U:   targetURL,
		H:   headers,
		B:   bodyB64,
		R:   true,
	}, nil
}

func MarshalTintaRequest(req TintaRequest) ([]byte, error) {
	return json.Marshal(req)
}

func UnmarshalTintaResponse(data []byte) (TintaResponse, error) {
	var resp TintaResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return TintaResponse{}, fmt.Errorf("parse tinta response: %w", err)
	}
	return resp, nil
}

func WriteTintaResponse(w http.ResponseWriter, resp TintaResponse) error {
	if resp.E != "" {
		switch resp.E {
		case "ssrf_blocked":
			http.Error(w, "SSRF blocked by relay", http.StatusForbidden)
		case "unauthorized":
			http.Error(w, "Relay: unauthorized — check auth_key in config", http.StatusBadGateway)
		default:
			http.Error(w, "Relay error: "+resp.E, http.StatusBadGateway)
		}
		return nil
	}

	for k, v := range resp.H {
		w.Header().Set(k, v)
	}
	w.WriteHeader(resp.S)

	if resp.B != "" {
		body, err := base64.StdEncoding.DecodeString(resp.B)
		if err != nil {
			return fmt.Errorf("decode response body: %w", err)
		}
		_, err = w.Write(body)
		return err
	}
	return nil
}
```

- [ ] **Step 4: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestBuildTintaRequest|TestMarshal|TestUnmarshal|TestWriteTinta" -v
```

Expected: 7 tests PASS.

- [ ] **Step 5: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/encoder.go client/windows/encoder_test.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): tinta request/response encoder"
```

---

## Task 3: Endpoint state machine + selection

**Files:**
- Create: `client/windows/endpoint.go`
- Create: `client/windows/endpoint_test.go`

- [ ] **Step 1: Write the failing tests**

Create `client/windows/endpoint_test.go`:

```go
package main

import (
	"testing"
	"time"
)

func makeManager(urls ...string) *EndpointManager {
	cfg := DefaultConfig()
	return NewEndpointManager(urls, cfg)
}

func TestNewEndpointManager_AllHealthy(t *testing.T) {
	m := makeManager("https://a.com", "https://b.com")
	if len(m.endpoints) != 2 {
		t.Fatalf("expected 2 endpoints, got %d", len(m.endpoints))
	}
	for _, ep := range m.endpoints {
		if ep.State != StateHealthy {
			t.Errorf("expected healthy, got %v", ep.State)
		}
	}
}

func TestRecordFailure_ThreeConsecFails_BecomesUnhealthy(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]

	m.recordFailure(ep, nil)
	if ep.State != StateHealthy {
		t.Error("should still be healthy after 1 failure")
	}
	m.recordFailure(ep, nil)
	if ep.State != StateHealthy {
		t.Error("should still be healthy after 2 failures")
	}
	m.recordFailure(ep, nil)
	if ep.State != StateUnhealthy {
		t.Errorf("should be unhealthy after 3 failures, got %v", ep.State)
	}
	if ep.RetestAt.IsZero() {
		t.Error("RetestAt should be set when going unhealthy")
	}
}

func TestRecordFailure_QuotaExceeded(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]
	m.recordFailure(ep, errQuotaExceeded)
	if ep.State != StateQuotaExhausted {
		t.Errorf("quota_exceeded error should set StateQuotaExhausted, got %v", ep.State)
	}
}

func TestRecordSuccess_ResetsConsecFails(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]
	m.recordFailure(ep, nil)
	m.recordFailure(ep, nil)
	m.recordSuccess(ep, 100*time.Millisecond)
	if ep.ConsecFails != 0 {
		t.Errorf("ConsecFails should reset to 0, got %d", ep.ConsecFails)
	}
	if ep.State != StateHealthy {
		t.Errorf("State should be healthy, got %v", ep.State)
	}
}

func TestEWMA_UpdatesOnSuccess(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]
	// EWMA starts at 0; first sample sets it to sample * alpha
	m.recordSuccess(ep, 200*time.Millisecond)
	if ep.EWMA <= 0 {
		t.Errorf("EWMA should be > 0 after success, got %f", ep.EWMA)
	}
	first := ep.EWMA
	m.recordSuccess(ep, 100*time.Millisecond)
	// new sample is lower, EWMA should decrease
	if ep.EWMA >= first {
		t.Errorf("EWMA should decrease when new sample is lower: was %f, now %f", first, ep.EWMA)
	}
}

func TestSelectEndpoints_PrefersLowestLatency(t *testing.T) {
	m := makeManager("https://fast.com", "https://slow.com")
	m.endpoints[0].EWMA = 50  // fast
	m.endpoints[1].EWMA = 200 // slow

	primary, hedge := m.selectEndpoints()
	if primary == nil {
		t.Fatal("primary should not be nil")
	}
	if primary.URL != "https://fast.com" {
		t.Errorf("primary: got %q want fast.com", primary.URL)
	}
	if hedge == nil {
		t.Fatal("hedge should not be nil")
	}
	if hedge.URL != "https://slow.com" {
		t.Errorf("hedge: got %q want slow.com", hedge.URL)
	}
}

func TestSelectEndpoints_SkipsUnhealthy(t *testing.T) {
	m := makeManager("https://a.com", "https://b.com", "https://c.com")
	m.endpoints[0].State = StateUnhealthy
	m.endpoints[1].EWMA = 100
	m.endpoints[2].EWMA = 200

	primary, _ := m.selectEndpoints()
	if primary == nil {
		t.Fatal("primary should not be nil")
	}
	if primary.URL == "https://a.com" {
		t.Error("unhealthy endpoint should not be selected as primary")
	}
}

func TestSelectEndpoints_FallsBackToUnhealthy(t *testing.T) {
	m := makeManager("https://a.com")
	m.endpoints[0].State = StateUnhealthy

	primary, _ := m.selectEndpoints()
	if primary == nil {
		t.Fatal("should fall back to unhealthy endpoint when no healthy ones exist")
	}
}

func TestEndpointStatus_String(t *testing.T) {
	if StateHealthy.String() != "healthy" {
		t.Errorf("got %q", StateHealthy.String())
	}
	if StateUnhealthy.String() != "unhealthy" {
		t.Errorf("got %q", StateUnhealthy.String())
	}
	if StateQuotaExhausted.String() != "quota_exhausted" {
		t.Errorf("got %q", StateQuotaExhausted.String())
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestNewEndpointManager" -v 2>&1 | head -5
```

Expected: FAIL — `EndpointManager` undefined.

- [ ] **Step 3: Create `client/windows/endpoint.go` (state machine only — no HTTP dispatch yet)**

```go
package main

import (
	"errors"
	"sort"
	"sync"
	"time"
)

var errQuotaExceeded = errors.New("quota_exceeded")

type EndpointState int

const (
	StateHealthy EndpointState = iota
	StateUnhealthy
	StateQuotaExhausted
)

func (s EndpointState) String() string {
	switch s {
	case StateHealthy:
		return "healthy"
	case StateUnhealthy:
		return "unhealthy"
	case StateQuotaExhausted:
		return "quota_exhausted"
	default:
		return "unknown"
	}
}

type Endpoint struct {
	mu          sync.Mutex
	URL         string
	State       EndpointState
	EWMA        float64 // ms
	ConsecFails int
	RetestAt    time.Time
}

type EndpointManager struct {
	mu        sync.RWMutex
	endpoints []*Endpoint
	cfg       Config
}

func NewEndpointManager(urls []string, cfg Config) *EndpointManager {
	eps := make([]*Endpoint, len(urls))
	for i, u := range urls {
		eps[i] = &Endpoint{URL: u, State: StateHealthy}
	}
	return &EndpointManager{endpoints: eps, cfg: cfg}
}

const ewmaAlpha = 0.2

func (m *EndpointManager) recordSuccess(ep *Endpoint, latency time.Duration) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ms := float64(latency.Milliseconds())
	if ep.EWMA == 0 {
		ep.EWMA = ms
	} else {
		ep.EWMA = ewmaAlpha*ms + (1-ewmaAlpha)*ep.EWMA
	}
	ep.ConsecFails = 0
	ep.State = StateHealthy
}

func (m *EndpointManager) recordFailure(ep *Endpoint, err error) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if errors.Is(err, errQuotaExceeded) {
		ep.State = StateQuotaExhausted
		ep.RetestAt = time.Now().Add(time.Hour)
		return
	}
	ep.ConsecFails++
	if ep.ConsecFails >= 3 {
		ep.State = StateUnhealthy
		ep.RetestAt = time.Now().Add(time.Duration(m.cfg.RetestIntervalS) * time.Second)
	}
}

// selectEndpoints returns (primary, hedge). Either may be nil.
// Prefers healthy endpoints sorted by EWMA. Falls back to unhealthy if none healthy.
func (m *EndpointManager) selectEndpoints() (primary *Endpoint, hedge *Endpoint) {
	m.mu.RLock()
	eps := make([]*Endpoint, len(m.endpoints))
	copy(eps, m.endpoints)
	m.mu.RUnlock()

	healthy := make([]*Endpoint, 0, len(eps))
	for _, ep := range eps {
		ep.mu.Lock()
		state := ep.State
		ep.mu.Unlock()
		if state == StateHealthy {
			healthy = append(healthy, ep)
		}
	}

	sort.Slice(healthy, func(i, j int) bool {
		healthy[i].mu.Lock()
		ewmaI := healthy[i].EWMA
		healthy[i].mu.Unlock()
		healthy[j].mu.Lock()
		ewmaJ := healthy[j].EWMA
		healthy[j].mu.Unlock()
		return ewmaI < ewmaJ
	})

	if len(healthy) >= 2 {
		return healthy[0], healthy[1]
	}
	if len(healthy) == 1 {
		return healthy[0], nil
	}

	// Fallback: any unhealthy endpoint
	for _, ep := range eps {
		ep.mu.Lock()
		state := ep.State
		ep.mu.Unlock()
		if state == StateUnhealthy {
			return ep, nil
		}
	}
	return nil, nil
}

// EndpointInfo is used by the status API.
type EndpointInfo struct {
	URL    string  `json:"url"`
	State  string  `json:"state"`
	EWMAMs float64 `json:"ewma_ms"`
}

func (m *EndpointManager) Snapshot() (connected bool, infos []EndpointInfo) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ep := range m.endpoints {
		ep.mu.Lock()
		info := EndpointInfo{URL: ep.URL, State: ep.State.String(), EWMAMs: ep.EWMA}
		healthy := ep.State == StateHealthy
		ep.mu.Unlock()
		if healthy {
			connected = true
		}
		infos = append(infos, info)
	}
	return
}
```

- [ ] **Step 4: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestNewEndpointManager|TestRecord|TestEWMA|TestSelect|TestEndpointStatus" -v
```

Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/endpoint.go client/windows/endpoint_test.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): endpoint state machine + EWMA + selection"
```

---

## Task 4: Endpoint HTTP dispatch + hedging + retest

**Files:**
- Modify: `client/windows/endpoint.go` (add `post`, `Send`, `StartRetest`)
- Modify: `client/windows/endpoint_test.go` (add dispatch tests)

- [ ] **Step 1: Add dispatch tests to `endpoint_test.go`**

Append to the existing file:

```go
import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
)

func TestSend_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: "aGVsbG8="})
	}))
	defer srv.Close()

	m := makeManager(srv.URL)
	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}
	resp, err := m.Send(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.S != 200 {
		t.Errorf("S: got %d want 200", resp.S)
	}
}

func TestSend_Hedges_WhenPrimaryIsSlow(t *testing.T) {
	var callCount int64

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&callCount, 1)
		time.Sleep(200 * time.Millisecond) // slow
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: ""})
	}))
	defer primary.Close()

	hedge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&callCount, 1)
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: ""})
	}))
	defer hedge.Close()

	cfg := DefaultConfig()
	cfg.HedgeDelayMs = 50 // short hedge delay for test
	cfg.RequestTimeoutS = 5
	m := NewEndpointManager([]string{primary.URL, hedge.URL}, cfg)
	m.endpoints[0].EWMA = 1 // primary has lower EWMA (picked first)
	m.endpoints[1].EWMA = 2

	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}
	start := time.Now()
	resp, err := m.Send(context.Background(), req)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.S != 200 {
		t.Errorf("S: got %d", resp.S)
	}
	// hedge responded fast; total should be well under primary's 200ms
	if elapsed > 150*time.Millisecond {
		t.Errorf("hedging should have returned faster, took %v", elapsed)
	}
	if atomic.LoadInt64(&callCount) < 2 {
		t.Error("both primary and hedge should have been called")
	}
}

func TestSend_QuotaExceededError_MarksEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{E: "quota_exceeded"})
	}))
	defer srv.Close()

	m := makeManager(srv.URL)
	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}
	resp, err := m.Send(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.E != "quota_exceeded" {
		t.Errorf("expected quota_exceeded in response")
	}
	if m.endpoints[0].State != StateQuotaExhausted {
		t.Errorf("endpoint should be quota_exhausted, got %v", m.endpoints[0].State)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestSend" -v 2>&1 | head -5
```

Expected: FAIL — `Send` undefined.

- [ ] **Step 3: Add `post`, `Send`, and `StartRetest` to `endpoint.go`**

Append the following functions to `client/windows/endpoint.go` (do NOT add a second `import` block — the imports will be merged in Step 4):

```go
var gasHTTPClient = &http.Client{} // timeout set per-request via context

func (m *EndpointManager) post(ctx context.Context, url string, req TintaRequest) (TintaResponse, error) {
	body, err := MarshalTintaRequest(req)
	if err != nil {
		return TintaResponse{}, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return TintaResponse{}, fmt.Errorf("build POST: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := gasHTTPClient.Do(httpReq)
	if err != nil {
		return TintaResponse{}, fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return TintaResponse{}, fmt.Errorf("read response: %w", err)
	}

	tResp, err := UnmarshalTintaResponse(data)
	if err != nil {
		return TintaResponse{}, err
	}
	if tResp.E == "quota_exceeded" {
		return tResp, errQuotaExceeded
	}
	return tResp, nil
}

func (m *EndpointManager) Send(ctx context.Context, req TintaRequest) (TintaResponse, error) {
	primary, hedge := m.selectEndpoints()
	if primary == nil {
		return TintaResponse{}, fmt.Errorf("no endpoints available")
	}

	timeout := time.Duration(m.cfg.RequestTimeoutS) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type result struct {
		resp TintaResponse
		err  error
	}
	ch := make(chan result, 2)

	dispatch := func(ep *Endpoint) {
		start := time.Now()
		resp, err := m.post(ctx, ep.URL, req)
		if err == nil || errors.Is(err, errQuotaExceeded) {
			// quota_exceeded is still a "complete" response — return it
			if err == nil {
				m.recordSuccess(ep, time.Since(start))
			} else {
				m.recordFailure(ep, err)
			}
			ch <- result{resp, nil} // caller sees the response, not the sentinel error
			return
		}
		m.recordFailure(ep, err)
		ch <- result{err: err}
	}

	go dispatch(primary)
	pending := 1

	hedgeDelay := time.Duration(m.cfg.HedgeDelayMs) * time.Millisecond
	hedgeTimer := time.NewTimer(hedgeDelay)
	defer hedgeTimer.Stop()
	hedgeFired := false

	var firstErr error
	for pending > 0 {
		select {
		case r := <-ch:
			pending--
			if r.err == nil {
				cancel()
				return r.resp, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
		case <-hedgeTimer.C:
			if !hedgeFired && hedge != nil {
				hedgeFired = true
				go dispatch(hedge)
				pending++
			}
		case <-ctx.Done():
			return TintaResponse{}, fmt.Errorf("request timed out after %v", timeout)
		}
	}
	return TintaResponse{}, firstErr
}

func (m *EndpointManager) StartRetest(ctx context.Context) {
	interval := time.Duration(m.cfg.RetestIntervalS) * time.Second
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				m.runRetest(ctx)
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (m *EndpointManager) runRetest(ctx context.Context) {
	m.mu.RLock()
	eps := make([]*Endpoint, len(m.endpoints))
	copy(eps, m.endpoints)
	m.mu.RUnlock()

	probe := TintaRequest{
		K: m.cfg.AuthKey, V: 1, RID: "probe",
		M: "GET", U: "https://www.google.com/",
		H: map[string]string{}, B: "", R: true,
	}

	for _, ep := range eps {
		ep.mu.Lock()
		shouldProbe := ep.State == StateUnhealthy && time.Now().After(ep.RetestAt)
		ep.mu.Unlock()
		if !shouldProbe {
			continue
		}

		pCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		start := time.Now()
		_, err := m.post(pCtx, ep.URL, probe)
		cancel()

		if err == nil {
			m.recordSuccess(ep, time.Since(start))
		} else {
			ep.mu.Lock()
			ep.RetestAt = time.Now().Add(time.Duration(m.cfg.RetestIntervalS) * time.Second)
			ep.mu.Unlock()
		}
	}
}
```

- [ ] **Step 4: Fix imports in `endpoint.go`** — the file now uses `bytes`, `context`, `errors`, `fmt`, `io`, `net/http`, `sort`, `sync`, `time`. Merge them into a single `import` block at the top of the file:

```go
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
)
```

Also fix `endpoint_test.go` imports — merge into a single block:

```go
import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)
```

- [ ] **Step 5: Run all endpoint tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "Test" -v -timeout 30s
```

Expected: all PASS (TestSend_Hedges takes ~50ms due to short hedge delay in test).

- [ ] **Step 6: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/endpoint.go client/windows/endpoint_test.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): endpoint HTTP dispatch, hedging, retest"
```

---

## Task 5: MITM cert generation

**Files:**
- Create: `client/windows/mitm.go`
- Create: `client/windows/mitm_test.go`

- [ ] **Step 1: Write the failing tests**

Create `client/windows/mitm_test.go`:

```go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestGenerateCA_ProducesValidCert(t *testing.T) {
	caKey, caCert, certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if caKey == nil {
		t.Error("caKey is nil")
	}
	if caCert == nil {
		t.Error("caCert is nil")
	}
	if len(certPEM) == 0 {
		t.Error("certPEM is empty")
	}
	if len(keyPEM) == 0 {
		t.Error("keyPEM is empty")
	}
	if !caCert.IsCA {
		t.Error("cert should be a CA cert")
	}
	if caCert.Subject.CommonName != "TinTa Local CA" {
		t.Errorf("CommonName: got %q", caCert.Subject.CommonName)
	}
}

func TestMITMCertProvider_LeafCert(t *testing.T) {
	caKey, caCert, _, _, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	provider := NewMITMCertProvider(caKey, caCert)

	tlsCfg, err := provider.TLSConfigForHost("example.com")
	if err != nil {
		t.Fatalf("TLSConfigForHost: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("tlsConfig is nil")
	}

	// Get the leaf cert via GetCertificate
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if cert == nil {
		t.Fatal("cert is nil")
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "example.com" {
		t.Errorf("leaf CN: got %q want example.com", leaf.Subject.CommonName)
	}
	if time.Until(leaf.NotAfter) < 23*time.Hour {
		t.Errorf("leaf cert validity too short: expires %v", leaf.NotAfter)
	}
}

func TestMITMCertProvider_CachesLeafCert(t *testing.T) {
	caKey, caCert, _, _, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	provider := NewMITMCertProvider(caKey, caCert)

	cfg1, err := provider.TLSConfigForHost("cache-test.com")
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := provider.TLSConfigForHost("cache-test.com")
	if err != nil {
		t.Fatal(err)
	}
	cert1, _ := cfg1.GetCertificate(&tls.ClientHelloInfo{ServerName: "cache-test.com"})
	cert2, _ := cfg2.GetCertificate(&tls.ClientHelloInfo{ServerName: "cache-test.com"})

	// Same cert object (from cache) — pointer equality
	if &cert1.Certificate[0][0] != &cert2.Certificate[0][0] {
		t.Error("expected cached cert (same pointer), got different cert")
	}
}

func TestLoadOrGenerateCA_CreatesOnFirstCall(t *testing.T) {
	dir := t.TempDir()
	provider, certPEM, err := LoadOrGenerateCA(dir)
	if err != nil {
		t.Fatalf("LoadOrGenerateCA: %v", err)
	}
	if provider == nil {
		t.Error("provider is nil")
	}
	if len(certPEM) == 0 {
		t.Error("certPEM is empty")
	}
}

func TestLoadOrGenerateCA_LoadsExistingOnSecondCall(t *testing.T) {
	dir := t.TempDir()
	_, certPEM1, err := LoadOrGenerateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, certPEM2, err := LoadOrGenerateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(certPEM1) != string(certPEM2) {
		t.Error("second call should load same cert as first")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestGenerateCA" -v 2>&1 | head -5
```

Expected: FAIL — `GenerateCA` undefined.

- [ ] **Step 3: Create `client/windows/mitm.go`**

```go
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GenerateCA generates a new CA key and self-signed certificate.
// Returns: caKey, caCert, certPEM, keyPEM, error
func GenerateCA() (crypto.PrivateKey, *x509.Certificate, []byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "TinTa Local CA", Organization: []string{"TinTa"}},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create CA cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return key, cert, certPEM, keyPEM, nil
}

// LoadOrGenerateCA loads CA from dir, or generates and saves a new one.
// Files: <dir>/ca.crt, <dir>/ca.key
// Returns: provider, certPEM (for cert store installation), error
func LoadOrGenerateCA(dir string) (*MITMCertProvider, []byte, error) {
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)

	if certErr == nil && keyErr == nil {
		certBlock, _ := pem.Decode(certPEM)
		keyBlock, _ := pem.Decode(keyPEM)
		if certBlock != nil && keyBlock != nil {
			cert, err := x509.ParseCertificate(certBlock.Bytes)
			if err == nil {
				key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
				if err == nil {
					return NewMITMCertProvider(key, cert), certPEM, nil
				}
			}
		}
	}

	// Generate new CA
	caKey, caCert, newCertPEM, newKeyPEM, err := GenerateCA()
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, fmt.Errorf("create CA dir: %w", err)
	}
	if err := os.WriteFile(certPath, newCertPEM, 0600); err != nil {
		return nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	if err := os.WriteFile(keyPath, newKeyPEM, 0600); err != nil {
		return nil, nil, fmt.Errorf("write ca.key: %w", err)
	}
	return NewMITMCertProvider(caKey, caCert), newCertPEM, nil
}

type MITMCertProvider struct {
	caKey  crypto.PrivateKey
	caCert *x509.Certificate
	cache  sync.Map // map[string]*tls.Certificate
}

func NewMITMCertProvider(caKey crypto.PrivateKey, caCert *x509.Certificate) *MITMCertProvider {
	return &MITMCertProvider{caKey: caKey, caCert: caCert}
}

func (p *MITMCertProvider) TLSConfigForHost(host string) (*tls.Config, error) {
	return &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.certForHost(hello.ServerName)
		},
	}, nil
}

func (p *MITMCertProvider) certForHost(host string) (*tls.Certificate, error) {
	if v, ok := p.cache.Load(host); ok {
		cert := v.(*tls.Certificate)
		// Invalidate if expiring within 1 hour
		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		if leaf != nil && time.Until(leaf.NotAfter) > time.Hour {
			return cert, nil
		}
		p.cache.Delete(host)
	}

	cert, err := p.generateLeafCert(host)
	if err != nil {
		return nil, err
	}
	p.cache.Store(host, cert)
	return cert, nil
}

func (p *MITMCertProvider) generateLeafCert(host string) (*tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key for %s: %w", host, err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{host},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
	return tlsCert, nil
}
```

- [ ] **Step 4: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestGenerateCA|TestMITM|TestLoadOrGenerate" -v
```

Expected: 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/mitm.go client/windows/mitm_test.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): HTTPS MITM cert generation and caching"
```

---

## Task 6: Windows cert store

**Files:**
- Create: `client/windows/certstore.go`

> This file uses `certutil.exe` (ships with Windows). No unit tests possible without Windows. Manual verification steps provided.

- [ ] **Step 1: Create `client/windows/certstore.go`**

```go
//go:build windows

package main

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
)

func InstallCACert(certPEM []byte) error {
	f, err := os.CreateTemp("", "tinta-ca-*.crt")
	if err != nil {
		return fmt.Errorf("create temp cert file: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(certPEM); err != nil {
		f.Close()
		return fmt.Errorf("write temp cert: %w", err)
	}
	f.Close()

	out, err := exec.Command("certutil", "-addstore", "-user", "Root", f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil install: %w\n%s", err, out)
	}
	return nil
}

func RemoveCACert(certPEM []byte) error {
	thumbprint, err := certThumbprint(certPEM)
	if err != nil {
		return err
	}
	out, err := exec.Command("certutil", "-delstore", "-user", "Root", thumbprint).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil remove: %w\n%s", err, out)
	}
	return nil
}

func IsCACertInstalled(certPEM []byte) (bool, error) {
	thumbprint, err := certThumbprint(certPEM)
	if err != nil {
		return false, err
	}
	out, err := exec.Command("certutil", "-store", "-user", "Root", thumbprint).CombinedOutput()
	if err != nil {
		return false, nil // not found
	}
	return len(out) > 0, nil
}

func certThumbprint(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("invalid PEM data")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse cert: %w", err)
	}
	fp := sha1.Sum(cert.Raw)
	return fmt.Sprintf("%X", fp), nil
}
```

- [ ] **Step 2: Verify it compiles**

```bash
cd "e:/My apps/TinTa/client/windows" && go build ./...
```

Expected: no errors.

- [ ] **Step 3: Manual test (run on Windows)**

```powershell
# From client/windows/ directory, run:
go run . &   # or build and run tinta-client.exe

# Then verify in PowerShell:
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like "*TinTa*" }
# Expected: one cert with Subject "CN=TinTa Local CA, O=TinTa"
```

- [ ] **Step 4: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/certstore.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): Windows cert store install/remove via certutil"
```

---

## Task 7: HTTP proxy

**Files:**
- Create: `client/windows/proxy_http.go`
- Create: `client/windows/proxy_http_test.go`

- [ ] **Step 1: Write the failing tests**

Create `client/windows/proxy_http_test.go`:

```go
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// mockGAS starts a test server that behaves like a GAS endpoint.
func mockGAS(t *testing.T, handler func(req TintaRequest) TintaResponse) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req TintaRequest
		json.NewDecoder(r.Body).Decode(&req)
		resp := handler(req)
		json.NewEncoder(w).Encode(resp)
	}))
}

func startHTTPProxy(t *testing.T, em *EndpointManager, mitm *MITMCertProvider) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewHTTPProxy(em, mitm, "testkey")
	go proxy.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestHTTPProxy_PlainHTTP(t *testing.T) {
	gas := mockGAS(t, func(req TintaRequest) TintaResponse {
		if req.M != "GET" {
			t.Errorf("expected GET, got %s", req.M)
		}
		if req.U != "http://example.com/path" {
			t.Errorf("unexpected URL: %s", req.U)
		}
		return TintaResponse{S: 200, H: map[string]string{"X-Test": "ok"}, B: "aGVsbG8="}
	})
	defer gas.Close()

	cfg := DefaultConfig()
	cfg.RequestTimeoutS = 5
	em := NewEndpointManager([]string{gas.URL}, cfg)

	_, caCert, _, _, _ := GenerateCA()
	mitm := NewMITMCertProvider(nil, caCert)

	proxyAddr := startHTTPProxy(t, em, mitm)

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL("http://" + proxyAddr))}}
	resp, err := client.Get("http://example.com/path")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		t.Errorf("status: got %d want 200", resp.StatusCode)
	}
	if string(body) != "hello" {
		t.Errorf("body: got %q want hello", body)
	}
	if resp.Header.Get("X-Test") != "ok" {
		t.Error("X-Test header missing")
	}
}

func TestHTTPProxy_HopByHopHeadersStripped(t *testing.T) {
	gas := mockGAS(t, func(req TintaRequest) TintaResponse {
		if _, ok := req.H["Proxy-Connection"]; ok {
			t.Error("Proxy-Connection should be stripped")
		}
		return TintaResponse{S: 200, H: map[string]string{}, B: ""}
	})
	defer gas.Close()

	cfg := DefaultConfig()
	cfg.RequestTimeoutS = 5
	em := NewEndpointManager([]string{gas.URL}, cfg)
	_, caCert, _, _, _ := GenerateCA()
	proxyAddr := startHTTPProxy(t, em, NewMITMCertProvider(nil, caCert))

	// Raw TCP request with Proxy-Connection header
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
```

Add `"net/url"` to the import block in the test file.

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestHTTPProxy" -v 2>&1 | head -5
```

Expected: FAIL — `NewHTTPProxy` undefined.

- [ ] **Step 3: Create `client/windows/proxy_http.go`**

```go
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
)

type HTTPProxy struct {
	em      *EndpointManager
	mitm    *MITMCertProvider
	authKey string
}

func NewHTTPProxy(em *EndpointManager, mitm *MITMCertProvider, authKey string) *HTTPProxy {
	return &HTTPProxy{em: em, mitm: mitm, authKey: authKey}
}

func (p *HTTPProxy) Serve(ln net.Listener) {
	srv := &http.Server{Handler: p}
	srv.Serve(ln)
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *HTTPProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.String()
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = "http://" + r.Host + r.RequestURI
	}

	req, err := BuildTintaRequest(p.authKey, r, targetURL)
	if err != nil {
		http.Error(w, fmt.Sprintf("build request: %v", err), http.StatusInternalServerError)
		return
	}

	resp, err := p.em.Send(context.Background(), req)
	if err != nil {
		http.Error(w, fmt.Sprintf("relay error: %v", err), http.StatusBadGateway)
		return
	}

	if err := WriteTintaResponse(w, resp); err != nil {
		log.Printf("write response: %v", err)
	}
}

func (p *HTTPProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host

	// Reply 200 to establish the tunnel
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, fmt.Sprintf("hijack: %v", err), http.StatusInternalServerError)
		return
	}
	conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))

	// TLS-terminate the connection
	tlsCfg, err := p.mitm.TLSConfigForHost(hostWithoutPort(host))
	if err != nil {
		conn.Close()
		return
	}
	tlsConn := tls.Server(conn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	// Read the decrypted HTTP request
	br := bufio.NewReader(tlsConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	targetURL := "https://" + host
	if req.RequestURI != "/" && req.RequestURI != "" {
		targetURL = "https://" + hostWithoutPort(host) + req.RequestURI
	}

	tReq, err := BuildTintaRequest(p.authKey, req, targetURL)
	if err != nil {
		return
	}

	tResp, err := p.em.Send(context.Background(), tReq)
	if err != nil {
		tlsConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}

	// Write HTTP response back over the MITM TLS connection
	rw := newConnResponseWriter(tlsConn)
	WriteTintaResponse(rw, tResp)
	rw.flush()
}

func hostWithoutPort(host string) string {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	return h
}

// connResponseWriter wraps a net.Conn as http.ResponseWriter for writing responses back to the browser.
type connResponseWriter struct {
	conn    io.Writer
	header  http.Header
	status  int
	buf     []byte
}

func newConnResponseWriter(conn io.Writer) *connResponseWriter {
	return &connResponseWriter{conn: conn, header: make(http.Header), status: 200}
}

func (c *connResponseWriter) Header() http.Header       { return c.header }
func (c *connResponseWriter) WriteHeader(code int)       { c.status = code }
func (c *connResponseWriter) Write(b []byte) (int, error) {
	c.buf = append(c.buf, b...)
	return len(b), nil
}
func (c *connResponseWriter) flush() {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", c.status, http.StatusText(c.status)))
	for k, v := range c.header {
		sb.WriteString(k + ": " + strings.Join(v, ", ") + "\r\n")
	}
	if len(c.buf) > 0 {
		sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(c.buf)))
	}
	sb.WriteString("\r\n")
	c.conn.Write([]byte(sb.String()))
	if len(c.buf) > 0 {
		c.conn.Write(c.buf)
	}
}
```

- [ ] **Step 4: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestHTTPProxy" -v -timeout 15s
```

Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/proxy_http.go client/windows/proxy_http_test.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): HTTP proxy with CONNECT+MITM support"
```

---

## Task 8: SOCKS5 proxy

**Files:**
- Create: `client/windows/proxy_socks5.go`
- Create: `client/windows/proxy_socks5_test.go`

- [ ] **Step 1: Write the failing tests**

Create `client/windows/proxy_socks5_test.go`:

```go
package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func startSOCKS5Proxy(t *testing.T, em *EndpointManager, mitm *MITMCertProvider) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewSOCKS5Proxy(em, mitm, "testkey")
	go proxy.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestSOCKS5Handshake_NoAuth(t *testing.T) {
	gas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: "aGVsbG8="})
	}))
	defer gas.Close()

	cfg := DefaultConfig()
	cfg.RequestTimeoutS = 5
	em := NewEndpointManager([]string{gas.URL}, cfg)
	_, caCert, _, _, _ := GenerateCA()
	proxyAddr := startSOCKS5Proxy(t, em, NewMITMCertProvider(nil, caCert))

	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// SOCKS5 greeting: version=5, nmethods=1, method=0 (no auth)
	conn.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	conn.Read(buf)
	if buf[0] != 0x05 || buf[1] != 0x00 {
		t.Fatalf("handshake reply: got %v want [5 0]", buf)
	}

	// CONNECT to example.com:80 (IPv4 = 0x01, domain = 0x03)
	// Using DOMAINNAME (atyp=3): \x03 + len + hostname
	host := "example.com"
	conn.Write([]byte{
		0x05, 0x01, 0x00, 0x03,
		byte(len(host)),
	})
	conn.Write([]byte(host))
	conn.Write([]byte{0x00, 0x50}) // port 80

	reply := make([]byte, 10)
	conn.Read(reply)
	if reply[1] != 0x00 {
		t.Fatalf("CONNECT reply REP: got %d want 0 (success)", reply[1])
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestSOCKS5" -v 2>&1 | head -5
```

Expected: FAIL — `NewSOCKS5Proxy` undefined.

- [ ] **Step 3: Create `client/windows/proxy_socks5.go`**

```go
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
)

type SOCKS5Proxy struct {
	em      *EndpointManager
	mitm    *MITMCertProvider
	authKey string
}

func NewSOCKS5Proxy(em *EndpointManager, mitm *MITMCertProvider, authKey string) *SOCKS5Proxy {
	return &SOCKS5Proxy{em: em, mitm: mitm, authKey: authKey}
}

func (p *SOCKS5Proxy) Serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(conn)
	}
}

func (p *SOCKS5Proxy) handleConn(conn net.Conn) {
	defer conn.Close()
	host, port, err := socks5Handshake(conn)
	if err != nil {
		log.Printf("socks5 handshake: %v", err)
		return
	}

	addr := fmt.Sprintf("%s:%d", host, port)
	// Reply success: VER=5 REP=0 RSV=0 ATYP=1 BND.ADDR=0.0.0.0 BND.PORT=0
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})

	// Peek first byte to detect TLS
	br := bufio.NewReaderSize(conn, 1)
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}

	if firstByte[0] == 0x16 {
		// TLS ClientHello
		p.handleTLS(io.MultiReader(br, conn), conn, host, addr)
	} else {
		// Plain HTTP
		p.handlePlainHTTP(io.MultiReader(br, conn), conn, addr)
	}
}

func (p *SOCKS5Proxy) handleTLS(r io.Reader, w io.Writer, host, _ string) {
	tlsCfg, err := p.mitm.TLSConfigForHost(host)
	if err != nil {
		return
	}
	// Wrap r+w in a net.Conn-like object for tls.Server
	rwc := &readWriteCloser{r: r, w: w}
	tlsConn := tls.Server(rwc, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	req, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		return
	}
	targetURL := "https://" + host + req.RequestURI

	tReq, err := BuildTintaRequest(p.authKey, req, targetURL)
	if err != nil {
		return
	}
	tResp, err := p.em.Send(context.Background(), tReq)
	if err != nil {
		return
	}
	rw := newConnResponseWriter(tlsConn)
	WriteTintaResponse(rw, tResp)
	rw.flush()
}

func (p *SOCKS5Proxy) handlePlainHTTP(r io.Reader, w io.Writer, addr string) {
	req, err := http.ReadRequest(bufio.NewReader(r))
	if err != nil {
		return
	}
	targetURL := "http://" + addr + req.RequestURI

	tReq, err := BuildTintaRequest(p.authKey, req, targetURL)
	if err != nil {
		return
	}
	tResp, err := p.em.Send(context.Background(), tReq)
	if err != nil {
		return
	}
	rw := newConnResponseWriter(w)
	WriteTintaResponse(rw, tResp)
	rw.flush()
}

// socks5Handshake performs the SOCKS5 auth negotiation and CONNECT request.
// Returns the target host and port.
func socks5Handshake(conn net.Conn) (string, int, error) {
	buf := make([]byte, 256)

	// Greeting
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", 0, fmt.Errorf("read greeting: %w", err)
	}
	if buf[0] != 0x05 {
		return "", 0, fmt.Errorf("not SOCKS5")
	}
	nmethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nmethods]); err != nil {
		return "", 0, fmt.Errorf("read methods: %w", err)
	}
	conn.Write([]byte{0x05, 0x00}) // no auth

	// Request
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", 0, fmt.Errorf("read request: %w", err)
	}
	if buf[1] != 0x01 {
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, fmt.Errorf("only CONNECT (0x01) supported, got 0x%02x", buf[1])
	}

	var host string
	switch buf[3] {
	case 0x01: // IPv4
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:4]).String()
	case 0x03: // Domain
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return "", 0, err
		}
		n := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return "", 0, err
		}
		host = string(buf[:n])
	case 0x04: // IPv6
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:16]).String()
	default:
		return "", 0, fmt.Errorf("unknown address type 0x%02x", buf[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", 0, err
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	return host, port, nil
}

type readWriteCloser struct {
	r io.Reader
	w io.Writer
}

func (c *readWriteCloser) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *readWriteCloser) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *readWriteCloser) Close() error                { return nil }

// Make it satisfy net.Conn (needed for tls.Server)
func (c *readWriteCloser) LocalAddr() net.Addr             { return &net.TCPAddr{} }
func (c *readWriteCloser) RemoteAddr() net.Addr            { return &net.TCPAddr{} }
func (c *readWriteCloser) SetDeadline(t interface{}) error { return nil }
func (c *readWriteCloser) SetReadDeadline(t interface{}) error  { return nil }
func (c *readWriteCloser) SetWriteDeadline(t interface{}) error { return nil }
```

Note: `readWriteCloser` needs to implement `net.Conn` fully. Replace the three deadline methods with:

```go
func (c *readWriteCloser) SetDeadline(t time.Time) error      { return nil }
func (c *readWriteCloser) SetReadDeadline(t time.Time) error  { return nil }
func (c *readWriteCloser) SetWriteDeadline(t time.Time) error { return nil }
```

Add `"time"` to imports.

- [ ] **Step 4: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestSOCKS5" -v -timeout 15s
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/proxy_socks5.go client/windows/proxy_socks5_test.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): SOCKS5 proxy with TLS sniffing"
```

---

## Task 9: Windows system proxy

**Files:**
- Create: `client/windows/sysproxy.go`

- [ ] **Step 1: Create `client/windows/sysproxy.go`**

```go
//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

const inetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

type ProxySnapshot struct {
	Server  string
	Enabled bool
}

func GetSystemProxy() (ProxySnapshot, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	if err != nil {
		return ProxySnapshot{}, fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()

	server, _, _ := k.GetStringValue("ProxyServer")
	enabled, _, _ := k.GetIntegerValue("ProxyEnable")
	return ProxySnapshot{Server: server, Enabled: enabled != 0}, nil
}

func SetSystemProxy(server string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()
	if err := k.SetStringValue("ProxyServer", server); err != nil {
		return fmt.Errorf("set ProxyServer: %w", err)
	}
	return k.SetDWordValue("ProxyEnable", 1)
}

func RestoreSystemProxy(snap ProxySnapshot) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()
	if snap.Server != "" {
		k.SetStringValue("ProxyServer", snap.Server)
	}
	enabled := uint32(0)
	if snap.Enabled {
		enabled = 1
	}
	return k.SetDWordValue("ProxyEnable", enabled)
}
```

- [ ] **Step 2: Verify it compiles**

```bash
cd "e:/My apps/TinTa/client/windows" && go build ./...
```

Expected: no errors.

- [ ] **Step 3: Manual integration test**

```powershell
# Before running, note the current proxy settings:
Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select ProxyEnable, ProxyServer

# Run the app (when main.go is wired up). Open Settings > Network > Proxy.
# Expected: Manual proxy setup enabled, proxy address = 127.0.0.1:8080

# After disconnect, proxy settings should revert to original values.
```

- [ ] **Step 4: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/sysproxy.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): Windows system proxy registry read/write"
```

---

## Task 10: Status API + UI

**Files:**
- Create: `client/windows/ui.go`
- Create: `client/windows/ui_test.go`
- Create: `client/windows/ui/index.html`
- Create: `client/windows/ui/app.js`
- Create: `client/windows/ui/style.css`

- [ ] **Step 1: Write the failing tests**

Create `client/windows/ui_test.go`:

```go
package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestStatusServer_StatusEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	em := NewEndpointManager([]string{"https://a.com", "https://b.com"}, cfg)
	em.endpoints[0].State = StateHealthy
	em.endpoints[0].EWMA = 120
	em.endpoints[1].State = StateUnhealthy

	srv := NewStatusServer(em)
	port, err := srv.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Stop()

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/status", port))
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("status code: got %d want 200", resp.StatusCode)
	}

	var status StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !status.Connected {
		t.Error("connected should be true (one healthy endpoint)")
	}
	if len(status.Endpoints) != 2 {
		t.Errorf("endpoints: got %d want 2", len(status.Endpoints))
	}
	if status.Endpoints[0].State != "healthy" {
		t.Errorf("first endpoint state: got %q want healthy", status.Endpoints[0].State)
	}
	if status.Endpoints[0].EWMAMs != 120 {
		t.Errorf("first endpoint EWMA: got %f want 120", status.Endpoints[0].EWMAMs)
	}
}

func TestStatusServer_RootServesHTML(t *testing.T) {
	cfg := DefaultConfig()
	em := NewEndpointManager([]string{"https://a.com"}, cfg)
	srv := NewStatusServer(em)
	port, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("GET /: got %d want 200", resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type: got %q", ct)
	}
}
```

Add `"fmt"` to the import block.

- [ ] **Step 2: Run test to verify it fails**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestStatusServer" -v 2>&1 | head -5
```

Expected: FAIL — `NewStatusServer` undefined.

- [ ] **Step 3: Create `client/windows/ui/index.html`**

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>TinTa</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <div class="header">
    <span class="title">TinTa</span>
    <span id="badge" class="badge">CONNECTING</span>
  </div>
  <div class="stats">
    <div class="stat">
      <div id="ep-ok" class="stat-value">–</div>
      <div class="stat-label">endpoints OK</div>
    </div>
    <div class="stat">
      <div id="avg-latency" class="stat-value">–</div>
      <div class="stat-label">avg latency</div>
    </div>
  </div>
  <div class="ep-list" id="ep-list"></div>
  <script src="app.js"></script>
</body>
</html>
```

- [ ] **Step 4: Create `client/windows/ui/style.css`**

```css
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: #0d0d1a; color: #ccc; font-family: system-ui, sans-serif; font-size: 13px; }
.header { background: #111; padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid #222; }
.title { color: #fff; font-weight: bold; font-size: 14px; }
.badge { padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: bold; background: #555; color: #ccc; }
.badge.connected { background: #4CAF50; color: #000; }
.badge.error { background: #c0392b; color: #fff; }
.stats { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; padding: 12px; }
.stat { background: #1a1a2e; border-radius: 6px; padding: 10px; text-align: center; }
.stat-value { font-size: 18px; font-weight: bold; color: #fff; }
.stat-label { font-size: 10px; color: #888; margin-top: 2px; }
.ep-list { padding: 0 12px 12px; display: flex; flex-direction: column; gap: 4px; }
.ep { background: #1a1a2e; border-radius: 4px; padding: 6px 10px; display: flex; justify-content: space-between; align-items: center; font-size: 11px; }
.ep-url { color: #aaa; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 220px; }
.ep-state.healthy { color: #4CAF50; }
.ep-state.unhealthy { color: #ef9a9a; }
.ep-state.quota_exhausted { color: #ffb74d; }
```

- [ ] **Step 5: Create `client/windows/ui/app.js`**

```javascript
(function poll() {
  fetch('/status')
    .then(r => r.json())
    .then(update)
    .catch(() => {})
    .finally(() => setTimeout(poll, 2000));
})();

function update(data) {
  const badge = document.getElementById('badge');
  badge.textContent = data.connected ? 'CONNECTED' : 'DISCONNECTED';
  badge.className = 'badge' + (data.connected ? ' connected' : '');

  const eps = data.endpoints || [];
  const healthy = eps.filter(e => e.state === 'healthy');
  document.getElementById('ep-ok').textContent = healthy.length + '/' + eps.length;

  const avgMs = healthy.length
    ? Math.round(healthy.reduce((s, e) => s + e.ewma_ms, 0) / healthy.length) + 'ms'
    : '–';
  document.getElementById('avg-latency').textContent = avgMs;

  const list = document.getElementById('ep-list');
  list.innerHTML = eps.map(ep => {
    const label = ep.state === 'healthy' ? '● ' + Math.round(ep.ewma_ms) + 'ms' : ep.state;
    return `<div class="ep">
      <span class="ep-url" title="${ep.url}">${shortURL(ep.url)}</span>
      <span class="ep-state ${ep.state}">${label}</span>
    </div>`;
  }).join('');
}

function shortURL(url) {
  const m = url.match(/\/s\/([A-Za-z0-9_-]{8})/);
  return m ? 'script.google.com/…' + m[1] : url;
}
```

- [ ] **Step 6: Create `client/windows/ui.go`**

```go
package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"

	webview "github.com/jchv/go-webview2"
)

//go:embed ui
var uiFiles embed.FS

type StatusResponse struct {
	Connected bool           `json:"connected"`
	Endpoints []EndpointInfo `json:"endpoints"`
}

type StatusServer struct {
	em     *EndpointManager
	server *http.Server
	port   int
	showCh chan struct{}
}

func NewStatusServer(em *EndpointManager) *StatusServer {
	return &StatusServer{em: em, showCh: make(chan struct{}, 1)}
}

func (s *StatusServer) Start() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("status server listen: %w", err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serveRoot)
	mux.HandleFunc("/status", s.serveStatus)
	s.server = &http.Server{Handler: mux}
	go s.server.Serve(ln)
	return s.port, nil
}

func (s *StatusServer) serveRoot(w http.ResponseWriter, r *http.Request) {
	data, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(data)
}

func (s *StatusServer) serveStatus(w http.ResponseWriter, r *http.Request) {
	connected, infos := s.em.Snapshot()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(StatusResponse{Connected: connected, Endpoints: infos})
}

func (s *StatusServer) ShowWindow() {
	select {
	case s.showCh <- struct{}{}:
	default:
	}
}

// RunWindowLoop blocks until ctx is done, opening a WebView2 window each time ShowWindow is called.
func (s *StatusServer) RunWindowLoop() {
	for range s.showCh {
		s.openWindow()
	}
}

func (s *StatusServer) openWindow() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := webview.NewWithOptions(webview.WebViewOptions{Debug: false})
	if w == nil {
		return
	}
	defer w.Destroy()
	w.SetTitle("TinTa")
	w.SetSize(360, 300, webview.HintFixed)
	w.Navigate(fmt.Sprintf("http://127.0.0.1:%d/", s.port))
	w.Run()
}

func (s *StatusServer) Stop() {
	if s.server != nil {
		s.server.Close()
	}
	close(s.showCh)
}
```

- [ ] **Step 7: Run tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test -run "TestStatusServer" -v
```

Expected: 2 tests PASS.

- [ ] **Step 8: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/ui.go client/windows/ui_test.go client/windows/ui/
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): status API server + WebView2 window + UI HTML/JS"
```

---

## Task 11: System tray + assets

**Files:**
- Create: `client/windows/tray.go`
- Create: `client/windows/assets/tray_connected.ico`
- Create: `client/windows/assets/tray_disconnected.ico`
- Create: `client/windows/assets/tray_error.ico`

- [ ] **Step 1: Create placeholder ICO files**

For now, create 1×1 pixel ICO files using Go to generate them at build time, or use any ICO converter to produce 3 files. As a placeholder that compiles, create them as empty files and replace with real icons later:

```bash
# In PowerShell (generates minimal valid single-byte placeholder — replace with real ICOs)
[System.IO.File]::WriteAllBytes("e:/My apps/TinTa/client/windows/assets/tray_connected.ico", [byte[]](0x00,0x00,0x01,0x00,0x00))
[System.IO.File]::WriteAllBytes("e:/My apps/TinTa/client/windows/assets/tray_disconnected.ico", [byte[]](0x00,0x00,0x01,0x00,0x00))
[System.IO.File]::WriteAllBytes("e:/My apps/TinTa/client/windows/assets/tray_error.ico", [byte[]](0x00,0x00,0x01,0x00,0x00))
```

> Replace these with real 16×16 and 32×32 ICO files before shipping. Free ICO generators: realfavicongenerator.net or icoconvert.com.

- [ ] **Step 2: Create `client/windows/tray.go`**

```go
package main

import (
	_ "embed"

	"github.com/getlantern/systray"
)

//go:embed assets/tray_connected.ico
var iconConnected []byte

//go:embed assets/tray_disconnected.ico
var iconDisconnected []byte

//go:embed assets/tray_error.ico
var iconError []byte

type TrayState int

const (
	TrayDisconnected TrayState = iota
	TrayConnected
	TrayError
)

type Tray struct {
	onShow       func()
	onConnect    func()
	onDisconnect func()
	onQuit       func()
	mConnect     *systray.MenuItem
	mDisconnect  *systray.MenuItem
}

func NewTray(onShow, onConnect, onDisconnect, onQuit func()) *Tray {
	return &Tray{
		onShow:       onShow,
		onConnect:    onConnect,
		onDisconnect: onDisconnect,
		onQuit:       onQuit,
	}
}

// Run starts the systray event loop. Must be called on the main goroutine. Blocks until quit.
func (t *Tray) Run() {
	systray.Run(t.onReady, t.onExit)
}

func (t *Tray) onReady() {
	systray.SetIcon(iconDisconnected)
	systray.SetTooltip("TinTa")

	mOpen := systray.AddMenuItem("Open window", "Show status window")
	systray.AddSeparator()
	t.mConnect = systray.AddMenuItem("Connect", "Connect to TinTa")
	t.mDisconnect = systray.AddMenuItem("Disconnect", "Disconnect from TinTa")
	t.mDisconnect.Hide()
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Exit", "Exit TinTa")

	go func() {
		for {
			select {
			case <-mOpen.ClickedCh:
				t.onShow()
			case <-t.mConnect.ClickedCh:
				t.onConnect()
			case <-t.mDisconnect.ClickedCh:
				t.onDisconnect()
			case <-mQuit.ClickedCh:
				t.onQuit()
				return
			}
		}
	}()
}

func (t *Tray) onExit() {}

func (t *Tray) SetState(state TrayState) {
	switch state {
	case TrayConnected:
		systray.SetIcon(iconConnected)
		systray.SetTooltip("TinTa — Connected")
		t.mConnect.Hide()
		t.mDisconnect.Show()
	case TrayDisconnected:
		systray.SetIcon(iconDisconnected)
		systray.SetTooltip("TinTa — Disconnected")
		t.mConnect.Show()
		t.mDisconnect.Hide()
	case TrayError:
		systray.SetIcon(iconError)
		systray.SetTooltip("TinTa — Error (all endpoints unreachable)")
		t.mConnect.Show()
		t.mDisconnect.Hide()
	}
}
```

- [ ] **Step 3: Verify it compiles**

```bash
cd "e:/My apps/TinTa/client/windows" && go build ./...
```

Expected: no errors (CGo compiler must be in PATH).

- [ ] **Step 4: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/tray.go client/windows/assets/
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): systray icon + menu"
```

---

## Task 12: Windows autostart

**Files:**
- Create: `client/windows/autostart.go`

- [ ] **Step 1: Create `client/windows/autostart.go`**

```go
//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows/registry"
)

const autostartKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const autostartName = "TinTa"

func SetAutostart(enabled bool) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, autostartKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open autostart key: %w", err)
	}
	defer k.Close()

	if enabled {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("get executable path: %w", err)
		}
		return k.SetStringValue(autostartName, exe)
	}
	err = k.DeleteValue(autostartName)
	if err == registry.ErrNotExist {
		return nil
	}
	return err
}

func IsAutostartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, autostartKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(autostartName)
	return err == nil
}
```

- [ ] **Step 2: Verify it compiles**

```bash
cd "e:/My apps/TinTa/client/windows" && go build ./...
```

Expected: no errors.

- [ ] **Step 3: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/autostart.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): autostart registry key"
```

---

## Task 13: Main wiring + first-launch flow

**Files:**
- Modify: `client/windows/main.go` (replace stub)

- [ ] **Step 1: Replace stub `client/windows/main.go`**

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func appDataDir() string {
	dir, err := os.UserConfigDir() // returns %APPDATA% on Windows
	if err != nil {
		return "."
	}
	return filepath.Join(dir, "TinTa")
}

func main() {
	// Load config
	cfg, err := LoadConfig(ConfigPath())
	if err != nil {
		log.Fatalf("config error: %v\nExpected config.json alongside tinta-client.exe", err)
	}

	// Load or generate CA cert
	caDir := appDataDir()
	mitmProvider, certPEM, err := LoadOrGenerateCA(caDir)
	if err != nil {
		log.Fatalf("CA cert setup: %v", err)
	}

	// Install CA cert into Windows cert store (idempotent)
	installed, err := IsCACertInstalled(certPEM)
	if err != nil || !installed {
		fmt.Println("Installing TinTa CA certificate into Windows user trust store...")
		fmt.Println("You may see a Windows security dialog — click Yes to trust TinTa's local CA.")
		if err := InstallCACert(certPEM); err != nil {
			log.Printf("WARNING: could not install CA cert: %v", err)
			log.Println("HTTPS interception will not work until the cert is trusted.")
		}
	}

	// Save current system proxy to restore on exit
	origProxy, err := GetSystemProxy()
	if err != nil {
		log.Printf("WARNING: could not read current system proxy: %v", err)
	}

	// Set Windows system proxy to ourselves
	if cfg.SetSystemProxy {
		if err := SetSystemProxy(fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)); err != nil {
			log.Printf("WARNING: could not set system proxy: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Endpoint manager
	em := NewEndpointManager(cfg.Endpoints, cfg)
	em.StartRetest(ctx)

	// Status server
	statusSrv := NewStatusServer(em)
	statusPort, err := statusSrv.Start()
	if err != nil {
		log.Fatalf("status server: %v", err)
	}
	log.Printf("Status API listening on http://127.0.0.1:%d/", statusPort)

	// HTTP proxy
	httpProxy := NewHTTPProxy(em, mitmProvider, cfg.AuthKey)
	go func() {
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)
		ln, err := listenTCP(addr)
		if err != nil {
			log.Fatalf("HTTP proxy listen %s: %v", addr, err)
		}
		log.Printf("HTTP proxy listening on %s", addr)
		httpProxy.Serve(ln)
	}()

	// SOCKS5 proxy
	socks5Proxy := NewSOCKS5Proxy(em, mitmProvider, cfg.AuthKey)
	go func() {
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.SOCKS5Port)
		ln, err := listenTCP(addr)
		if err != nil {
			log.Fatalf("SOCKS5 proxy listen %s: %v", addr, err)
		}
		log.Printf("SOCKS5 proxy listening on %s", addr)
		socks5Proxy.Serve(ln)
	}()

	// Clean up on signal or quit
	shutdown := func() {
		cancel()
		statusSrv.Stop()
		if cfg.SetSystemProxy {
			if err := RestoreSystemProxy(origProxy); err != nil {
				log.Printf("restore proxy: %v", err)
			}
		}
		os.Exit(0)
	}

	// Handle OS signals (Ctrl+C during development)
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		shutdown()
	}()

	// WebView2 window loop (blocks when window is open)
	go statusSrv.RunWindowLoop()

	// Tray (blocks main goroutine — must be last)
	tray := NewTray(
		func() { statusSrv.ShowWindow() },
		func() {
			if err := SetSystemProxy(fmt.Sprintf("127.0.0.1:%d", cfg.HTTPPort)); err != nil {
				log.Printf("connect: %v", err)
			}
			tray.SetState(TrayConnected)
		},
		func() {
			RestoreSystemProxy(origProxy)
			tray.SetState(TrayDisconnected)
		},
		shutdown,
	)
	tray.SetState(TrayConnected)
	tray.Run() // blocks
}

func listenTCP(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
```

Add `"net"` to the import block.

- [ ] **Step 2: Verify full build**

```bash
cd "e:/My apps/TinTa/client/windows" && go build -o tinta-client.exe .
```

Expected: `tinta-client.exe` produced with no errors.

- [ ] **Step 3: Run all unit tests**

```bash
cd "e:/My apps/TinTa/client/windows" && go test ./... -timeout 60s
```

Expected: all PASS (Windows-only files compile with build tag, non-Windows CI will skip them automatically).

- [ ] **Step 4: Smoke test — run and verify proxies start**

```bash
./tinta-client.exe
# In another terminal:
curl -s --proxy http://127.0.0.1:8080 http://httpbin.org/get | head -5
```

Expected: JSON response (proxied through GAS → VPS). Tray icon visible in Windows system tray.

- [ ] **Step 5: Verify system proxy was set**

```powershell
Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select ProxyEnable, ProxyServer
# Expected: ProxyEnable=1, ProxyServer=127.0.0.1:8080
```

- [ ] **Step 6: Exit and verify proxy restored**

Right-click tray icon → Exit. Then:

```powershell
Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select ProxyEnable, ProxyServer
# Expected: ProxyEnable=0 (or original value), ProxyServer=original value
```

- [ ] **Step 7: Commit**

```bash
git -C "e:/My apps/TinTa" add client/windows/main.go client/windows/autostart.go
git -C "e:/My apps/TinTa" commit -m "feat(client/windows): main wiring, first-launch flow, graceful shutdown"
```

---

## Done

All 13 tasks produce a working `tinta-client.exe`. Verify end-to-end:

```bash
# Start client
./tinta-client.exe

# In another terminal — proxy a real request through GAS mesh
curl -s --proxy http://127.0.0.1:8080 https://ipinfo.io/ip
# Expected: the VPS IP address (not your local IP)

# SOCKS5 test
curl -s --socks5 127.0.0.1:1080 https://ipinfo.io/ip
# Expected: same VPS IP
```
