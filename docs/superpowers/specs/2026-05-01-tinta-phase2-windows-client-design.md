# TinTa Phase 2 — Windows Client Design Spec

## Goal

Build `tinta-client.exe`: a Windows desktop app that intercepts all HTTP/HTTPS traffic via a local proxy, encodes it into TinTa protocol JSON, and forwards it through the GAS mesh to the VPS relay. Iranian users run this instead of a VPN — no drivers, no elevation required.

## Architecture

Single Go binary. All components run as goroutines in one process. On connect, the client sets the Windows system proxy to `127.0.0.1:8080` (HTTP) and offers `127.0.0.1:1080` (SOCKS5). All traffic from any app that respects the system proxy flows through the client automatically.

```
[Chrome / Firefox / Telegram / any app]
        ↓  HTTP :8080 or SOCKS5 :1080
[tinta-client.exe]
  ├── HTTP Proxy      — intercepts plain HTTP and HTTPS CONNECT
  ├── SOCKS5 Proxy    — intercepts TCP; routes HTTP/HTTPS through same pipeline
  ├── TLS Terminator  — MITM for HTTPS (local CA cert, on-the-fly leaf certs)
  ├── Encoder         — builds TinTa request JSON, decodes TinTa response JSON
  ├── Endpoint Mgr    — health scoring, hedging, retest
  └── UI Layer        — systray icon + WebView2 status window
        ↓  HTTPS POST
[GAS Mesh — 5 script.google.com endpoints]
        ↓
[VPS tinta-relay via Cloudflare Tunnel]
        ↓
[Open Internet]
```

---

## Section 1 — Proxy Layer

### HTTP proxy (`:8080`)

- Listens on `127.0.0.1:8080`
- **Plain HTTP**: reads full URL from the request line, strips hop-by-hop headers, encodes as TinTa JSON
- **HTTPS (CONNECT)**: receives `CONNECT hostname:443`, replies `200 Connection established`, then performs TLS MITM (see §3)

### SOCKS5 proxy (`:1080`)

- Listens on `127.0.0.1:1080`
- Performs SOCKS5 handshake (no auth), then inspects the first bytes of the TCP stream
- If TLS ClientHello detected → MITM path (same as HTTP CONNECT)
- If plain HTTP detected → encode directly
- Raw TCP to non-HTTP ports is **not supported** in Phase 2 — the relay is HTTP-level only

### Windows system proxy

- On **Connect**: writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` — sets `ProxyServer=127.0.0.1:8080`, `ProxyEnable=1`
- On **Disconnect / Exit**: restores original values (saved at startup)
- SOCKS5 port is available for apps that support it; not set as system default (Windows system proxy is HTTP only)

---

## Section 2 — HTTPS MITM

### Local CA certificate

- On first launch: generate a 2048-bit RSA CA key + self-signed cert, save to `%APPDATA%\TinTa\ca.key` and `ca.crt`
- Install into the Windows **user** certificate store (`CurrentUser\Root`) — no elevation required
- On uninstall: remove the CA cert from the store

### Per-domain leaf certificates

- Generated on-the-fly when a new `CONNECT hostname` is seen
- Signed by the local CA, valid for 24h
- Cached in memory (map[hostname]tls.Certificate) for the process lifetime
- SANs include the hostname only

### TLS termination flow

```
Browser → TLS ClientHello → client presents leaf cert → browser trusts (CA in store)
Client holds plaintext request → encodes as TinTa JSON → sends to GAS endpoint
GAS → VPS → fetches https://hostname/... with real TLS to the destination
Response → TinTa JSON → client decodes → re-encrypts to browser over the MITM TLS conn
```

---

## Section 3 — Request Pipeline

**Request encoding:**

```json
{
  "k": "AUTH_KEY",
  "v": 1,
  "rid": "uuid-v4",
  "m": "GET",
  "u": "https://github.com/",
  "h": { "User-Agent": "..." },
  "b": "",
  "r": true
}
```

- `rid`: UUID v4, generated per request — used for dedup/tracing
- `h`: forwarded request headers; hop-by-hop headers (`Proxy-Connection`, `Connection`, `Transfer-Encoding`, `Keep-Alive`, `Upgrade`) are stripped
- `b`: base64-encoded request body (empty string for GET)
- `r`: `true` — relay follows redirects; avoids extra round-trips from Iran

**Response decoding:**

```json
{ "s": 200, "h": {}, "b": "base64..." }
```

Decode `b` from base64, write status code + headers + body back to the browser connection.

**Error handling:**

| Error from relay | Action |
|---|---|
| `timeout` / no response | Mark endpoint unhealthy, retry on next healthy endpoint; 502 to browser if all fail |
| `{"e":"quota_exceeded"}` | Mark endpoint quota-exhausted (backoff 1h), try next endpoint |
| `{"e":"ssrf_blocked"}` | Return 403 directly — don't retry (all endpoints will block) |
| `{"e":"unauthorized"}` | Log error, return 502 — config issue, no retry |

---

## Section 4 — Endpoint Manager

### Per-endpoint state

```go
type Endpoint struct {
    URL         string
    State       EndpointState  // healthy | unhealthy | quota_exhausted
    EWMA        float64        // exponential moving average latency (ms)
    ConsecFails int
    RetestAt    time.Time
}
```

### EWMA latency

```
α = 0.2
EWMA = α × sample_latency + (1 − α) × EWMA
```

Updated on every successful response. Fast to react to slowdowns, resistant to single spikes.

### State transitions

| From | Condition | To |
|---|---|---|
| `healthy` | 3 consecutive failures | `unhealthy` |
| `unhealthy` | probe succeeds (retest) | `healthy` |
| `healthy` | `quota_exceeded` error | `quota_exhausted` |
| `quota_exhausted` | after 1h | `unhealthy` (triggers probe) |

### Endpoint selection

1. Filter to `healthy` endpoints
2. Sort by lowest EWMA latency
3. Primary = first; hedge target = second
4. If no healthy endpoints: use `unhealthy` (best-effort fallback)

### Hedged requests

```
T+0s    POST to primary endpoint
T+4s    No response yet → fire hedge POST to second endpoint in parallel
T+Xms   First response wins → cancel the other goroutine
T+25s   Both timed out → return 504, mark both unhealthy
```

Hedge delay (4s) and request timeout (25s) are configurable in `config.json`.

### Background retest goroutine

Runs every 5 minutes. For each `unhealthy` endpoint whose `RetestAt` has passed:
- POST minimal probe: `{"k":"AUTH_KEY","v":1,"rid":"...","m":"GET","u":"https://www.google.com/","h":{},"b":"","r":true}`
- Success → mark `healthy`, reset EWMA to probe latency
- Failure → keep `unhealthy`, set `RetestAt = now + 5min`

---

## Section 5 — Configuration

File: `config.json`, lives alongside `tinta-client.exe`. Loaded at startup; changes require restart.

```json
{
  "auth_key": "4qdad0Rg7LglA4maM1dMBIZusXr69msQ",
  "endpoints": [
    "https://script.google.com/macros/s/AAA.../exec",
    "https://script.google.com/macros/s/BBB.../exec",
    "https://script.google.com/macros/s/CCC.../exec",
    "https://script.google.com/macros/s/DDD.../exec",
    "https://script.google.com/macros/s/EEE.../exec"
  ],
  "http_port": 8080,
  "socks5_port": 1080,
  "set_system_proxy": true,
  "hedge_delay_ms": 4000,
  "retest_interval_s": 300,
  "request_timeout_s": 25
}
```

`auth_key` and `endpoints` are the only fields users ever need to change. All others have sensible defaults and can be omitted. `request_timeout_s` also governs the hedge timeout: if both primary and hedge endpoints have not responded by `request_timeout_s`, a 504 is returned.

---

## Section 6 — UI

### Status window

- WebView2 embedded window, ~360×260px, fixed size (no resize)
- Opened by clicking the tray icon; hidden (not closed) when the X button is clicked
- HTML/JS/CSS embedded in the binary via `go:embed`
- The status HTTP server picks a random high port at startup and serves two routes:
  - `GET /` — returns the embedded `index.html` (so WebView2 loads `http://127.0.0.1:<port>/`)
  - `GET /status` — returns the JSON status payload
- `app.js` calls `fetch('/status')` (same origin, no hardcoded port) and polls every 2 seconds

Status API response:
```json
{
  "connected": true,
  "endpoints": [
    { "url": "https://script.google.com/macros/s/AAA.../exec", "state": "healthy", "ewma_ms": 98 },
    { "url": "https://script.google.com/macros/s/BBB.../exec", "state": "healthy", "ewma_ms": 142 },
    { "url": "https://script.google.com/macros/s/CCC.../exec", "state": "unhealthy", "ewma_ms": 0 }
  ]
}
```

### System tray

- Three icon states: green (connected), grey (disconnected), red (error — all endpoints unhealthy)
- Right-click menu: **Open window** · **Connect / Disconnect** · separator · **Settings** · **Exit**
- Left-click: toggle status window visibility

### Autostart

- On first connect: write `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TinTa` = path to `.exe`
- Configurable via Settings toggle in the UI
- No elevation required (HKCU, not HKLM)

---

## Section 7 — File Structure

```
client/
  windows/
    main.go          ← process wiring, goroutine start/stop, graceful shutdown
    config.go        ← load + validate config.json, defaults
    proxy_http.go    ← HTTP proxy listener :8080, plain HTTP + CONNECT handling
    proxy_socks5.go  ← SOCKS5 listener :1080, handshake + stream sniffing
    mitm.go          ← local CA key/cert gen, per-domain cert cache, TLS termination
    encoder.go       ← HTTP request → TinTa JSON; TinTa JSON → HTTP response
    endpoint.go      ← Endpoint struct, EWMA, state machine, selection, hedging, retest
    sysproxy.go      ← Windows registry read/write for HTTP system proxy
    certstore.go     ← install/remove CA cert in Windows CurrentUser\Root store
    tray.go          ← systray icon, menu items, icon state updates
    ui.go            ← WebView2 window lifecycle, status API HTTP server
    go.mod
    ui/
      index.html     ← status window markup (embedded via go:embed)
      app.js         ← polls /status, updates DOM
      style.css
    assets/
      tray_connected.ico
      tray_disconnected.ico
      tray_error.ico
```

All UI assets embedded in the binary via `go:embed`. Distribution = single `tinta-client.exe` + `config.json` in the same folder. No installer required for Phase 2.

---

## Key Dependencies

| Dependency | Purpose |
|---|---|
| `github.com/getlantern/systray` | System tray icon + menu (CGo-free, Windows-native) |
| `github.com/jchv/go-webview2` | WebView2 window (uses Windows-native WebView2 runtime, pre-installed on Win10+) |
| `golang.org/x/sys/windows/registry` | Windows registry read/write for sysproxy + autostart |
| Standard library only for everything else | net/http, crypto/tls, crypto/x509, encoding/json, embed |

## Out of Scope for Phase 2

- Per-app routing (all-or-nothing system proxy)
- Per-client authentication keys (all clients share AUTH_KEY)
- Android client (Phase 3)
- CDN fast path (separate Phase 2 sub-project, not this one)
- Raw TCP proxying for non-HTTP protocols
