# TinTa Phase 1 — Design Spec
**Date:** 2026-04-30  
**Phase:** 1 of 3 — Relay Architecture (GAS Mesh + VPS Core)  
**Status:** Approved for implementation planning

---

## 1. Problem Statement

TinTa enables users in Iran to access the open internet under heavy censorship. Iran uses DPI, SNI blocking, IP blocking, and protocol detection. Standard VPN protocols are blocked. Only a narrow subset of Google services is reachable — notably `script.google.com`.

The existing relay (`code.gs`) is a Google Apps Script web app that proxies HTTP requests. It works but has hard ceiling problems: daily UrlFetch quotas, 6-minute execution timeouts, no WebSocket support, and GAS cold starts. It fails under real load.

---

## 2. Scope — What Phase 1 Covers

Phase 1 establishes the relay backbone only. Client apps are Phase 2 (Windows) and Phase 3 (Android).

**In scope:**
- Refactored GAS script (thin forwarder, not a proxy)
- GAS mesh deployment across 5 Google accounts
- Go-based VPS relay service
- Cloudflare Tunnel (CF-B) for VPS ingress
- Communication protocol v1
- Authentication model (3 layers)
- Error codes and client failover contract

**Out of scope:**
- Windows client UI/app
- Android VPN app
- WebSocket proxying
- CDN-fronted path (Phase 2)
- Per-client key management
- Admin dashboard

---

## 3. Architecture

### 3.1 Overall Data Flow

```
[Iran — restricted network]

  Windows/Android Client
        │
        │ HTTPS POST to script.google.com
        ▼
  ┌─────────────────────────────────┐
  │       GAS Mesh (5 scripts)      │
  │  GAS-1 account-A               │
  │  GAS-2 account-B  ─────────────┼──► Cloudflare Edge
  │  GAS-3 account-C               │         │
  │  GAS-4 account-D               │         │ encrypted outbound tunnel
  │  GAS-5 account-E               │         ▼
  └─────────────────────────────────┘   UpCloud VPS (Germany)
        ▲                                   tinta-relay :8080
        └── client rotates on failure            │
                                                 │ HTTPS
                                                 ▼
                                          Open Internet
```

### 3.2 Component Responsibilities

| Component | Responsibility | Does NOT do |
|---|---|---|
| GAS script | Auth validation, key swap, transparent forwarding | HTTP proxying, URL fetching of target |
| tinta-relay (Go) | Validate VPS_KEY, fetch target URL, return response | Client auth, endpoint rotation |
| cloudflared | Outbound tunnel to Cloudflare edge, TLS | Any business logic |
| Client (Phase 2/3) | Endpoint list management, rotation, failover | Any server logic |

---

## 4. GAS Layer

### 4.1 What Changes

The current `code.gs` fetches the target URL directly via `UrlFetchApp`. In Phase 1, it becomes a thin forwarder: it validates the client key, swaps it for the VPS key, and POSTs the full payload to the VPS relay. All proxy logic moves to the VPS.

### 4.2 Configuration

Two values move out of source code into **Script Properties** (per-script, not visible in source):

| Property | Value |
|---|---|
| `VPS_URL` | `https://relay.<yourdomain>.com/relay` |
| `VPS_KEY` | 64-char hex token, cryptographically random |

`AUTH_KEY` stays in source (clients need it; it's acceptable that it's visible to GAS editors).

### 4.3 Multi-Account Mesh

- 5 GAS deployments, one per Google account
- All share identical source code, same `AUTH_KEY`, same `VPS_URL`, same `VPS_KEY`
- Each deployment has its own Deployment ID → distinct `script.google.com` URL
- Adding capacity = create a Google account, paste code, set 2 Script Properties (~5 min)

**Quota math:**  
20,000 UrlFetch calls/day × 5 accounts = 100,000 calls/day.  
At ~10 relay calls/page load = ~10,000 page loads/day — sufficient for small community, trivially scaled.

### 4.4 Batch Mode

Preserved from current implementation. `UrlFetchApp.fetchAll()` forwards the entire batch JSON to VPS with key swapped. VPS executes the batch in parallel.

---

## 5. VPS Relay Service

### 5.1 Technology

- **Language:** Go (single static binary, high concurrency, no runtime deps)
- **Deployment:** Docker Compose on UpCloud VPS (Ubuntu 22.04, Docker pre-installed)
- **Ingress:** Cloudflare Tunnel (CF-B) — zero open inbound ports on VPS

### 5.2 Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/relay` | POST | Main relay (JSON protocol) |
| `/health` | GET | Returns `{"status":"ok"}`, used by uptime monitor |

### 5.3 Request Pipeline

```
POST /relay
  1. Validate VPS_KEY (reject in <100ms if invalid, before any fetch)
  2. Validate target URL (must be http:// or https://)
  3. SSRF check (reject RFC-1918, loopback, link-local targets)
  4. Decode base64 body (if present)
  5. Execute outbound HTTP/HTTPS fetch (25s timeout)
  6. Base64-encode response body
  7. Return {s, h, b}
```

### 5.4 Guards

| Guard | Value | Reason |
|---|---|---|
| Auth validation | VPS_KEY required | Reject non-GAS callers |
| Request timeout | 25 seconds | GAS execution limit is ~30s |
| Max response size | 10 MB | Matches GAS UrlFetch ceiling |
| Outbound protocols | HTTP + HTTPS only | No raw TCP/UDP relay |
| SSRF block list | RFC-1918, loopback (127.x), link-local (169.254.x), metadata (169.254.169.254) | Prevent internal network probing |
| Rate limit | 500 req/min global on `/relay` | Protect against a compromised VPS_KEY flooding the relay; per-source-IP is not useful since all GAS requests originate from Google IP ranges |

### 5.5 Docker Compose

```yaml
services:
  tinta-relay:
    build: ./relay
    restart: unless-stopped
    environment:
      - VPS_KEY=${VPS_KEY}
    ports:
      - "127.0.0.1:8080:8080"   # loopback only

  cloudflared:
    image: cloudflare/cloudflared:latest
    restart: unless-stopped
    command: tunnel --no-autoupdate run
    environment:
      - TUNNEL_TOKEN=${CF_TUNNEL_TOKEN}
    depends_on:
      - tinta-relay
```

No Caddy. No open ports. TLS is handled by Cloudflare.

---

## 6. Communication Protocol

### 6.1 Request — Client to GAS

```json
{
  "k":   "AUTH_KEY",
  "v":   1,
  "rid": "550e8400-e29b-41d4-a716-446655440000",
  "m":   "GET",
  "u":   "https://example.com/path",
  "h":   { "Accept": "text/html" },
  "b":   "<base64-encoded body, optional>",
  "ct":  "application/json",
  "r":   true
}
```

### 6.2 Forwarded Request — GAS to VPS

Identical to 6.1 except:
- `k` is replaced with `VPS_KEY`
- `rid` is passed through unchanged

### 6.3 Success Response

```json
{
  "s": 200,
  "h": { "Content-Type": "text/html" },
  "b": "<base64-encoded response body>"
}
```

### 6.4 Error Response

```json
{ "e": "<error_code>" }
```

| Error Code | Meaning | Client Action |
|---|---|---|
| `unauthorized` | Wrong AUTH_KEY or VPS_KEY | Stop. Alert user. Do not retry. |
| `bad_url` | Malformed target URL | Do not retry this request. |
| `ssrf_blocked` | Target is internal/private IP | Do not retry this request. |
| `vps_unreachable` | GAS ran but could not reach VPS | Try next GAS endpoint. |
| `timeout` | Request exceeded 25s | Mark endpoint DEAD. Try next. |
| `quota_exceeded` | GAS daily UrlFetch limit hit | Mark endpoint EXHAUSTED until reset. Try next. |
| `upstream_error` | Target server returned 5xx | Retry is target's concern, not relay's. |

### 6.5 Batch Mode

```json
{ "k": "AUTH_KEY", "v": 1, "q": [ {m, u, h, b, ct, r}, ... ] }
```
Response:
```json
{ "q": [ {s, h, b}, ... ] }
```

### 6.6 Field Notes

- `v` and `rid` are optional — clients that omit them remain compatible
- All new clients should send both for debuggability
- Field names are intentionally single-char: compact payload, opaque to shallow DPI inspection

---

## 7. Authentication Model

Three independent layers. Compromise of any one does not cascade to the others.

### Layer 1 — Client → GAS
- **Secret:** `AUTH_KEY` (32-char random string, replaces current `"rEZa_J00N"`)
- **Storage:** Hardcoded in GAS source
- **Blast radius if leaked:** Attacker can burn GAS quota. Cannot reach VPS.

### Layer 2 — GAS → VPS
- **Secret:** `VPS_KEY` (64-char hex, cryptographically random)
- **Storage:** GAS Script Properties (not in source). VPS `.env` file.
- **Blast radius if leaked:** Attacker can call VPS relay endpoint directly. SSRF guards limit damage.

### Layer 3 — VPS → Cloudflare
- **Secret:** `CF_TUNNEL_TOKEN` (Cloudflare-issued)
- **Storage:** VPS `.env` file only.
- **Blast radius if leaked:** Attacker can spin up a competing tunnel endpoint.

### Key Generation

```bash
# AUTH_KEY
openssl rand -base64 24 | tr -d '=/+'

# VPS_KEY
openssl rand -hex 32
```

### Phase 1 Simplification

All clients share one `AUTH_KEY`. Key revocation requires redeploying all GAS scripts. Per-client keys are a Phase 2 addition.

---

## 8. Client Failover Contract

Phase 2/3 clients must implement this behavior. Documented here as a contract so the protocol and VPS support it correctly.

### Endpoint States

Each GAS URL in the client's list carries one state:

- **ACTIVE** — working normally, eligible for requests
- **EXHAUSTED** — returned `quota_exceeded`, skip until Google quota reset (midnight PT = 08:00 UTC)
- **DEAD** — 3+ consecutive failures, retry probe every 5 minutes

### Request Lifecycle

1. Pick next ACTIVE endpoint (round-robin)
2. Send request
3. At T+4s with no response: send same request to next ACTIVE endpoint in parallel (hedged request)
4. Use whichever responds first; cancel the other
5. At T+25s with no response: mark endpoint DEAD, try next from scratch
6. Interpret response error code per table in Section 6.4

### All-Endpoints-Down Scenario

If all endpoints are DEAD or EXHAUSTED:
- Surface: "TinTa is temporarily unreachable"
- Show: quota-exhausted endpoints and their reset times
- Probe: attempt one DEAD endpoint every 5 minutes

The hedged request at T+4s absorbs GAS cold starts (2–5s) transparently — users do not experience the stall.

---

## 9. Deployment

### 9.1 Infrastructure

| Component | Provider | Spec | Cost |
|---|---|---|---|
| VPS | UpCloud (Germany) | Ubuntu 22.04, Docker pre-installed | ~€5–10/month |
| Tunnel | Cloudflare Zero Trust | CF-B (cloudflared outbound tunnel) | Free |
| Domain | Any registrar | e.g., `.xyz` for relay hostname | ~€1/year |
| GAS scripts | Google (5 accounts) | Free tier | Free |
| Uptime monitor | Uptime Robot | Pings `/health` | Free |

### 9.2 Day-1 Runbook

```
Step 1 — Generate secrets (local machine)
  openssl rand -base64 24 | tr -d '=/+'   → AUTH_KEY
  openssl rand -hex 32                    → VPS_KEY

Step 2 — Cloudflare Tunnel
  Cloudflare dashboard → Zero Trust → Tunnels → Create tunnel
  Name: tinta-relay
  Public hostname: relay.<yourdomain>.com → http://tinta-relay:8080
  Copy CF_TUNNEL_TOKEN

Step 3 — Deploy VPS stack (UpCloud VPS, Docker already installed)
  git clone <repo> && cd tinta/deploy
  cp .env.example .env        # fill VPS_KEY + CF_TUNNEL_TOKEN
  docker compose up -d
  curl https://relay.<yourdomain>.com/health   → {"status":"ok"}

Step 4 — Deploy GAS scripts (repeat × 5, one per Google account)
  script.google.com → New project → paste gas/code.gs
  Deploy: Web app, Execute as Me, Access: Anyone
  Script Properties: VPS_URL, VPS_KEY
  Copy Deployment ID

Step 5 — Smoke test
  curl -X POST https://script.google.com/macros/s/<ID>/exec \
    -H "Content-Type: application/json" \
    -d '{"k":"<AUTH_KEY>","v":1,"m":"GET","u":"https://httpbin.org/get"}'
  → expect: {"s":200,...}

Step 6 — Configure monitoring
  Uptime Robot → New monitor → HTTPS → relay.<yourdomain>.com/health
  Alert: email on failure

Step 7 — Distribute to clients
  Share: AUTH_KEY + list of 5 GAS script URLs
  (Phase 2: this becomes in-app config, not manual sharing)
```

### 9.3 Ongoing Operations

| Task | How | Trigger |
|---|---|---|
| Add GAS account | Paste code.gs, set 2 Script Properties | Quota headroom needed |
| Rotate VPS_KEY | Update VPS .env + all GAS Script Properties | Key compromise suspected |
| Rotate AUTH_KEY | Update GAS source + redeploy all scripts | Key compromise suspected |
| Swap VPS | Update CF Tunnel public hostname in dashboard | VPS issues |
| VPS updates | `docker compose pull && docker compose up -d` | Monthly |

Swapping the VPS is a 2-minute Cloudflare dashboard change. Clients and GAS scripts need zero updates.

---

## 10. Repository Layout

```
tinta/
├── gas/
│   └── code.gs              ← refactored thin forwarder
├── relay/
│   ├── main.go              ← Go relay service
│   ├── Dockerfile
│   └── go.mod
├── deploy/
│   ├── docker-compose.yml
│   ├── .env.example
│   └── Makefile             ← targets: up, down, logs, health
├── docs/
│   └── superpowers/
│       └── specs/
│           └── 2026-04-30-tinta-phase1-design.md  ← this file
└── CLAUDE.md
```

---

## 11. What Phase 2 Will Add

- CDN-fronted VPS as a fast primary path (lower latency, WebSocket capable)
- GAS mesh retained as fallback
- Per-client key management
- Windows client app (HTTP/SOCKS5 proxy mode)

## 12. What Phase 3 Will Add

- Android client (full VPN tunnel via Android VpnService API)
- Android UI design
