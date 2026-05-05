# TinTa Phase 1 — VPS Deployment Guide

**Target:** UpCloud VPS, Ubuntu 22.04 LTS, fresh installation  
**Estimated time:** 60–90 minutes (first time)

---

## Prerequisites

Have these ready before SSHing into the VPS:

- Root SSH access to the VPS (IP address from UpCloud console)
- A domain with Cloudflare as the DNS provider (e.g. `yourdomain.com`)
- A GitHub account with access to the TinTa repo
- A Google account for each GAS script deployment (you have 5)

---

## Part 1 — Initial System Setup

SSH in as root:

```bash
ssh root@<VPS_IP>
```

Update the system:

```bash
apt update && apt upgrade -y
```

Install essential tools:

```bash
apt install -y curl git openssl ufw make
```

Create a non-root user for daily operations:

```bash
useradd -m -s /bin/bash deploy
usermod -aG sudo deploy
```

Copy your SSH public key to the deploy user (run this from **your local machine**, not the VPS):

```bash
ssh-copy-id deploy@<VPS_IP>
```

Then back on the VPS, lock down SSH — disable password auth and root login:

```bash
sed -i 's/#PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config
sed -i 's/#PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
systemctl restart sshd
```

Set up the firewall. Port 8080 does **not** need to be open — it only binds to localhost and Cloudflare Tunnel handles all inbound traffic:

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw --force enable
ufw status
```

Expected output:
```
Status: active
To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
```

Verify your new user works before logging out as root:

```bash
# In a new terminal window
ssh deploy@<VPS_IP>
sudo whoami   # should print: root
```

From now on, work as the `deploy` user.

---

## Part 2 — Install Docker

Add Docker's official GPG key and apt repository:

```bash
sudo apt install -y ca-certificates gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | \
  sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
  https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
```

Install Docker Engine and Compose plugin:

```bash
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
```

Add the deploy user to the docker group so you don't need `sudo` for docker commands:

```bash
sudo usermod -aG docker deploy
```

**Log out and log back in** for the group change to take effect:

```bash
exit
ssh deploy@<VPS_IP>
```

Verify Docker works:

```bash
docker run --rm hello-world
docker compose version
```

Expected:
```
Hello from Docker!
...
Docker Compose version v2.x.x
```

---

## Part 3 — Clone the Repository

The repo is private. Create a GitHub Personal Access Token (PAT):

1. GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens
2. New token — Repository access: select `TinTa` only — Permissions: Contents = Read-only
3. Generate and copy the token

Clone with the token embedded in the URL:

```bash
cd ~
git clone https://<YOUR_GITHUB_USERNAME>:<YOUR_PAT>@github.com/mtaghadosi/TinTa.git tinta
```

Verify the structure:

```bash
ls tinta/
# Expected: deploy/  gas/  relay/  .gitignore  ...
ls tinta/deploy/
# Expected: .env.example  docker-compose.yml  Makefile
ls tinta/relay/
# Expected: Dockerfile  go.mod  handler.go  main.go  ...
```

---

## Part 4 — Generate Production Secrets

Generate `VPS_KEY` (64-character hex, the shared secret between GAS and the relay):

```bash
openssl rand -hex 32
```

Save this output somewhere safe — you will need it in both the `.env` file and each GAS Script Properties. Example output:
```
a3f8d2c1b4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1
```

**Note on AUTH_KEY:** The GAS script has `AUTH_KEY` hardcoded in `gas/code.gs`. This is the key Iranian clients send to GAS. Distribute this key to your users. Write it down — you will need it for user setup.

---

## Part 5 — Create Cloudflare Tunnel

### 5.1 — Set up the tunnel

1. Go to `dash.cloudflare.com` → select your domain
2. Left sidebar → **Zero Trust**
3. Networks → **Tunnels** → **Create a tunnel**
4. Choose **Cloudflared** → Next
5. Name: `tinta-relay` → Save tunnel
6. On the "Install and run a connector" page, copy the **tunnel token** — it looks like `eyJhIjoiMT...` and is very long. Save it as `CF_TUNNEL_TOKEN`.
7. Click **Next** (skip the connector install steps — Docker will handle that)

### 5.2 — Configure the public hostname

Still in the tunnel setup (or edit it later via the tunnel's **Public Hostname** tab):

1. Click **Add a public hostname**
2. Subdomain: `relay` — Domain: `yourdomain.com`
3. Service Type: **HTTP**
4. URL: `tinta-relay:8080`  
   *(This is the Docker Compose service name — cloudflared reaches it via the internal Docker network)*
5. Save hostname

The full public URL will be: `https://relay.yourdomain.com`

---

## Part 6 — Configure and Deploy

Create the `.env` file with your real secrets:

```bash
cd ~/tinta/deploy
cp .env.example .env
nano .env
```

Fill it in:
```
VPS_KEY=<paste the 64-char hex from Part 4>
CF_TUNNEL_TOKEN=<paste the tunnel token from Part 5>
```

Save and exit (`Ctrl+X`, `Y`, `Enter`).

Protect the file:

```bash
chmod 600 .env
```

Build and start the stack:

```bash
make up
```

Expected output (takes 2–5 minutes on first run — downloads images and compiles Go):
```
[+] Building 45.3s (...)
...
[+] Running 2/2
 ✔ Container deploy-tinta-relay-1   Healthy
 ✔ Container deploy-cloudflared-1   Started
```

Check the relay is healthy:

```bash
make health
```

Expected:
```
{"status":"ok"}
 — OK
```

Check both containers are running:

```bash
docker compose ps
```

Expected:
```
NAME                    STATUS
deploy-tinta-relay-1    Up X minutes (healthy)
deploy-cloudflared-1    Up X minutes
```

Check cloudflared logs to confirm the tunnel is connected:

```bash
docker compose logs cloudflared | grep -i "registered\|connected\|INF"
```

You should see something like:
```
INF Registered tunnel connection connIndex=0 ...
```

---

## Part 7 — Deploy GAS Scripts

Do this once per Google account (you have 5). The steps are identical for each.

### 7.1 — Create the GAS project

1. Go to `script.google.com` → **New project**
2. Name it something neutral (e.g. `My Utility`, `Form Helper`) — avoid names like "proxy" or "relay"
3. Delete all existing code in the editor

### 7.2 — Paste the script

Open `gas/code.gs` from this repository. Copy the entire contents and paste into the GAS editor. Click **Save** (floppy disk icon or Ctrl+S).

### 7.3 — Set Script Properties

In the GAS editor: **Project Settings** (gear icon) → **Script Properties** → **Add script property**

Add two properties:

| Property | Value |
|---|---|
| `VPS_URL` | `https://relay.yourdomain.com/relay` |
| `VPS_KEY` | `<your 64-char hex from Part 4>` |

Click **Save script properties**.

### 7.4 — Deploy as Web App

1. Top right: **Deploy** → **New deployment**
2. Click the gear icon next to "Select type" → choose **Web app**
3. Settings:
   - Description: `v1`
   - Execute as: **Me**
   - Who has access: **Anyone**
4. Click **Deploy**
5. Authorize when prompted (click through the "Google hasn't verified this app" warning)
6. Copy the **Web app URL** — it looks like `https://script.google.com/macros/s/AKfycb.../exec`

Save this URL — clients need it. Repeat for all 5 accounts.

---

## Part 8 — End-to-End Verification

### 8.1 — Test via Cloudflare (from your local machine)

```bash
curl https://relay.yourdomain.com/health
```

Expected: `{"status":"ok"}`

### 8.2 — Test the full relay pipeline (from your local machine)

Send a request through the GAS → VPS → internet chain:

```bash
curl -s -L \
  'https://script.google.com/macros/s/<DEPLOYMENT_ID>/exec' \
  -H 'Content-Type: application/json' \
  -d '{"k":"<AUTH_KEY>","m":"GET","u":"https://httpbin.org/ip"}'
```

Replace `<DEPLOYMENT_ID>` with your GAS web app deployment ID and `<AUTH_KEY>` with the value of `AUTH_KEY` from `gas/code.gs`.

**Why `-L` and no `-X POST`:** GAS returns a 302 redirect on POST. `-L` tells curl to follow it. Do NOT add `-X POST` — curl uses POST automatically when `-d` is present, and correctly switches to GET on the 302 redirect (which is what the GAS redirect target expects). Adding `-X POST` forces POST on the redirect and breaks it with a 411 error.

Expected response (the GAS/VPS outbound IP, not your IP):
```json
{
    "s": 200,
    "h": { "Content-Type": "application/json" },
    "b": "<base64-encoded body>"
}
```

Decode the body to confirm:
```bash
echo "<paste b value>" | base64 -d
```

Should show something like `{"origin": "34.x.x.x"}` — a German Google or UpCloud IP, confirming the relay is working end-to-end.

---

## Part 9 — Ongoing Operations

**View live logs:**
```bash
cd ~/tinta/deploy && make logs
```

**Restart after VPS reboot:**  
The stack auto-restarts (`restart: unless-stopped`) — nothing to do.

**Update the relay after a code change:**
```bash
cd ~/tinta
git pull
cd deploy
make up   # rebuilds and restarts only changed containers
```

**Check service health:**
```bash
make health
```

**Add a 6th GAS account** (adds 20K calls/day capacity):  
Repeat Part 7 with a new Google account. No VPS changes needed.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| `make health` returns UNREACHABLE | `docker compose ps` — is tinta-relay healthy? `make logs` |
| cloudflared never starts | tinta-relay health check failing — `docker compose logs tinta-relay` |
| GAS returns `{"e":"vps_unreachable"}` | Tunnel not connected, or VPS_URL wrong in Script Properties |
| GAS returns `{"e":"unauthorized"}` | Client is sending wrong AUTH_KEY |
| GAS returns `{"e":"quota_exceeded"}` | 500 req/min limit hit — add more GAS scripts or reduce request rate |
| Cloudflare tunnel shows "offline" | `docker compose logs cloudflared` — token may be wrong or expired |
