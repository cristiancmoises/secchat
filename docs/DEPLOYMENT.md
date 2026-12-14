# SecChat v2 — Deployment & Operations Guide

## 1. Prerequisites

- Docker Engine + Docker Compose v2
- TLS-terminating reverse proxy (Nginx, OpenResty, Caddy, or Nginx Proxy Manager) for HTTPS
- Persistent host storage for the `secchat-data` Docker volume (`/data`)

---

## 2. Production Configuration

Create a `0600` `.env` file alongside `docker-compose.yml`:

```bash
umask 077
cat > .env <<EOF
SERVER_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
SECCHAT_BIND=127.0.0.1:8100
COOKIE_SECURE=true
APP_ORIGIN=https://chat.example.com
TRUSTED_PROXIES=127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
EOF
chmod 600 .env
```

- **Multiple domains / aliases:** pass a comma-separated list in `APP_ORIGIN` (e.g., `APP_ORIGIN=https://chat.example.com,https://chat.example.org`).
- **Hardened container defaults (`docker-compose.yml`):**
  - Non-root user (`UID 10001:10001`)
  - `cap_drop: [ALL]`
  - `security_opt: [no-new-privileges:true]`
  - `pids_limit: 128`, `mem_limit: 768m`
  - Built-in `/healthz` healthcheck

Launch or update:
```bash
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8100/healthz
```

---

## 3. Reverse Proxy Configuration (Nginx / OpenResty)

SecChat emits its own OWASP security headers (including per-request CSP nonces and HSTS preload), so **do not** override `Content-Security-Policy` at the proxy with a static header that strips the nonce. Ensure the proxy preserves `Host`, `X-Forwarded-Host`, `X-Forwarded-For`, and disables response buffering on SSE streams:

```nginx
location / {
    proxy_pass http://127.0.0.1:8100;
    proxy_http_version 1.1;

    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

    # Allow encrypted GIF uploads up to 4 MiB (+ E2EE base64 headroom)
    client_max_body_size 10m;

    # Disable buffering for real-time Server-Sent Events (/api/chat/*/stream)
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_set_header Connection "";
}
```

---

## 4. Backup & Recovery

All persistent state resides in the Docker volume mounted at `/data`:
- `/data/secchat.db` (SQLite WAL database, `0600`)
- `/data/media/*.enc` (XChaCha20-Poly1305 encrypted GIF blobs, `0600`)

Keep `.env` (`SERVER_SECRET`) backed up **separately** from database/media backups: without `SERVER_SECRET`, server-wrapped room epoch keys cannot be unwrapped.

---

## 5. Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| Container exits immediately on boot | `SERVER_SECRET` is missing, shorter than 32 chars, low-entropy, or contains a placeholder string. Generate a fresh 64-hex secret in `.env`. |
| `403 {"detail":"Origin mismatch"}` | Check that the reverse proxy forwards `Host` / `X-Forwarded-Host` and that all public domains are listed in `APP_ORIGIN` (comma-separated). Hardened privacy browsers sending `Origin: null` are supported automatically via `Sec-Fetch-Site: same-origin` and pre-auth `auth_csrf`. |
| Sign-in loops back to `/login` | If serving over plain HTTP locally without TLS, set `COOKIE_SECURE=false` so browsers accept the session cookie. Behind HTTPS, keep `COOKIE_SECURE=true`. |
| Live messages appear delayed | Ensure the reverse proxy sets `proxy_buffering off;` and `proxy_read_timeout 3600s;` for `/api/chat/*/stream`. |
| `413 Payload Too Large` on GIF upload | Increase `client_max_body_size` on the reverse proxy to at least `10m`. |
