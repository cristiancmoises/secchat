# 🛡️ SecChat

**SecChat** is a fast, privacy-first web messenger built with **NIST Level-5 Hybrid Post-Quantum Cryptography**, real-time Server-Sent Events (SSE), self-hosted emojis & encrypted animated GIFs, live display nickname updates, and atomic cryptographic account and data erasure.

---

## Highlights

- **NIST Category 5 Hybrid Post-Quantum Cryptography** (compiled native Rust/C backends, zero stubs):
  - **Key Encapsulation:** `ML-KEM-1024` (NIST FIPS 203) + `X25519` (RFC 7748) combined via a transcript-bound `SHA3-512` KEM combiner.
  - **Digital Signatures:** `ML-DSA-87` (NIST FIPS 204, domain context-bound) + `Ed25519` (RFC 8032) verified on every message and room epoch transition.
  - **Authenticated Encryption:** `XChaCha20-Poly1305` (256-bit key, 192-bit CSPRNG nonce, 128-bit Poly1305 tag) with canonical Associated Authenticated Data (AAD) and `HKDF-SHA-512` per-message key derivation.
  - **Password & Key Vaults:** `Argon2id` (64 MiB, `t=3`, `p=2`) with constant-time dummy verification against user enumeration and cookie-bound encrypted session vaults.
  - **Optional Zero-Knowledge Browser E2EE Shield:** Per-room client-side `WebCrypto AES-256-GCM` (`PBKDF2-SHA-512`, 600,000 iterations) stacked *inside* the PQ envelope so the server never sees plaintext when enabled.
- **Emojis & Privacy-Preserving Animated GIFs:**
  - Built-in categorized, searchable Emoji picker (full Unicode/ZWJ & skin-tone support, recently used strip, large display for emoji-only messages).
  - **16 built-in offline animated reaction GIFs** served directly from `'self'` (zero third-party APIs or client IP leaks).
  - **Custom Encrypted GIF / Animated WebP Uploads** via click, drag-and-drop, or `Ctrl+V` clipboard paste — validated by magic bytes, protected against decompression bombs (dimension & frame caps), stripped of EXIF/comments/polyglots via Pillow re-encoding, and encrypted at rest under the room's PQ AEAD cipher.
- **Friendly, Accessible UI/UX:**
  - Real-time zero-reload SSE stream with `Last-Event-ID` catch-up, live presence counts, and smart scroll-to-bottom pill.
  - Warm Deep Slate dark theme + 1-click Crisp Light theme honoring `prefers-color-scheme` and `prefers-reduced-motion`, WCAG AA contrast, responsive mobile sidebar drawer, and **zero external font or CDN requests**.
- **Complete Identity & Privacy Controls (`/account`):**
  - Change display **Nickname** anytime (Unicode/emoji friendly, protected against bidi-override spoofing `U+202E`, updated live across all rooms via SSE).
  - Rotate passphrase (re-encrypts PQ private key vault with a fresh salt and rotates sessions) and sign out all other devices.
  - Delete individual messages or **permanently delete your account & all data** (atomic revocation of sessions, destruction of PQ keys, deletion of all messages via SQLite `PRAGMA secure_delete = ON`, zero-overwrite of encrypted media files, live SSE purge broadcast, and automatic `ML-KEM-1024 + X25519` epoch key rotation in affected rooms).
- **OWASP ASVS Security Hardening:**
  - Strict per-request nonce Content-Security-Policy (`script-src 'self' 'nonce-...'`, `object-src 'none'`, `frame-ancestors 'none'`), HSTS preload, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `COOP`, `CORP`, sandboxed media CSP (`default-src 'none'; sandbox`), `__Host-` Secure HttpOnly `SameSite=Strict` cookies, HMAC-SHA256 CSRF + Fetch Metadata (`Sec-Fetch-Site`) + `Origin` protection (compatible with hardened privacy browsers like LibreWolf & Tor Browser), and sliding-window rate limits.

---

## Cryptographic Stack & Measured Efficiency

Benchmarked inside an isolated single-vCPU (`--cpus=1`, `--memory=1g`, `--network=none`) container running `tests/bench_crypto.py`:

| Layer | Algorithm | Standard | Measured Latency / Throughput (1 vCPU) |
|---|---|---|---|
| Hybrid KEM | `ML-KEM-1024 + X25519` | NIST FIPS 203 + RFC 7748 | **0.28 ms** p50 encaps (3,560 ops/s) · **0.30 ms** p50 decaps (3,254 ops/s) |
| Hybrid Signatures | `ML-DSA-87 + Ed25519` | NIST FIPS 204 + RFC 8032 | **0.61 ms** p50 verify (1,619 ops/s) · **17.44 ms** p50 sign (threaded) |
| Symmetric AEAD | `XChaCha20-Poly1305` | libsodium IETF | **6.4–6.7 µs** p50 (256 B msg) · **505 MiB/s** enc / **496 MiB/s** dec (1 MiB GIF) |
| Full Msg Pipeline | Encrypt + Hybrid PQ Sign / Verify + Decrypt | SecChat PQ v2 | **17.56 ms** p50 send · **0.67 ms** p50 verify+decrypt (1,486 msgs/s) |
| Room Key Rotation | Fresh PQ Epoch Establishment | FIPS 203 + FIPS 204 | **18.62 ms** p50 |
| Auth & Key Vault | `Argon2id` (64 MiB, `t=3`, `p=2`) | RFC 9106 | **178–184 ms** p50 (**0.968** timing parity ratio vs unknown handle) |

See [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) for the complete cryptographic protocol specification and honest threat model.

---

## Architecture

```text
Browser (Dark/Light UI, Emoji & GIF Pickers, Optional WebCrypto E2EE Shield)
   │  HTTPS / TLS 1.3 (Reverse Proxy with SSE buffering disabled)
   ▼
FastAPI + Uvicorn (Non-root UID 10001, Per-Request Nonce CSP & Security Middleware)
   ├── app/config.py     Fail-closed SERVER_SECRET validation & runtime limits
   ├── app/crypto.py     ML-KEM-1024 + X25519, ML-DSA-87 + Ed25519, XChaCha20-Poly1305, Argon2id, KATs
   ├── app/security.py   CSRF HMAC, Sec-Fetch-Site / Origin checks, rate limits, NFKC & bidi sanitization
   ├── app/media.py      GIF/WebP bomb guards, metadata stripping, 16 offline curated reaction GIFs
   ├── app/db.py         Async SQLite (WAL, secure_delete=ON), PQ epochs, atomic cryptographic erasure
   ├── app/realtime.py   Bounded SSE EventBroker (Last-Event-ID replay, live rename/delete/rekey events)
   └── app/main.py       Auth, Rooms, Chat, Media, Account & Live Crypto Audit (/crypto-info)
```

---

## Quick Start (Docker Compose)

### 1. Create a strong `.env` file
SecChat **refuses to start** if `SERVER_SECRET` is missing, weak, or contains placeholder text.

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

> For local HTTP-only development without TLS, set `COOKIE_SECURE=false` and `APP_ORIGIN=http://127.0.0.1:8100`.

### 2. Build and launch
```bash
docker compose up -d --build
```

### 3. Verify health & startup PQ self-tests
```bash
curl -s http://127.0.0.1:8100/healthz
# {"status":"ok","protocol":"secchat-pq-v2","nist_level":5,"pq_self_test":true}
```

---

## Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `SERVER_SECRET` | *(required)* | Min 32 high-entropy chars used via HKDF-SHA-512 for master KEK, CSRF HMAC, and session vault wrapping. |
| `SECCHAT_BIND` | `127.0.0.1:8100` | Host IP and port published by Docker Compose (`<ip>:<port>`). |
| `COOKIE_SECURE` | `true` | Enables `Secure` flag, `__Host-` cookie prefix, and CSP `upgrade-insecure-requests`. Keep `true` behind HTTPS. |
| `APP_ORIGIN` | *(empty)* | Comma-separated canonical public origins (e.g., `https://chat.example.com,https://chat.example.org`) accepted by Origin checks. |
| `TRUSTED_PROXIES` | RFC1918 + loopback | CIDRs allowed to supply `X-Forwarded-For` and `X-Forwarded-Host` for rate limiting and host matching. |
| `SECCHAT_DATA_DIR` | `/data` | Persistent directory storing `secchat.db` (`0600`) and encrypted `media/` blobs (`0700`). |
| `SESSION_TTL_SECONDS` | `604800` (7d) | Absolute session lifetime in seconds. |
| `EPOCH_ROTATE_MESSAGES` | `100` | Number of messages per room before automatic `ML-KEM-1024 + X25519` epoch key rotation. |
| `MAX_GIF_BYTES` | `4194304` (4 MiB) | Maximum upload size for custom GIF / animated WebP files. |
| `MAX_GIF_DIM` | `640` | Maximum width/height after safe server-side downscaling (inputs `> 2048px` are rejected). |
| `MAX_GIF_FRAMES` | `120` | Maximum frame count per animation (decompression-bomb protection). |

---

## Testing & Cryptographic Benchmarking

Install dependencies in an isolated container or virtual environment and run the full test and efficiency suite:

```bash
# Run all PQ crypto, media sanitization, OWASP security, nickname/erasure & efficiency threshold tests
pytest -v

# Output detailed JSON cryptographic latency & throughput metrics
python3 tests/bench_crypto.py
```

---

## Additional Documentation

- **[docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)** — Full NIST Level-5 hybrid PQ protocol specification, AAD layout, key hierarchy, threat model, and erasure guarantees.
- **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** — Reverse proxy configuration (Nginx / OpenResty / Caddy), SSE tuning, hardened Docker settings, backups, and troubleshooting.
- **[SECURITY.md](SECURITY.md)** — Security model, hardening checklist, and vulnerability disclosure policy.

## License

See [LICENSE](LICENSE).
