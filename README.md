# 🛡️ SecChat

Friendly, fast, privacy-first messenger protected by **NIST Level-5 Hybrid Post-Quantum Cryptography**.

## Post-Quantum Cryptographic Stack

| Layer | Algorithm | Standard / Properties |
|---|---|---|
| Key Encapsulation | **ML-KEM-1024 + X25519** | NIST FIPS 203 (Level 5) + RFC 7748, SHA3-512 transcript-bound combiner |
| Digital Signatures | **ML-DSA-87 + Ed25519** | NIST FIPS 204 (Level 5, context-bound) + RFC 8032 — dual verification on every message & epoch |
| Symmetric AEAD | **XChaCha20-Poly1305** | 256-bit key, 192-bit CSPRNG nonce, 128-bit Poly1305 tag, strict canonical AAD |
| Per-Message Ratchet | **HKDF-SHA-512 + Auto PQ Epoch Rotation** | Unique 256-bit key per message & media blob; automatic ML-KEM-1024 re-keying |
| Auth & Key Vaults | **Argon2id (64 MiB, t=3, p=2)** | Timing-equalized login, encrypted per-user PQ key vault, SHA-256 hashed sessions |
| Optional Browser E2EE | **WebCrypto AES-256-GCM + PBKDF2-SHA-512 (600k)** | Optional per-room zero-knowledge layer stacked inside the PQ envelope |

## Key Features

- **Real-time live chat (SSE)** with zero destructive page reloads, smart auto-scroll, and `Last-Event-ID` catch-up
- **Built-in Emoji Picker** (categorized, searchable, recently used, full Unicode/ZWJ support)
- **Privacy-Preserving Animated GIFs**:
  - 16 built-in zero-tracking instant reaction GIFs served locally
  - Encrypted custom `.gif` / animated `.webp` upload (drag-and-drop, picker, or `Ctrl+V` paste) with magic-byte validation, decompression-bomb protection, metadata/polyglot stripping, and XChaCha20-Poly1305 encryption at rest
- **Friendly Accessible UI/UX**: Dark Slate & Crisp Light themes, responsive mobile sidebar drawer, WCAG AA contrast, zero external fonts or third-party trackers
- **User Controls**: Live display nickname updates across all rooms, passphrase rotation, session revocation, per-message deletion, and atomic cryptographic account & data erasure (SQLite `secure_delete`, encrypted media zero-overwrite, and immediate room PQ epoch rotation)
- **OWASP Security Hardening**: Strict per-request nonce CSP, HSTS preload, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `__Host-` HttpOnly `SameSite=Strict` cookies, HMAC-SHA256 CSRF + `Origin`/`Sec-Fetch-Site` enforcement, sliding-window rate limits, non-root hardened container

## Quick Start

```bash
# 1. Generate a strong secret (min 32 high-entropy chars; weak defaults are rejected)
python3 -c "import secrets; print('SERVER_SECRET=' + secrets.token_hex(32))" > .env
chmod 600 .env

# 2. Launch with Docker Compose
docker compose up -d --build
```

Verify health & live PQ startup self-tests:
```bash
curl -s http://127.0.0.1:8100/healthz
```

## Architecture

```text
app/
├── config.py     # Fail-closed settings & secret entropy checks
├── crypto.py     # ML-KEM-1024 + X25519, ML-DSA-87 + Ed25519, XChaCha20-Poly1305, Argon2id, KATs
├── security.py   # CSRF, Origin/Sec-Fetch-Site, trusted-proxy rate limits, bidi/NFKC sanitization
├── media.py      # GIF/WebP de-bomb + metadata stripping + curated offline animated GIFs
├── db.py         # Async SQLite (WAL, secure_delete=ON), PQ epochs, cryptographic erasure
├── realtime.py   # Bounded SSE EventBroker with Last-Event-ID catch-up & presence
└── main.py       # FastAPI routes & per-request CSP nonce security middleware
```
