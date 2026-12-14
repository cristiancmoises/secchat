# Security Policy

## Security Architecture Summary

SecChat is designed around defense-in-depth and OWASP ASVS controls:

- **NIST Level-5 Hybrid Post-Quantum Cryptography:** `ML-KEM-1024 + X25519` hybrid KEM, `ML-DSA-87 + Ed25519` hybrid signatures with FIPS 204 context separation, `XChaCha20-Poly1305` AEAD with canonical AAD, `HKDF-SHA-512` per-message key derivation, and `Argon2id` (64 MiB, `t=3`, `p=2`).
- **Zero External Tracking / Script Supply Chain:** No external font requests, no third-party CDNs, and no client-side requests to Giphy/Tenor.
- **Strict Browser Isolation:** Per-request CSPRNG nonce CSP (`script-src 'self' 'nonce-...'`, `object-src 'none'`, `frame-ancestors 'none'`), `HSTS` preload, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `COOP: same-origin`, `CORP: same-origin`, and `Content-Security-Policy: default-src 'none'; sandbox` on all served media.
- **XSS & Injection Prevention:** Auto-escaped Jinja2 templates, script-safe JSON serialization, zero `innerHTML` with untrusted content in frontend JS, NFKC normalization and bidirectional override character (`U+202E`, etc.) rejection, and 100% parameterized SQLite queries.
- **CSRF & Session Security:** `__Host-` Secure HttpOnly `SameSite=Strict` cookies, SHA-256 hashed session storage, cookie-bound encrypted session vaults, HMAC-SHA256 CSRF tokens, W3C Fetch Metadata (`Sec-Fetch-Site`) + normalized `Origin` validation, and sliding-window rate limits with trusted-proxy IP parsing.
- **Media Upload Hardening:** Magic-byte verification, decompression-bomb pixel/frame caps, full Pillow decode + clean re-encode stripping EXIF/comments/polyglots, and AEAD encryption at rest.
- **Right to Erasure:** Atomic account/session/key/message/media deletion with SQLite `PRAGMA secure_delete = ON`, encrypted blob zero-overwrite, and immediate room PQ epoch rotation.

## Reporting a Vulnerability

Please report suspected security vulnerabilities responsibly to **sac@securityops.co** with:
1. Affected version / commit hash,
2. Clear reproduction steps or proof-of-concept,
3. Impact assessment.

Do not publish unpatched exploit details or commit secrets, tokens, or private operational data to issue trackers or pull requests.
