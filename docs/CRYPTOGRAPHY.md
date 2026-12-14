# SecChat v2 — Cryptographic Specification & Threat Model

This document specifies the exact cryptographic constructions implemented in [`app/crypto.py`](../app/crypto.py) and [`app/db.py`](../app/db.py), along with an honest threat model distinguishing default server-managed encryption from optional zero-knowledge browser E2EE.

---

## 1. Cryptographic Primitives

All primitives execute compiled native Rust/C implementations (`pqcrypto` PyO3/Rust, `pynacl`/libsodium, `pyca/cryptography`/OpenSSL, `argon2-cffi`):

| Component | Algorithm | Standard | Parameters / Wire Sizes |
|---|---|---|---|
| Hybrid KEM | `ML-KEM-1024 + X25519` | NIST FIPS 203 + RFC 7748 | PQ PK: `1,568 B` · PQ CT: `1,568 B` · EC PK: `32 B` · Combined SS: `512 bit` |
| Hybrid Signature | `ML-DSA-87 + Ed25519` | NIST FIPS 204 + RFC 8032 | PQ PK: `2,592 B` · PQ Sig: `4,627 B` · EC PK: `32 B` · EC Sig: `64 B` |
| Symmetric AEAD | `XChaCha20-Poly1305` | libsodium IETF | Key: `256 bit` · Nonce: `192 bit` CSPRNG · Tag: `128 bit` |
| KDF & Combiner | `HKDF-SHA-512` & `SHA3-512` | RFC 5869 & FIPS 202 | Explicit length-prefixed domain separation |
| Password & Vault KDF | `Argon2id` | RFC 9106 | Memory: `64 MiB` (`65536 KiB`), `t=3`, `p=2`, 16 B / 32 B CSPRNG salts |
| Optional Browser E2EE | `AES-256-GCM` + `PBKDF2-SHA-512` | WebCrypto API | Key: `256 bit` · IV: `96 bit` CSPRNG · `600,000` PBKDF2 iterations |

---

## 2. Hybrid KEM Combiner (NIST Category 5)

To retain confidentiality as long as **either** `ML-KEM-1024` (Module-LWE) **or** `X25519` (ECDLP) remains secure, shared secrets are bound to the full KEM transcript via `SHA3-512`:

```text
hybrid_ss = SHA3-512(
    len("SecChat-v2-HybridKEM-MLKEM1024-X25519-SHA3-512") || label ||
    len(ss_mlkem)     || ss_mlkem     ||
    len(ss_x25519)    || ss_x25519    ||
    len(ct_mlkem)     || ct_mlkem     ||
    len(eph_pk_ec)    || eph_pk_ec    ||
    len(static_pk_ec) || static_pk_ec ||
    len(32)           || SHA3-256(pk_mlkem) ||
    len(context)      || context
)
```

- Low-order X25519 points (including all-zero keys or shared secrets) are explicitly rejected.
- Any context mismatch or ciphertext bit-flip yields an unrelated secret (implicit rejection + transcript divergence).

---

## 3. Hybrid Signatures (FIPS 204 Context-Bound)

Every signature includes **both** an `ML-DSA-87` signature with an explicit FIPS 204 context string (`b"secchat.v2.msg.sig"`, `b"secchat.v2.epoch.sig"`, or `b"secchat.v2.identity.sig"`) and an `Ed25519` signature over a matching domain-separated transcript. Verification fails closed unless **both** signatures validate.

---

## 4. Key Hierarchy, Room Epochs & Per-Message Ratchet

```text
SERVER_SECRET (mandatory >= 32 high-entropy chars, never stored in code)
  ├── HKDF-SHA-512("secchat-v2-master-kek")     -> Server Master KEK (wraps room keys & epoch roots)
  ├── HKDF-SHA-512("secchat-v2-csrf-hmac")      -> Per-session & pre-auth CSRF HMAC key
  └── HKDF-SHA-512("secchat-v2-session-wrap")   -> Combined with raw cookie token to wrap live session vault

User Passphrase
  ├── Argon2id(64 MiB, t=3, p=2)                -> Stored password hash (timing-equalized dummy check on miss)
  └── Argon2id(vault_salt) -> HKDF-SHA-512      -> User Vault KEK (wraps ML-KEM-1024, X25519, ML-DSA-87, Ed25519 private keys)

Room Epoch (epoch_num = 1, 2, ...)
  ├── Established via real ML-KEM-1024 + X25519 encapsulation/decapsulation against room's static KEM key
  ├── Epoch metadata signed by room's ML-DSA-87 + Ed25519 signing key
  └── epoch_root = HKDF-SHA-512(hybrid_ss, salt=room_id || epoch_num, info="secchat-v2-room-epoch-root")
        ├── msg_key   = HKDF-SHA-512(epoch_root, salt=epoch_num || seq,       info="secchat-v2-msg-key:" + room_id)
        └── media_key = HKDF-SHA-512(epoch_root, salt=media_id  || epoch_num, info="secchat-v2-media-key:" + room_id)
```

### Canonical AAD Binding
Every message ciphertext binds all metadata inside length-prefixed canonical AAD:
`(protocol_version, "message", room_id, epoch_num, seq, msg_id, author_uid, content_type, created_at_ms)`

Swapping ciphertexts between rooms, forging author identity, replaying under another sequence number, or altering timestamps causes **both** hybrid signature verification and Poly1305 AEAD decryption to fail.

### Automatic Epoch Rotation (Forward Secrecy & Post-Compromise Security)
A fresh `ML-KEM-1024 + X25519` epoch is established automatically:
1. Every `EPOCH_ROTATE_MESSAGES` messages (default `100`),
2. Whenever any participant clicks **Rotate PQ Epoch Keys** (`POST /api/chat/{room}/rekey`),
3. Immediately on every room touched by a user who deletes their account.

Retired epochs with zero remaining messages or media blobs are deleted from `room_epochs` (with SQLite `PRAGMA secure_delete = ON`).

---

## 5. Session Vault Isolation

- Raw session tokens live **only** in the client's `HttpOnly; Secure; SameSite=Strict` cookie (`__Host-secchat_sid`).
- SQLite stores only `SHA-256(raw_session_token)` plus the user's PQ private key bundle encrypted under `HKDF-SHA-512(session_wrap_secret, raw_session_token)`.
- A read-only compromise of `secchat.db` cannot hijack active sessions or unwrap users' private PQ keys.

---

## 6. Startup Cryptographic Self-Tests

On every boot (`ServerCryptoEngine.run_self_tests()`), SecChat runs live roundtrip and tamper-rejection checks across:
1. `ML-KEM-1024 + X25519` encapsulate/decapsulate + context separation,
2. `ML-DSA-87 + Ed25519` sign/verify + tamper rejection,
3. `XChaCha20-Poly1305` encrypt/decrypt + AAD mismatch rejection.

If any self-test fails, the server refuses to start. Results are exposed on `/healthz` and `/crypto-info`.

---

## 7. Honest Threat Model

| Mode | Protected Against | Not Protected Against |
|---|---|---|
| **Default Mode** (Always On) | Passive network eavesdropping / harvest-now-decrypt-later (with TLS 1.3 + PQ storage), offline DB/disk theft, message tampering/forging, XSS/CSRF/clickjacking, metadata leaks via third-party fonts/GIF APIs. | A live, root-compromised application server observing plaintext in RAM during active requests. |
| **Optional Zero-Knowledge E2EE Shield** (Per-Room) | Everything above **plus** live server compromise: text, emojis, and uploaded GIFs are encrypted locally in the browser with WebCrypto `AES-256-GCM` (`PBKDF2-SHA-512`, 600k iterations) before transmission. | Compromised client endpoint/browser or weak shared room passphrase. |

---

## 8. Cryptographic Account & Data Erasure

Deleting an account (`POST /account/delete`, gated by Argon2id passphrase re-verification + typed `DELETE` + CSRF) atomically:
1. Revokes all sessions for the user,
2. Deletes the user row, encrypted PQ private key vault, and Argon2id hash,
3. Deletes all messages and media metadata authored by the user (zero-filled on disk via SQLite `PRAGMA secure_delete = ON`),
4. Overwrites every encrypted media file (`{media_id}.enc`) with zeros, `fsync`s, and unlinks it,
5. Rotates the `ML-KEM-1024 + X25519` epoch on every affected room and purges in-memory SSE replay buffers,
6. Broadcasts an opaque `user_deleted` SSE event (zero PII) so open tabs immediately purge DOM nodes and clears browser `localStorage`/`sessionStorage` on redirect.
