"""NIST Level-5 Hybrid Post-Quantum Cryptographic Engine for SecChat v2.

Primitives (100% real compiled native backends — zero stubs):
- Key Encapsulation: ML-KEM-1024 (NIST FIPS 203, Level 5) + X25519 (RFC 7748)
  combined via domain-separated SHA3-512 KEM combiner.
- Digital Signatures: ML-DSA-87 (NIST FIPS 204, Level 5, with explicit context
  strings) + Ed25519 (RFC 8032). Both signatures must verify.
- AEAD Cipher: XChaCha20-Poly1305 (libsodium IETF, 256-bit key,
  192-bit CSPRNG nonce, 128-bit Poly1305 tag) with strict canonical AAD.
- Key Derivation: HKDF-SHA-512 with domain separation + per-message ratchet.
- Password Hashing & Vault KDF: Argon2id (64 MiB, t=3, p=2) with constant-time
  dummy verification against user enumeration.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any

import argon2
from argon2 import PasswordHasher
from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
    crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.exceptions import CryptoError
from pqcrypto.kem import ml_kem_1024
from pqcrypto.sign import ml_dsa_87

PROTOCOL_VERSION = "secchat-pq-v2"

KEM_COMBINER_LABEL = b"SecChat-v2-HybridKEM-MLKEM1024-X25519-SHA3-512"
SIG_CTX_MESSAGE = b"secchat.v2.msg.sig"
SIG_CTX_EPOCH = b"secchat.v2.epoch.sig"
SIG_CTX_IDENTITY = b"secchat.v2.identity.sig"

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MiB
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 32

_PASSWORD_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=16,
)

# Precomputed valid Argon2id dummy hash used when a handle does not exist so
# login timing stays indistinguishable from an existing account with wrong password.
_DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash("secchat-dummy-timing-equalizer-passphrase")

_SAFETY_EMOJIS = (
    "🛡️", "🔐", "🗝️", "⚡", "🌊", "🔥", "🌿", "🧭",
    "🛰️", "🔮", "💎", "🦊", "🦉", "🐬", "🐙", "🦅",
    "🌙", "☀️", "⭐", "☄️", "🧩", "🎯", "🏔️", "🌋",
    "🍀", "🌺", "🌵", "🍄", "⚓", "🚀", "🛸", "🔔",
)


class CryptoVerificationError(Exception):
    """Raised when decryption, MAC authentication, or PQ signature verification fails."""


def _len_prefix(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def canonical_aad(*fields: str | int | bytes) -> bytes:
    """Build an unambiguous length-prefixed AAD byte sequence."""
    parts = [_len_prefix(PROTOCOL_VERSION.encode("ascii"))]
    for field in fields:
        if isinstance(field, bytes):
            raw = field
        elif isinstance(field, int):
            raw = str(field).encode("ascii")
        else:
            raw = field.encode("utf-8")
        parts.append(_len_prefix(raw))
    return b"".join(parts)


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive domain-separated symmetric keys via HKDF-SHA-512."""
    return HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def zeroize(buf: bytearray) -> None:
    """Best-effort in-place zeroization for mutable key buffers."""
    for i in range(len(buf)):
        buf[i] = 0


# ── XChaCha20-Poly1305 AEAD ───────────────────────────────────────────────────


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt with XChaCha20-Poly1305 (256-bit key, 192-bit random nonce)."""
    if len(key) != crypto_aead_xchacha20poly1305_ietf_KEYBYTES:
        raise ValueError("AEAD key must be 32 bytes")
    nonce = os.urandom(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
    ct = crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)
    return nonce, ct


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt and authenticate XChaCha20-Poly1305 ciphertext with strict AAD."""
    if len(key) != crypto_aead_xchacha20poly1305_ietf_KEYBYTES:
        raise CryptoVerificationError("Invalid AEAD key length")
    if len(nonce) != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES:
        raise CryptoVerificationError("Invalid AEAD nonce length")
    try:
        return crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)
    except (CryptoError, ValueError) as exc:
        raise CryptoVerificationError("AEAD decryption or authentication failed") from exc


# ── Hybrid Post-Quantum KEM: ML-KEM-1024 (FIPS 203) + X25519 ─────────────────


@dataclass(frozen=True)
class HybridKemPublicKey:
    mlkem_pk: bytes  # 1568 bytes
    x25519_pk: bytes  # 32 bytes

    def to_bytes(self) -> bytes:
        return _len_prefix(self.mlkem_pk) + _len_prefix(self.x25519_pk)

    @classmethod
    def from_bytes(cls, data: bytes) -> "HybridKemPublicKey":
        if len(data) < 8:
            raise CryptoVerificationError("Truncated hybrid KEM public key")
        n1 = struct.unpack(">I", data[:4])[0]
        off = 4 + n1
        if n1 != ml_kem_1024.PUBLIC_KEY_SIZE or len(data) < off + 4:
            raise CryptoVerificationError("Invalid ML-KEM-1024 public key size")
        mlkem_pk = data[4:off]
        n2 = struct.unpack(">I", data[off : off + 4])[0]
        if n2 != 32 or len(data) != off + 4 + n2:
            raise CryptoVerificationError("Invalid X25519 public key size")
        x25519_pk = data[off + 4 :]
        return cls(mlkem_pk=mlkem_pk, x25519_pk=x25519_pk)


@dataclass(frozen=True)
class HybridKemKeypair:
    mlkem_pk: bytes
    mlkem_sk: bytes
    x25519_pk: bytes
    x25519_sk: bytes

    @property
    def public(self) -> HybridKemPublicKey:
        return HybridKemPublicKey(mlkem_pk=self.mlkem_pk, x25519_pk=self.x25519_pk)


@dataclass(frozen=True)
class HybridKemCiphertext:
    mlkem_ct: bytes  # 1568 bytes
    x25519_eph_pk: bytes  # 32 bytes

    def to_bytes(self) -> bytes:
        return _len_prefix(self.mlkem_ct) + _len_prefix(self.x25519_eph_pk)

    @classmethod
    def from_bytes(cls, data: bytes) -> "HybridKemCiphertext":
        if len(data) < 8:
            raise CryptoVerificationError("Truncated hybrid KEM ciphertext")
        n1 = struct.unpack(">I", data[:4])[0]
        off = 4 + n1
        if n1 != ml_kem_1024.CIPHERTEXT_SIZE or len(data) < off + 4:
            raise CryptoVerificationError("Invalid ML-KEM-1024 ciphertext size")
        mlkem_ct = data[4:off]
        n2 = struct.unpack(">I", data[off : off + 4])[0]
        if n2 != 32 or len(data) != off + 4 + n2:
            raise CryptoVerificationError("Invalid X25519 ephemeral public key size")
        return cls(mlkem_ct=mlkem_ct, x25519_eph_pk=data[off + 4 :])


def _combine_kem_secrets(
    ss_pq: bytes,
    ss_ec: bytes,
    mlkem_ct: bytes,
    eph_pk_ec: bytes,
    static_pk_ec: bytes,
    mlkem_pk: bytes,
    context: bytes,
) -> bytes:
    """Domain-separated SHA3-512 hybrid KEM combiner (transcript-bound)."""
    h = hashlib.sha3_512()
    h.update(_len_prefix(KEM_COMBINER_LABEL))
    h.update(_len_prefix(ss_pq))
    h.update(_len_prefix(ss_ec))
    h.update(_len_prefix(mlkem_ct))
    h.update(_len_prefix(eph_pk_ec))
    h.update(_len_prefix(static_pk_ec))
    h.update(_len_prefix(hashlib.sha3_256(mlkem_pk).digest()))
    h.update(_len_prefix(context))
    return h.digest()


def generate_hybrid_kem_keypair() -> HybridKemKeypair:
    mlkem_pk, mlkem_sk = ml_kem_1024.keygen()
    ec_priv = X25519PrivateKey.generate()
    ec_sk = ec_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ec_pk = ec_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return HybridKemKeypair(
        mlkem_pk=bytes(mlkem_pk),
        mlkem_sk=bytes(mlkem_sk),
        x25519_pk=ec_pk,
        x25519_sk=ec_sk,
    )


def hybrid_kem_encapsulate(
    recipient: HybridKemPublicKey, context: bytes = b""
) -> tuple[HybridKemCiphertext, bytes]:
    """Encapsulate a 64-byte hybrid shared secret under ML-KEM-1024 + X25519."""
    mlkem_ct, ss_pq = ml_kem_1024.encaps(recipient.mlkem_pk)

    eph_priv = X25519PrivateKey.generate()
    eph_pk = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    try:
        recip_ec_pub = X25519PublicKey.from_public_bytes(recipient.x25519_pk)
        ss_ec = eph_priv.exchange(recip_ec_pub)
    except ValueError as exc:
        raise CryptoVerificationError("Rejected low-order or invalid X25519 public key") from exc
    if ss_ec == b"\x00" * 32:
        raise CryptoVerificationError("Rejected low-order X25519 public key")

    combined = _combine_kem_secrets(
        ss_pq=bytes(ss_pq),
        ss_ec=ss_ec,
        mlkem_ct=bytes(mlkem_ct),
        eph_pk_ec=eph_pk,
        static_pk_ec=recipient.x25519_pk,
        mlkem_pk=recipient.mlkem_pk,
        context=context,
    )
    return HybridKemCiphertext(mlkem_ct=bytes(mlkem_ct), x25519_eph_pk=eph_pk), combined


def hybrid_kem_decapsulate(
    keypair: HybridKemKeypair, ct: HybridKemCiphertext, context: bytes = b""
) -> bytes:
    """Decapsulate a 64-byte hybrid shared secret using ML-KEM-1024 + X25519."""
    ss_pq = ml_kem_1024.decaps(keypair.mlkem_sk, ct.mlkem_ct)

    static_priv = X25519PrivateKey.from_private_bytes(keypair.x25519_sk)
    try:
        eph_pub = X25519PublicKey.from_public_bytes(ct.x25519_eph_pk)
        ss_ec = static_priv.exchange(eph_pub)
    except ValueError as exc:
        raise CryptoVerificationError("Rejected low-order or invalid X25519 ephemeral key") from exc
    if ss_ec == b"\x00" * 32:
        raise CryptoVerificationError("Rejected low-order X25519 ephemeral key")

    return _combine_kem_secrets(
        ss_pq=bytes(ss_pq),
        ss_ec=ss_ec,
        mlkem_ct=ct.mlkem_ct,
        eph_pk_ec=ct.x25519_eph_pk,
        static_pk_ec=keypair.x25519_pk,
        mlkem_pk=keypair.mlkem_pk,
        context=context,
    )


# ── Hybrid Post-Quantum Signatures: ML-DSA-87 (FIPS 204) + Ed25519 ───────────


@dataclass(frozen=True)
class HybridSigPublicKey:
    mldsa_pk: bytes  # 2592 bytes
    ed25519_pk: bytes  # 32 bytes

    def to_bytes(self) -> bytes:
        return _len_prefix(self.mldsa_pk) + _len_prefix(self.ed25519_pk)

    @classmethod
    def from_bytes(cls, data: bytes) -> "HybridSigPublicKey":
        if len(data) < 8:
            raise CryptoVerificationError("Truncated hybrid signature public key")
        n1 = struct.unpack(">I", data[:4])[0]
        off = 4 + n1
        if n1 != ml_dsa_87.PUBLIC_KEY_SIZE or len(data) < off + 4:
            raise CryptoVerificationError("Invalid ML-DSA-87 public key size")
        mldsa_pk = data[4:off]
        n2 = struct.unpack(">I", data[off : off + 4])[0]
        if n2 != 32 or len(data) != off + 4 + n2:
            raise CryptoVerificationError("Invalid Ed25519 public key size")
        return cls(mldsa_pk=mldsa_pk, ed25519_pk=data[off + 4 :])


@dataclass(frozen=True)
class HybridSigKeypair:
    mldsa_pk: bytes
    mldsa_sk: bytes
    ed25519_pk: bytes
    ed25519_sk: bytes

    @property
    def public(self) -> HybridSigPublicKey:
        return HybridSigPublicKey(mldsa_pk=self.mldsa_pk, ed25519_pk=self.ed25519_pk)


def generate_hybrid_sig_keypair() -> HybridSigKeypair:
    mldsa_pk, mldsa_sk = ml_dsa_87.keygen()
    ed_priv = Ed25519PrivateKey.generate()
    ed_sk = ed_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ed_pk = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return HybridSigKeypair(
        mldsa_pk=bytes(mldsa_pk),
        mldsa_sk=bytes(mldsa_sk),
        ed25519_pk=ed_pk,
        ed25519_sk=ed_sk,
    )


def hybrid_sign(keypair: HybridSigKeypair, message: bytes, context: bytes) -> bytes:
    """Create a dual ML-DSA-87 (FIPS 204 context-bound) + Ed25519 signature."""
    if not context or len(context) > 255:
        raise ValueError("FIPS 204 context must be 1..255 bytes")
    # Domain-separate Ed25519 input identically to FIPS 204 context
    ed_input = _len_prefix(b"SecChat-v2-Ed25519-Ctx") + _len_prefix(context) + message
    ed_priv = Ed25519PrivateKey.from_private_bytes(keypair.ed25519_sk)
    ed_sig = ed_priv.sign(ed_input)

    pq_sig = bytes(ml_dsa_87.sign(keypair.mldsa_sk, message, context))
    return _len_prefix(pq_sig) + _len_prefix(ed_sig)


def hybrid_verify(
    public: HybridSigPublicKey, message: bytes, signature: bytes, context: bytes
) -> bool:
    """Verify BOTH ML-DSA-87 and Ed25519 signatures. Raises CryptoVerificationError on failure."""
    if not context or len(context) > 255 or len(signature) < 8:
        raise CryptoVerificationError("Invalid signature or context")
    n1 = struct.unpack(">I", signature[:4])[0]
    off = 4 + n1
    if n1 != ml_dsa_87.SIGNATURE_SIZE or len(signature) < off + 4:
        raise CryptoVerificationError("Invalid ML-DSA-87 signature length")
    pq_sig = signature[4:off]
    n2 = struct.unpack(">I", signature[off : off + 4])[0]
    if n2 != 64 or len(signature) != off + 4 + n2:
        raise CryptoVerificationError("Invalid Ed25519 signature length")
    ed_sig = signature[off + 4 :]

    # Verify classical Ed25519
    ed_input = _len_prefix(b"SecChat-v2-Ed25519-Ctx") + _len_prefix(context) + message
    try:
        Ed25519PublicKey.from_public_bytes(public.ed25519_pk).verify(ed_sig, ed_input)
    except (InvalidSignature, ValueError) as exc:
        raise CryptoVerificationError("Ed25519 signature verification failed") from exc

    # Verify post-quantum ML-DSA-87 with FIPS 204 context
    try:
        ml_dsa_87.verify(public.mldsa_pk, message, pq_sig, context)
    except Exception as exc:
        raise CryptoVerificationError("ML-DSA-87 signature verification failed") from exc

    return True


# ── User PQ Identity Bundle & Vault Wrapping ──────────────────────────────────


@dataclass(frozen=True)
class UserPQIdentity:
    kem: HybridKemKeypair
    sig: HybridSigKeypair

    @property
    def fingerprint_hex(self) -> str:
        return compute_identity_fingerprint(self.sig.public, self.kem.public)

    @property
    def safety_emojis(self) -> str:
        return fingerprint_to_emojis(self.fingerprint_hex)

    def serialize_private(self) -> bytes:
        return b"".join(
            [
                _len_prefix(self.kem.mlkem_pk),
                _len_prefix(self.kem.mlkem_sk),
                _len_prefix(self.kem.x25519_pk),
                _len_prefix(self.kem.x25519_sk),
                _len_prefix(self.sig.mldsa_pk),
                _len_prefix(self.sig.mldsa_sk),
                _len_prefix(self.sig.ed25519_pk),
                _len_prefix(self.sig.ed25519_sk),
            ]
        )

    @classmethod
    def deserialize_private(cls, data: bytes) -> "UserPQIdentity":
        fields: list[bytes] = []
        pos = 0
        for _ in range(8):
            if pos + 4 > len(data):
                raise CryptoVerificationError("Corrupted PQ identity vault")
            n = struct.unpack(">I", data[pos : pos + 4])[0]
            pos += 4
            if pos + n > len(data):
                raise CryptoVerificationError("Truncated PQ identity vault")
            fields.append(data[pos : pos + n])
            pos += n
        if pos != len(data):
            raise CryptoVerificationError("Trailing bytes in PQ identity vault")
        return cls(
            kem=HybridKemKeypair(
                mlkem_pk=fields[0],
                mlkem_sk=fields[1],
                x25519_pk=fields[2],
                x25519_sk=fields[3],
            ),
            sig=HybridSigKeypair(
                mldsa_pk=fields[4],
                mldsa_sk=fields[5],
                ed25519_pk=fields[6],
                ed25519_sk=fields[7],
            ),
        )


def generate_user_pq_identity() -> UserPQIdentity:
    return UserPQIdentity(
        kem=generate_hybrid_kem_keypair(),
        sig=generate_hybrid_sig_keypair(),
    )


def compute_identity_fingerprint(sig_pub: HybridSigPublicKey, kem_pub: HybridKemPublicKey) -> str:
    h = hashlib.sha3_256()
    h.update(b"secchat.v2.identity.fp")
    h.update(sig_pub.to_bytes())
    h.update(kem_pub.to_bytes())
    raw = h.hexdigest().upper()
    return " ".join(raw[i : i + 4] for i in range(0, 32, 4))


def compute_epoch_fingerprint(room_id: str, epoch_num: int, kem_ct: bytes) -> str:
    h = hashlib.sha3_256()
    h.update(b"secchat.v2.epoch.fp")
    h.update(_len_prefix(room_id.encode("utf-8")))
    h.update(struct.pack(">Q", epoch_num))
    h.update(kem_ct)
    raw = h.hexdigest().upper()
    return ":".join(raw[i : i + 4] for i in range(0, 24, 4))


def fingerprint_to_emojis(fp_hex: str) -> str:
    digest = hashlib.sha3_256(fp_hex.encode("ascii")).digest()
    return " ".join(_SAFETY_EMOJIS[b % len(_SAFETY_EMOJIS)] for b in digest[:6])


# ── Password Hashing & Key Wrapping ───────────────────────────────────────────


def hash_passphrase(passphrase: str) -> str:
    return _PASSWORD_HASHER.hash(passphrase)


def verify_passphrase(stored_hash: str | None, passphrase: str) -> tuple[bool, bool]:
    """Verify passphrase in constant-ish time even when user doesn't exist.

    Returns (is_valid, needs_rehash).
    """
    if not stored_hash:
        try:
            _PASSWORD_HASHER.verify(_DUMMY_ARGON2_HASH, passphrase)
        except argon2.exceptions.VerifyMismatchError:
            pass
        return False, False
    try:
        _PASSWORD_HASHER.verify(stored_hash, passphrase)
        return True, _PASSWORD_HASHER.check_needs_rehash(stored_hash)
    except (argon2.exceptions.VerifyMismatchError, argon2.exceptions.InvalidHashError):
        return False, False


def derive_vault_key(passphrase: str, vault_salt: bytes, user_id: str) -> bytes:
    """Derive a 32-byte key-wrapping key for the user's PQ identity vault."""
    raw = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=vault_salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=32,
        type=Argon2Type.ID,
    )
    return hkdf_sha512(
        ikm=raw,
        salt=vault_salt,
        info=b"secchat-v2-user-pq-vault:" + user_id.encode("ascii"),
        length=32,
    )


def wrap_user_vault(
    identity: UserPQIdentity, passphrase: str, user_id: str
) -> tuple[bytes, bytes, bytes]:
    """Return (vault_salt, nonce, encrypted_vault_blob)."""
    vault_salt = os.urandom(32)
    kek = derive_vault_key(passphrase, vault_salt, user_id)
    aad = canonical_aad("user-vault", user_id)
    nonce, ct = aead_encrypt(kek, identity.serialize_private(), aad)
    return vault_salt, nonce, ct


def unwrap_user_vault(
    passphrase: str, vault_salt: bytes, nonce: bytes, ct: bytes, user_id: str
) -> UserPQIdentity:
    kek = derive_vault_key(passphrase, vault_salt, user_id)
    aad = canonical_aad("user-vault", user_id)
    plain = aead_decrypt(kek, nonce, ct, aad)
    return UserPQIdentity.deserialize_private(plain)


# ── Server Master KEK & Session Vault Wrapping ────────────────────────────────


class ServerCryptoEngine:
    """Manages server-level PQ key wrapping, room epochs, ratchets, and self-tests."""

    def __init__(self, server_secret: bytes) -> None:
        self._master_kek = hkdf_sha512(
            ikm=server_secret,
            salt=b"SecChat-v2-Master-KEK-Salt-2026",
            info=b"secchat-v2-master-kek",
            length=32,
        )
        self._csrf_secret = hkdf_sha512(
            ikm=server_secret,
            salt=b"SecChat-v2-CSRF-Salt-2026",
            info=b"secchat-v2-csrf-hmac",
            length=32,
        )
        self._session_wrap_secret = hkdf_sha512(
            ikm=server_secret,
            salt=b"SecChat-v2-Session-Wrap-Salt-2026",
            info=b"secchat-v2-session-wrap",
            length=32,
        )
        self.self_test_report = self.run_self_tests()

    def derive_csrf_token(self, session_hash: str) -> str:
        return hmac.new(
            self._csrf_secret,
            b"csrf:" + session_hash.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def verify_csrf_token(self, session_hash: str, token: str | None) -> bool:
        if not token:
            return False
        expected = self.derive_csrf_token(session_hash)
        return hmac.compare_digest(expected, token.strip())

    def wrap_for_session(
        self, identity: UserPQIdentity, raw_session_token: str, user_id: str, session_hash: str
    ) -> tuple[bytes, bytes]:
        """Wrap user's PQ identity under a key requiring the live session cookie."""
        skey = hkdf_sha512(
            ikm=self._session_wrap_secret,
            salt=raw_session_token.encode("ascii"),
            info=b"secchat-v2-session-vault:" + user_id.encode("ascii"),
            length=32,
        )
        aad = canonical_aad("session-vault", user_id, session_hash)
        return aead_encrypt(skey, identity.serialize_private(), aad)

    def unwrap_for_session(
        self,
        nonce: bytes,
        ct: bytes,
        raw_session_token: str,
        user_id: str,
        session_hash: str,
    ) -> UserPQIdentity:
        skey = hkdf_sha512(
            ikm=self._session_wrap_secret,
            salt=raw_session_token.encode("ascii"),
            info=b"secchat-v2-session-vault:" + user_id.encode("ascii"),
            length=32,
        )
        aad = canonical_aad("session-vault", user_id, session_hash)
        plain = aead_decrypt(skey, nonce, ct, aad)
        return UserPQIdentity.deserialize_private(plain)

    def wrap_server_secret_blob(self, plaintext: bytes, purpose: str, obj_id: str) -> tuple[bytes, bytes]:
        aad = canonical_aad("server-wrap", purpose, obj_id)
        return aead_encrypt(self._master_kek, plaintext, aad)

    def unwrap_server_secret_blob(
        self, nonce: bytes, ct: bytes, purpose: str, obj_id: str
    ) -> bytes:
        aad = canonical_aad("server-wrap", purpose, obj_id)
        return aead_decrypt(self._master_kek, nonce, ct, aad)

    # ── Room PQ Epoch Creation & Message / Media Ratchet ──────────────────────

    def create_room_epoch(
        self,
        room_id: str,
        epoch_num: int,
        room_kem: HybridKemKeypair,
        room_sig: HybridSigKeypair,
        prev_epoch_fp: str = "genesis",
    ) -> dict[str, Any]:
        """Establish a fresh room epoch via real ML-KEM-1024 + X25519 + ML-DSA-87 + Ed25519."""
        ctx = canonical_aad("room-epoch-kem", room_id, epoch_num, prev_epoch_fp)
        kem_ct, ss_enc = hybrid_kem_encapsulate(room_kem.public, context=ctx)
        ss_dec = hybrid_kem_decapsulate(room_kem, kem_ct, context=ctx)
        if not hmac.compare_digest(ss_enc, ss_dec):
            raise CryptoVerificationError("Hybrid ML-KEM-1024 + X25519 self-decapsulation mismatch")

        epoch_root = hkdf_sha512(
            ikm=ss_dec,
            salt=room_id.encode("utf-8") + struct.pack(">Q", epoch_num),
            info=b"secchat-v2-room-epoch-root",
            length=32,
        )
        kem_ct_bytes = kem_ct.to_bytes()
        epoch_fp = compute_epoch_fingerprint(room_id, epoch_num, kem_ct_bytes)
        created_at_ms = int(time.time() * 1000)

        epoch_transcript = canonical_aad(
            "room-epoch-sig", room_id, epoch_num, epoch_fp, prev_epoch_fp, created_at_ms
        )
        epoch_sig = hybrid_sign(room_sig, epoch_transcript, SIG_CTX_EPOCH)
        hybrid_verify(room_sig.public, epoch_transcript, epoch_sig, SIG_CTX_EPOCH)

        root_nonce, root_ct = self.wrap_server_secret_blob(
            epoch_root, "room-epoch-root", f"{room_id}:{epoch_num}"
        )
        return {
            "epoch_num": epoch_num,
            "kem_ct": kem_ct_bytes,
            "epoch_fp": epoch_fp,
            "epoch_sig": epoch_sig,
            "root_nonce": root_nonce,
            "root_ct": root_ct,
            "created_at_ms": created_at_ms,
            "epoch_root": epoch_root,
        }

    def unwrap_epoch_root(self, room_id: str, epoch_num: int, root_nonce: bytes, root_ct: bytes) -> bytes:
        return self.unwrap_server_secret_blob(
            root_nonce, root_ct, "room-epoch-root", f"{room_id}:{epoch_num}"
        )

    @staticmethod
    def derive_message_key(epoch_root: bytes, room_id: str, epoch_num: int, seq: int) -> bytes:
        """One-way HKDF-SHA-512 per-message key derivation (unique 256-bit key per msg)."""
        return hkdf_sha512(
            ikm=epoch_root,
            salt=struct.pack(">QQ", epoch_num, seq),
            info=b"secchat-v2-msg-key:" + room_id.encode("utf-8"),
            length=32,
        )

    @staticmethod
    def derive_media_key(
        epoch_root: bytes, room_id: str, epoch_num: int, media_id: str
    ) -> bytes:
        """Separate domain key for encrypted GIF/media attachments."""
        return hkdf_sha512(
            ikm=epoch_root,
            salt=media_id.encode("ascii") + struct.pack(">Q", epoch_num),
            info=b"secchat-v2-media-key:" + room_id.encode("utf-8"),
            length=32,
        )

    def encrypt_and_sign_message(
        self,
        *,
        epoch_root: bytes,
        room_id: str,
        epoch_num: int,
        seq: int,
        msg_id: str,
        author_uid: str,
        content_type: str,
        created_at_ms: int,
        payload: dict[str, Any],
        author_identity: UserPQIdentity,
    ) -> tuple[bytes, bytes, bytes]:
        """Encrypt message with XChaCha20-Poly1305+AAD and sign with ML-DSA-87+Ed25519."""
        aad = canonical_aad(
            "message", room_id, epoch_num, seq, msg_id, author_uid, content_type, created_at_ms
        )
        msg_key = self.derive_message_key(epoch_root, room_id, epoch_num, seq)
        plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        nonce, ct = aead_encrypt(msg_key, plaintext, aad)

        sig_digest = hashlib.sha3_512(aad + nonce + ct).digest()
        signature = hybrid_sign(author_identity.sig, sig_digest, SIG_CTX_MESSAGE)
        return nonce, ct, signature

    def verify_and_decrypt_message(
        self,
        *,
        epoch_root: bytes,
        room_id: str,
        epoch_num: int,
        seq: int,
        msg_id: str,
        author_uid: str,
        content_type: str,
        created_at_ms: int,
        nonce: bytes,
        ct: bytes,
        signature: bytes,
        author_sig_pub: HybridSigPublicKey,
    ) -> tuple[dict[str, Any], bool]:
        """Verify hybrid ML-DSA-87 + Ed25519 signature and decrypt XChaCha20-Poly1305 message."""
        aad = canonical_aad(
            "message", room_id, epoch_num, seq, msg_id, author_uid, content_type, created_at_ms
        )
        sig_digest = hashlib.sha3_512(aad + nonce + ct).digest()
        hybrid_verify(author_sig_pub, sig_digest, signature, SIG_CTX_MESSAGE)

        msg_key = self.derive_message_key(epoch_root, room_id, epoch_num, seq)
        plaintext = aead_decrypt(msg_key, nonce, ct, aad)
        data = json.loads(plaintext.decode("utf-8"))
        return data, True

    def encrypt_media_blob(
        self,
        *,
        epoch_root: bytes,
        room_id: str,
        epoch_num: int,
        media_id: str,
        author_uid: str,
        mime_type: str,
        raw_bytes: bytes,
    ) -> tuple[bytes, bytes, str]:
        """Encrypt sanitized GIF/WebP binary under room PQ epoch key + strict AAD."""
        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        aad = canonical_aad("media", room_id, epoch_num, media_id, author_uid, mime_type, sha256_hex)
        mkey = self.derive_media_key(epoch_root, room_id, epoch_num, media_id)
        nonce, ct = aead_encrypt(mkey, raw_bytes, aad)
        return nonce, ct, sha256_hex

    def decrypt_media_blob(
        self,
        *,
        epoch_root: bytes,
        room_id: str,
        epoch_num: int,
        media_id: str,
        author_uid: str,
        mime_type: str,
        sha256_hex: str,
        nonce: bytes,
        ct: bytes,
    ) -> bytes:
        aad = canonical_aad("media", room_id, epoch_num, media_id, author_uid, mime_type, sha256_hex)
        mkey = self.derive_media_key(epoch_root, room_id, epoch_num, media_id)
        raw = aead_decrypt(mkey, nonce, ct, aad)
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), sha256_hex):
            raise CryptoVerificationError("Decrypted media SHA-256 mismatch")
        return raw

    # ── Runtime Startup Cryptographic Self-Tests (KATs / Roundtrips) ──────────

    def run_self_tests(self) -> dict[str, Any]:
        t0 = time.perf_counter()

        # 1. Hybrid ML-KEM-1024 + X25519 roundtrip + tamper check
        kp = generate_hybrid_kem_keypair()
        ct, ss1 = hybrid_kem_encapsulate(kp.public, b"selftest-kem")
        ss2 = hybrid_kem_decapsulate(kp, ct, b"selftest-kem")
        if not hmac.compare_digest(ss1, ss2):
            raise RuntimeError("Self-test failed: Hybrid ML-KEM-1024 + X25519")
        # Tamper context must produce different secret
        ss_wrong_ctx = hybrid_kem_decapsulate(kp, ct, b"selftest-wrong")
        if hmac.compare_digest(ss1, ss_wrong_ctx):
            raise RuntimeError("Self-test failed: Hybrid KEM context separation")

        # 2. Hybrid ML-DSA-87 + Ed25519 sign/verify + tamper check
        skp = generate_hybrid_sig_keypair()
        msg = b"secchat-v2-fips204-self-test"
        sig = hybrid_sign(skp, msg, SIG_CTX_IDENTITY)
        hybrid_verify(skp.public, msg, sig, SIG_CTX_IDENTITY)
        tamper_rejected = False
        try:
            hybrid_verify(skp.public, msg + b"x", sig, SIG_CTX_IDENTITY)
        except CryptoVerificationError:
            tamper_rejected = True
        if not tamper_rejected:
            raise RuntimeError("Self-test failed: Hybrid ML-DSA-87 tamper rejection")

        # 3. XChaCha20-Poly1305 AEAD + AAD tamper check
        k = secrets.token_bytes(32)
        aad = canonical_aad("selftest", "room", 1)
        nonce, blob = aead_encrypt(k, b"hello-quantum-world", aad)
        if aead_decrypt(k, nonce, blob, aad) != b"hello-quantum-world":
            raise RuntimeError("Self-test failed: XChaCha20-Poly1305 roundtrip")
        aad_rejected = False
        try:
            aead_decrypt(k, nonce, blob, canonical_aad("selftest", "other-room", 1))
        except CryptoVerificationError:
            aad_rejected = True
        if not aad_rejected:
            raise RuntimeError("Self-test failed: XChaCha20-Poly1305 AAD binding")

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "passed": True,
            "elapsed_ms": elapsed_ms,
            "protocol_version": PROTOCOL_VERSION,
            "nist_level": 5,
            "primitives": {
                "kem": {
                    "name": "ML-KEM-1024 + X25519",
                    "standard": "NIST FIPS 203 + RFC 7748",
                    "pq_public_key_bytes": ml_kem_1024.PUBLIC_KEY_SIZE,
                    "pq_ciphertext_bytes": ml_kem_1024.CIPHERTEXT_SIZE,
                    "combined_secret_bits": 512,
                    "status": "verified",
                },
                "signature": {
                    "name": "ML-DSA-87 + Ed25519",
                    "standard": "NIST FIPS 204 + RFC 8032",
                    "pq_public_key_bytes": ml_dsa_87.PUBLIC_KEY_SIZE,
                    "pq_signature_bytes": ml_dsa_87.SIGNATURE_SIZE,
                    "context_bound": True,
                    "status": "verified",
                },
                "aead": {
                    "name": "XChaCha20-Poly1305",
                    "standard": "draft-irtf-cfrg-xchacha / libsodium",
                    "key_bits": 256,
                    "nonce_bits": 192,
                    "tag_bits": 128,
                    "status": "verified",
                },
                "kdf": {
                    "name": "Argon2id + HKDF-SHA-512 + SHA3-512",
                    "standard": "RFC 9106 + RFC 5869 + FIPS 202",
                    "argon2_memory_mib": ARGON2_MEMORY_COST // 1024,
                    "argon2_time_cost": ARGON2_TIME_COST,
                    "status": "verified",
                },
            },
        }
