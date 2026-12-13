"""Unit tests for NIST Level-5 Hybrid Post-Quantum Cryptography engine."""

from __future__ import annotations

import os
import secrets

import pytest
from pqcrypto.kem import ml_kem_1024
from pqcrypto.sign import ml_dsa_87

from app.config import _validate_secret
from app.crypto import (
    SIG_CTX_EPOCH,
    SIG_CTX_MESSAGE,
    CryptoVerificationError,
    HybridKemCiphertext,
    HybridKemPublicKey,
    HybridSigPublicKey,
    ServerCryptoEngine,
    aead_decrypt,
    aead_encrypt,
    canonical_aad,
    generate_hybrid_kem_keypair,
    generate_hybrid_sig_keypair,
    generate_user_pq_identity,
    hash_passphrase,
    hybrid_kem_decapsulate,
    hybrid_kem_encapsulate,
    hybrid_sign,
    hybrid_verify,
    unwrap_user_vault,
    verify_passphrase,
    wrap_user_vault,
)


def test_secret_validation_fail_closed():
    for bad in ("", "short", "change-this-in-production-min-32-chars!!", "a" * 64):
        with pytest.raises(RuntimeError):
            _validate_secret(bad)
    good = secrets.token_hex(32)
    assert _validate_secret(good) == good.encode("utf-8")


def test_hybrid_mlkem1024_x25519_kem_and_tamper_rejection():
    kp = generate_hybrid_kem_keypair()
    assert len(kp.mlkem_pk) == ml_kem_1024.PUBLIC_KEY_SIZE == 1568
    assert len(kp.x25519_pk) == 32

    # Serialization roundtrip
    pub_rt = HybridKemPublicKey.from_bytes(kp.public.to_bytes())
    assert pub_rt == kp.public

    ct, ss_enc = hybrid_kem_encapsulate(kp.public, b"room:general:epoch:1")
    assert len(ct.mlkem_ct) == ml_kem_1024.CIPHERTEXT_SIZE == 1568
    assert len(ct.x25519_eph_pk) == 32
    assert len(ss_enc) == 64  # SHA3-512 output

    ct_rt = HybridKemCiphertext.from_bytes(ct.to_bytes())
    ss_dec = hybrid_kem_decapsulate(kp, ct_rt, b"room:general:epoch:1")
    assert ss_dec == ss_enc

    # Context binding: mismatched context must diverge
    assert hybrid_kem_decapsulate(kp, ct_rt, b"room:general:epoch:2") != ss_enc

    # Bit-flip in ML-KEM ciphertext must yield different implicit-rejection shared secret
    flipped_pq = bytearray(ct.mlkem_ct)
    flipped_pq[0] ^= 0x01
    ct_bad_pq = HybridKemCiphertext(mlkem_ct=bytes(flipped_pq), x25519_eph_pk=ct.x25519_eph_pk)
    assert hybrid_kem_decapsulate(kp, ct_bad_pq, b"room:general:epoch:1") != ss_enc

    # Low-order X25519 public key (all-zero) must be rejected
    bad_low_order = HybridKemPublicKey(mlkem_pk=kp.mlkem_pk, x25519_pk=b"\x00" * 32)
    with pytest.raises(CryptoVerificationError):
        hybrid_kem_encapsulate(bad_low_order, b"test")


def test_hybrid_mldsa87_ed25519_signatures_and_forgery_rejection():
    skp = generate_hybrid_sig_keypair()
    assert len(skp.mldsa_pk) == ml_dsa_87.PUBLIC_KEY_SIZE == 2592
    assert len(skp.ed25519_pk) == 32

    pub_rt = HybridSigPublicKey.from_bytes(skp.public.to_bytes())
    assert pub_rt == skp.public

    msg = b"authentic post-quantum payload"
    sig = hybrid_sign(skp, msg, SIG_CTX_MESSAGE)
    assert hybrid_verify(pub_rt, msg, sig, SIG_CTX_MESSAGE) is True

    # Context mismatch (FIPS 204 context separation) must fail
    with pytest.raises(CryptoVerificationError):
        hybrid_verify(pub_rt, msg, sig, SIG_CTX_EPOCH)

    # Message modification must fail
    with pytest.raises(CryptoVerificationError):
        hybrid_verify(pub_rt, msg + b"!", sig, SIG_CTX_MESSAGE)

    # Corrupting 1 bit in ML-DSA-87 portion must fail
    bad_pq = bytearray(sig)
    bad_pq[10] ^= 0x80
    with pytest.raises(CryptoVerificationError):
        hybrid_verify(pub_rt, msg, bytes(bad_pq), SIG_CTX_MESSAGE)

    # Corrupting 1 bit in Ed25519 portion (at tail) must fail
    bad_ed = bytearray(sig)
    bad_ed[-1] ^= 0x01
    with pytest.raises(CryptoVerificationError):
        hybrid_verify(pub_rt, msg, bytes(bad_ed), SIG_CTX_MESSAGE)


def test_xchacha20_poly1305_strict_aad_and_ratchet():
    key = os.urandom(32)
    aad = canonical_aad("message", "general", 1, 42, "msg1", "uid1", "text", 1700000000000)
    nonce, ct = aead_encrypt(key, b"secret emoji \xf0\x9f\x9b\xa1\xef\xb8\x8f", aad)
    assert len(nonce) == 24  # 192-bit XChaCha20 nonce
    assert aead_decrypt(key, nonce, ct, aad) == b"secret emoji \xf0\x9f\x9b\xa1\xef\xb8\x8f"

    # Cross-room replay (different AAD) must fail
    wrong_aad = canonical_aad("message", "other", 1, 42, "msg1", "uid1", "text", 1700000000000)
    with pytest.raises(CryptoVerificationError):
        aead_decrypt(key, nonce, ct, wrong_aad)

    # Per-message HKDF-SHA-512 ratchet produces unique keys per sequence/epoch/room
    root = os.urandom(32)
    k1 = ServerCryptoEngine.derive_message_key(root, "general", 1, 1)
    k2 = ServerCryptoEngine.derive_message_key(root, "general", 1, 2)
    k3 = ServerCryptoEngine.derive_message_key(root, "general", 2, 1)
    k4 = ServerCryptoEngine.derive_message_key(root, "security", 1, 1)
    assert len({k1, k2, k3, k4}) == 4


def test_user_vault_session_wrap_and_message_roundtrip():
    engine = ServerCryptoEngine(secrets.token_hex(32).encode())
    assert engine.self_test_report["passed"] is True
    assert engine.self_test_report["nist_level"] == 5

    uid = secrets.token_hex(16)
    pw = "test-passphrase-" + secrets.token_hex(8)
    wrong_pw = "other-passphrase-" + secrets.token_hex(8)
    auth_hash = hash_passphrase(pw)
    ok, _ = verify_passphrase(auth_hash, pw)
    assert ok is True
    bad_ok, _ = verify_passphrase(auth_hash, wrong_pw)
    assert bad_ok is False
    none_ok, _ = verify_passphrase(None, pw)
    assert none_ok is False

    identity = generate_user_pq_identity()
    salt, v_nonce, v_ct = wrap_user_vault(identity, pw, uid)
    unwrapped = unwrap_user_vault(pw, salt, v_nonce, v_ct, uid)
    assert unwrapped.fingerprint_hex == identity.fingerprint_hex

    with pytest.raises(CryptoVerificationError):
        unwrap_user_vault(wrong_pw, salt, v_nonce, v_ct, uid)

    # Cookie-bound session vault cannot be unwrapped with wrong session token
    sid = secrets.token_urlsafe(32)
    shash = secrets.token_hex(32)
    s_nonce, s_ct = engine.wrap_for_session(identity, sid, uid, shash)
    unwrapped_s = engine.unwrap_for_session(s_nonce, s_ct, sid, uid, shash)
    assert unwrapped_s.fingerprint_hex == identity.fingerprint_hex
    with pytest.raises(CryptoVerificationError):
        engine.unwrap_for_session(s_nonce, s_ct, secrets.token_urlsafe(32), uid, shash)

    # Full room epoch + signed & encrypted message flow
    room_kem = generate_hybrid_kem_keypair()
    room_sig = generate_hybrid_sig_keypair()
    epoch = engine.create_room_epoch("general", 1, room_kem, room_sig)
    nonce, ct, sig = engine.encrypt_and_sign_message(
        epoch_root=epoch["epoch_root"],
        room_id="general",
        epoch_num=1,
        seq=1,
        msg_id="m001",
        author_uid=uid,
        content_type="text",
        created_at_ms=1796540000000,
        payload={"text": "Hello PQ World! 🛡️🚀"},
        author_identity=identity,
    )
    plain, verified = engine.verify_and_decrypt_message(
        epoch_root=epoch["epoch_root"],
        room_id="general",
        epoch_num=1,
        seq=1,
        msg_id="m001",
        author_uid=uid,
        content_type="text",
        created_at_ms=1796540000000,
        nonce=nonce,
        ct=ct,
        signature=sig,
        author_sig_pub=identity.sig.public,
    )
    assert verified is True
    assert plain["text"] == "Hello PQ World! 🛡️🚀"

    # Tampering author_uid must fail both signature & AAD verification
    with pytest.raises(CryptoVerificationError):
        engine.verify_and_decrypt_message(
            epoch_root=epoch["epoch_root"],
            room_id="general",
            epoch_num=1,
            seq=1,
            msg_id="m001",
            author_uid="forged-uid",
            content_type="text",
            created_at_ms=1796540000000,
            nonce=nonce,
            ct=ct,
            signature=sig,
            author_sig_pub=identity.sig.public,
        )
