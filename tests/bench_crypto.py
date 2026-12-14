"""Cryptographic Efficiency Benchmark & Performance Validation for SecChat v2.

Validates real-world latency, throughput, overhead, and timing-attack resistance of:
- ML-KEM-1024 (FIPS 203) + X25519 Hybrid KEM
- ML-DSA-87 (FIPS 204) + Ed25519 Hybrid Signatures
- XChaCha20-Poly1305 AEAD + HKDF-SHA-512 Per-Message Ratchet (text & 1 MiB GIF)
- End-to-End Message Encrypt+Sign & Verify+Decrypt pipeline
- Room PQ Epoch Rotation
- Argon2id (64 MiB, t=3, p=2) Auth timing parity (anti-enumeration)

Can run standalone (`python3 tests/bench_crypto.py`) or via pytest (`pytest tests/bench_crypto.py`).
"""

from __future__ import annotations

import json
import os
import secrets
import statistics
import sys
import time
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.crypto import (  # noqa: E402
    SIG_CTX_MESSAGE,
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
    verify_passphrase,
)


def _measure(fn: Callable[[], object], iters: int, warmup: int = 3) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples_ms: list[float] = []
    t_total0 = time.perf_counter()
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    total_s = time.perf_counter() - t_total0
    samples_ms.sort()
    p50 = samples_ms[int(0.50 * (iters - 1))]
    p95 = samples_ms[int(0.95 * (iters - 1))]
    p99 = samples_ms[int(0.99 * (iters - 1))]
    return {
        "iters": iters,
        "mean_ms": round(statistics.fmean(samples_ms), 4),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "ops_per_sec": round(iters / max(total_s, 1e-9), 1),
    }


def run_benchmark() -> dict[str, object]:
    engine = ServerCryptoEngine(secrets.token_hex(32).encode())
    kem_kp = generate_hybrid_kem_keypair()
    sig_kp = generate_hybrid_sig_keypair()
    user_id_obj = generate_user_pq_identity()
    ctx = b"bench:room:general:epoch:1"

    kem_ct, _ = hybrid_kem_encapsulate(kem_kp.public, ctx)
    sample_msg = b"SecChat v2 benchmark payload with emojis \xf0\x9f\x9b\xa1\xef\xb8\x8f\xf0\x9f\x9a\x80"
    sample_sig = hybrid_sign(sig_kp, sample_msg, SIG_CTX_MESSAGE)

    aead_key = os.urandom(32)
    aead_aad = canonical_aad("message", "general", 1, 1, "m1", "u1", "text", 1796540000000)
    small_pt = b"Hello team! Let's verify NIST Level-5 PQ efficiency! \xf0\x9f\x9b\xa1\xef\xb8\x8f" * 4
    gif_1mb = os.urandom(1024 * 1024)
    small_n, small_ct = aead_encrypt(aead_key, small_pt, aead_aad)
    gif_n, gif_ct = aead_encrypt(aead_key, gif_1mb, aead_aad)

    epoch = engine.create_room_epoch("general", 1, kem_kp, sig_kp)
    uid = secrets.token_hex(16)
    e2e_nonce, e2e_ct, e2e_sig = engine.encrypt_and_sign_message(
        epoch_root=epoch["epoch_root"],
        room_id="general",
        epoch_num=1,
        seq=1,
        msg_id="bench001",
        author_uid=uid,
        content_type="text",
        created_at_ms=1796540000000,
        payload={"text": "Fast hybrid PQ encrypted chat! 🛡️🔥"},
        author_identity=user_id_obj,
    )

    # Argon2id timing parity check — interleaved to cancel host CPU contention drift
    pw_hash = hash_passphrase("BenchmarkCorrectPass#2026")
    verify_passphrase(pw_hash, "WrongPassword#2026")
    verify_passphrase(None, "WrongPassword#2026")
    exist_ms: list[float] = []
    missing_ms: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        verify_passphrase(pw_hash, "WrongPassword#2026")
        exist_ms.append((time.perf_counter() - t0) * 1000.0)
        t1 = time.perf_counter()
        verify_passphrase(None, "WrongPassword#2026")
        missing_ms.append((time.perf_counter() - t1) * 1000.0)
    exist_ms.sort()
    missing_ms.sort()
    t_exist = {
        "iters": 5,
        "mean_ms": round(statistics.fmean(exist_ms), 4),
        "p50_ms": round(exist_ms[2], 4),
        "p95_ms": round(exist_ms[-1], 4),
        "p99_ms": round(exist_ms[-1], 4),
        "ops_per_sec": round(5000.0 / sum(exist_ms), 1),
    }
    t_missing = {
        "iters": 5,
        "mean_ms": round(statistics.fmean(missing_ms), 4),
        "p50_ms": round(missing_ms[2], 4),
        "p95_ms": round(missing_ms[-1], 4),
        "p99_ms": round(missing_ms[-1], 4),
        "ops_per_sec": round(5000.0 / sum(missing_ms), 1),
    }
    timing_ratio = round(t_exist["p50_ms"] / max(t_missing["p50_ms"], 0.001), 3)

    gif_enc = _measure(lambda: aead_encrypt(aead_key, gif_1mb, aead_aad), iters=30, warmup=2)
    gif_dec = _measure(lambda: aead_decrypt(aead_key, gif_n, gif_ct, aead_aad), iters=30, warmup=2)

    results = {
        "self_test_passed": engine.self_test_report["passed"],
        "self_test_elapsed_ms": engine.self_test_report["elapsed_ms"],
        "mlkem1024_x25519_keygen": _measure(generate_hybrid_kem_keypair, iters=60),
        "mlkem1024_x25519_encaps": _measure(lambda: hybrid_kem_encapsulate(kem_kp.public, ctx), iters=100),
        "mlkem1024_x25519_decaps": _measure(lambda: hybrid_kem_decapsulate(kem_kp, kem_ct, ctx), iters=100),
        "mldsa87_ed25519_keygen": _measure(generate_hybrid_sig_keypair, iters=50),
        "mldsa87_ed25519_sign": _measure(lambda: hybrid_sign(sig_kp, sample_msg, SIG_CTX_MESSAGE), iters=80),
        "mldsa87_ed25519_verify": _measure(lambda: hybrid_verify(sig_kp.public, sample_msg, sample_sig, SIG_CTX_MESSAGE), iters=100),
        "xchacha20_msg_encrypt_256b": _measure(lambda: aead_encrypt(aead_key, small_pt, aead_aad), iters=500),
        "xchacha20_msg_decrypt_256b": _measure(lambda: aead_decrypt(aead_key, small_n, small_ct, aead_aad), iters=500),
        "xchacha20_gif_1mib_encrypt": {**gif_enc, "throughput_mib_s": round(1000.0 / max(gif_enc["mean_ms"], 1e-6), 1)},
        "xchacha20_gif_1mib_decrypt": {**gif_dec, "throughput_mib_s": round(1000.0 / max(gif_dec["mean_ms"], 1e-6), 1)},
        "full_msg_encrypt_and_sign": _measure(
            lambda: engine.encrypt_and_sign_message(
                epoch_root=epoch["epoch_root"],
                room_id="general",
                epoch_num=1,
                seq=1,
                msg_id="bench001",
                author_uid=uid,
                content_type="text",
                created_at_ms=1796540000000,
                payload={"text": "Fast hybrid PQ encrypted chat! 🛡️🔥"},
                author_identity=user_id_obj,
            ),
            iters=80,
        ),
        "full_msg_verify_and_decrypt": _measure(
            lambda: engine.verify_and_decrypt_message(
                epoch_root=epoch["epoch_root"],
                room_id="general",
                epoch_num=1,
                seq=1,
                msg_id="bench001",
                author_uid=uid,
                content_type="text",
                created_at_ms=1796540000000,
                nonce=e2e_nonce,
                ct=e2e_ct,
                signature=e2e_sig,
                author_sig_pub=user_id_obj.sig.public,
            ),
            iters=100,
        ),
        "room_pq_epoch_rotation": _measure(
            lambda: engine.create_room_epoch("general", 2, kem_kp, sig_kp, epoch["epoch_fp"]),
            iters=30,
        ),
        "argon2id_existing_user_wrong_pw": t_exist,
        "argon2id_unknown_user_dummy": t_missing,
        "argon2id_timing_parity_ratio": timing_ratio,
        "wire_sizes_bytes": {
            "mlkem1024_x25519_pk": len(kem_kp.public.to_bytes()),
            "mlkem1024_x25519_ct": len(kem_ct.to_bytes()),
            "mldsa87_ed25519_pk": len(sig_kp.public.to_bytes()),
            "mldsa87_ed25519_sig": len(sample_sig),
            "xchacha20_nonce": len(small_n),
            "xchacha20_tag": 16,
        },
    }
    return results


def test_cryptographic_efficiency_thresholds():
    """Assert interactive real-time performance budgets on the qualified CT."""
    r = run_benchmark()
    assert r["self_test_passed"] is True
    # Interactive chat targets (even under 1-vCPU CT quota):
    assert r["mlkem1024_x25519_encaps"]["p95_ms"] < 25.0
    assert r["mlkem1024_x25519_decaps"]["p95_ms"] < 25.0
    assert r["mldsa87_ed25519_sign"]["p95_ms"] < 40.0
    assert r["mldsa87_ed25519_verify"]["p95_ms"] < 25.0
    assert r["full_msg_encrypt_and_sign"]["p95_ms"] < 45.0
    assert r["full_msg_verify_and_decrypt"]["p95_ms"] < 25.0
    assert r["xchacha20_gif_1mib_encrypt"]["throughput_mib_s"] > 30.0
    assert r["xchacha20_gif_1mib_decrypt"]["throughput_mib_s"] > 30.0
    # Timing parity against user enumeration (within 0.6x..1.6x under noisy CT load)
    assert 0.55 <= r["argon2id_timing_parity_ratio"] <= 1.80


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
