"""Pytest gate asserting real-time cryptographic efficiency budgets on the CT."""

from __future__ import annotations

from tests.bench_crypto import run_benchmark


def test_cryptographic_efficiency_budgets():
    r = run_benchmark()
    assert r["self_test_passed"] is True
    # NIST Level-5 Hybrid KEM (ML-KEM-1024 + X25519): sub-millisecond median
    assert r["mlkem1024_x25519_encaps"]["p50_ms"] < 5.0
    assert r["mlkem1024_x25519_decaps"]["p50_ms"] < 5.0
    # NIST Level-5 Hybrid Signatures (ML-DSA-87 + Ed25519): fast verify, interactive sign
    assert r["mldsa87_ed25519_verify"]["p50_ms"] < 5.0
    assert r["mldsa87_ed25519_verify"]["p95_ms"] < 15.0
    assert r["mldsa87_ed25519_sign"]["p50_ms"] < 35.0
    # Full end-to-end message pipeline
    assert r["full_msg_encrypt_and_sign"]["p50_ms"] < 40.0
    assert r["full_msg_verify_and_decrypt"]["p50_ms"] < 5.0
    assert r["full_msg_verify_and_decrypt"]["p95_ms"] < 15.0
    # 1 MiB GIF AEAD throughput (libsodium XChaCha20-Poly1305)
    assert r["xchacha20_gif_1mib_encrypt"]["throughput_mib_s"] > 100.0
    assert r["xchacha20_gif_1mib_decrypt"]["throughput_mib_s"] > 100.0
    # Argon2id anti-enumeration timing parity
    assert 0.65 <= r["argon2id_timing_parity_ratio"] <= 1.50
