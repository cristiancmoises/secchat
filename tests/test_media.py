"""Tests for GIF/WebP sanitization, bomb rejection, curated GIFs, and PQ media encryption."""

from __future__ import annotations

import io
import os
import secrets

import pytest
from PIL import Image

from app.crypto import CryptoVerificationError, ServerCryptoEngine
from app.media import CuratedGifLibrary, MediaValidationError, sanitize_uploaded_gif


def _make_animated_gif(w: int = 64, h: int = 48, frames: int = 4, comment: bytes | None = None) -> bytes:
    imgs = [Image.new("RGB", (w, h), (i * 40 % 255, 120, 200)) for i in range(frames)]
    buf = io.BytesIO()
    kwargs = {"format": "GIF", "save_all": True, "append_images": imgs[1:], "duration": 60, "loop": 0}
    if comment is not None:
        kwargs["comment"] = comment
    imgs[0].save(buf, **kwargs)
    return buf.getvalue()


def test_gif_sanitization_strips_comments_and_trailing_polyglot():
    secret_comment = b"SENSITIVE_EXIF_OR_SCRIPT_<script>alert(1)</script>"
    raw = _make_animated_gif(80, 60, frames=5, comment=secret_comment) + b"<html><script>evil()</script></html>"

    clean = sanitize_uploaded_gif(raw)
    assert clean.mime_type == "image/gif"
    assert clean.width == 80
    assert clean.height == 60
    assert clean.frame_count == 5
    assert b"SENSITIVE_EXIF" not in clean.data
    assert b"<script>" not in clean.data
    assert clean.data[:6] in (b"GIF87a", b"GIF89a")


def test_gif_rejects_non_image_oversized_and_too_many_frames():
    with pytest.raises(MediaValidationError):
        sanitize_uploaded_gif(b"<html><script>alert(1)</script></html>")

    # Exceeds frame cap
    many_frames = _make_animated_gif(16, 16, frames=15)
    with pytest.raises(MediaValidationError):
        sanitize_uploaded_gif(many_frames, max_frames=10)

    # Exceeds byte cap
    with pytest.raises(MediaValidationError):
        sanitize_uploaded_gif(many_frames, max_bytes=100)


def test_curated_gif_library_renders_valid_animations():
    lib = CuratedGifLibrary()
    items = lib.list_metadata()
    assert len(items) >= 16
    for meta in items:
        gif = lib.get(meta["slug"])
        assert gif is not None
        assert gif.data[:6] in (b"GIF87a", b"GIF89a")
        with Image.open(io.BytesIO(gif.data)) as im:
            assert im.format == "GIF"
            assert getattr(im, "n_frames", 1) >= 6
    filtered = lib.list_metadata("quantum")
    assert any(x["slug"] == "shield" for x in filtered)


def test_pq_encrypted_media_blob_roundtrip_and_tamper_rejection():
    engine = ServerCryptoEngine(secrets.token_hex(32).encode())
    epoch_root = os.urandom(32)
    raw = _make_animated_gif(48, 48, frames=3)

    nonce, ct, sha = engine.encrypt_media_blob(
        epoch_root=epoch_root,
        room_id="general",
        epoch_num=1,
        media_id="abcd1234abcd1234abcd1234abcd1234",
        author_uid="u1",
        mime_type="image/gif",
        raw_bytes=raw,
    )
    assert ct != raw
    dec = engine.decrypt_media_blob(
        epoch_root=epoch_root,
        room_id="general",
        epoch_num=1,
        media_id="abcd1234abcd1234abcd1234abcd1234",
        author_uid="u1",
        mime_type="image/gif",
        sha256_hex=sha,
        nonce=nonce,
        ct=ct,
    )
    assert dec == raw

    with pytest.raises(CryptoVerificationError):
        engine.decrypt_media_blob(
            epoch_root=epoch_root,
            room_id="wrong-room",
            epoch_num=1,
            media_id="abcd1234abcd1234abcd1234abcd1234",
            author_uid="u1",
            mime_type="image/gif",
            sha256_hex=sha,
            nonce=nonce,
            ct=ct,
        )
