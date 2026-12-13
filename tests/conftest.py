"""Shared pytest fixtures for SecChat v2 tests."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        server_secret=secrets.token_hex(32).encode("utf-8"),
        db_path=tmp_path / "secchat.db",
        media_dir=tmp_path / "media",
        cookie_secure=False,
        cookie_name="secchat_sid",
        session_ttl_seconds=3600,
        max_rooms=20,
        max_messages_per_room=200,
        max_msg_len=2000,
        max_users=100,
        max_gif_bytes=2 * 1024 * 1024,
        max_gif_dim=640,
        max_gif_frames=60,
        epoch_rotate_messages=50,
        trusted_proxies=(),
        app_origin=None,
    )


@pytest.fixture()
def client(test_settings: Settings):
    app = create_app(test_settings)
    with TestClient(app, base_url="http://testserver") as tc:
        yield tc
