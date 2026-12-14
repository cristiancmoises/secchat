"""Runtime configuration with fail-closed secret validation."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

_INSECURE_SECRET_MARKERS = (
    "change-this",
    "changeme",
    "default",
    "secret-key",
    "example",
    "replace-me",
    "insecure",
)

MIN_SECRET_LENGTH = 32


@dataclass(frozen=True)
class Settings:
    server_secret: bytes
    db_path: Path
    media_dir: Path
    cookie_secure: bool
    cookie_name: str
    session_ttl_seconds: int
    max_rooms: int
    max_messages_per_room: int
    max_msg_len: int
    max_users: int
    max_gif_bytes: int
    max_gif_dim: int
    max_gif_frames: int
    epoch_rotate_messages: int
    trusted_proxies: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    app_origin: str | None
    app_origins: tuple[str, ...] = ()


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_trusted_proxies(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        nets.append(ipaddress.ip_network(token, strict=False))
    return tuple(nets)


def _validate_secret(raw: str | None) -> bytes:
    if not raw or len(raw.strip()) < MIN_SECRET_LENGTH:
        raise RuntimeError(
            "SERVER_SECRET must be set and at least 32 high-entropy characters. "
            "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\""
        )
    secret = raw.strip()
    lower = secret.lower()
    if any(marker in lower for marker in _INSECURE_SECRET_MARKERS):
        raise RuntimeError("SERVER_SECRET contains a placeholder value; refusing to start.")
    if len(set(secret)) < 10:
        raise RuntimeError("SERVER_SECRET has insufficient entropy; refusing to start.")
    return secret.encode("utf-8")


def load_settings() -> Settings:
    server_secret = _validate_secret(os.environ.get("SERVER_SECRET"))
    data_dir = Path(os.environ.get("SECCHAT_DATA_DIR", "/data"))
    db_path = Path(os.environ.get("SECCHAT_DB_PATH", str(data_dir / "secchat.db")))
    media_dir = Path(os.environ.get("SECCHAT_MEDIA_DIR", str(data_dir / "media")))
    cookie_secure = _parse_bool(os.environ.get("COOKIE_SECURE"), default=True)
    # Use __Host- prefix whenever Secure cookies are enabled (prevents subdomain cookie tossing)
    cookie_name = "__Host-secchat_sid" if cookie_secure else "secchat_sid"

    trusted_raw = os.environ.get(
        "TRUSTED_PROXIES",
        "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    )
    raw_origins = os.environ.get("APP_ORIGIN") or ""
    origins_list = tuple(
        item.strip().rstrip("/") for item in raw_origins.split(",") if item.strip()
    )
    app_origin = origins_list[0] if origins_list else None

    return Settings(
        server_secret=server_secret,
        db_path=db_path,
        media_dir=media_dir,
        cookie_secure=cookie_secure,
        cookie_name=cookie_name,
        session_ttl_seconds=int(os.environ.get("SESSION_TTL_SECONDS", str(86400 * 7))),
        max_rooms=int(os.environ.get("MAX_ROOMS", "100")),
        max_messages_per_room=int(os.environ.get("MAX_MESSAGES_PER_ROOM", "500")),
        max_msg_len=int(os.environ.get("MAX_MSG_LEN", "2000")),
        max_users=int(os.environ.get("MAX_USERS", "2000")),
        max_gif_bytes=int(os.environ.get("MAX_GIF_BYTES", str(4 * 1024 * 1024))),
        max_gif_dim=int(os.environ.get("MAX_GIF_DIM", "640")),
        max_gif_frames=int(os.environ.get("MAX_GIF_FRAMES", "120")),
        epoch_rotate_messages=int(os.environ.get("EPOCH_ROTATE_MESSAGES", "100")),
        trusted_proxies=_parse_trusted_proxies(trusted_raw),
        app_origin=app_origin,
        app_origins=origins_list,
    )
