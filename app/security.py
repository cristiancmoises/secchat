"""Security controls: input/nickname validation, rate limiting, CSRF/Origin checks, session hashing."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
import unicodedata
from collections import deque
from typing import Iterable
from urllib.parse import urlparse

from fastapi import HTTPException, Request

from app.config import Settings

HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,29}$")
ROOM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")

RESERVED_HANDLES = frozenset(
    {
        "admin",
        "administrator",
        "root",
        "system",
        "secchat",
        "security",
        "securityops",
        "moderator",
        "deleted",
        "anonymous",
        "null",
        "undefined",
        "support",
    }
)

# Bidirectional override/isolate & invisible spoofing characters (Trojan Source / UI spoofing)
_BIDI_AND_SPOOF_CODEPOINTS = frozenset(
    {
        0x061C,  # Arabic Letter Mark
        0x200E,  # LRM
        0x200F,  # RLM
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
        0xFEFF,  # BOM / ZWNBSP
    }
)

_WEAK_PASSPHRASES = frozenset(
    {
        "1234567890",
        "0123456789",
        "password123",
        "password1234",
        "qwertyuiop",
        "letmein123",
        "admin12345",
        "secchat123",
    }
)


def hash_session_token(raw_token: str) -> str:
    """Hash session cookie token with SHA-256 before DB lookup/storage."""
    return hashlib.sha256(raw_token.encode("ascii", errors="strict")).hexdigest()


def get_client_ip(request: Request, trusted_proxies: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> str:
    """Extract client IP safely, trusting X-Forwarded-For only from configured proxy networks."""
    peer_host = request.client.host if request.client else "127.0.0.1"
    try:
        peer_ip = ipaddress.ip_address(peer_host)
    except ValueError:
        return "unknown"

    trusted = tuple(trusted_proxies)
    if any(peer_ip in net for net in trusted):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            # Walk from rightmost (closest to proxy) to find first untrusted hop
            for raw_ip in reversed(parts):
                try:
                    ip_obj = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if not any(ip_obj in net for net in trusted):
                    return str(ip_obj)
            # All hops were in trusted nets — return leftmost valid IP
            for raw_ip in parts:
                try:
                    return str(ipaddress.ip_address(raw_ip))
                except ValueError:
                    continue
    return str(peer_ip)


class SlidingWindowRateLimiter:
    """Bounded in-memory sliding-window rate limiter with stale bucket cleanup."""

    def __init__(self, max_buckets: int = 20000) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._max_buckets = max_buckets
        self._last_gc = time.monotonic()

    def _gc(self, now: float) -> None:
        if now - self._last_gc < 60.0 and len(self._buckets) < self._max_buckets:
            return
        self._last_gc = now
        stale = [k for k, dq in self._buckets.items() if not dq or now - dq[-1] > 3600.0]
        for k in stale:
            del self._buckets[k]
        # Hard cap safeguard against IP-spray memory exhaustion
        if len(self._buckets) >= self._max_buckets:
            oldest = sorted(self._buckets.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
            for k, _ in oldest[: len(self._buckets) // 4]:
                del self._buckets[k]

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record an attempt if allowed. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        self._gc(now)
        dq = self._buckets.get(key)
        if dq is None:
            dq = deque()
            self._buckets[key] = dq
        cutoff = now - window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
            return False, retry_after
        dq.append(now)
        return True, 0

    def reset(self) -> None:
        self._buckets.clear()


def _normalize_host(netloc: str, scheme: str = "") -> str:
    """Lowercase host and strip default ports (:443 for https, :80 for http)."""
    h = (netloc or "").strip().lower()
    if not h:
        return ""
    if scheme == "https" and h.endswith(":443"):
        return h[:-4]
    if scheme == "http" and h.endswith(":80"):
        return h[:-3]
    if not scheme:
        if h.endswith(":443"):
            return h[:-4]
        if h.endswith(":80"):
            return h[:-3]
    return h


def _is_trusted_peer(request: Request, settings: Settings) -> bool:
    peer_host = request.client.host if request.client else "127.0.0.1"
    try:
        peer_ip = ipaddress.ip_address(peer_host)
    except ValueError:
        return False
    return any(peer_ip in net for net in settings.trusted_proxies)


def _collect_allowed_hosts(request: Request, settings: Settings) -> set[str]:
    allowed: set[str] = set()
    host_hdr = _normalize_host(request.headers.get("host") or "")
    if host_hdr:
        allowed.add(host_hdr)

    if _is_trusted_peer(request, settings):
        xfh = (request.headers.get("x-forwarded-host") or "").strip()
        if xfh:
            first_host = _normalize_host(xfh.split(",")[0])
            if first_host:
                allowed.add(first_host)
        fwd = (request.headers.get("forwarded") or "").strip()
        if fwd:
            m = re.search(r'(?:^|[;,\s])host=("?)([^";,\s]+)\1', fwd, re.IGNORECASE)
            if m:
                fh = _normalize_host(m.group(2))
                if fh:
                    allowed.add(fh)

    configured = list(getattr(settings, "app_origins", ()) or ())
    if settings.app_origin and settings.app_origin not in configured:
        configured.append(settings.app_origin)
    for raw_origin in configured:
        parsed_app = urlparse(raw_origin)
        norm = _normalize_host(parsed_app.netloc, parsed_app.scheme.lower())
        if norm:
            allowed.add(norm)

    return allowed


def verify_same_origin(
    request: Request, settings: Settings, *, has_verified_csrf: bool = False
) -> None:
    """Reject cross-site state-changing requests via Fetch Metadata (Sec-Fetch-Site) and Origin.

    Compatibility with hardened privacy browsers (LibreWolf, Tor Browser, Firefox RFP, Safari):
    - When `Sec-Fetch-Site` is present and not `same-origin`/`none`, always reject 403.
    - When `Origin: null` is sent on a genuine same-origin POST (e.g., strict referrer/privacy
      mode or redirects), allow ONLY if `Sec-Fetch-Site: same-origin` OR a verified CSRF token
      proves same-origin provenance. Unverified `Origin: null` (sandboxed cross-site iframe) is
      rejected with 403.
    - Default ports (`:443` / `:80`) are normalized before comparing against allowed hosts.
    """
    sfs = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sfs and sfs not in {"same-origin", "none"}:
        raise HTTPException(status_code=403, detail="Cross-site request blocked")

    allowed_hosts = _collect_allowed_hosts(request, settings)
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if origin:
        if origin.lower() == "null":
            if sfs == "same-origin" or has_verified_csrf:
                return
            raise HTTPException(status_code=403, detail="Origin mismatch")

        parsed_origin = urlparse(origin)
        scheme = parsed_origin.scheme.lower()
        norm_origin_host = _normalize_host(parsed_origin.netloc, scheme)
        if scheme not in {"http", "https"} or not norm_origin_host or norm_origin_host not in allowed_hosts:
            raise HTTPException(status_code=403, detail="Origin mismatch")
        return

    # Fallback: if Origin is absent but Referer is present, validate Referer host
    referer = (request.headers.get("referer") or "").strip()
    if referer and sfs != "same-origin":
        parsed_ref = urlparse(referer)
        scheme = parsed_ref.scheme.lower()
        norm_ref_host = _normalize_host(parsed_ref.netloc, scheme)
        if scheme in {"http", "https"} and norm_ref_host and norm_ref_host not in allowed_hosts:
            raise HTTPException(status_code=403, detail="Origin mismatch")


def validate_handle(raw: str) -> str:
    handle = unicodedata.normalize("NFKC", raw or "").strip().lower()
    if not HANDLE_RE.fullmatch(handle):
        raise ValueError("Handle must be 3–30 chars (letters, numbers, ., _, - and start with a letter or number).")
    if handle in RESERVED_HANDLES:
        raise ValueError("That handle is reserved. Please choose another.")
    return handle


def validate_nickname(raw: str) -> tuple[str, str]:
    """Validate and normalize a friendly display nickname. Returns (nickname, casefold_norm)."""
    if raw is None:
        raise ValueError("Nickname is required.")
    norm = unicodedata.normalize("NFKC", raw).strip()
    norm = re.sub(r"\s+", " ", norm)
    if len(norm) < 2 or len(norm) > 32:
        raise ValueError("Nickname must be between 2 and 32 characters.")
    for ch in norm:
        cp = ord(ch)
        if cp in _BIDI_AND_SPOOF_CODEPOINTS:
            raise ValueError("Nickname contains disallowed invisible/bidi control characters.")
        cat = unicodedata.category(ch)
        # Allow standard letters, marks, numbers, punctuation, symbols (incl. emojis), and space.
        # Allow ZWJ (U+200D) and Variation Selector-16 (U+FE0F) for valid emoji sequences.
        if cat in {"Cc", "Cs", "Co", "Cn"}:
            raise ValueError("Nickname contains invalid control characters.")
        if cat == "Cf" and cp not in {0x200D, 0xFE0F}:
            raise ValueError("Nickname contains disallowed formatting characters.")
        if ch in {"\n", "\r", "\t"}:
            raise ValueError("Nickname must be a single line.")
    norm_key = norm.casefold()
    if norm_key in RESERVED_HANDLES:
        raise ValueError("That nickname is reserved. Please choose another.")
    return norm, norm_key


def validate_room_name(raw: str) -> str:
    name = unicodedata.normalize("NFKC", raw or "").strip().lower().replace(" ", "-")
    name = re.sub(r"-{2,}", "-", name).strip("-")
    if not ROOM_RE.fullmatch(name):
        raise ValueError("Room name must be 2–32 characters using lowercase letters, numbers, and hyphens.")
    return name


def validate_passphrase(raw: str) -> str:
    if raw is None:
        raise ValueError("Passphrase is required.")
    if len(raw) < 10:
        raise ValueError("Passphrase must be at least 10 characters long.")
    if len(raw.encode("utf-8")) > 128:
        raise ValueError("Passphrase must be at most 128 bytes.")
    if raw.strip().lower() in _WEAK_PASSPHRASES or len(set(raw)) < 4:
        raise ValueError("Passphrase is too weak. Use a mix of words, numbers, or symbols.")
    return raw


def sanitize_message_text(raw: str, max_len: int) -> str:
    """Clean message text while preserving all valid Unicode emojis and newlines."""
    if raw is None:
        return ""
    cleaned = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    out_chars: list[str] = []
    for ch in cleaned:
        cp = ord(ch)
        if cp in _BIDI_AND_SPOOF_CODEPOINTS:
            continue
        cat = unicodedata.category(ch)
        if cat == "Cc" and ch not in {"\n", "\t"}:
            continue
        out_chars.append(ch)
    result = "".join(out_chars).strip()
    if len(result) > max_len:
        result = result[:max_len]
    return result


def compute_avatar_hue(seed: str) -> int:
    """Deterministic pleasing hue (0..359) for user avatars."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return int.from_bytes(digest[:2], "big") % 360
