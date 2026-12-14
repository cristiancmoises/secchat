"""FastAPI application for SecChat v2 — NIST Level-5 Hybrid Post-Quantum Messenger."""

from __future__ import annotations

import asyncio
import json
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote_plus

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import Settings, load_settings
from app.crypto import (
    CryptoVerificationError,
    ServerCryptoEngine,
    UserPQIdentity,
    generate_user_pq_identity,
    hash_passphrase,
    unwrap_user_vault,
    verify_passphrase,
    wrap_user_vault,
)
from app.db import Database
from app.media import CuratedGifLibrary, MediaValidationError, sanitize_uploaded_gif
from app.realtime import EventBroker
from app.security import (
    SlidingWindowRateLimiter,
    get_client_ip,
    hash_session_token,
    sanitize_message_text,
    validate_handle,
    validate_nickname,
    validate_passphrase,
    validate_room_name,
    verify_same_origin,
)

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


@dataclass
class AuthContext:
    user_id: str
    handle: str
    nickname: str
    avatar_hue: int
    fingerprint_hex: str
    safety_emojis: str
    session_hash: str
    raw_session_token: str
    vault_nonce: bytes
    vault_ct: bytes
    csrf_token: str


def _wants_json(request: Request) -> bool:
    if request.url.path.startswith("/api/"):
        return True
    xrw = (request.headers.get("x-requested-with") or "").lower()
    if xrw == "fetch":
        return True
    accept = (request.headers.get("accept") or "").lower()
    return "application/json" in accept and "text/html" not in accept


_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#0d131a"/>'
    '<path d="M16 5L7 8.5v7c0 5.5 3.8 10.2 9 11.8 5.2-1.6 9-6.3 9-11.8v-7L16 5z" '
    'fill="rgba(45,212,191,0.18)" stroke="#2dd4bf" stroke-width="2" stroke-linejoin="round"/>'
    '<path d="M12.5 16l2.5 2.5 5-5" fill="none" stroke="#2dd4bf" stroke-width="2.2" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside <script type='application/json'>."""
    return (
        json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    crypto = ServerCryptoEngine(cfg.server_secret)
    db = Database(cfg, crypto)
    broker = EventBroker()
    limiter = SlidingWindowRateLimiter()
    curated_gifs = CuratedGifLibrary()
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await db.connect()
        await db.prune_expired_sessions()
        try:
            yield
        finally:
            await db.close()

    app = FastAPI(
        title="SecChat",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.crypto = crypto
    app.state.db = db
    app.state.broker = broker
    app.state.limiter = limiter
    app.state.curated_gifs = curated_gifs

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # ── Security Headers Middleware (OWASP ASVS) ──────────────────────────────

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce

        response: Response = await call_next(request)

        path = request.url.path
        is_media = path.startswith("/api/media/") or path.startswith("/api/gifs/curated/")
        is_static = path.startswith("/static/")

        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )

        if is_media:
            response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        else:
            upgrade = "; upgrade-insecure-requests" if cfg.cookie_secure else ""
            response.headers["Content-Security-Policy"] = (
                f"default-src 'self'; "
                f"script-src 'self' 'nonce-{nonce}'; "
                f"style-src 'self' 'nonce-{nonce}'; "
                f"img-src 'self' blob: data:; "
                f"connect-src 'self'; "
                f"font-src 'self'; "
                f"frame-ancestors 'none'; "
                f"base-uri 'self'; "
                f"form-action 'self'; "
                f"object-src 'none'"
                f"{upgrade}"
            )

        if is_static:
            response.headers.setdefault("Cache-Control", "public, max-age=3600")
        elif not is_media and not path.endswith("/stream"):
            response.headers.setdefault("Cache-Control", "no-store, max-age=0")

        return response

    # ── Helpers: Rate Limit, Auth & CSRF ──────────────────────────────────────

    def enforce_rate_limit(request: Request, action: str, limit: int, window_s: int, extra_key: str = "") -> None:
        ip = get_client_ip(request, cfg.trusted_proxies)
        key = f"{action}:{ip}" + (f":{extra_key}" if extra_key else "")
        allowed, retry_after = limiter.check(key, limit, window_s)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Too many requests. Please try again in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

    def set_session_cookie(response: Response, raw_token: str) -> None:
        response.set_cookie(
            key=cfg.cookie_name,
            value=raw_token,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="strict",
            path="/",
            max_age=cfg.session_ttl_seconds,
        )

    def clear_session_cookie(response: Response) -> None:
        response.delete_cookie(
            key=cfg.cookie_name,
            path="/",
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="strict",
        )

    async def get_optional_auth(request: Request) -> AuthContext | None:
        raw_token = request.cookies.get(cfg.cookie_name)
        if not raw_token or len(raw_token) < 20 or len(raw_token) > 256:
            return None
        try:
            shash = hash_session_token(raw_token)
        except UnicodeEncodeError:
            return None
        row = await db.get_session(shash)
        if not row:
            return None
        return AuthContext(
            user_id=str(row["user_id"]),
            handle=str(row["handle"]),
            nickname=str(row["nickname"]),
            avatar_hue=int(row["avatar_hue"]),
            fingerprint_hex=str(row["fingerprint_hex"]),
            safety_emojis=str(row["safety_emojis"]),
            session_hash=shash,
            raw_session_token=raw_token,
            vault_nonce=bytes(row["vault_nonce"]),
            vault_ct=bytes(row["vault_ct"]),
            csrf_token=crypto.derive_csrf_token(shash),
        )

    async def require_auth(request: Request) -> AuthContext:
        ctx = await get_optional_auth(request)
        if ctx is None:
            if _wants_json(request):
                raise HTTPException(status_code=401, detail="Authentication required")
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return ctx

    def verify_csrf(request: Request, auth: AuthContext, form_csrf: str | None = None) -> None:
        token = request.headers.get("x-csrf-token") or form_csrf
        if not crypto.verify_csrf_token(auth.session_hash, token):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
        verify_same_origin(request, cfg, has_verified_csrf=True)

    auth_csrf_cookie_name = "__Host-secchat_csrf" if cfg.cookie_secure else "secchat_csrf"

    def issue_auth_csrf_token() -> tuple[str, str]:
        """Create a double-submit signed pre-auth CSRF token pair (cookie_val, form_val)."""
        nonce = secrets.token_hex(16)
        sig = crypto.derive_csrf_token("preauth:" + nonce)
        return nonce, sig

    def check_preauth_origin_and_csrf(request: Request, form_auth_csrf: str) -> None:
        cookie_nonce = request.cookies.get(auth_csrf_cookie_name) or ""
        csrf_ok = bool(
            cookie_nonce
            and form_auth_csrf
            and len(cookie_nonce) == 32
            and crypto.verify_csrf_token("preauth:" + cookie_nonce, form_auth_csrf)
        )
        verify_same_origin(request, cfg, has_verified_csrf=csrf_ok)

    def unwrap_auth_identity(auth: AuthContext) -> UserPQIdentity:
        try:
            return crypto.unwrap_for_session(
                auth.vault_nonce,
                auth.vault_ct,
                auth.raw_session_token,
                auth.user_id,
                auth.session_hash,
            )
        except CryptoVerificationError as exc:
            raise HTTPException(status_code=401, detail="Session cryptographic vault invalid") from exc

    def base_ctx(request: Request, auth: AuthContext | None = None, **extra: Any) -> dict[str, Any]:
        return {
            "request": request,
            "csp_nonce": getattr(request.state, "csp_nonce", ""),
            "auth": auth,
            "csrf_token": auth.csrf_token if auth else "",
            "pq_report": crypto.self_test_report,
            **extra,
        }

    # ── Healthcheck & Favicon ─────────────────────────────────────────────────

    @app.api_route("/healthz", methods=["GET", "HEAD"])
    async def healthz():
        return {
            "status": "ok",
            "protocol": crypto.self_test_report["protocol_version"],
            "nist_level": crypto.self_test_report["nist_level"],
            "pq_self_test": crypto.self_test_report["passed"],
        }

    @app.get("/favicon.ico")
    async def favicon():
        return Response(
            content=_FAVICON_SVG,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    # ── Auth Routes ───────────────────────────────────────────────────────────

    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    async def index(request: Request):
        auth = await get_optional_auth(request)
        if not auth:
            return RedirectResponse("/login", status_code=302)
        return RedirectResponse("/rooms", status_code=302)

    @app.api_route("/login", methods=["GET", "HEAD"], response_class=HTMLResponse)
    async def login_page(
        request: Request,
        error: str = "",
        notice: str = "",
        tab: str = "signin",
    ):
        auth = await get_optional_auth(request)
        if auth:
            return RedirectResponse("/rooms", status_code=302)
        notice_map = {
            "account_deleted": "Your account, PQ keys, messages, and uploaded GIFs have been permanently erased.",
            "signed_out": "You have signed out safely.",
        }
        cookie_nonce, form_sig = issue_auth_csrf_token()
        resp = templates.TemplateResponse(
            request=request,
            name="login.html",
            context=base_ctx(
                request,
                error=error[:160],
                notice=notice_map.get(notice, ""),
                active_tab="register" if tab == "register" else "signin",
                auth_csrf=form_sig,
            ),
        )
        resp.set_cookie(
            key=auth_csrf_cookie_name,
            value=cookie_nonce,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="strict",
            path="/",
            max_age=3600,
        )
        return resp

    @app.get("/register")
    async def register_get_redirect():
        return RedirectResponse("/login?tab=register", status_code=302)

    @app.post("/register")
    async def register(
        request: Request,
        handle: str = Form(...),
        nickname: str = Form(default=""),
        password: str = Form(...),
        password_confirm: str = Form(default=""),
        auth_csrf: str = Form(default=""),
    ):
        check_preauth_origin_and_csrf(request, auth_csrf)
        enforce_rate_limit(request, "register", limit=8, window_s=300)

        def fail(msg: str) -> Response:
            if _wants_json(request):
                return JSONResponse({"error": msg}, status_code=400)
            return RedirectResponse(f"/login?tab=register&error={quote_plus(msg)}", status_code=303)

        try:
            clean_handle = validate_handle(handle)
            raw_nick = nickname.strip() if nickname.strip() else clean_handle
            clean_nick, nick_norm = validate_nickname(raw_nick)
            clean_pass = validate_passphrase(password)
        except ValueError as exc:
            return fail(str(exc))

        if password_confirm and password_confirm != clean_pass:
            return fail("Passphrases do not match.")

        if await db.count_users() >= cfg.max_users:
            return fail("Server registration capacity reached.")

        if await db.get_user_by_handle(clean_handle):
            return fail("That handle is already taken. Try signing in or pick another.")
        if await db.nickname_taken(nick_norm):
            return fail("That nickname is already in use. Please choose another.")

        user_id = secrets.token_hex(16)

        # Offload Argon2id + ML-KEM-1024/ML-DSA-87 keygen to threadpool so event loop stays snappy
        def _provision_identity() -> tuple[str, bytes, bytes, bytes, UserPQIdentity]:
            auth_hash = hash_passphrase(clean_pass)
            identity = generate_user_pq_identity()
            vault_salt, vault_nonce, vault_ct = wrap_user_vault(identity, clean_pass, user_id)
            return auth_hash, vault_salt, vault_nonce, vault_ct, identity

        auth_hash, vault_salt, vault_nonce, vault_ct, identity = await asyncio.to_thread(
            _provision_identity
        )

        try:
            await db.create_user(
                user_id=user_id,
                handle=clean_handle,
                nickname=clean_nick,
                nickname_norm=nick_norm,
                auth_hash=auth_hash,
                vault_salt=vault_salt,
                vault_nonce=vault_nonce,
                vault_ct=vault_ct,
                identity=identity,
            )
        except Exception:
            return fail("Handle or nickname was just claimed. Please try another.")

        raw_sid = secrets.token_urlsafe(32)
        shash = hash_session_token(raw_sid)
        s_nonce, s_ct = crypto.wrap_for_session(identity, raw_sid, user_id, shash)
        ua = (request.headers.get("user-agent") or "")[:80]
        await db.create_session(
            session_hash=shash,
            user_id=user_id,
            vault_nonce=s_nonce,
            vault_ct=s_ct,
            user_agent_short=ua,
        )

        resp: Response = (
            JSONResponse({"ok": True, "redirect": "/rooms"}, status_code=201)
            if _wants_json(request)
            else RedirectResponse("/rooms", status_code=303)
        )
        set_session_cookie(resp, raw_sid)
        return resp

    @app.post("/login")
    async def login(
        request: Request,
        handle: str = Form(default=""),
        username: str = Form(default=""),
        password: str = Form(...),
        auth_csrf: str = Form(default=""),
    ):
        check_preauth_origin_and_csrf(request, auth_csrf)
        raw_identifier = (handle or username).strip().lower()
        enforce_rate_limit(request, "login_ip", limit=15, window_s=300)
        if raw_identifier:
            enforce_rate_limit(request, "login_acct", limit=8, window_s=300, extra_key=raw_identifier[:32])

        def fail() -> Response:
            msg = "Invalid handle or passphrase."
            if _wants_json(request):
                return JSONResponse({"error": msg}, status_code=401)
            return RedirectResponse(f"/login?error={quote_plus(msg)}", status_code=303)

        user_row = await db.get_user_by_handle(raw_identifier) if raw_identifier else None
        stored_hash = str(user_row["auth_hash"]) if user_row else None

        ok, needs_rehash = await asyncio.to_thread(verify_passphrase, stored_hash, password)
        if not ok or not user_row:
            return fail()

        user_id = str(user_row["user_id"])
        try:
            identity = await asyncio.to_thread(
                unwrap_user_vault,
                password,
                bytes(user_row["vault_salt"]),
                bytes(user_row["vault_nonce"]),
                bytes(user_row["vault_ct"]),
                user_id,
            )
        except CryptoVerificationError:
            return fail()

        if needs_rehash:
            new_hash = await asyncio.to_thread(hash_passphrase, password)
            await db.update_user_auth_hash(user_id, new_hash)

        raw_sid = secrets.token_urlsafe(32)
        shash = hash_session_token(raw_sid)
        s_nonce, s_ct = crypto.wrap_for_session(identity, raw_sid, user_id, shash)
        ua = (request.headers.get("user-agent") or "")[:80]
        await db.create_session(
            session_hash=shash,
            user_id=user_id,
            vault_nonce=s_nonce,
            vault_ct=s_ct,
            user_agent_short=ua,
        )

        resp: Response = (
            JSONResponse({"ok": True, "redirect": "/rooms"})
            if _wants_json(request)
            else RedirectResponse("/rooms", status_code=303)
        )
        set_session_cookie(resp, raw_sid)
        return resp

    @app.post("/logout")
    async def logout(
        request: Request,
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        await db.delete_session(auth.session_hash)
        resp = RedirectResponse("/login?notice=signed_out", status_code=303)
        clear_session_cookie(resp)
        return resp

    # ── Rooms Routes ──────────────────────────────────────────────────────────

    @app.get("/rooms", response_class=HTMLResponse)
    async def rooms_page(
        request: Request,
        error: str = "",
        auth: AuthContext = Depends(require_auth),
    ):
        room_list = await db.list_rooms()
        for r in room_list:
            r["online_count"] = broker.active_count(str(r["room_id"]))
        return templates.TemplateResponse(
            request=request,
            name="rooms.html",
            context=base_ctx(request, auth, rooms=room_list, error=error[:160]),
        )

    @app.post("/rooms/create")
    async def create_room_route(
        request: Request,
        room_name: str = Form(...),
        description: str = Form(default=""),
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        enforce_rate_limit(request, "room_create", limit=10, window_s=300, extra_key=auth.user_id)

        try:
            clean_name = validate_room_name(room_name)
        except ValueError as exc:
            return RedirectResponse(f"/rooms?error={quote_plus(str(exc))}", status_code=303)

        existing = await db.get_room(clean_name)
        if not existing:
            if await db.count_rooms() >= cfg.max_rooms:
                return RedirectResponse("/rooms?error=Maximum+room+limit+reached", status_code=303)
            clean_desc = sanitize_message_text(description, 120)
            await db.create_room(clean_name, clean_desc, auth.user_id)

        return RedirectResponse(f"/chat/{clean_name}", status_code=303)

    # ── Chat Routes ───────────────────────────────────────────────────────────

    @app.get("/chat/{room}", response_class=HTMLResponse)
    async def chat_page(
        request: Request,
        room: str,
        error: str = "",
        auth: AuthContext = Depends(require_auth),
    ):
        try:
            clean_room = validate_room_name(room)
        except ValueError:
            return RedirectResponse("/rooms?error=Invalid+room+name", status_code=303)

        room_obj = await db.get_room(clean_room)
        if not room_obj:
            if await db.count_rooms() >= cfg.max_rooms:
                return RedirectResponse("/rooms?error=Room+not+found", status_code=303)
            room_obj = await db.create_room(clean_room, "", auth.user_id)

        rooms_list = await db.list_rooms()
        for r in rooms_list:
            r["online_count"] = broker.active_count(str(r["room_id"]))

        messages = await db.list_messages(clean_room, limit=80)
        curated_list = curated_gifs.list_metadata()
        boot_payload = {
            "csrf": auth.csrf_token,
            "room": clean_room,
            "user_id": auth.user_id,
            "nickname": auth.nickname,
            "messages": messages,
            "curated_gifs": curated_list,
            "max_msg_len": cfg.max_msg_len,
            "max_gif_mb": cfg.max_gif_bytes // (1024 * 1024),
        }
        return templates.TemplateResponse(
            request=request,
            name="chat.html",
            context=base_ctx(
                request,
                auth,
                room=room_obj,
                rooms=rooms_list,
                messages=messages,
                boot_json=_safe_json_for_script(boot_payload),
                curated_gifs=curated_list,
                max_msg_len=cfg.max_msg_len,
                max_gif_mb=cfg.max_gif_bytes // (1024 * 1024),
                error=error[:160],
            ),
        )

    @app.post("/chat/{room}/send")
    async def send_message_form(
        request: Request,
        room: str,
        message: str = Form(...),
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        """Progressive-enhancement HTML form fallback for no-JS browsers."""
        verify_csrf(request, auth, csrf_token)
        enforce_rate_limit(request, "msg", limit=40, window_s=60, extra_key=auth.user_id)

        clean_room = validate_room_name(room)
        if not await db.get_room(clean_room):
            raise HTTPException(status_code=404, detail="Room not found")

        text = sanitize_message_text(message, cfg.max_msg_len)
        if not text:
            return RedirectResponse(f"/chat/{clean_room}", status_code=303)

        identity = unwrap_auth_identity(auth)
        rendered, rotated = await db.store_message(
            room_id=clean_room,
            author_uid=auth.user_id,
            author_identity=identity,
            content_type="text",
            payload={"text": text},
        )
        if rotated:
            await broker.publish(clean_room, "epoch_rotated", rotated)
        await broker.publish(clean_room, "message", rendered)
        return RedirectResponse(f"/chat/{clean_room}", status_code=303)

    @app.post("/api/chat/{room}/messages")
    async def api_send_message(
        request: Request,
        room: str,
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth)
        enforce_rate_limit(request, "msg", limit=40, window_s=60, extra_key=auth.user_id)

        try:
            clean_room = validate_room_name(room)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if not await db.get_room(clean_room):
            raise HTTPException(status_code=404, detail="Room not found")

        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")

        e2ee = body.get("e2ee")
        curated_slug = str(body.get("curated_gif") or "").strip().lower()
        caption = sanitize_message_text(str(body.get("text") or ""), cfg.max_msg_len)

        if e2ee is not None:
            # Optional zero-knowledge client-side AES-256-GCM envelope stacked inside PQ layer
            if not isinstance(e2ee, dict):
                raise HTTPException(status_code=400, detail="Invalid E2EE envelope")
            iv = str(e2ee.get("iv") or "")
            ct = str(e2ee.get("ct") or "")
            salt = str(e2ee.get("salt") or "")
            kind = str(e2ee.get("kind") or "text")
            if kind not in {"text", "gif"} or not iv or not ct or not salt or len(ct) > 7_000_000:
                raise HTTPException(status_code=400, detail="Malformed or oversized E2EE envelope")
            content_type = "e2ee"
            payload: dict[str, Any] = {
                "e2ee": {
                    "alg": "AES-256-GCM",
                    "kdf": "PBKDF2-SHA-512-600k",
                    "kind": kind,
                    "iv": iv[:64],
                    "salt": salt[:64],
                    "ct": ct,
                }
            }
        elif curated_slug:
            gif = curated_gifs.get(curated_slug)
            if not gif:
                raise HTTPException(status_code=400, detail="Unknown reaction GIF")
            content_type = "curated_gif"
            payload = {
                "curated_gif": {
                    "slug": gif.slug,
                    "title": gif.title,
                    "url": f"/api/gifs/curated/{gif.slug}.gif",
                    "width": gif.width,
                    "height": gif.height,
                },
                "text": caption[:300],
            }
        else:
            if not caption:
                raise HTTPException(status_code=400, detail="Message cannot be empty")
            content_type = "text"
            payload = {"text": caption}

        identity = unwrap_auth_identity(auth)
        rendered, rotated = await db.store_message(
            room_id=clean_room,
            author_uid=auth.user_id,
            author_identity=identity,
            content_type=content_type,
            payload=payload,
        )
        if rotated:
            await broker.publish(clean_room, "epoch_rotated", rotated)
        await broker.publish(clean_room, "message", rendered)
        return JSONResponse({"ok": True, "message": rendered}, status_code=201)

    @app.post("/api/chat/{room}/gif")
    async def api_upload_gif(
        request: Request,
        room: str,
        file: UploadFile = File(...),
        caption: str = Form(default=""),
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        enforce_rate_limit(request, "gif_upload", limit=12, window_s=60, extra_key=auth.user_id)

        try:
            clean_room = validate_room_name(room)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if not await db.get_room(clean_room):
            raise HTTPException(status_code=404, detail="Room not found")

        raw = await file.read(cfg.max_gif_bytes + 1)
        if len(raw) > cfg.max_gif_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"GIF exceeds maximum size of {cfg.max_gif_bytes // (1024 * 1024)} MiB.",
            )

        try:
            sanitized = await asyncio.to_thread(
                sanitize_uploaded_gif,
                raw,
                max_bytes=cfg.max_gif_bytes,
                max_dim=cfg.max_gif_dim,
                max_frames=cfg.max_gif_frames,
            )
        except MediaValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        media_meta = await db.store_encrypted_media(
            room_id=clean_room,
            author_uid=auth.user_id,
            mime_type=sanitized.mime_type,
            width=sanitized.width,
            height=sanitized.height,
            frame_count=sanitized.frame_count,
            raw_bytes=sanitized.data,
        )
        clean_caption = sanitize_message_text(caption, 300)
        identity = unwrap_auth_identity(auth)
        rendered, rotated = await db.store_message(
            room_id=clean_room,
            author_uid=auth.user_id,
            author_identity=identity,
            content_type="gif",
            payload={
                "gif": media_meta,
                "text": clean_caption,
            },
            media_id=media_meta["media_id"],
        )
        if rotated:
            await broker.publish(clean_room, "epoch_rotated", rotated)
        await broker.publish(clean_room, "message", rendered)
        return JSONResponse({"ok": True, "message": rendered}, status_code=201)

    @app.delete("/api/chat/{room}/messages/{msg_id}")
    async def api_delete_message(
        request: Request,
        room: str,
        msg_id: str,
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth)
        clean_room = validate_room_name(room)
        if not msg_id.isalnum() or len(msg_id) > 64:
            raise HTTPException(status_code=400, detail="Invalid message ID")
        deleted = await db.delete_message(clean_room, msg_id, auth.user_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Message not found or not owned by you")
        await broker.publish(clean_room, "message_deleted", {"id": msg_id, "room": clean_room})
        return JSONResponse({"ok": True, "id": msg_id})

    @app.post("/api/chat/{room}/rekey")
    async def api_rekey_room(
        request: Request,
        room: str,
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth)
        enforce_rate_limit(request, "rekey", limit=6, window_s=300, extra_key=f"{auth.user_id}:{room}")
        clean_room = validate_room_name(room)
        if not await db.get_room(clean_room):
            raise HTTPException(status_code=404, detail="Room not found")
        rotated = await db.rotate_room_epoch(clean_room)
        await broker.publish(clean_room, "epoch_rotated", rotated)
        return JSONResponse({"ok": True, "epoch": rotated})

    @app.get("/api/chat/{room}/stream")
    async def api_chat_stream(
        request: Request,
        room: str,
        auth: AuthContext = Depends(require_auth),
    ):
        clean_room = validate_room_name(room)
        if not await db.get_room(clean_room):
            raise HTTPException(status_code=404, detail="Room not found")

        last_id_hdr = request.headers.get("last-event-id")
        last_eid: int | None = int(last_id_hdr) if last_id_hdr and last_id_hdr.isdigit() else None
        q, replay = broker.subscribe(clean_room, last_eid)
        await broker.publish(
            clean_room, "presence", {"room": clean_room, "online": broker.active_count(clean_room)}
        )

        async def event_gen():
            try:
                yield "retry: 2500\n\n"
                for eid, etype, data in replay:
                    yield f"id: {eid}\nevent: {etype}\ndata: {data}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        eid, etype, data = await asyncio.wait_for(q.get(), timeout=20.0)
                        yield f"id: {eid}\nevent: {etype}\ndata: {data}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                broker.unsubscribe(clean_room, q)
                await broker.publish(
                    clean_room,
                    "presence",
                    {"room": clean_room, "online": broker.active_count(clean_room)},
                )

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    # ── Media & Curated GIF Endpoints ─────────────────────────────────────────

    @app.get("/api/gifs/curated")
    async def api_curated_gifs(q: str = "", auth: AuthContext = Depends(require_auth)):
        return JSONResponse({"items": curated_gifs.list_metadata(q[:40])})

    @app.get("/api/gifs/curated/{slug}.gif")
    async def api_curated_gif_bytes(
        request: Request, slug: str, auth: AuthContext = Depends(require_auth)
    ):
        gif = curated_gifs.get(slug.lower())
        if not gif:
            raise HTTPException(status_code=404, detail="Reaction GIF not found")
        if request.headers.get("if-none-match") == gif.etag:
            return Response(status_code=304, headers={"ETag": gif.etag})
        return Response(
            content=gif.data,
            media_type="image/gif",
            headers={
                "ETag": gif.etag,
                "Cache-Control": "private, max-age=86400",
                "Content-Disposition": f'inline; filename="{gif.slug}.gif"',
            },
        )

    @app.get("/api/media/{room}/{media_id}")
    async def api_get_media(
        room: str,
        media_id: str,
        auth: AuthContext = Depends(require_auth),
    ):
        try:
            clean_room = validate_room_name(room)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid room") from exc
        if not media_id.isalnum() or len(media_id) != 32:
            raise HTTPException(status_code=400, detail="Invalid media ID")

        try:
            loaded = await db.load_decrypted_media(clean_room, media_id)
        except CryptoVerificationError as exc:
            raise HTTPException(status_code=410, detail="Encrypted media unavailable or key retired") from exc

        if not loaded:
            raise HTTPException(status_code=404, detail="Media not found")
        raw, mime_type = loaded
        ext = "webp" if mime_type == "image/webp" else "gif"
        return Response(
            content=raw,
            media_type=mime_type,
            headers={
                "Cache-Control": "private, no-store, max-age=0",
                "Content-Disposition": f'inline; filename="secchat-{media_id[:8]}.{ext}"',
            },
        )

    # ── Account, Nickname Change & Complete Cryptographic Deletion ────────────

    @app.get("/account", response_class=HTMLResponse)
    async def account_page(
        request: Request,
        error: str = "",
        success: str = "",
        auth: AuthContext = Depends(require_auth),
    ):
        session_count = await db.count_user_sessions(auth.user_id)
        rooms_list = await db.list_rooms()
        return templates.TemplateResponse(
            request=request,
            name="account.html",
            context=base_ctx(
                request,
                auth,
                rooms=rooms_list,
                session_count=session_count,
                error=error[:200],
                success=success[:200],
            ),
        )

    @app.post("/account/nickname")
    async def update_nickname_route(
        request: Request,
        nickname: str = Form(...),
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        enforce_rate_limit(request, "nickname", limit=6, window_s=3600, extra_key=auth.user_id)

        def fail(msg: str, code: int = 400) -> Response:
            if _wants_json(request):
                return JSONResponse({"error": msg}, status_code=code)
            return RedirectResponse(f"/account?error={quote_plus(msg)}", status_code=303)

        try:
            clean_nick, nick_norm = validate_nickname(nickname)
        except ValueError as exc:
            return fail(str(exc))

        if clean_nick == auth.nickname:
            if _wants_json(request):
                return JSONResponse({"ok": True, "nickname": clean_nick})
            return RedirectResponse("/account?success=Nickname+unchanged.", status_code=303)

        if await db.nickname_taken(nick_norm, exclude_user_id=auth.user_id):
            return fail("That nickname is already taken by another user.", code=409)

        try:
            await db.update_nickname(auth.user_id, clean_nick, nick_norm)
        except Exception:
            return fail("That nickname is already taken by another user.", code=409)

        # Broadcast live nickname update across all active rooms
        await broker.publish_all_active(
            "user_renamed",
            {"user_id": auth.user_id, "nickname": clean_nick, "handle": auth.handle},
        )

        if _wants_json(request):
            return JSONResponse({"ok": True, "nickname": clean_nick})
        return RedirectResponse("/account?success=Nickname+updated+across+all+rooms.", status_code=303)

    @app.post("/account/passphrase")
    async def change_passphrase_route(
        request: Request,
        current_password: str = Form(...),
        new_password: str = Form(...),
        new_password_confirm: str = Form(...),
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        enforce_rate_limit(request, "passphrase", limit=5, window_s=900, extra_key=auth.user_id)

        def fail(msg: str) -> Response:
            return RedirectResponse(f"/account?error={quote_plus(msg)}", status_code=303)

        if new_password != new_password_confirm:
            return fail("New passphrases do not match.")
        try:
            clean_new = validate_passphrase(new_password)
        except ValueError as exc:
            return fail(str(exc))

        user_row = await db.get_user_by_id(auth.user_id)
        if not user_row:
            return RedirectResponse("/login", status_code=303)

        ok, _ = await asyncio.to_thread(verify_passphrase, str(user_row["auth_hash"]), current_password)
        if not ok:
            return fail("Current passphrase is incorrect.")

        try:
            identity = await asyncio.to_thread(
                unwrap_user_vault,
                current_password,
                bytes(user_row["vault_salt"]),
                bytes(user_row["vault_nonce"]),
                bytes(user_row["vault_ct"]),
                auth.user_id,
            )
        except CryptoVerificationError:
            return fail("Unable to unlock PQ identity vault with current passphrase.")

        def _rewrap() -> tuple[str, bytes, bytes, bytes]:
            new_hash = hash_passphrase(clean_new)
            salt, nonce, ct = wrap_user_vault(identity, clean_new, auth.user_id)
            return new_hash, salt, nonce, ct

        new_hash, new_salt, new_nonce, new_ct = await asyncio.to_thread(_rewrap)
        await db.update_user_passphrase_and_vault(
            user_id=auth.user_id,
            auth_hash=new_hash,
            vault_salt=new_salt,
            vault_nonce=new_nonce,
            vault_ct=new_ct,
        )

        # Rotate session & revoke all other sessions for forward safety
        await db.delete_all_user_sessions(auth.user_id)
        raw_sid = secrets.token_urlsafe(32)
        shash = hash_session_token(raw_sid)
        s_nonce, s_ct = crypto.wrap_for_session(identity, raw_sid, auth.user_id, shash)
        await db.create_session(
            session_hash=shash,
            user_id=auth.user_id,
            vault_nonce=s_nonce,
            vault_ct=s_ct,
            user_agent_short=(request.headers.get("user-agent") or "")[:80],
        )

        resp = RedirectResponse(
            "/account?success=Passphrase+rotated+and+PQ+vault+re-encrypted.+Other+sessions+signed+out.",
            status_code=303,
        )
        set_session_cookie(resp, raw_sid)
        return resp

    @app.post("/account/sessions/revoke-others")
    async def revoke_other_sessions_route(
        request: Request,
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        removed = await db.delete_other_sessions(auth.user_id, auth.session_hash)
        msg = f"Signed out {removed} other session(s)." if removed else "No other active sessions found."
        return RedirectResponse(f"/account?success={quote_plus(msg)}", status_code=303)

    @app.post("/account/delete")
    async def delete_account_route(
        request: Request,
        current_password: str = Form(...),
        confirm_phrase: str = Form(...),
        csrf_token: str = Form(default=""),
        auth: AuthContext = Depends(require_auth),
    ):
        verify_csrf(request, auth, csrf_token)
        enforce_rate_limit(request, "delete_account", limit=5, window_s=900, extra_key=auth.user_id)

        def fail(msg: str, code: int = 400) -> Response:
            if _wants_json(request):
                return JSONResponse({"error": msg}, status_code=code)
            return RedirectResponse(f"/account?error={quote_plus(msg)}", status_code=303)

        if confirm_phrase.strip() != "DELETE":
            return fail("Type DELETE in uppercase to confirm permanent account and data erasure.")

        user_row = await db.get_user_by_id(auth.user_id)
        if not user_row:
            resp = RedirectResponse("/login", status_code=303)
            clear_session_cookie(resp)
            return resp

        ok, _ = await asyncio.to_thread(verify_passphrase, str(user_row["auth_hash"]), current_password)
        if not ok:
            return fail("Passphrase is incorrect. Account was not deleted.", code=403)

        erasure = await db.delete_user_and_all_data(auth.user_id)
        broker.purge_user_history(auth.user_id)

        # Notify live tabs to purge deleted user's messages immediately (opaque user_id only, zero PII)
        await broker.publish_all_active("user_deleted", {"user_id": auth.user_id})
        for rot in erasure["rotated_rooms"]:
            await broker.publish(str(rot["room_id"]), "epoch_rotated", rot)

        resp: Response = (
            JSONResponse(
                {
                    "ok": True,
                    "deleted_messages": erasure["deleted_messages"],
                    "deleted_media": erasure["deleted_media"],
                    "rotated_rooms": len(erasure["rotated_rooms"]),
                }
            )
            if _wants_json(request)
            else RedirectResponse("/login?notice=account_deleted", status_code=303)
        )
        clear_session_cookie(resp)
        return resp

    # ── Crypto Spec & Live Self-Test Dashboard ────────────────────────────────

    @app.api_route("/crypto-info", methods=["GET", "HEAD"], response_class=HTMLResponse)
    async def crypto_info(request: Request):
        auth = await get_optional_auth(request)
        rooms_list = await db.list_rooms() if auth else []
        return templates.TemplateResponse(
            request=request,
            name="crypto.html",
            context=base_ctx(request, auth, rooms=rooms_list),
        )

    return app


# Default ASGI entrypoint (`uvicorn main:app` or `uvicorn app.main:app`)
def _default_app() -> FastAPI:
    return create_app()
