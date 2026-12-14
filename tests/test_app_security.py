"""End-to-end security, emoji/GIF, nickname update, and cryptographic erasure tests."""

from __future__ import annotations

import io
import re

from PIL import Image


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([0-9a-f]{64})"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


def _make_gif_bytes() -> bytes:
    frames = [Image.new("RGB", (40, 30), (10, 140 + i * 30, 180)) for i in range(3)]
    buf = io.BytesIO()
    frames[0].save(buf, format="GIF", save_all=True, append_images=frames[1:], duration=60, loop=0)
    return buf.getvalue()


def _register_and_get_csrf(client, handle: str, nickname: str, password: str) -> str:
    r = client.post(
        "/register",
        data={
            "handle": handle,
            "nickname": nickname,
            "password": password,
            "password_confirm": password,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/rooms"
    rooms = client.get("/rooms")
    assert rooms.status_code == 200
    return _extract_csrf(rooms.text)


def test_healthz_and_security_headers(client):
    h = client.get("/healthz")
    assert h.status_code == 200
    data = h.json()
    assert data["status"] == "ok"
    assert data["nist_level"] == 5
    assert data["pq_self_test"] is True

    r1 = client.get("/login")
    r2 = client.get("/login")
    assert r1.status_code == 200
    assert r1.headers["x-frame-options"] == "DENY"
    assert r1.headers["x-content-type-options"] == "nosniff"
    assert r1.headers["referrer-policy"] == "same-origin"
    assert "strict-transport-security" in r1.headers
    assert "no-store" in r1.headers["cache-control"]

    # HEAD & favicon & GET /register redirect
    assert client.head("/healthz").status_code == 200
    assert client.head("/login").status_code == 200
    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    assert "svg" in fav.headers["content-type"]
    reg_get = client.get("/register", follow_redirects=False)
    assert reg_get.status_code == 302
    assert reg_get.headers["location"] == "/login?tab=register"

    csp1 = r1.headers["content-security-policy"]
    csp2 = r2.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp1
    assert "object-src 'none'" in csp1
    assert "fonts.googleapis.com" not in r1.text
    assert csp1 != csp2  # Unique CSPRNG nonce per request


def test_csrf_and_cross_origin_protection(client):
    csrf = _register_and_get_csrf(client, "alice_sec", "Alice 🛡️", "QuantumSafePass#2026")

    # Missing CSRF token rejected
    r = client.post("/api/chat/general/messages", json={"text": "hello"})
    assert r.status_code == 403

    # Cross-site Sec-Fetch-Site rejected even with valid CSRF token
    r2 = client.post(
        "/api/chat/general/messages",
        json={"text": "hello"},
        headers={"X-CSRF-Token": csrf, "Sec-Fetch-Site": "cross-site"},
    )
    assert r2.status_code == 403

    # Foreign Origin rejected even with Sec-Fetch-Site: same-origin
    r3 = client.post(
        "/api/chat/general/messages",
        json={"text": "hello"},
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"},
    )
    assert r3.status_code == 403

    # Privacy browsers (LibreWolf/Tor/Firefox/Safari) sending Origin: null on same-origin POST
    r_null_same = client.post(
        "/api/chat/general/messages",
        json={"text": "privacy browser ok"},
        headers={"X-CSRF-Token": csrf, "Origin": "null", "Sec-Fetch-Site": "same-origin"},
    )
    assert r_null_same.status_code == 201

    # Explicit default port (:80 / :443) normalized cleanly
    r_port = client.post(
        "/api/chat/general/messages",
        json={"text": "default port ok"},
        headers={"X-CSRF-Token": csrf, "Origin": "http://testserver:80", "Sec-Fetch-Site": "same-origin"},
    )
    assert r_port.status_code == 201


def test_preauth_origin_null_privacy_browsers_vs_cross_site_attack(client):
    # 1. Unverified Origin: null WITHOUT Sec-Fetch-Site and WITHOUT auth_csrf is blocked (403)
    bad_null = client.post(
        "/register",
        data={"handle": "attacker1", "password": "ValidPassword#2026", "password_confirm": "ValidPassword#2026"},
        headers={"Origin": "null"},
        follow_redirects=False,
    )
    assert bad_null.status_code == 403

    # 2. Privacy browser sending Origin: null WITH Sec-Fetch-Site: same-origin succeeds
    ok_sfs = client.post(
        "/register",
        data={"handle": "librewolf_usr", "nickname": "LibreWolf 🦊", "password": "ValidPassword#2026", "password_confirm": "ValidPassword#2026"},
        headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        follow_redirects=False,
    )
    assert ok_sfs.status_code == 303
    assert ok_sfs.headers["location"] == "/rooms"

    # 3. Older privacy browser sending Origin: null WITHOUT Sec-Fetch-Site succeeds with valid auth_csrf
    client.cookies.clear()
    login_page = client.get("/login?tab=register")
    assert login_page.status_code == 200
    m = re.search(r'name="auth_csrf"\s+value="([0-9a-f]{64})"', login_page.text)
    assert m, "auth_csrf hidden input missing on /login"
    ok_csrf = client.post(
        "/register",
        data={
            "handle": "tor_privacy",
            "nickname": "Tor User 🛡️",
            "password": "ValidPassword#2026",
            "password_confirm": "ValidPassword#2026",
            "auth_csrf": m.group(1),
        },
        headers={"Origin": "null"},
        follow_redirects=False,
    )
    assert ok_csrf.status_code == 303
    assert ok_csrf.headers["location"] == "/rooms"


def test_emojis_gifs_xss_safety_rekey_and_nickname_update(client):
    csrf = _register_and_get_csrf(client, "bob_pq", "Bob Initial", "StrongPassphrase!2026")

    # 1. Send Unicode emoji + XSS probe text
    xss_and_emoji = "Hello 👨‍👩‍👧‍👦 🛡️🔥 </script><img src=x onerror=alert(1)>"
    r = client.post(
        "/api/chat/general/messages",
        json={"text": xss_and_emoji},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201
    msg = r.json()["message"]
    assert msg["pq_verified"] is True
    assert msg["payload"]["text"] == xss_and_emoji

    # Chat page escapes </script> inside boot JSON cleanly
    chat_html = client.get("/chat/general")
    assert chat_html.status_code == 200
    assert "</script><img" not in chat_html.text

    # 2. Send curated reaction GIF
    rg = client.post(
        "/api/chat/general/messages",
        json={"curated_gif": "shield", "text": "PQ secured!"},
        headers={"X-CSRF-Token": csrf},
    )
    assert rg.status_code == 201
    curated_url = rg.json()["message"]["payload"]["curated_gif"]["url"]
    gif_resp = client.get(curated_url)
    assert gif_resp.status_code == 200
    assert gif_resp.headers["content-type"] == "image/gif"
    assert "sandbox" in gif_resp.headers["content-security-policy"]

    # 3. Upload custom encrypted GIF
    up = client.post(
        "/api/chat/general/gif",
        files={"file": ("cat.gif", _make_gif_bytes(), "image/gif")},
        data={"caption": "Encrypted gif 🎉", "csrf_token": csrf},
        headers={"X-CSRF-Token": csrf},
    )
    assert up.status_code == 201
    media_meta = up.json()["message"]["payload"]["gif"]
    media_url = media_meta["url"]

    media_resp = client.get(media_url)
    assert media_resp.status_code == 200
    assert media_resp.headers["content-type"] == "image/gif"
    assert "no-store" in media_resp.headers["cache-control"]
    assert "sandbox" in media_resp.headers["content-security-policy"]

    # 4. Rotate room ML-KEM-1024 + X25519 epoch
    rk = client.post("/api/chat/general/rekey", headers={"X-CSRF-Token": csrf})
    assert rk.status_code == 200
    assert rk.json()["epoch"]["epoch_num"] == 2

    # 5. Reject bidi-spoofing nickname (U+202E RLO)
    bad_nick = client.post(
        "/account/nickname",
        data={"nickname": "Bob\u202eAdmin", "csrf_token": csrf},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert bad_nick.status_code == 400

    # 6. Valid live nickname update propagates across account & message history
    good_nick = client.post(
        "/account/nickname",
        data={"nickname": "Bobby PQ 🚀", "csrf_token": csrf},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert good_nick.status_code == 200
    assert good_nick.json()["nickname"] == "Bobby PQ 🚀"
    chat_after = client.get("/chat/general")
    assert "Bobby PQ 🚀" in chat_after.text


def test_complete_cryptographic_account_and_data_deletion(client, test_settings):
    csrf = _register_and_get_csrf(client, "carol_del", "Carol Erase", "DeleteMePass!2026")

    # Post text message and upload encrypted GIF
    r_msg = client.post(
        "/api/chat/general/messages",
        json={"text": "Temporary message before erasure 🔐"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_msg.status_code == 201

    r_gif = client.post(
        "/api/chat/general/gif",
        files={"file": ("wipe.gif", _make_gif_bytes(), "image/gif")},
        data={"caption": "Wipe me", "csrf_token": csrf},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_gif.status_code == 201
    media_id = r_gif.json()["message"]["payload"]["gif"]["media_id"]
    enc_path = test_settings.media_dir / f"{media_id}.enc"
    assert enc_path.is_file()

    # Wrong confirmation phrase must NOT delete
    bad_del = client.post(
        "/account/delete",
        data={"current_password": "DeleteMePass!2026", "confirm_phrase": "delete", "csrf_token": csrf},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert bad_del.status_code == 400
    assert enc_path.is_file()

    # Wrong passphrase must NOT delete
    bad_pw = client.post(
        "/account/delete",
        data={"current_password": "WrongPassword!999", "confirm_phrase": "DELETE", "csrf_token": csrf},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert bad_pw.status_code == 403
    assert enc_path.is_file()

    # Valid irreversible erasure
    ok_del = client.post(
        "/account/delete",
        data={"current_password": "DeleteMePass!2026", "confirm_phrase": "DELETE", "csrf_token": csrf},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert ok_del.status_code == 200
    body = ok_del.json()
    assert body["ok"] is True
    assert body["deleted_messages"] == 2
    assert body["deleted_media"] == 1
    assert body["rotated_rooms"] >= 1

    # Encrypted media file on disk must be securely wiped & unlinked
    assert not enc_path.exists()

    # Session is immediately revoked
    assert client.get("/rooms", follow_redirects=False).status_code == 303

    # Old credentials can no longer sign in
    login_again = client.post(
        "/login",
        data={"handle": "carol_del", "password": "DeleteMePass!2026"},
        headers={"Accept": "application/json"},
    )
    assert login_again.status_code == 401

    # Another user joining #general sees ZERO trace of Carol's messages & rotated PQ epoch >= 2
    csrf2 = _register_and_get_csrf(client, "dave_check", "Dave Auditor", "AuditorPass!2026")
    chat_dave = client.get("/chat/general")
    assert "Temporary message before erasure" not in chat_dave.text
    assert "Carol Erase" not in chat_dave.text
    assert "Epoch #2" in chat_dave.text
    assert client.get(f"/api/media/general/{media_id}").status_code == 404
    assert csrf2


def test_passphrase_rotation_and_rate_limiting(client):
    csrf = _register_and_get_csrf(client, "eve_rot", "Eve Rotate", "OldPassphrase!2026")
    old_cookie = client.cookies.get("secchat_sid")
    assert old_cookie

    # Rotate passphrase
    rot = client.post(
        "/account/passphrase",
        data={
            "current_password": "OldPassphrase!2026",
            "new_password": "NewStrongPass!2026",
            "new_password_confirm": "NewStrongPass!2026",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert rot.status_code == 303
    assert "success=" in rot.headers["location"]
    new_cookie = client.cookies.get("secchat_sid")
    assert new_cookie and new_cookie != old_cookie

    # Sign out, verify old passphrase rejected and new passphrase unlocks PQ vault
    acct = client.get("/account")
    csrf2 = _extract_csrf(acct.text)
    client.post("/logout", data={"csrf_token": csrf2}, follow_redirects=False)

    bad = client.post(
        "/login",
        data={"handle": "eve_rot", "password": "OldPassphrase!2026"},
        headers={"Accept": "application/json"},
    )
    assert bad.status_code == 401

    good = client.post(
        "/login",
        data={"handle": "eve_rot", "password": "NewStrongPass!2026"},
        headers={"Accept": "application/json"},
    )
    assert good.status_code == 200

    # Verify rate limiter enforces 429 on excessive login failures
    got_429 = False
    for _ in range(12):
        resp = client.post(
            "/login",
            data={"handle": "eve_rot", "password": "WrongAttempt!9999"},
            headers={"Accept": "application/json"},
        )
        if resp.status_code == 429:
            assert "retry-after" in resp.headers
            got_429 = True
            break
    assert got_429 is True
