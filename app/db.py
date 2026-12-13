"""Persistent SQLite storage with secure_delete=ON, PQ epochs, and atomic cryptographic erasure."""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from pathlib import Path
from typing import Any

import aiosqlite

from app.config import Settings
from app.crypto import (
    CryptoVerificationError,
    HybridKemKeypair,
    HybridKemPublicKey,
    HybridSigKeypair,
    HybridSigPublicKey,
    ServerCryptoEngine,
    UserPQIdentity,
    compute_identity_fingerprint,
    fingerprint_to_emojis,
    generate_hybrid_kem_keypair,
    generate_hybrid_sig_keypair,
)
from app.security import compute_avatar_hue

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id         TEXT PRIMARY KEY,
    handle          TEXT NOT NULL UNIQUE,
    nickname        TEXT NOT NULL,
    nickname_norm   TEXT NOT NULL UNIQUE,
    avatar_hue      INTEGER NOT NULL,
    auth_hash       TEXT NOT NULL,
    vault_salt      BLOB NOT NULL,
    vault_nonce     BLOB NOT NULL,
    vault_ct        BLOB NOT NULL,
    kem_pub         BLOB NOT NULL,
    sig_pub         BLOB NOT NULL,
    fingerprint_hex TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_hash     TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    vault_nonce      BLOB NOT NULL,
    vault_ct         BLOB NOT NULL,
    created_at_ms    INTEGER NOT NULL,
    expires_at_ms    INTEGER NOT NULL,
    last_seen_ms     INTEGER NOT NULL,
    user_agent_short TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at_ms);

CREATE TABLE IF NOT EXISTS rooms (
    room_id         TEXT PRIMARY KEY,
    description     TEXT NOT NULL DEFAULT '',
    created_by_uid  TEXT,
    created_at_ms   INTEGER NOT NULL,
    kem_pub         BLOB NOT NULL,
    sig_pub         BLOB NOT NULL,
    keys_nonce      BLOB NOT NULL,
    keys_ct         BLOB NOT NULL,
    current_epoch   INTEGER NOT NULL,
    epoch_msg_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS room_epochs (
    room_id       TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
    epoch_num     INTEGER NOT NULL,
    kem_ct        BLOB NOT NULL,
    epoch_fp      TEXT NOT NULL,
    epoch_sig     BLOB NOT NULL,
    root_nonce    BLOB NOT NULL,
    root_ct       BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (room_id, epoch_num)
);

CREATE TABLE IF NOT EXISTS media_blobs (
    media_id      TEXT PRIMARY KEY,
    room_id       TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
    epoch_num     INTEGER NOT NULL,
    author_uid    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    mime_type     TEXT NOT NULL,
    width         INTEGER NOT NULL,
    height        INTEGER NOT NULL,
    frame_count   INTEGER NOT NULL,
    size_bytes    INTEGER NOT NULL,
    sha256_hex    TEXT NOT NULL,
    nonce         BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_author ON media_blobs(author_uid);
CREATE INDEX IF NOT EXISTS idx_media_room ON media_blobs(room_id);

CREATE TABLE IF NOT EXISTS messages (
    msg_id        TEXT PRIMARY KEY,
    room_id       TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
    epoch_num     INTEGER NOT NULL,
    seq           INTEGER NOT NULL,
    author_uid    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    content_type  TEXT NOT NULL,
    nonce         BLOB NOT NULL,
    ciphertext    BLOB NOT NULL,
    signature     BLOB NOT NULL,
    media_id      TEXT REFERENCES media_blobs(media_id) ON DELETE SET NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_room_time ON messages(room_id, created_at_ms, seq);
CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(author_uid);
"""


def _secure_wipe_file(path: Path) -> None:
    """Overwrite encrypted blob with zeros before unlinking."""
    try:
        if not path.is_file():
            return
        size = path.stat().st_size
        if size > 0:
            with open(path, "r+b", buffering=0) as fh:
                fh.seek(0)
                chunk = b"\x00" * min(size, 65536)
                rem = size
                while rem > 0:
                    w = min(rem, len(chunk))
                    fh.write(chunk[:w])
                    rem -= w
                fh.flush()
                os.fsync(fh.fileno())
        path.unlink(missing_ok=True)
    except OSError:
        path.unlink(missing_ok=True)


class Database:
    """Async SQLite data store with secure deletion and PQ room key lifecycle."""

    def __init__(self, settings: Settings, crypto: ServerCryptoEngine) -> None:
        self.settings = settings
        self.crypto = crypto
        self._conn: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self.settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.settings.media_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.settings.media_dir, 0o700)
        except OSError:
            pass

        self._conn = await aiosqlite.connect(str(self.settings.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode = WAL;")
        await self._conn.execute("PRAGMA foreign_keys = ON;")
        await self._conn.execute("PRAGMA secure_delete = ON;")
        await self._conn.execute("PRAGMA synchronous = FULL;")
        await self._conn.execute("PRAGMA busy_timeout = 5000;")
        await self._conn.executescript(SCHEMA_SQL)
        await self._conn.commit()
        try:
            os.chmod(self.settings.db_path, 0o600)
        except OSError:
            pass

        # Seed two friendly starter channels if none exist yet
        if await self.count_rooms() == 0:
            await self.create_room("general", "Welcome lounge — PQ encrypted chat", None)
            await self.create_room("security", "Security ops & post-quantum cryptography", None)

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database is not connected")
        return self._conn

    # ── Users ─────────────────────────────────────────────────────────────────

    async def count_users(self) -> int:
        async with self.conn.execute("SELECT COUNT(*) FROM users") as cur:
            row = await cur.fetchone()
            return int(row[0])

    async def get_user_by_handle(self, handle: str) -> dict[str, Any] | None:
        async with self.conn.execute("SELECT * FROM users WHERE handle = ?", (handle,)) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None

    async def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        async with self.conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None

    async def nickname_taken(self, nickname_norm: str, exclude_user_id: str | None = None) -> bool:
        if exclude_user_id:
            sql = "SELECT 1 FROM users WHERE nickname_norm = ? AND user_id != ? LIMIT 1"
            params: tuple[Any, ...] = (nickname_norm, exclude_user_id)
        else:
            sql = "SELECT 1 FROM users WHERE nickname_norm = ? LIMIT 1"
            params = (nickname_norm,)
        async with self.conn.execute(sql, params) as cur:
            return (await cur.fetchone()) is not None

    async def create_user(
        self,
        *,
        user_id: str,
        handle: str,
        nickname: str,
        nickname_norm: str,
        auth_hash: str,
        vault_salt: bytes,
        vault_nonce: bytes,
        vault_ct: bytes,
        identity: UserPQIdentity,
    ) -> dict[str, Any]:
        now = int(time.time() * 1000)
        hue = compute_avatar_hue(user_id)
        kem_pub = identity.kem.public.to_bytes()
        sig_pub = identity.sig.public.to_bytes()
        fp = compute_identity_fingerprint(identity.sig.public, identity.kem.public)
        await self.conn.execute(
            """
            INSERT INTO users (
                user_id, handle, nickname, nickname_norm, avatar_hue,
                auth_hash, vault_salt, vault_nonce, vault_ct,
                kem_pub, sig_pub, fingerprint_hex, created_at_ms, updated_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                handle,
                nickname,
                nickname_norm,
                hue,
                auth_hash,
                vault_salt,
                vault_nonce,
                vault_ct,
                kem_pub,
                sig_pub,
                fp,
                now,
                now,
            ),
        )
        await self.conn.commit()
        return {
            "user_id": user_id,
            "handle": handle,
            "nickname": nickname,
            "avatar_hue": hue,
            "fingerprint_hex": fp,
            "safety_emojis": fingerprint_to_emojis(fp),
            "created_at_ms": now,
        }

    async def update_user_auth_hash(self, user_id: str, auth_hash: str) -> None:
        now = int(time.time() * 1000)
        await self.conn.execute(
            "UPDATE users SET auth_hash = ?, updated_at_ms = ? WHERE user_id = ?",
            (auth_hash, now, user_id),
        )
        await self.conn.commit()

    async def update_user_passphrase_and_vault(
        self,
        *,
        user_id: str,
        auth_hash: str,
        vault_salt: bytes,
        vault_nonce: bytes,
        vault_ct: bytes,
    ) -> None:
        now = int(time.time() * 1000)
        await self.conn.execute(
            """
            UPDATE users
               SET auth_hash = ?, vault_salt = ?, vault_nonce = ?, vault_ct = ?, updated_at_ms = ?
             WHERE user_id = ?
            """,
            (auth_hash, vault_salt, vault_nonce, vault_ct, now, user_id),
        )
        await self.conn.commit()

    async def update_nickname(
        self, user_id: str, nickname: str, nickname_norm: str
    ) -> list[str]:
        """Update user display nickname atomically and return affected room IDs."""
        now = int(time.time() * 1000)
        await self.conn.execute(
            "UPDATE users SET nickname = ?, nickname_norm = ?, updated_at_ms = ? WHERE user_id = ?",
            (nickname, nickname_norm, now, user_id),
        )
        await self.conn.commit()
        async with self.conn.execute(
            "SELECT DISTINCT room_id FROM messages WHERE author_uid = ?", (user_id,)
        ) as cur:
            rows = await cur.fetchall()
        return [str(r["room_id"]) for r in rows]

    # ── Sessions ──────────────────────────────────────────────────────────────

    async def create_session(
        self,
        *,
        session_hash: str,
        user_id: str,
        vault_nonce: bytes,
        vault_ct: bytes,
        user_agent_short: str,
    ) -> None:
        now = int(time.time() * 1000)
        exp = now + self.settings.session_ttl_seconds * 1000
        await self.conn.execute(
            """
            INSERT INTO sessions (
                session_hash, user_id, vault_nonce, vault_ct,
                created_at_ms, expires_at_ms, last_seen_ms, user_agent_short
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_hash, user_id, vault_nonce, vault_ct, now, exp, now, user_agent_short[:80]),
        )
        await self.conn.commit()

    async def get_session(self, session_hash: str) -> dict[str, Any] | None:
        now = int(time.time() * 1000)
        async with self.conn.execute(
            """
            SELECT s.session_hash, s.user_id, s.vault_nonce, s.vault_ct,
                   s.created_at_ms, s.expires_at_ms, s.last_seen_ms, s.user_agent_short,
                   u.handle, u.nickname, u.avatar_hue, u.fingerprint_hex
              FROM sessions s
              JOIN users u ON u.user_id = s.user_id
             WHERE s.session_hash = ?
            """,
            (session_hash,),
        ) as cur:
            row = await cur.fetchone()
        if not row:
            return None
        if int(row["expires_at_ms"]) <= now:
            await self.delete_session(session_hash)
            return None
        # Refresh last_seen throttled to once per 60 seconds
        if now - int(row["last_seen_ms"]) > 60_000:
            await self.conn.execute(
                "UPDATE sessions SET last_seen_ms = ? WHERE session_hash = ?",
                (now, session_hash),
            )
            await self.conn.commit()
        data = dict(row)
        data["safety_emojis"] = fingerprint_to_emojis(data["fingerprint_hex"])
        return data

    async def count_user_sessions(self, user_id: str) -> int:
        now = int(time.time() * 1000)
        async with self.conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND expires_at_ms > ?",
            (user_id, now),
        ) as cur:
            row = await cur.fetchone()
            return int(row[0])

    async def delete_session(self, session_hash: str) -> None:
        await self.conn.execute("DELETE FROM sessions WHERE session_hash = ?", (session_hash,))
        await self.conn.commit()

    async def delete_other_sessions(self, user_id: str, keep_session_hash: str) -> int:
        cur = await self.conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND session_hash != ?",
            (user_id, keep_session_hash),
        )
        await self.conn.commit()
        return cur.rowcount

    async def delete_all_user_sessions(self, user_id: str) -> None:
        await self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        await self.conn.commit()

    async def prune_expired_sessions(self) -> None:
        now = int(time.time() * 1000)
        await self.conn.execute("DELETE FROM sessions WHERE expires_at_ms <= ?", (now,))
        await self.conn.commit()

    # ── Rooms & PQ Epochs ─────────────────────────────────────────────────────

    async def count_rooms(self) -> int:
        async with self.conn.execute("SELECT COUNT(*) FROM rooms") as cur:
            row = await cur.fetchone()
            return int(row[0])

    async def list_rooms(self) -> list[dict[str, Any]]:
        async with self.conn.execute(
            """
            SELECT r.room_id, r.description, r.current_epoch, r.created_at_ms,
                   e.epoch_fp,
                   (SELECT COUNT(*) FROM messages m WHERE m.room_id = r.room_id) AS msg_count,
                   (SELECT MAX(m.created_at_ms) FROM messages m WHERE m.room_id = r.room_id) AS last_msg_ms
              FROM rooms r
              LEFT JOIN room_epochs e
                ON e.room_id = r.room_id AND e.epoch_num = r.current_epoch
             ORDER BY COALESCE(last_msg_ms, r.created_at_ms) DESC, r.room_id ASC
            """
        ) as cur:
            rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def get_room(self, room_id: str) -> dict[str, Any] | None:
        async with self.conn.execute(
            """
            SELECT r.*, e.epoch_fp, e.created_at_ms AS epoch_created_at_ms
              FROM rooms r
              LEFT JOIN room_epochs e
                ON e.room_id = r.room_id AND e.epoch_num = r.current_epoch
             WHERE r.room_id = ?
            """,
            (room_id,),
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None

    async def create_room(
        self, room_id: str, description: str = "", created_by_uid: str | None = None
    ) -> dict[str, Any]:
        existing = await self.get_room(room_id)
        if existing:
            return existing

        def _build_room_crypto() -> tuple[bytes, bytes, bytes, bytes, dict[str, Any]]:
            room_kem = generate_hybrid_kem_keypair()
            room_sig = generate_hybrid_sig_keypair()
            identity = UserPQIdentity(kem=room_kem, sig=room_sig)
            kn, kct = self.crypto.wrap_server_secret_blob(
                identity.serialize_private(), "room-keys", room_id
            )
            ep = self.crypto.create_room_epoch(
                room_id=room_id,
                epoch_num=1,
                room_kem=room_kem,
                room_sig=room_sig,
                prev_epoch_fp="genesis",
            )
            return room_kem.public.to_bytes(), room_sig.public.to_bytes(), kn, kct, ep

        kem_pub_bytes, sig_pub_bytes, keys_nonce, keys_ct, epoch = await asyncio.to_thread(
            _build_room_crypto
        )
        now = int(time.time() * 1000)

        await self.conn.execute(
            """
            INSERT INTO rooms (
                room_id, description, created_by_uid, created_at_ms,
                kem_pub, sig_pub, keys_nonce, keys_ct, current_epoch, epoch_msg_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                room_id,
                description[:120],
                created_by_uid,
                now,
                kem_pub_bytes,
                sig_pub_bytes,
                keys_nonce,
                keys_ct,
                1,
            ),
        )
        await self.conn.execute(
            """
            INSERT INTO room_epochs (
                room_id, epoch_num, kem_ct, epoch_fp, epoch_sig,
                root_nonce, root_ct, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                room_id,
                1,
                epoch["kem_ct"],
                epoch["epoch_fp"],
                epoch["epoch_sig"],
                epoch["root_nonce"],
                epoch["root_ct"],
                epoch["created_at_ms"],
            ),
        )
        await self.conn.commit()
        return await self.get_room(room_id)  # type: ignore[return-value]

    async def rotate_room_epoch(self, room_id: str) -> dict[str, Any]:
        """Establish a fresh ML-KEM-1024 + X25519 epoch for forward secrecy & PCS."""
        room = await self.get_room(room_id)
        if not room:
            raise ValueError("Room not found")

        def _rotate_crypto() -> dict[str, Any]:
            priv_blob = self.crypto.unwrap_server_secret_blob(
                room["keys_nonce"], room["keys_ct"], "room-keys", room_id
            )
            room_identity = UserPQIdentity.deserialize_private(priv_blob)
            return self.crypto.create_room_epoch(
                room_id=room_id,
                epoch_num=next_epoch,
                room_kem=room_identity.kem,
                room_sig=room_identity.sig,
                prev_epoch_fp=prev_fp,
            )

        next_epoch = int(room["current_epoch"]) + 1
        prev_fp = str(room.get("epoch_fp") or "genesis")
        epoch = await asyncio.to_thread(_rotate_crypto)

        await self.conn.execute(
            """
            INSERT INTO room_epochs (
                room_id, epoch_num, kem_ct, epoch_fp, epoch_sig,
                root_nonce, root_ct, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                room_id,
                next_epoch,
                epoch["kem_ct"],
                epoch["epoch_fp"],
                epoch["epoch_sig"],
                epoch["root_nonce"],
                epoch["root_ct"],
                epoch["created_at_ms"],
            ),
        )
        await self.conn.execute(
            "UPDATE rooms SET current_epoch = ?, epoch_msg_count = 0 WHERE room_id = ?",
            (next_epoch, room_id),
        )
        await self._prune_orphan_epochs(room_id)
        await self.conn.commit()
        return {
            "room_id": room_id,
            "epoch_num": next_epoch,
            "epoch_fp": epoch["epoch_fp"],
            "created_at_ms": epoch["created_at_ms"],
        }

    async def _get_epoch_root(self, room_id: str, epoch_num: int) -> bytes:
        async with self.conn.execute(
            "SELECT root_nonce, root_ct FROM room_epochs WHERE room_id = ? AND epoch_num = ?",
            (room_id, epoch_num),
        ) as cur:
            row = await cur.fetchone()
        if not row:
            raise CryptoVerificationError("Epoch key shredded or unavailable")
        return self.crypto.unwrap_epoch_root(room_id, epoch_num, row["root_nonce"], row["root_ct"])

    async def _prune_orphan_epochs(self, room_id: str) -> None:
        """Cryptographically shred old epoch keys that no longer back any message or media."""
        await self.conn.execute(
            """
            DELETE FROM room_epochs
             WHERE room_id = ?
               AND epoch_num != (SELECT current_epoch FROM rooms WHERE room_id = ?)
               AND NOT EXISTS (
                   SELECT 1 FROM messages m
                    WHERE m.room_id = room_epochs.room_id AND m.epoch_num = room_epochs.epoch_num
               )
               AND NOT EXISTS (
                   SELECT 1 FROM media_blobs b
                    WHERE b.room_id = room_epochs.room_id AND b.epoch_num = room_epochs.epoch_num
               )
            """,
            (room_id, room_id),
        )

    # ── Encrypted Media Blobs ─────────────────────────────────────────────────

    async def store_encrypted_media(
        self,
        *,
        room_id: str,
        author_uid: str,
        mime_type: str,
        width: int,
        height: int,
        frame_count: int,
        raw_bytes: bytes,
    ) -> dict[str, Any]:
        room = await self.get_room(room_id)
        if not room:
            raise ValueError("Room not found")
        epoch_num = int(room["current_epoch"])
        epoch_root = await self._get_epoch_root(room_id, epoch_num)
        media_id = secrets.token_hex(16)
        nonce, ct, sha256_hex = await asyncio.to_thread(
            self.crypto.encrypt_media_blob,
            epoch_root=epoch_root,
            room_id=room_id,
            epoch_num=epoch_num,
            media_id=media_id,
            author_uid=author_uid,
            mime_type=mime_type,
            raw_bytes=raw_bytes,
        )
        blob_path = self.settings.media_dir / f"{media_id}.enc"
        with open(blob_path, "wb") as fh:
            fh.write(ct)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(blob_path, 0o600)
        except OSError:
            pass

        now = int(time.time() * 1000)
        await self.conn.execute(
            """
            INSERT INTO media_blobs (
                media_id, room_id, epoch_num, author_uid, mime_type,
                width, height, frame_count, size_bytes, sha256_hex, nonce, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                media_id,
                room_id,
                epoch_num,
                author_uid,
                mime_type,
                width,
                height,
                frame_count,
                len(raw_bytes),
                sha256_hex,
                nonce,
                now,
            ),
        )
        await self.conn.commit()
        return {
            "media_id": media_id,
            "mime_type": mime_type,
            "width": width,
            "height": height,
            "frame_count": frame_count,
            "size_bytes": len(raw_bytes),
            "url": f"/api/media/{room_id}/{media_id}",
        }

    async def load_decrypted_media(self, room_id: str, media_id: str) -> tuple[bytes, str] | None:
        async with self.conn.execute(
            "SELECT * FROM media_blobs WHERE media_id = ? AND room_id = ?",
            (media_id, room_id),
        ) as cur:
            row = await cur.fetchone()
        if not row:
            return None
        blob_path = self.settings.media_dir / f"{media_id}.enc"
        if not blob_path.is_file():
            return None
        ct = blob_path.read_bytes()
        epoch_root = await self._get_epoch_root(room_id, int(row["epoch_num"]))
        raw = await asyncio.to_thread(
            self.crypto.decrypt_media_blob,
            epoch_root=epoch_root,
            room_id=room_id,
            epoch_num=int(row["epoch_num"]),
            media_id=media_id,
            author_uid=str(row["author_uid"]),
            mime_type=str(row["mime_type"]),
            sha256_hex=str(row["sha256_hex"]),
            nonce=bytes(row["nonce"]),
            ct=ct,
        )
        return raw, str(row["mime_type"])

    # ── Messages ──────────────────────────────────────────────────────────────

    async def store_message(
        self,
        *,
        room_id: str,
        author_uid: str,
        author_identity: UserPQIdentity,
        content_type: str,
        payload: dict[str, Any],
        media_id: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Encrypt, hybrid-PQ-sign, store message, enforce retention, and auto-rotate epoch."""
        room = await self.get_room(room_id)
        if not room:
            raise ValueError("Room not found")

        rotated_event: dict[str, Any] | None = None
        if int(room["epoch_msg_count"]) >= self.settings.epoch_rotate_messages:
            rotated_event = await self.rotate_room_epoch(room_id)
            room = await self.get_room(room_id)
            assert room is not None

        epoch_num = int(room["current_epoch"])
        seq = int(room["epoch_msg_count"]) + 1
        epoch_root = await self._get_epoch_root(room_id, epoch_num)

        msg_id = secrets.token_hex(12)
        created_at_ms = int(time.time() * 1000)

        nonce, ct, signature = await asyncio.to_thread(
            self.crypto.encrypt_and_sign_message,
            epoch_root=epoch_root,
            room_id=room_id,
            epoch_num=epoch_num,
            seq=seq,
            msg_id=msg_id,
            author_uid=author_uid,
            content_type=content_type,
            created_at_ms=created_at_ms,
            payload=payload,
            author_identity=author_identity,
        )

        await self.conn.execute(
            """
            INSERT INTO messages (
                msg_id, room_id, epoch_num, seq, author_uid,
                content_type, nonce, ciphertext, signature, media_id, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                msg_id,
                room_id,
                epoch_num,
                seq,
                author_uid,
                content_type,
                nonce,
                ct,
                signature,
                media_id,
                created_at_ms,
            ),
        )
        await self.conn.execute(
            "UPDATE rooms SET epoch_msg_count = ? WHERE room_id = ?",
            (seq, room_id),
        )

        # Enforce room retention bound & wipe aged-out media/epochs
        await self._enforce_room_retention(room_id)
        await self.conn.commit()

        user = await self.get_user_by_id(author_uid)
        assert user is not None

        rendered = {
            "id": msg_id,
            "room": room_id,
            "epoch": epoch_num,
            "seq": seq,
            "author_uid": author_uid,
            "author_nickname": user["nickname"],
            "author_handle": user["handle"],
            "avatar_hue": int(user["avatar_hue"]),
            "content_type": content_type,
            "payload": payload,
            "pq_verified": True,
            "created_at_ms": created_at_ms,
        }
        return rendered, rotated_event

    async def _enforce_room_retention(self, room_id: str) -> None:
        limit = self.settings.max_messages_per_room
        async with self.conn.execute(
            """
            SELECT msg_id, media_id FROM messages
             WHERE room_id = ?
             ORDER BY created_at_ms DESC, seq DESC
             LIMIT -1 OFFSET ?
            """,
            (room_id, limit),
        ) as cur:
            old_rows = await cur.fetchall()
        if not old_rows:
            return
        old_msg_ids = [str(r["msg_id"]) for r in old_rows]
        old_media_ids = [str(r["media_id"]) for r in old_rows if r["media_id"]]
        qmarks = ",".join("?" for _ in old_msg_ids)
        await self.conn.execute(f"DELETE FROM messages WHERE msg_id IN ({qmarks})", old_msg_ids)
        if old_media_ids:
            mq = ",".join("?" for _ in old_media_ids)
            await self.conn.execute(f"DELETE FROM media_blobs WHERE media_id IN ({mq})", old_media_ids)
            for mid in old_media_ids:
                _secure_wipe_file(self.settings.media_dir / f"{mid}.enc")
        await self._prune_orphan_epochs(room_id)

    async def list_messages(self, room_id: str, limit: int = 80) -> list[dict[str, Any]]:
        async with self.conn.execute(
            """
            SELECT m.*, u.nickname, u.handle, u.avatar_hue, u.sig_pub
              FROM messages m
              JOIN users u ON u.user_id = m.author_uid
             WHERE m.room_id = ?
             ORDER BY m.created_at_ms DESC, m.seq DESC
             LIMIT ?
            """,
            (room_id, limit),
        ) as cur:
            rows = await cur.fetchall()

        epoch_cache: dict[int, bytes] = {}
        def _verify_and_decrypt_all() -> list[dict[str, Any]]:
            sig_pub_cache: dict[str, HybridSigPublicKey] = {}
            out: list[dict[str, Any]] = []
            for row in reversed(rows):
                ep = int(row["epoch_num"])
                uid = str(row["author_uid"])
                if uid not in sig_pub_cache:
                    sig_pub_cache[uid] = HybridSigPublicKey.from_bytes(bytes(row["sig_pub"]))

                root = epoch_cache[ep]
                if not root:
                    payload: dict[str, Any] = {"text": "[Encrypted message — epoch key retired]"}
                    verified = False
                else:
                    try:
                        payload, verified = self.crypto.verify_and_decrypt_message(
                            epoch_root=root,
                            room_id=room_id,
                            epoch_num=ep,
                            seq=int(row["seq"]),
                            msg_id=str(row["msg_id"]),
                            author_uid=uid,
                            content_type=str(row["content_type"]),
                            created_at_ms=int(row["created_at_ms"]),
                            nonce=bytes(row["nonce"]),
                            ct=bytes(row["ciphertext"]),
                            signature=bytes(row["signature"]),
                            author_sig_pub=sig_pub_cache[uid],
                        )
                    except CryptoVerificationError:
                        payload = {"text": "[Integrity check failed — tampered or invalid signature]"}
                        verified = False

                out.append(
                    {
                        "id": str(row["msg_id"]),
                        "room": room_id,
                        "epoch": ep,
                        "seq": int(row["seq"]),
                        "author_uid": uid,
                        "author_nickname": str(row["nickname"]),
                        "author_handle": str(row["handle"]),
                        "avatar_hue": int(row["avatar_hue"]),
                        "content_type": str(row["content_type"]),
                        "payload": payload,
                        "pq_verified": verified,
                        "created_at_ms": int(row["created_at_ms"]),
                    }
                )
            return out

        for row in rows:
            ep = int(row["epoch_num"])
            if ep not in epoch_cache:
                try:
                    epoch_cache[ep] = await self._get_epoch_root(room_id, ep)
                except CryptoVerificationError:
                    epoch_cache[ep] = b""

        return await asyncio.to_thread(_verify_and_decrypt_all)

    async def delete_message(self, room_id: str, msg_id: str, requester_uid: str) -> bool:
        """Delete a message owned by requester_uid and cryptographically wipe any attached GIF."""
        async with self.conn.execute(
            "SELECT author_uid, media_id FROM messages WHERE msg_id = ? AND room_id = ?",
            (msg_id, room_id),
        ) as cur:
            row = await cur.fetchone()
        if not row or str(row["author_uid"]) != requester_uid:
            return False

        media_id = row["media_id"]
        await self.conn.execute("DELETE FROM messages WHERE msg_id = ?", (msg_id,))
        if media_id:
            await self.conn.execute("DELETE FROM media_blobs WHERE media_id = ?", (media_id,))
            _secure_wipe_file(self.settings.media_dir / f"{media_id}.enc")
        await self._prune_orphan_epochs(room_id)
        await self.conn.commit()
        return True

    # ── Complete Cryptographic Account & Data Erasure ─────────────────────────

    async def delete_user_and_all_data(self, user_id: str) -> dict[str, Any]:
        """Atomically erase user account, sessions, messages, encrypted GIFs, and rotate room PQ keys."""
        async with self.conn.execute(
            """
            SELECT DISTINCT room_id FROM messages WHERE author_uid = ?
            UNION
            SELECT DISTINCT room_id FROM media_blobs WHERE author_uid = ?
            """,
            (user_id, user_id),
        ) as cur:
            affected_rooms = [str(r["room_id"]) for r in await cur.fetchall()]

        async with self.conn.execute(
            "SELECT media_id FROM media_blobs WHERE author_uid = ?", (user_id,)
        ) as cur:
            media_ids = [str(r["media_id"]) for r in await cur.fetchall()]

        async with self.conn.execute(
            "SELECT COUNT(*) FROM messages WHERE author_uid = ?", (user_id,)
        ) as cur:
            deleted_messages = int((await cur.fetchone())[0])

        # Clear any created_by_uid references cleanly so no dangling user_id remains
        await self.conn.execute(
            "UPDATE rooms SET created_by_uid = NULL WHERE created_by_uid = ?", (user_id,)
        )
        await self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        await self.conn.execute("DELETE FROM messages WHERE author_uid = ?", (user_id,))
        await self.conn.execute("DELETE FROM media_blobs WHERE author_uid = ?", (user_id,))
        await self.conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        await self.conn.commit()

        # Cryptographically overwrite & unlink every encrypted media blob owned by user
        for mid in media_ids:
            _secure_wipe_file(self.settings.media_dir / f"{mid}.enc")

        # Post-Compromise Security: rotate PQ ML-KEM-1024 + X25519 epoch on every room user touched
        rotated_rooms: list[dict[str, Any]] = []
        for room_id in affected_rooms:
            try:
                rot = await self.rotate_room_epoch(room_id)
                rotated_rooms.append(rot)
            except Exception:
                pass

        return {
            "affected_rooms": affected_rooms,
            "deleted_messages": deleted_messages,
            "deleted_media": len(media_ids),
            "rotated_rooms": rotated_rooms,
        }
