"""Secure animated GIF/WebP sanitization and privacy-preserving curated reaction GIF library."""

from __future__ import annotations

import hashlib
import io
import math
from dataclasses import dataclass
from typing import Any

from PIL import Image, ImageDraw, ImageSequence

GIF_MAGICS = (b"GIF87a", b"GIF89a")


class MediaValidationError(ValueError):
    """Raised when an uploaded media payload fails security or format validation."""


@dataclass(frozen=True)
class SanitizedMedia:
    data: bytes
    mime_type: str
    width: int
    height: int
    frame_count: int


def _is_webp(raw: bytes) -> bool:
    return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"


def _is_gif(raw: bytes) -> bool:
    return len(raw) >= 6 and raw[:6] in GIF_MAGICS


def sanitize_uploaded_gif(
    raw: bytes,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    max_dim: int = 640,
    max_frames: int = 120,
) -> SanitizedMedia:
    """Validate, de-bomb, metadata-strip, and cleanly re-encode an uploaded GIF or WebP.

    Defends against:
    - Non-image or polyglot payloads (magic byte + full frame decode + re-encode)
    - GIF/WebP decompression bombs (pixel ceiling, dimension cap, frame cap)
    - EXIF / GIF comment / XMP metadata leaks (stripped completely on re-encode)
    """
    if not raw:
        raise MediaValidationError("Empty file.")
    if len(raw) > max_bytes:
        raise MediaValidationError(f"GIF exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MiB).")

    if _is_gif(raw):
        expected_fmt = "GIF"
        mime_type = "image/gif"
    elif _is_webp(raw):
        expected_fmt = "WEBP"
        mime_type = "image/webp"
    else:
        raise MediaValidationError("Only animated or static GIF and WebP images are supported.")

    # Guard Pillow against decompression bombs
    Image.MAX_IMAGE_PIXELS = 2048 * 2048

    try:
        with Image.open(io.BytesIO(raw)) as img:
            if img.format != expected_fmt:
                raise MediaValidationError("Image format header mismatch.")

            w, h = img.size
            if w <= 0 or h <= 0 or w > 2048 or h > 2048:
                raise MediaValidationError("Image dimensions must be between 1x1 and 2048x2048.")

            n_frames = getattr(img, "n_frames", 1)
            if n_frames > max_frames:
                raise MediaValidationError(f"Animation exceeds maximum of {max_frames} frames.")

            scale = min(1.0, max_dim / max(w, h))
            target_w = max(1, int(round(w * scale)))
            target_h = max(1, int(round(h * scale)))

            frames: list[Image.Image] = []
            durations: list[int] = []

            for idx, frame in enumerate(ImageSequence.Iterator(img)):
                if idx >= max_frames:
                    break
                dur = int(frame.info.get("duration", 80) or 80)
                dur = max(20, min(dur, 2000))
                rgba = frame.convert("RGBA")
                if scale < 1.0:
                    rgba = rgba.resize((target_w, target_h), Image.Resampling.LANCZOS)
                if expected_fmt == "GIF":
                    # Flatten semi-transparency onto dark slate for crisp GIF quantization
                    bg = Image.new("RGBA", rgba.size, (15, 20, 25, 255))
                    bg.alpha_composite(rgba)
                    frames.append(bg.convert("P", palette=Image.Palette.ADAPTIVE, colors=256))
                else:
                    frames.append(rgba)
                durations.append(dur)

            if not frames:
                raise MediaValidationError("Image contains no decodable frames.")

            out = io.BytesIO()
            if expected_fmt == "GIF":
                frames[0].save(
                    out,
                    format="GIF",
                    save_all=True,
                    append_images=frames[1:],
                    duration=durations,
                    loop=0,
                    optimize=True,
                    disposal=2,
                )
            else:
                frames[0].save(
                    out,
                    format="WEBP",
                    save_all=True,
                    append_images=frames[1:],
                    duration=durations,
                    loop=0,
                    quality=82,
                    method=4,
                )

            clean_bytes = out.getvalue()
            if len(clean_bytes) > max_bytes:
                raise MediaValidationError("Sanitized GIF exceeds maximum size limit.")

            return SanitizedMedia(
                data=clean_bytes,
                mime_type=mime_type,
                width=target_w,
                height=target_h,
                frame_count=len(frames),
            )
    except MediaValidationError:
        raise
    except Image.DecompressionBombError as exc:
        raise MediaValidationError("Rejected oversized decompression-bomb image.") from exc
    except Exception as exc:
        raise MediaValidationError("Invalid or corrupted GIF/WebP image.") from exc


# ── Curated Zero-Tracking Offline Animated Reaction GIFs ──────────────────────


@dataclass(frozen=True)
class CuratedGif:
    slug: str
    title: str
    tags: tuple[str, ...]
    data: bytes
    etag: str
    width: int
    height: int


def _draw_rounded_bg(
    draw: ImageDraw.ImageDraw,
    w: int,
    h: int,
    bg_top: tuple[int, int, int],
    bg_bot: tuple[int, int, int],
    accent: tuple[int, int, int],
) -> None:
    for y in range(h):
        t = y / max(1, h - 1)
        r = int(bg_top[0] * (1 - t) + bg_bot[0] * t)
        g = int(bg_top[1] * (1 - t) + bg_bot[1] * t)
        b = int(bg_top[2] * (1 - t) + bg_bot[2] * t)
        draw.line([(0, y), (w, y)], fill=(r, g, b))
    draw.rounded_rectangle([2, 2, w - 3, h - 3], radius=14, outline=accent, width=2)


def _render_curated_gif(slug: str, label: str, style: str) -> bytes:
    """Render a crisp, lively, self-contained animated reaction GIF (160x112)."""
    w, h = 160, 112
    n_frames = 14
    frames: list[Image.Image] = []

    palettes: dict[str, tuple[tuple[int, int, int], tuple[int, int, int], tuple[int, int, int]]] = {
        "party": ((24, 18, 48), (44, 22, 72), (244, 114, 182)),
        "thumbsup": ((12, 34, 34), (16, 54, 48), (52, 211, 153)),
        "fire": ((46, 16, 12), (76, 26, 14), (251, 146, 60)),
        "heart": ((48, 14, 28), (74, 18, 42), (244, 63, 94)),
        "laugh": ((44, 34, 10), (72, 52, 12), (250, 204, 21)),
        "rocket": ((14, 22, 46), (22, 38, 76), (56, 189, 248)),
        "shield": ((10, 30, 38), (14, 48, 56), (45, 212, 191)),
        "mindblown": ((36, 14, 52), (62, 20, 84), (192, 132, 252)),
        "wave": ((14, 32, 48), (20, 52, 74), (96, 165, 250)),
        "clap": ((40, 26, 12), (64, 40, 16), (251, 191, 36)),
        "think": ((22, 26, 46), (34, 42, 70), (148, 163, 184)),
        "coffee": ((38, 24, 18), (60, 36, 26), (217, 119, 6)),
        "sparkles": ((20, 20, 48), (38, 30, 82), (253, 224, 71)),
        "check": ((10, 38, 28), (14, 62, 44), (52, 211, 153)),
        "eyes": ((18, 26, 38), (28, 40, 58), (125, 211, 252)),
        "gg": ((36, 28, 10), (62, 46, 14), (250, 204, 21)),
    }
    top_c, bot_c, accent = palettes[style]

    for i in range(n_frames):
        phase = (2 * math.pi * i) / n_frames
        img = Image.new("RGB", (w, h), top_c)
        d = ImageDraw.Draw(img)
        _draw_rounded_bg(d, w, h, top_c, bot_c, accent)

        cx, cy = w // 2, 48

        if style == "party":
            colors = [(244, 114, 182), (56, 189, 248), (250, 204, 21), (52, 211, 153), (192, 132, 252)]
            for k in range(10):
                ang = phase + k * (2 * math.pi / 10)
                rad = 14 + 22 * ((i + k * 2) % n_frames) / n_frames
                px = int(cx + math.cos(ang) * rad)
                py = int(cy + math.sin(ang) * rad * 0.72)
                d.ellipse([px - 4, py - 4, px + 4, py + 4], fill=colors[k % len(colors)])
            r0 = 14 + int(3 * math.sin(phase * 2))
            d.ellipse([cx - r0, cy - r0, cx + r0, cy + r0], fill=(250, 204, 21))
            d.ellipse([cx - r0 + 5, cy - r0 + 5, cx + r0 - 5, cy + r0 - 5], fill=(244, 114, 182))

        elif style == "thumbsup":
            dy = int(-6 * abs(math.sin(phase)))
            d.ellipse([cx - 26, cy - 24 + dy, cx + 26, cy + 24 + dy], outline=accent, width=3)
            # Stylized thumb icon
            d.rounded_rectangle([cx - 12, cy - 2 + dy, cx + 14, cy + 16 + dy], radius=5, fill=accent)
            d.rounded_rectangle([cx - 4, cy - 16 + dy, cx + 6, cy + 2 + dy], radius=4, fill=accent)
            d.rectangle([cx - 18, cy + dy, cx - 12, cy + 16 + dy], fill=(241, 245, 249))

        elif style == "fire":
            flicker = int(4 * math.sin(phase * 2))
            d.polygon(
                [(cx, cy - 28 - flicker), (cx + 22, cy + 8), (cx + 12, cy + 24), (cx - 12, cy + 24), (cx - 22, cy + 8)],
                fill=(239, 68, 68),
            )
            d.polygon(
                [(cx + flicker // 2, cy - 16), (cx + 14, cy + 10), (cx + 7, cy + 22), (cx - 7, cy + 22), (cx - 14, cy + 10)],
                fill=(251, 146, 60),
            )
            d.polygon(
                [(cx, cy - 4 + flicker // 2), (cx + 7, cy + 14), (cx - 7, cy + 14)],
                fill=(254, 240, 138),
            )

        elif style == "heart":
            s = 1.0 + 0.16 * abs(math.sin(phase))
            r = int(14 * s)
            d.ellipse([cx - r - int(9 * s), cy - r - 4, cx + r - int(9 * s), cy + r - 4], fill=(244, 63, 94))
            d.ellipse([cx - r + int(9 * s), cy - r - 4, cx + r + int(9 * s), cy + r - 4], fill=(244, 63, 94))
            d.polygon(
                [(cx - int(22 * s), cy + 1), (cx + int(22 * s), cy + 1), (cx, cy + int(24 * s))],
                fill=(244, 63, 94),
            )
            for k in range(4):
                ang = phase + k * math.pi / 2
                sx = int(cx + math.cos(ang) * 34)
                sy = int(cy + math.sin(ang) * 24)
                d.ellipse([sx - 2, sy - 2, sx + 2, sy + 2], fill=(253, 164, 175))

        elif style == "laugh":
            dy = int(-5 * abs(math.sin(phase * 2)))
            d.ellipse([cx - 24, cy - 24 + dy, cx + 24, cy + 24 + dy], fill=(250, 204, 21))
            d.arc([cx - 14, cy - 12 + dy, cx - 4, cy - 2 + dy], 180, 360, fill=(30, 41, 59), width=3)
            d.arc([cx + 4, cy - 12 + dy, cx + 14, cy - 2 + dy], 180, 360, fill=(30, 41, 59), width=3)
            d.pieslice([cx - 14, cy - 2 + dy, cx + 14, cy + 16 + dy], 0, 180, fill=(30, 41, 59))
            # Laugh tears
            d.ellipse([cx - 26, cy - 2 + dy, cx - 18, cy + 6 + dy], fill=(56, 189, 248))
            d.ellipse([cx + 18, cy - 2 + dy, cx + 26, cy + 6 + dy], fill=(56, 189, 248))

        elif style == "rocket":
            ry = cy + 6 - int(14 * math.sin(phase / 2))
            # Flame
            fl = 10 + (i % 3) * 5
            d.polygon([(cx - 6, ry + 14), (cx + 6, ry + 14), (cx, ry + 14 + fl)], fill=(251, 146, 60))
            d.polygon([(cx - 3, ry + 14), (cx + 3, ry + 14), (cx, ry + 12 + fl // 2)], fill=(254, 240, 138))
            # Body
            d.polygon([(cx, ry - 22), (cx + 11, ry + 2), (cx + 11, ry + 14), (cx - 11, ry + 14), (cx - 11, ry + 2)], fill=(241, 245, 249))
            d.polygon([(cx - 11, ry + 4), (cx - 19, ry + 16), (cx - 11, ry + 14)], fill=(56, 189, 248))
            d.polygon([(cx + 11, ry + 4), (cx + 19, ry + 16), (cx + 11, ry + 14)], fill=(56, 189, 248))
            d.ellipse([cx - 5, ry - 4, cx + 5, ry + 6], fill=(56, 189, 248))
            # Passing stars
            for k in range(5):
                sx = 20 + k * 30
                sy = (16 + k * 19 + i * 7) % 80
                d.rectangle([sx, sy, sx + 2, sy + 2], fill=(226, 232, 240))

        elif style == "shield":
            # Rotating quantum orbit dots around a glowing shield
            for k in range(8):
                ang = phase + k * (2 * math.pi / 8)
                px = int(cx + math.cos(ang) * 34)
                py = int(cy + math.sin(ang) * 24)
                d.ellipse([px - 3, py - 3, px + 3, py + 3], fill=(45, 212, 191))
            d.polygon(
                [(cx, cy - 22), (cx + 20, cy - 12), (cx + 16, cy + 10), (cx, cy + 24), (cx - 16, cy + 10), (cx - 20, cy - 12)],
                fill=(15, 118, 110),
                outline=(94, 234, 212),
            )
            # Lock inside shield
            d.arc([cx - 6, cy - 11, cx + 6, cy + 1], 180, 360, fill=(240, 253, 250), width=2)
            d.rounded_rectangle([cx - 8, cy - 5, cx + 8, cy + 9], radius=2, fill=(240, 253, 250))

        elif style == "mindblown":
            for ring in range(3):
                rad = 8 + ((i * 3 + ring * 13) % 36)
                c = [(192, 132, 252), (244, 114, 182), (56, 189, 248)][ring]
                d.ellipse([cx - rad, cy - rad, cx + rad, cy + rad], outline=c, width=2)
            for k in range(8):
                ang = phase + k * math.pi / 4
                x1, y1 = int(cx + math.cos(ang) * 10), int(cy + math.sin(ang) * 10)
                x2, y2 = int(cx + math.cos(ang) * 32), int(cy + math.sin(ang) * 26)
                d.line([(x1, y1), (x2, y2)], fill=(250, 204, 21), width=2)
            d.ellipse([cx - 10, cy - 10, cx + 10, cy + 10], fill=(248, 250, 252))

        elif style == "wave":
            swing = int(14 * math.sin(phase))
            d.ellipse([cx - 22, cy - 22, cx + 22, cy + 22], outline=(96, 165, 250), width=2)
            d.line([(cx, cy + 18), (cx + swing, cy - 14)], fill=(250, 204, 21), width=10)
            d.ellipse([cx + swing - 10, cy - 22, cx + swing + 10, cy - 2], fill=(250, 204, 21))
            d.arc([cx - 36, cy - 24, cx - 14, cy + 6], 130, 230, fill=(147, 197, 253), width=2)
            d.arc([cx + 14, cy - 24, cx + 36, cy + 6], 310, 50, fill=(147, 197, 253), width=2)

        elif style == "clap":
            gap = int(10 * abs(math.sin(phase * 2)))
            d.ellipse([cx - 18 - gap, cy - 14, cx - gap + 4, cy + 16], fill=(251, 191, 36))
            d.ellipse([cx + gap - 4, cy - 14, cx + 18 + gap, cy + 16], fill=(245, 158, 11))
            if gap < 4:
                for k in range(6):
                    ang = k * math.pi / 3
                    d.line(
                        [(cx + int(math.cos(ang) * 14), cy + int(math.sin(ang) * 14)),
                         (cx + int(math.cos(ang) * 28), cy + int(math.sin(ang) * 24))],
                        fill=(254, 240, 138),
                        width=2,
                    )

        elif style == "think":
            d.ellipse([cx - 20, cy - 16, cx + 16, cy + 20], fill=(250, 204, 21))
            d.ellipse([cx - 12, cy - 6, cx - 6, cy], fill=(30, 41, 59))
            d.ellipse([cx + 2, cy - 6, cx + 8, cy], fill=(30, 41, 59))
            d.line([(cx - 9, cy + 9), (cx + 7, cy + 7)], fill=(30, 41, 59), width=3)
            # Floating thought bubbles
            for k in range(3):
                by = cy - 4 - k * 10 - int(3 * math.sin(phase + k))
                br = 3 + k * 2
                d.ellipse([cx + 22 + k * 7 - br, by - br, cx + 22 + k * 7 + br, by + br], fill=(226, 232, 240))

        elif style == "coffee":
            # Cup
            d.rounded_rectangle([cx - 18, cy - 2, cx + 16, cy + 24], radius=6, fill=(248, 250, 252))
            d.arc([cx + 10, cy + 2, cx + 26, cy + 18], 270, 90, fill=(248, 250, 252), width=3)
            d.ellipse([cx - 16, cy - 6, cx + 14, cy + 4], fill=(120, 53, 15))
            # Rising steam waves
            for k in (-8, 0, 8):
                sx = cx + k + int(3 * math.sin(phase + k))
                sy = cy - 12 - ((i * 2 + abs(k)) % 14)
                d.ellipse([sx - 3, sy - 3, sx + 3, sy + 3], fill=(226, 232, 240))

        elif style == "sparkles":
            stars = [(cx, cy, 18), (cx - 34, cy - 12, 10), (cx + 34, cy + 10, 12), (cx + 26, cy - 18, 8)]
            for idx_s, (sx, sy, base_r) in enumerate(stars):
                r = int(base_r * (0.55 + 0.45 * abs(math.sin(phase + idx_s))))
                col = (253, 224, 71) if idx_s % 2 == 0 else (125, 211, 252)
                d.polygon(
                    [(sx, sy - r), (sx + r // 4, sy - r // 4), (sx + r, sy), (sx + r // 4, sy + r // 4),
                     (sx, sy + r), (sx - r // 4, sy + r // 4), (sx - r, sy), (sx - r // 4, sy - r // 4)],
                    fill=col,
                )

        elif style == "check":
            r = 22 + int(3 * math.sin(phase))
            d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(16, 185, 129), outline=(167, 243, 208), width=3)
            d.line([(cx - 10, cy + 1), (cx - 2, cy + 10), (cx + 12, cy - 9)], fill=(255, 255, 255), width=5)

        elif style == "eyes":
            look = int(6 * math.sin(phase))
            for ex in (cx - 18, cx + 18):
                d.ellipse([ex - 15, cy - 18, ex + 15, cy + 18], fill=(248, 250, 252), outline=(148, 163, 184), width=2)
                d.ellipse([ex - 7 + look, cy - 7, ex + 7 + look, cy + 7], fill=(15, 23, 42))
                d.ellipse([ex - 3 + look, cy - 4, ex + 1 + look, cy], fill=(255, 255, 255))

        elif style == "gg":
            dy = int(-4 * abs(math.sin(phase)))
            # Trophy cup
            d.polygon([(cx - 18, cy - 18 + dy), (cx + 18, cy - 18 + dy), (cx + 10, cy + 6 + dy), (cx - 10, cy + 6 + dy)], fill=(250, 204, 21))
            d.rectangle([cx - 4, cy + 6 + dy, cx + 4, cy + 16 + dy], fill=(234, 179, 8))
            d.rounded_rectangle([cx - 14, cy + 16 + dy, cx + 14, cy + 22 + dy], radius=3, fill=(234, 179, 8))
            d.arc([cx - 26, cy - 16 + dy, cx - 12, cy + 2 + dy], 90, 270, fill=(250, 204, 21), width=3)
            d.arc([cx + 12, cy - 16 + dy, cx + 26, cy + 2 + dy], 270, 90, fill=(250, 204, 21), width=3)
            sx = cx - 22 + ((i * 5) % 44)
            d.ellipse([sx - 3, cy - 22 + dy, sx + 3, cy - 16 + dy], fill=(255, 255, 255))

        # Crisp bottom pill label
        d.rounded_rectangle([18, h - 26, w - 18, h - 8], radius=9, fill=(10, 15, 24))
        text_w = len(label) * 6
        d.text(((w - text_w) // 2, h - 22), label, fill=(241, 245, 249))

        frames.append(img.convert("P", palette=Image.Palette.ADAPTIVE, colors=128))

    buf = io.BytesIO()
    frames[0].save(
        buf,
        format="GIF",
        save_all=True,
        append_images=frames[1:],
        duration=85,
        loop=0,
        optimize=True,
    )
    return buf.getvalue()


_CURATED_SPECS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("party", "PARTY TIME", ("party", "celebrate", "yay", "confetti", "happy")),
    ("thumbsup", "NICE ONE", ("thumbs", "ok", "yes", "approve", "good", "nice")),
    ("fire", "ON FIRE", ("fire", "lit", "hot", "awesome", "burn")),
    ("heart", "LOVE IT", ("heart", "love", "thanks", "cute", "sweet")),
    ("laugh", "HAHA LOL", ("laugh", "lol", "haha", "funny", "lmao")),
    ("rocket", "SHIP IT", ("rocket", "launch", "deploy", "fast", "moon")),
    ("shield", "PQ SECURED", ("shield", "lock", "pq", "quantum", "secure", "crypto")),
    ("mindblown", "MIND BLOWN", ("mindblown", "wow", "whoa", "amazing", "boom")),
    ("wave", "HELLO!", ("wave", "hi", "hello", "hey", "welcome")),
    ("clap", "BRAVO!", ("clap", "applause", "bravo", "congrats", "well done")),
    ("think", "THINKING...", ("think", "hmm", "wonder", "question", "curious")),
    ("coffee", "COFFEE TIME", ("coffee", "break", "morning", "cafe", "tea")),
    ("sparkles", "MAGIC!", ("sparkles", "magic", "shine", "clean", "wow")),
    ("check", "VERIFIED", ("check", "done", "verified", "passed", "success")),
    ("eyes", "WATCHING", ("eyes", "look", "watching", "sus", "curious")),
    ("gg", "GG VICTORY", ("gg", "win", "trophy", "victory", "champion")),
)


class CuratedGifLibrary:
    """In-memory cache of self-hosted, zero-tracking animated reaction GIFs."""

    def __init__(self) -> None:
        self._items: dict[str, CuratedGif] = {}
        for slug, title, tags in _CURATED_SPECS:
            data = _render_curated_gif(slug, title, slug)
            etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
            self._items[slug] = CuratedGif(
                slug=slug,
                title=title,
                tags=tags,
                data=data,
                etag=etag,
                width=160,
                height=112,
            )

    def list_metadata(self, query: str = "") -> list[dict[str, Any]]:
        q = query.strip().lower()
        res: list[dict[str, Any]] = []
        for item in self._items.values():
            if q and q not in item.slug and q not in item.title.lower() and not any(q in t for t in item.tags):
                continue
            res.append(
                {
                    "slug": item.slug,
                    "title": item.title,
                    "tags": list(item.tags),
                    "url": f"/api/gifs/curated/{item.slug}.gif",
                    "width": item.width,
                    "height": item.height,
                }
            )
        return res

    def get(self, slug: str) -> CuratedGif | None:
        return self._items.get(slug)
