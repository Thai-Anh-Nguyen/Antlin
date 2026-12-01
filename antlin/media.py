"""Identify payloads, put them on the Wayland clipboard, save and notify."""

from __future__ import annotations

import html
import shutil
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


class UnsupportedMedia(ValueError):
    pass


@dataclass
class Item:
    mime: str          # image/png, image/jpeg, image/heic, text/plain;charset=utf-8
    data: bytes
    width: int | None = None
    height: int | None = None

    @property
    def is_image(self) -> bool:
        return self.mime.startswith("image/")


_HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1"}


def sniff(data: bytes, declared: str) -> Item:
    """Decide what the body is from its bytes; the declared Content-Type is only a hint for text.

    Trusting magic bytes over headers means a misconfigured Shortcut still works,
    and a client can't smuggle something unexpected onto the clipboard.
    """
    declared = (declared or "").split(";")[0].strip().lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return Item("image/png", data)
    if data.startswith(b"\xff\xd8\xff"):
        return Item("image/jpeg", data)
    if len(data) >= 12 and data[4:8] == b"ftyp" and data[8:12] in _HEIF_BRANDS:
        return Item("image/heic", data)
    if declared.startswith("image/"):
        raise UnsupportedMedia(f"unsupported image format ({declared})")
    if declared in ("", "text/plain", "application/octet-stream") or declared.startswith("text/"):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise UnsupportedMedia("body is neither a known image nor UTF-8 text")
        if "\x00" in text:
            raise UnsupportedMedia("text contains NUL bytes")
        # Never let a paste press Enter by itself (e.g. into a terminal).
        text = text.rstrip("\r\n")
        if not text:
            raise UnsupportedMedia("empty text")
        return Item("text/plain;charset=utf-8", text.encode("utf-8"))
    raise UnsupportedMedia(f"unsupported content type ({declared})")


def image_size(item: Item) -> tuple[int, int] | None:
    d = item.data
    try:
        if item.mime == "image/png" and d[12:16] == b"IHDR":
            return struct.unpack(">II", d[16:24])
        if item.mime == "image/jpeg":
            i = 2
            while i + 9 < len(d):
                if d[i] != 0xFF:
                    return None
                marker = d[i + 1]
                if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                length = struct.unpack(">H", d[i + 2:i + 4])[0]
                if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                    h, w = struct.unpack(">HH", d[i + 5:i + 9])
                    return w, h
                i += 2 + length
    except struct.error:
        pass
    return None


def heic_to_png(item: Item) -> Item:
    """Convert HEIC to PNG with heif-dec (libheif-tools). Falls back to the original."""
    tool = shutil.which("heif-dec") or shutil.which("heif-convert")
    if not tool:
        return item
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = Path(tmp) / "in.heic", Path(tmp) / "out.png"
        src.write_bytes(item.data)
        try:
            subprocess.run([tool, str(src), str(dst)], capture_output=True, timeout=30, check=True)
        except (OSError, subprocess.SubprocessError):
            return item
        # heif-dec writes out-1.png etc. when a file has several images
        produced = dst if dst.exists() else next(iter(sorted(Path(tmp).glob("out*.png"))), None)
        if produced is None:
            return item
        return Item("image/png", produced.read_bytes())


def to_clipboard(item: Item, wl_copy: str) -> None:
    # wl-copy forks into the background and keeps *owning* the clipboard until
    # something else is copied: on Wayland the clipboard is an offer, not storage.
    # Its forked child inherits stdout/stderr, so they must not be pipes or we'd
    # wait for it to exit (i.e. until the next copy).
    mime = item.mime.split(";")[0]
    subprocess.run([wl_copy, "--type", mime], input=item.data, check=True, timeout=10,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


_EXT = {"image/png": "png", "image/jpeg": "jpg", "image/heic": "heic"}


def save(item: Item, save_dir: Path) -> Path | None:
    """Keep a copy of images (text is not written to disk: it may be a password)."""
    if not item.is_image:
        return None
    save_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    path = save_dir / f"antlin-{stamp}.{_EXT[item.mime]}"
    path.write_bytes(item.data)
    return path


def prune(save_dir: Path, retention_days: int) -> int:
    if not save_dir.is_dir():
        return 0
    cutoff = time.time() - retention_days * 86400
    removed = 0
    for p in save_dir.glob("antlin-*"):
        try:
            if p.is_file() and p.stat().st_mtime < cutoff:
                p.unlink()
                removed += 1
        except OSError:
            pass
    return removed


def notify(summary: str, body: str = "", urgency: str = "normal") -> None:
    try:
        subprocess.run(
            # Bodies may contain notification markup; escape so pushed text shows literally.
            ["notify-send", "--app-name=Antlin", f"--urgency={urgency}", "--expire-time=4000",
             "--", summary, html.escape(body, quote=False)],
            timeout=5, capture_output=True,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def describe(item: Item) -> tuple[str, str]:
    if item.is_image:
        size = f"{item.width}×{item.height} · " if item.width else ""
        return "Image ready — Ctrl+V", f"{size}{item.mime.split('/')[1].upper()}"
    text = item.data.decode("utf-8")
    preview = " ".join(text.split())
    if len(preview) > 80:
        preview = preview[:79] + "…"
    return "Text ready — Ctrl+V", preview
