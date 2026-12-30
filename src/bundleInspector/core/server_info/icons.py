"""Hashes of icons, in the form public lists and the catalogue use."""

from __future__ import annotations

import base64
import hashlib

# An empty file, a lone byte order mark and an empty 16x16 picture: every product has them.
_MEANINGLESS = frozenset({
    "d41d8cd98f00b204e9800998ecf8427e", "ecaa88f7fa0bf610a5a26cf545dcd3aa", "b7ebd6e8609ecbf0f053baf5f550cb04",
})
_MASK = 0xFFFFFFFF


def mmh3_x86_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit as a signed number."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & _MASK
    end = len(data) & ~3
    for i in range(0, end, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
        h = ((h << 13) | (h >> 19)) & _MASK
        h = (h * 5 + 0xE6546B64) & _MASK
    tail = data[end:]
    if tail:
        k = int.from_bytes(tail, "little")
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        h ^= (k * c2) & _MASK
    h ^= len(data) & _MASK
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(raw: bytes) -> int:
    return mmh3_x86_32(base64.encodebytes(raw))


def is_picture(content: bytes) -> bool:
    """Whether the first bytes are those of a picture. A site that answers every path with its start
    page also answers the one of an icon."""
    return (
        content.startswith((b"\x00\x00\x01\x00", b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"BM"))
        or (content[:4] == b"RIFF" and content[8:12] == b"WEBP")
        or b"<svg" in content[:2048].lower()
    )


def icon_value(content: bytes, text: str = "") -> str | None:
    """``mmh3:...;md5:...;sha256:...`` of an icon; ``None`` for what is no icon of a product.

    ``text`` is the base64 text of an icon that a page holds itself: some lists hashed that text as
    it was written.
    """
    md5 = hashlib.md5(content, usedforsecurity=False).hexdigest()
    if not is_picture(content) or md5 in _MEANINGLESS:
        return None
    number = mmh3_x86_32(text.encode("latin-1", "replace")) if text else favicon_hash(content)
    return f"mmh3:{number};md5:{md5};sha256:{hashlib.sha256(content).hexdigest()}"
