"""The JSON text of a syntax tree, in bounded pieces at C speed.

``json.JSONEncoder.iterencode`` is bounded but walks every value in Python; ``encode`` is fast but
returns the text of the whole tree at once, a hundred times its source. The text of a node grows
with the source it covers, so nodes over a short range are encoded whole and only those above them
are taken apart here.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from typing import Any, Final

#: Source characters under one piece; its text is up to a few MB.
_PIECE_SOURCE_LENGTH: Final = 16_384


def _short(node: dict[Any, Any]) -> bool | None:
    """Whether a node covers little source; None for a dictionary that is not a node."""
    span = node.get("range")
    if type(span) is not list or len(span) != 2 or type(span[0]) is not int or type(span[1]) is not int:
        return None
    return 0 <= span[1] - span[0] <= _PIECE_SOURCE_LENGTH


def ast_json_parts(ast: object) -> Iterator[str]:
    """Pieces of ``json.dumps(ast, separators=(",", ":"), sort_keys=True)``."""
    encoder = json.JSONEncoder(separators=(",", ":"), sort_keys=True)
    encode = encoder.encode
    # Containers taken apart and not finished: meeting one again is a cycle, as in `json`.
    open_containers: set[int] = set()
    # What is left to write, the next on top: (text, id of the container it closes) or (None, value).
    todo: list[tuple[str | None, Any]] = [(None, ast)]
    while todo:
        text, value = todo.pop()
        if text is not None:
            open_containers.discard(value)
            yield text
            continue
        kind = type(value)
        if kind is dict:
            short = _short(value)
            if short:
                yield encode(value)
                continue
            if short is None or not all(type(key) is str for key in value):
                yield from encoder.iterencode(value)
                continue
        elif kind is not list:
            yield encode(value)
            continue
        if not value:
            yield "{}" if kind is dict else "[]"
            continue
        identity = id(value)
        if identity in open_containers:
            raise ValueError("Circular reference detected")
        open_containers.add(identity)
        parts: list[tuple[str | None, Any]] = []
        lead = "{" if kind is dict else "["
        if kind is dict:
            for key in sorted(value):
                parts.append((f"{lead}{encode(key)}:", None))
                parts.append((None, value[key]))
                lead = ","
        else:
            for item in value:
                parts.append((lead, None))
                parts.append((None, item))
                lead = ","
        parts.append(("}" if kind is dict else "]", identity))
        parts.reverse()
        todo += parts


def ast_json_sha256(ast: object) -> str:
    """SHA-256 of that text, which is never held as a whole."""
    digest = hashlib.sha256()
    for part in ast_json_parts(ast):
        digest.update(part.encode("ascii"))
    return digest.hexdigest()


__all__ = ["ast_json_parts", "ast_json_sha256"]
