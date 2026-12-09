"""Bounded evaluation of inert URL expressions for an explicitly named document."""

from __future__ import annotations

import re
from typing import Any

from pydantic_core import Url

_PARTS = {"href", "protocol", "host", "hostname", "port", "origin", "pathname", "search", "hash"}
_MAX_TEXT = 8192
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_SLASH_TRIM = r"^\/|\/$"


def _string_operation(op: str, value: str, args: list[Any]) -> str | int | bool:
    # The Location parts are ASCII serializations. Abstain on UTF-16 indexing
    # inputs that Python could split into a different number of code points.
    if not value.isascii() or len(args) > 2:
        raise ValueError
    if op in {"substring", "slice", "substr"} and all(type(arg) is int for arg in args):
        start = args[0] if args else 0
        end = args[1] if len(args) == 2 else len(value)
        if op == "slice":
            return value[start:end]
        if op == "substr":
            start = min(len(value), start) if start >= 0 else max(0, len(value) + start)
            return value[start : start + max(0, end)]
        first, last = sorted(min(len(value), max(0, i)) for i in (start, end))
        return value[first:last]
    if (
        not args
        or type(args[0]) is not str
        or not args[0].isascii()
        or (len(args) == 2 and type(args[1]) is not int)
    ):
        raise ValueError
    needle = args[0]
    end_based = op in {"lastIndexOf", "endsWith"}
    pos = min(len(value), max(0, args[1])) if len(args) == 2 else (len(value) if end_based else 0)
    if op == "indexOf":
        return value.find(needle, pos)
    if op == "lastIndexOf":
        return value.rfind(needle, 0, min(len(value), pos + len(needle)))
    if op == "startsWith":
        return value.startswith(needle, pos)
    if op == "endsWith":
        return value.endswith(needle, 0, pos)
    if op == "includes":
        return needle in value[pos:]
    raise ValueError


def location_parts(value: str) -> dict[str, str] | None:
    if len(value) > _MAX_TEXT:
        return None
    try:
        url = Url(value)
    except ValueError:
        return None
    if url.scheme not in {"http", "https"} or not url.host or url.username or url.password:
        return None
    port = str(url.port) if url.port not in (None, 443 if url.scheme == "https" else 80) else ""
    host = url.host + (":" + port if port else "")
    return {
        "href": str(url),
        "protocol": url.scheme + ":",
        "host": host,
        "hostname": url.host,
        "port": port,
        "origin": url.scheme + "://" + host,
        "pathname": url.path or "/",
        "search": "?" + url.query if url.query else "",
        "hash": "#" + url.fragment if url.fragment else "",
    }


def resolve_document_url(value: str, page_url: str) -> str | None:
    """Resolve HTTP(S) URL references without collapsing consecutive path separators."""
    parts = location_parts(page_url)
    if (
        parts is None
        or len(value) > _MAX_TEXT
        or value != value.strip()
        or any(ord(c) < 32 for c in value)
    ):
        return None
    if _SCHEME.match(value):
        if not re.match(r"https?://", value, re.I):
            return None
        absolute = value
    elif not value or value.startswith("#"):
        absolute = parts["href"].partition("#")[0] + value
    elif value.startswith("?"):
        absolute = parts["origin"] + parts["pathname"] + value
    else:
        path = re.split(r"(?=[?#])", value, maxsplit=1)[0]
        reference = path.replace("\\", "/") + value[len(path) :]
        if reference.startswith("//"):
            absolute = parts["protocol"] + reference
        else:
            base = "" if reference.startswith("/") else parts["pathname"].rpartition("/")[0] + "/"
            absolute = parts["origin"] + base + reference
    result = location_parts(absolute)
    return result["href"] if result is not None else None


def evaluate_url(
    program: dict[str, Any], page_url: str, *, branches: list[bool] | None = None
) -> str | None:
    """Return a concrete URL only for operations whose string semantics are reproduced."""
    parts = location_parts(page_url)
    if parts is None:
        return None
    remaining = 256

    def visit(node: dict[str, Any], depth: int = 0) -> Any:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 40 or not isinstance(node, dict):
            raise ValueError

        def child(key: str) -> Any:
            return visit(node[key], depth + 1)

        op = node["op"]
        if op == "loc" and node["part"] in _PARTS:
            return parts[node["part"]]
        if op == "lit" and type(node["text"]) is str and len(node["text"]) <= _MAX_TEXT:
            return node["text"]
        if op == "num" and type(node["value"]) is int and abs(node["value"]) < 2**53:
            return node["value"]
        if op in {"add", "sub"}:
            left, right = child("left"), child("right")
            if type(left) is int and type(right) is int:
                result = left + right if op == "add" else left - right
                if abs(result) < 2**53:
                    return result
            raise ValueError
        if op == "concat":
            if type(node["items"]) is not list or len(node["items"]) > 256:
                raise ValueError
            items = [visit(item, depth + 1) for item in node["items"]]
            if all(type(item) is str for item in items) and sum(map(len, items)) <= _MAX_TEXT:
                return "".join(items)
            raise ValueError
        if op == "cond":
            test = child("test")
            if type(test) not in {bool, int, str}:
                raise ValueError
            if branches is not None:
                branches.append(bool(test))
            return child("then" if test else "else")
        if op in {"gt", "ge", "lt", "le", "eq", "ne"}:
            left, right = child("left"), child("right")
            if type(left) not in {int, str} or type(left) is not type(right):
                raise ValueError
            if isinstance(left, str):
                left, right = left.encode("utf-16-be"), right.encode("utf-16-be")
            return {
                "gt": left > right,
                "ge": left >= right,
                "lt": left < right,
                "le": left <= right,
                "eq": left == right,
                "ne": left != right,
            }[op]
        value = child("of")
        if op == "len" and type(value) in {str, list}:
            return len(value.encode("utf-16-le")) // 2 if isinstance(value, str) else len(value)
        if (
            op == "index"
            and (type(value) is list or (type(value) is str and value.isascii()))
            and type(node["index"]) is int
            and node["index"] >= 0
        ):
            return value[node["index"]]
        if type(value) is not str:
            raise ValueError
        if op in {
            "substring",
            "slice",
            "substr",
            "indexOf",
            "lastIndexOf",
            "startsWith",
            "endsWith",
            "includes",
        }:
            if type(node["args"]) is not list or len(node["args"]) > 2:
                raise ValueError
            return _string_operation(op, value, [visit(arg, depth + 1) for arg in node["args"]])
        if op == "split" and type(node["sep"]) is str and node["sep"]:
            return value.split(node["sep"])
        if op == "replace":
            pattern, replacement = node["pattern"], node["with"]
            if type(replacement) is not str or "$" in replacement or len(replacement) > _MAX_TEXT:
                raise ValueError
            if type(pattern) is str:
                changed = value.replace(pattern, replacement, 1)
            elif pattern == {"regex": _SLASH_TRIM, "flags": "g"} and not replacement:
                changed = value.removeprefix("/").removesuffix("/")
            elif (
                pattern == {"regex": "[?#].*$", "flags": ""} and not replacement and value.isascii()
            ):
                changed = re.sub(r"[?#][^\r\n]*$", "", value, count=1)
            else:
                raise ValueError
            if len(changed) <= _MAX_TEXT:
                return changed
        if op in {"lower", "upper"} and value.isascii():
            return value.lower() if op == "lower" else value.upper()
        raise ValueError

    try:
        result = visit(program)
        return resolve_document_url(result, page_url) if isinstance(result, str) else None
    except (IndexError, KeyError, TypeError, ValueError, RecursionError):
        return None
