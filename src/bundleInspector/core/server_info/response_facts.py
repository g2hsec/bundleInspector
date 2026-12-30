"""Headers, status line and validators of one response, reduced to what a signature compares."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from email.utils import parsedate_to_datetime
from fractions import Fraction

# Lists whose members are compared one by one. ``Server`` is compared as a whole and per token.
LIST_HEADERS = frozenset({
    "via", "cache-status", "proxy-status", "server-timing", "x-powered-by", "x-served-by", "x-cache",
})
# Amazon API Gateway renames the header of the server behind it.
REMAPPED_SERVER = "x-amzn-remapped-server"
# Sent by everyone: their names would fill the list of unknown headers of every host.
_STANDARD_HEADERS = frozenset({
    "accept-ranges", "age", "allow", "cache-control", "connection", "date", "etag", "expires",
    "keep-alive", "last-modified", "link", "location", "pragma", "retry-after", "set-cookie",
    "strict-transport-security", "trailer", "transfer-encoding", "upgrade", "vary", "www-authenticate",
})
_STANDARD_PREFIXES = ("access-control-", "content-")
# RFC 9110 and the registered status codes. Not `http.HTTPStatus`: Python 3.13 changed its phrases.
STATUS_PHRASES = {
    100: "Continue", 101: "Switching Protocols", 102: "Processing", 103: "Early Hints",
    200: "OK", 201: "Created", 202: "Accepted", 203: "Non-Authoritative Information", 204: "No Content",
    205: "Reset Content", 206: "Partial Content", 207: "Multi-Status", 208: "Already Reported", 226: "IM Used",
    300: "Multiple Choices", 301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified",
    305: "Use Proxy", 307: "Temporary Redirect", 308: "Permanent Redirect",
    400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required",
    408: "Request Timeout", 409: "Conflict", 410: "Gone", 411: "Length Required", 412: "Precondition Failed",
    413: "Content Too Large", 414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable",
    417: "Expectation Failed", 421: "Misdirected Request", 422: "Unprocessable Content", 423: "Locked",
    424: "Failed Dependency", 425: "Too Early", 426: "Upgrade Required", 428: "Precondition Required",
    429: "Too Many Requests", 431: "Request Header Fields Too Large", 451: "Unavailable For Legal Reasons",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
    504: "Gateway Timeout", 505: "HTTP Version Not Supported", 506: "Variant Also Negotiates",
    507: "Insufficient Storage", 508: "Loop Detected", 511: "Network Authentication Required",
}
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", re.ASCII)


def is_standard_header(name: str) -> bool:
    return name in _STANDARD_HEADERS or name.startswith(_STANDARD_PREFIXES)


def _split(value: str, separator: str, opening: str, closing: str) -> list[str]:
    """Pieces between separators that are neither quoted nor inside the given brackets."""
    pieces, start, depth, quoted = [], 0, 0, False
    for index, char in enumerate(value):
        if char == '"' and value[index - 1 : index] != "\\":
            quoted = not quoted
        elif quoted:
            continue
        elif char == opening:
            depth += 1
        elif char == closing and depth:
            depth -= 1
        elif char == separator and not depth:
            pieces.append(value[start:index])
            start = index + 1
    pieces.append(value[start:])
    return [piece.strip() for piece in pieces if piece.strip()]


def comparable(field: str, value: str) -> list[str]:
    """The texts of one value that a signature is compared with."""
    kind, _, name = field.partition(":")
    if kind != "header":
        return [value]
    if name == "server":
        pieces = _split(value, " ", "(", ")")
        return [value, *(piece for piece in pieces if piece != value)]
    return _split(value, ",", "", "") or [value] if name in LIST_HEADERS else [value]


def hide_internal_addresses(value: str) -> str:
    """Replace private, loopback and link-local IPv4 addresses."""
    def replace(match: re.Match[str]) -> str:
        try:
            address = ipaddress.ip_address(match.group())
        except ValueError:
            return match.group()
        return "<internal-ip>" if address.is_private or address.is_loopback or address.is_link_local else match.group()

    return _IPV4.sub(replace, value)


def unusual_status_line(status: int, phrase: str) -> str | None:
    """``405 Not Allowed``: a status line whose phrase is not the standard one."""
    return None if phrase == STATUS_PHRASES.get(status) else f"{status} {phrase}"


# --- header order -----------------------------------------------------------------------------

_LENGTH = "content-length|transfer-encoding"
_COMMON = frozenset({
    "server", "date", "connection", "keep-alive", "content-type", "content-length", "transfer-encoding",
})
# "*" is any header outside _COMMON, so one the application added.
_ORDER_PAIRS: dict[str, tuple[tuple[str, str], ...]] = {
    "nginx": (("server", "date"), ("date", "content-type"), ("date", "*"), ("content-type", _LENGTH),
              ("content-type", "connection"), (_LENGTH, "connection"), ("connection", "etag")),
    "date-server-first": (("date", "server"), ("server", "content-type"), ("server", _LENGTH)),
    "http-sys-app": (("content-length", "server"), ("content-type", "server"), ("server", "date")),
    "http-sys-error": (("content-type", "server"), ("content-type", "date"), ("server", "date"),
                       ("date", "connection"), ("connection", "content-length")),
    "kestrel": (("content-length", "content-type"), ("content-type", "date"), ("date", "server")),
    "go": (("*", "date"), ("date", "content-length"), ("content-length", "content-type"),
           ("content-type", "connection")),
    "tomcat": (("content-type", "content-length"), ("content-length", "date"), ("date", "connection"),
               ("connection", "server")),
    "nodejs": (("content-type", "date"), ("date", "connection"), ("connection", "keep-alive")),
    "lighttpd": (("content-type", "date"), ("date", "server"), ("*", "server")),
    "gunicorn": (("server", "date"), ("date", "connection"), ("connection", "content-type")),
}
_SAME_ORDER = {"http-sys-app": "http-sys", "http-sys-error": "http-sys"}
ORDER_RESULTS = frozenset(_SAME_ORDER.get(name, name) for name in _ORDER_PAIRS)
_MINIMUM_PAIRS = 3
_RIVAL_LIMIT = Fraction(67, 100)
# Added by caches and edges in places of their own.
_UNORDERED = frozenset({"set-cookie", "age", "x-request-id", "x-correlation-id", "x-amzn-requestid"})


def order_family(names: Iterable[str]) -> str | None:
    """The server family whose order every comparable pair follows while no other family comes near."""
    position: dict[str, int] = {}
    for index, name in enumerate(name.lower() for name in names):
        if name not in _UNORDERED:
            position.setdefault(name, index)

    def span(key: str) -> tuple[int, int] | None:
        if key == "*":
            found = [index for name, index in position.items() if name not in _COMMON]
        else:
            found = [position[name] for name in key.split("|") if name in position]
        return (min(found), max(found)) if found else None

    scores: dict[str, Fraction] = {}
    for family, pairs in _ORDER_PAIRS.items():
        spans = [(first, second) for a, b in pairs if (first := span(a)) and (second := span(b))]
        if len(spans) >= _MINIMUM_PAIRS:
            scores[family] = Fraction(sum(first[1] < second[0] for first, second in spans), len(spans))
    winners = {_SAME_ORDER.get(family, family) for family, score in scores.items() if score == 1}
    if len(winners) != 1:
        return None
    winner = winners.pop()
    if any(score > _RIVAL_LIMIT for family, score in scores.items() if _SAME_ORDER.get(family, family) != winner):
        return None
    return winner


# --- validators -------------------------------------------------------------------------------

_FILETIME_EPOCH = 116444736000000000
_TICKS_EPOCH = 504911232000000000
_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"
MAX_ETAG_CHARS = 200
ETAG_DECODERS = frozenset({
    "nginx-family|h2o", "apache", "node-send", "apache-inode", "apache-inode-32bit", "apache-1.3",
    "size-mtime(s)", "aspnet-handler", "azure-blob", "litespeed", "tomcat", "iis", "aspnetcore", "caddy",
    "express-dynamic",
})
_HEX = "[0-9a-f]+"
_TWO = re.compile(rf"({_HEX})-({_HEX})", re.ASCII)
_THREE = re.compile(rf"({_HEX})-({_HEX})-({_HEX})", re.ASCII)
_TICKS = re.compile(r"(?:0x)?([0-9A-F]{15,16})", re.ASCII)
_LITESPEED = re.compile(rf"({_HEX})-({_HEX})-({_HEX});[^\"]*", re.ASCII)
_TOMCAT = re.compile(r"(\d+)-(\d{12,14})", re.ASCII)
_IIS = re.compile(rf"({_HEX}):({_HEX})", re.ASCII)
_ONE_HEX = re.compile(r"[0-9a-f]{14,16}", re.ASCII)
_ALNUM = re.compile(r"[0-9a-z]+(?:-[0-9a-z]+)?", re.ASCII)
_DYNAMIC = re.compile(rf'W/"({_HEX})-[A-Za-z0-9+/]{{27}}"', re.ASCII)
_CADDY_TIME = re.compile(r"[0-9a-z]{5,13}", re.ASCII)


def _base36(number: int) -> str:
    text = ""
    while number:
        number, rest = divmod(number, 36)
        text = _BASE36[rest] + text
    return text or "0"


def _iis_filetimes(text: str) -> list[int]:
    """FILETIMEs whose eight little-endian bytes, printed without zero padding, spell ``text``."""
    found: list[int] = []

    def read(index: int, taken: list[int]) -> None:
        if len(taken) == 8:
            if index == len(text) and taken[7] == 1:
                found.append(int.from_bytes(bytes(taken), "little"))
            return
        for width in (1, 2):
            piece = text[index : index + width]
            if len(piece) == width and (width == 1 or piece[0] != "0"):
                read(index + width, [*taken, int(piece, 16)])

    read(0, [])
    return found


def decode_etag(etag: str, modified: int, sizes: set[int]) -> list[tuple[str, bool]]:
    """Formats that rebuild the modification time from ``etag``, and whether the size agrees too."""
    if len(etag) > MAX_ETAG_CHARS:
        return []
    text = re.sub(r'(?<=")-(?:gzip|br)$', "", etag.strip())
    text = text[2:] if text.startswith("W/") else text
    if not (len(text) >= 2 and text[0] == text[-1] == '"'):
        return []
    text = text[1:-1]
    core = re.sub(r"(?:-|;)(?:gzip|gz|br|zstd|df)$", "", text)
    found: list[tuple[str, bool]] = []
    if match := _TWO.fullmatch(core):
        first, second = int(match[1], 16), int(match[2], 16)
        if first == modified:
            found.append(("nginx-family|h2o", second in sizes))
        for name, unit in (("apache", 10**6), ("node-send", 10**3), ("size-mtime(s)", 1)):
            if second // unit == modified:
                found.append((name, first in sizes))
    if match := _THREE.fullmatch(core):
        size, stamp = int(match[2], 16) in sizes, int(match[3], 16)
        if stamp // 10**6 == modified:
            found.append(("apache-inode", size))
        if stamp == (modified * 10**6) & 0xFFFFFFFF:
            found.append(("apache-inode-32bit", size))
        if stamp == modified:
            found.append(("apache-1.3", size))
    if match := _TICKS.fullmatch(text):
        ticks = int(match[1], 16)
        if (ticks - _FILETIME_EPOCH) // 10**7 == modified:
            found.append(("aspnet-handler", False))
        if text.startswith("0x") and (ticks - _TICKS_EPOCH - _FILETIME_EPOCH) // 10**7 == modified:
            found.append(("azure-blob", False))
    if (match := _LITESPEED.fullmatch(text)) and int(match[2], 16) == modified:
        found.append(("litespeed", int(match[1], 16) in sizes))
    if (match := _TOMCAT.fullmatch(core)) and int(match[2]) // 1000 == modified:
        found.append(("tomcat", int(match[1]) in sizes))
    if (match := _IIS.fullmatch(core)) and 8 <= len(match[1]) <= 16 and any(
            (stamp - _FILETIME_EPOCH) // 10**7 == modified for stamp in _iis_filetimes(match[1])):
        found.append(("iis", False))
    if _ONE_HEX.fullmatch(core) and any(int(core, 16) ^ size == modified * 10**7 + _FILETIME_EPOCH for size in sizes):
        found.append(("aspnetcore", True))
    if _ALNUM.fullmatch(core) and any(_is_caddy(core, modified, size) for size in sizes):
        found.append(("caddy", True))
    return found


def _is_caddy(core: str, modified: int, size: int) -> bool:
    for separator in ("", "-"):
        ending = separator + _base36(size)
        stamp = core[: -len(ending)] if core.endswith(ending) else ""
        if _CADDY_TIME.fullmatch(stamp) and (int(stamp, 36) == modified or int(stamp, 36) // 10**9 == modified):
            return True
    return False


def _number(text: str) -> int | None:
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 18 else None


def validator_input(
    status: int, headers: Mapping[str, str], body_length: int | None = None,
) -> tuple[str, int, set[int]] | None:
    """The entity tag, the modification time and the lengths it may have been made from."""
    etag, modified = headers.get("etag"), headers.get("last-modified")
    if status not in {200, 206, 304} or not etag or not modified or modified == headers.get("date"):
        return None
    try:
        seconds = int(parsedate_to_datetime(modified).timestamp())
    except (TypeError, ValueError, OverflowError, OSError, IndexError):
        return None
    lengths: list[int | None] = [body_length] if status == 200 else []
    if "content-encoding" not in headers and status != 304:
        lengths.append(_number(headers.get("content-length", "")) if status == 200 else None)
    lengths.append(_number(headers.get("content-range", "").rpartition("/")[2]))
    return etag, seconds, {length for length in lengths if length is not None}


def read_validator(
    status: int, headers: Mapping[str, str], body_length: int | None = None,
) -> list[tuple[str, bool]]:
    """Formats of the entity tag of one response, and whether the size agrees.

    Asked twice, first without and then with the length of the body: answered from the headers when
    they tell the size and from the body otherwise, so one response never counts twice.
    """
    found = []
    known = validator_input(status, headers)
    if known is not None and bool(known[2] or status == 304) == (body_length is None):
        found = decode_etag(*(validator_input(status, headers, body_length) or known))
    sent = None if "content-encoding" in headers else _number(headers.get("content-length", ""))
    if status == 200 and (sent is None) == (body_length is not None):
        # The start of a hash of a generated body is its length.
        dynamic = _DYNAMIC.fullmatch(headers.get("etag", "")[:MAX_ETAG_CHARS])
        if dynamic and int(dynamic[1], 16) == (body_length if sent is None else sent):
            found.append(("express-dynamic", True))
    return found


# --- stored form ------------------------------------------------------------------------------

_POLICY_ORDER = ("name_only", "format_only", "shape", "keep")
_GROUP = re.compile(r"\$([a-z][a-z0-9_]*)", re.ASCII)


def strictest_policy(policies: Sequence[str]) -> str:
    """Of several signatures of one value, the one that keeps the least decides."""
    return min(policies, key=lambda policy: (_POLICY_ORDER.index(policy.partition(":")[0]), policy))


def fill_shape(shape: str, group: Callable[[str], str | None]) -> str:
    return _GROUP.sub(lambda match: group(match[1]) or "", shape)
