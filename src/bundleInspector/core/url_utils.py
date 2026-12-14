"""Crash-safe URL parsing.

`urllib.parse.urlparse` / `urlsplit` raise ValueError on a malformed authority (e.g. an
unbalanced IPv6 bracket like `https://[${host}]/api`, common in extracted JS endpoint
values and template literals). Untrusted values (finding extracted_value, discovered links)
reach these parsers all over the codebase, and an unguarded ValueError there aborts the whole
scan or report. These drop-in wrappers return an empty-ish result instead of raising; for a
valid URL they are byte-identical to the stdlib functions.
"""

from __future__ import annotations

from urllib.parse import ParseResult, SplitResult, urlparse, urlsplit


def safe_urlparse(url: str, scheme: str = "", allow_fragments: bool = True) -> ParseResult:
    try:
        return urlparse(url, scheme, allow_fragments)
    except (ValueError, AttributeError):
        return ParseResult(scheme="", netloc="", path=url if isinstance(url, str) else "",
                           params="", query="", fragment="")


def safe_urlsplit(url: str, scheme: str = "", allow_fragments: bool = True) -> SplitResult:
    try:
        return urlsplit(url, scheme, allow_fragments)
    except (ValueError, AttributeError):
        return SplitResult(scheme="", netloc="", path=url if isinstance(url, str) else "",
                           query="", fragment="")


def page_host_key(url: str) -> str | None:
    """``host[:port]`` of an http(s) URL, the port only when it is not the scheme's default.

    This is the identity of a site's page host that a multi-target scan uses for target labels
    and for ``crawler.excluded_page_hosts``: two local sites that differ only by port
    (``127.0.0.1:18781`` / ``127.0.0.1:18782``) are different hosts, while ``https://a.test`` and
    ``https://a.test:443`` are the same one. The host is IDNA-encoded and lowercased; an IPv6
    literal keeps its brackets so the port separator stays unambiguous. ``None`` for anything that
    is not an http(s) URL with a host.
    """
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        port = parsed.port
    except (TypeError, ValueError, UnicodeError, AttributeError):
        return None
    if scheme not in {"http", "https"} or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    default = 443 if scheme == "https" else 80
    return host if port is None or port == default else f"{host}:{port}"
