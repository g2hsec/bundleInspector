"""Cookies as facts: the structure of a value and names derived from the host.

A value is judged and forgotten. Only the name of its structure leaves this module: the signed
values of Flask or Django can be read without a key and may hold user data.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from urllib.parse import unquote, urlsplit

MAX_COOKIE_CHARS = 8192
# Structures that hold an address of the internal network.
INTERNAL_ADDRESS_SHAPES = frozenset({"bigip_ipv4"})
_PRESTASHOP_NAME = re.compile(r"PrestaShop-([0-9a-f]{32})", re.ASCII)
_WORDPRESS_NAME = re.compile(r"wordpress_(?:logged_in_|sec_)?([0-9a-f]{32})", re.ASCII)
_DRUPAL_NAME = re.compile(r"S?SESS([0-9a-f]{32})", re.ASCII)
_GNUBOARD_VISIT = hashlib.md5(b"ck_visit_ip", usedforsecurity=False).hexdigest()
_MAX_PATH_PREFIXES = 8


def _pattern(text: str) -> re.Pattern[str]:
    return re.compile(text, re.ASCII)


_B64URL = "[A-Za-z0-9_-]"
_JWT = _pattern(rf"eyJ{_B64URL}{{4,4000}}\.{_B64URL}{{2,8000}}\.{_B64URL}{{0,1024}}")
_DATA_PROTECTION = _pattern(rf"CfDJ8{_B64URL}{{16,8000}}")
_UUID = re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _strict_b64(text: str) -> bytes | None:
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None


def _json_object(raw: bytes | None) -> dict[str, object] | None:
    try:
        data = json.loads(raw) if raw is not None else None
    except (ValueError, RecursionError):  # deep nesting is no ValueError
        return None
    return data if isinstance(data, dict) else None


def _is_laravel(value: str) -> bool:
    data = _json_object(_strict_b64(value)) if value.startswith("eyJpdiI6") else None
    return data is not None and {"iv", "value", "mac"} <= set(data) <= {"iv", "value", "mac", "tag"}


def _is_data_protection(value: str) -> bool:
    return _DATA_PROTECTION.fullmatch(value) is not None and (
        base64.urlsafe_b64decode(value[:8])[:4] == b"\x09\xf0\xc9\xf0")


def _is_jwt(value: str) -> bool:
    if not _JWT.fullmatch(value):
        return False
    head = value.split(".", 1)[0]
    try:
        data = _json_object(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (ValueError, binascii.Error):
        return False
    return data is not None and "alg" in data


def _is_spring_session(value: str) -> bool:
    raw = _strict_b64(value) if len(value) == 48 else None
    return raw is not None and _UUID.fullmatch(raw) is not None


def _is_jeus_route(value: str) -> bool:
    head, dot, suffix = value.rpartition(".")
    raw = _strict_b64(suffix) if dot and head and 8 <= len(suffix) <= 344 else None
    return (raw is not None and raw.count(b"/") == 1 and all(0x21 <= c < 0x7F for c in raw)
            and not raw.startswith(b"/") and not raw.endswith(b"/"))


# The first structure that fits names the value; `None` as cookie name means any name.
_SHAPES = (
    ("laravel_encrypted", None, _is_laravel),
    ("aspnetcore_dataprotection", None, _is_data_protection),
    ("phoenix_signed", None, _pattern(rf"SFMyNTY\.{_B64URL}{{1,8000}}\.{_B64URL}{{43}}").fullmatch),
    ("plug_encrypted", None, _pattern(rf"XCP\.{_B64URL}{{38,8000}}").fullmatch),
    ("plug_encrypted_legacy", None, _pattern(rf"QTEyOEdDTQ(?:\.{_B64URL}{{1,8000}}){{4}}").fullmatch),
    # Supports no product; it keeps a token from being read as one of the structures below.
    ("jwt", None, _is_jwt),
    ("express_signed", None, _pattern(r"s:[^.]{1,512}\.[A-Za-z0-9+/]{43}").fullmatch),
    ("rails_encrypted_gcm", None, _pattern(
        r"[A-Za-z0-9+/]{1,8000}={0,2}--[A-Za-z0-9+/]{16}--[A-Za-z0-9+/]{22}==").fullmatch),
    ("rails_signed", None, _pattern(r"[A-Za-z0-9+/_-]{1,8000}={0,2}--[0-9a-f]{40}").fullmatch),
    ("django_signed", None, _pattern(
        rf"\.?{_B64URL}{{1,8000}}:[A-Za-z0-9]{{6}}:(?:{_B64URL}{{43}}|{_B64URL}{{27}})").fullmatch),
    ("itsdangerous_sha1_zlib", None, _pattern(rf"\.{_B64URL}{{1,8000}}\.{_B64URL}{{6}}\.{_B64URL}{{27}}").fullmatch),
    ("itsdangerous_sha1", None, _pattern(rf"{_B64URL}{{1,8000}}\.{_B64URL}{{6}}\.{_B64URL}{{27}}").fullmatch),
    ("itsdangerous_sha1_stdb64", None, _pattern(
        rf"[A-Za-z0-9+/]{{1,8000}}={{0,2}}\.{_B64URL}{{6}}\.{_B64URL}{{27}}").fullmatch),
    ("bigip_ipv4", None, _pattern(r"[0-9]{1,10}\.[0-9]{1,5}\.0000").fullmatch),
    ("tornado_xsrf", "_xsrf", _pattern(r"2\|[0-9a-f]{8}\|[0-9a-f]{32}\|[0-9]{1,12}").fullmatch),
    ("aspnetcore_culture", ".AspNetCore.Culture", _pattern(r"c=[A-Za-z0-9-]{1,32}\|uic=[A-Za-z0-9-]{1,32}").fullmatch),
    ("spring_session_b64uuid", "SESSION", _is_spring_session),
    ("aspnet_sessionid", "ASP.NET_SessionId", _pattern(r"[a-z0-5]{24}").fullmatch),
    ("django_csrf_64", "csrftoken", _pattern(r"[A-Za-z0-9]{64}").fullmatch),
    ("django_csrf_32", "csrftoken", _pattern(r"[A-Za-z0-9]{32}").fullmatch),
    ("django_dbsession", "sessionid", _pattern(r"[a-z0-9]{32}").fullmatch),
    ("php_sid", "PHPSESSID", _pattern(r"[0-9a-f]{32}").fullmatch),
    ("magento_vary_sha1", "X-Magento-Vary", _pattern(r"[0-9a-f]{40}").fullmatch),
    ("magento_vary_sha256", "X-Magento-Vary", _pattern(r"[0-9a-f]{64}").fullmatch),
    ("apache_usertrack", "Apache", _pattern(r"[0-9a-f]{1,8}\.[0-9a-f]{13,14}").fullmatch),
    ("jeus_route_b64", "JSESSIONID", _is_jeus_route),
)
COOKIE_SHAPES = frozenset(name for name, _, _ in _SHAPES)


def split_cookie(line: str) -> tuple[str, str]:
    """Name and raw value of one ``Set-Cookie`` line."""
    name, _, value = line.partition(";")[0].partition("=")
    return name.strip(), value.strip()


def inner_cookie_name(name: str) -> str | None:
    """The cookie of the server behind a gateway that wraps the names it passes on."""
    for prefix in ("BNES_", "BNIS_"):
        if name.startswith(prefix):
            return name[len(prefix):] or None
    # AMWEBJCT!<junction>!<name>
    parts = name.split("!", 2)
    return parts[2] or None if len(parts) == 3 and parts[0] == "AMWEBJCT" else None


def cookie_shape(name: str, value: str) -> str | None:
    """The first structure of the closed list that the whole value has."""
    if not value or len(value) > MAX_COOKIE_CHARS:
        return None
    text = unquote(value.strip('"'), errors="replace")
    return next((
        shape for shape, wanted, holds in _SHAPES if (wanted is None or wanted == name) and holds(text)
    ), None)


def _site_urls(url: str) -> list[tuple[str, str]]:
    """Likely values of WordPress' ``siteurl`` and what each differs in."""
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2].lower()
    other = host[4:] if host.startswith("www.") else f"www.{host}"
    segments = [part for part in parts.path.split("/")[1:-1] if part][: _MAX_PATH_PREFIXES - 1]
    prefixes = ["".join(f"/{part}" for part in segments[:count]) for count in range(len(segments) + 1)]
    return [(f"{scheme}://{name}{prefix}", scheme) for prefix in prefixes
            for scheme in ("https", "http") for name in (host, other)]


def _prestashop_version(digest: str, host: str) -> str | None:
    from bundleInspector.core.server_info.prestashop import PRESTASHOP_VERSIONS

    labels = host.split(".")
    domains = [host, *("." + ".".join(labels[start:]) for start in range(max(len(labels) - 1, 0)))][:5]
    names = ["psAdmin", *(f"{prefix}{number}" for prefix in ("ps-s", "ps-sg") for number in (1, 2, 3))]
    for version in PRESTASHOP_VERSIONS:
        for name in names:
            for domain in domains:
                text = f"{version}{name}{domain}".encode()
                if hashlib.md5(text, usedforsecurity=False).hexdigest() == digest:
                    return version
    return None


def derived_name(name: str, url: str) -> tuple[str, str] | None:
    """The rule that rebuilds this cookie name from public data, and what the match reveals.

    A name that no candidate rebuilds says nothing: the site may use a domain of its own.
    """
    if name == _GNUBOARD_VISIT:
        return "gnuboard-visit", ""
    if found := _WORDPRESS_NAME.fullmatch(name):
        for candidate, scheme in _site_urls(url):
            if hashlib.md5(candidate.encode(), usedforsecurity=False).hexdigest() == found[1]:
                return "wordpress-cookiehash", scheme
    elif found := _DRUPAL_NAME.fullmatch(name):
        for candidate, _ in _site_urls(url):
            bare = candidate.partition("://")[2]
            host, slash, path = bare.partition("/")
            text = host.partition(":")[0] + slash + path
            if hashlib.sha256(text.encode()).hexdigest()[:32] == found[1]:
                return "drupal-session", ""
    elif found := _PRESTASHOP_NAME.fullmatch(name):
        version = _prestashop_version(found[1], urlsplit(url).hostname or "")
        if version is not None:
            return "prestashop-cookie", version
    return None
