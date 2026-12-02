"""
Security utilities for BundleInspector.

Provides protection against SSRF, path traversal, and other attacks.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlparse

import structlog

logger = structlog.get_logger()


# =============================================================================
# SSRF Protection
# =============================================================================

# Blocked hostnames (case-insensitive)
BLOCKED_HOSTS = frozenset({
    'localhost',
    'localhost.localdomain',
    'localhost4',
    'localhost6',
    # Cloud metadata endpoints
    'metadata.google.internal',
    'metadata.goog',
    'kubernetes.default.svc',
    'kubernetes.default',
})

# Blocked IP networks (private, loopback, link-local, etc.)
BLOCKED_NETWORKS = [
    ipaddress.ip_network('0.0.0.0/8'),        # Current network
    ipaddress.ip_network('10.0.0.0/8'),       # Private A
    ipaddress.ip_network('100.64.0.0/10'),    # Carrier-grade NAT
    ipaddress.ip_network('127.0.0.0/8'),      # Loopback
    ipaddress.ip_network('169.254.0.0/16'),   # Link-local (AWS metadata)
    ipaddress.ip_network('172.16.0.0/12'),    # Private B
    ipaddress.ip_network('192.0.0.0/24'),     # IETF protocol assignments
    ipaddress.ip_network('192.0.2.0/24'),     # TEST-NET-1
    ipaddress.ip_network('192.168.0.0/16'),   # Private C
    ipaddress.ip_network('198.18.0.0/15'),    # Benchmarking
    ipaddress.ip_network('198.51.100.0/24'),  # TEST-NET-2
    ipaddress.ip_network('203.0.113.0/24'),   # TEST-NET-3
    ipaddress.ip_network('224.0.0.0/4'),      # Multicast
    ipaddress.ip_network('240.0.0.0/4'),      # Reserved
    ipaddress.ip_network('255.255.255.255/32'),  # Broadcast
    # IPv6
    ipaddress.ip_network('::1/128'),          # Loopback
    ipaddress.ip_network('::/128'),           # Unspecified
    ipaddress.ip_network('::ffff:0:0/96'),    # IPv4-mapped
    ipaddress.ip_network('fc00::/7'),         # Unique local
    ipaddress.ip_network('fe80::/10'),        # Link-local
    ipaddress.ip_network('ff00::/8'),         # Multicast
]

# Subset of BLOCKED_NETWORKS that are ordinary private/internal ranges (RFC1918, CGNAT,
# IPv6 ULA). These -- and ONLY these -- are permitted when allow_private_ips is set (for
# authorized internal/dev-server scanning). Loopback, link-local (incl. cloud metadata
# 169.254.169.254), multicast, reserved, and TEST-NET ranges stay blocked regardless, and so
# does every CLOUD_METADATA_NETWORKS address inside an admitted range.
PRIVATE_NETWORKS = frozenset({
    ipaddress.ip_network('10.0.0.0/8'),       # Private A
    ipaddress.ip_network('172.16.0.0/12'),    # Private B
    ipaddress.ip_network('192.168.0.0/16'),   # Private C
    ipaddress.ip_network('100.64.0.0/10'),    # Carrier-grade NAT
    ipaddress.ip_network('fc00::/7'),         # IPv6 unique-local
})

# Cloud instance-metadata and workload-credential services, blocked with or without
# allow_private_ips and checked before any range rule: several live inside a range the opt-in
# admits (IPv6 ULA, CGNAT) or in public space, and a page of an authorized internal target must
# never make the scanner fetch instance, task or pod credentials. Exact addresses only, so no
# ordinary internal host is affected; IPv6 forms embedding one of the IPv4 addresses (NAT64,
# 6to4, Teredo, ISATAP, IPv4-compatible / -mapped) are refused through is_ip_blocked.
CLOUD_METADATA_NETWORKS = (
    ipaddress.ip_network('169.254.169.254/32'),  # AWS, Azure, GCP, OCI, DigitalOcean, ... metadata
    ipaddress.ip_network('169.254.170.2/32'),    # AWS ECS task metadata and task-role credentials
    ipaddress.ip_network('169.254.170.23/32'),   # AWS EKS Pod Identity Agent
    ipaddress.ip_network('169.254.0.23/32'),     # Tencent Cloud metadata
    ipaddress.ip_network('100.100.100.200/32'),  # Alibaba Cloud ECS metadata (CGNAT space)
    ipaddress.ip_network('192.0.0.192/32'),      # Oracle Cloud Infrastructure legacy metadata
    ipaddress.ip_network('168.63.129.16/32'),    # Azure WireServer host agent (public space)
    ipaddress.ip_network('fd00:ec2::254/128'),   # AWS instance metadata over IPv6 (ULA)
    ipaddress.ip_network('fd00:ec2::23/128'),    # AWS EKS Pod Identity Agent over IPv6 (ULA)
    ipaddress.ip_network('fd20:ce::254/128'),    # Google Cloud metadata over IPv6 (ULA)
)

# IPv6 forms that carry an IPv4 address in fixed bit positions. A translator or tunnel delivers a
# packet sent to such an address to that IPv4 host, so the IPv4 rules above apply to the embedded
# address as well (an IPv4-mapped address is already compared as the IPv4 address it maps).
_NAT64_WELL_KNOWN_PREFIX = ipaddress.ip_network('64:ff9b::/96')    # RFC 6052
_NAT64_LOCAL_USE_PREFIX = ipaddress.ip_network('64:ff9b:1::/48')   # RFC 8215
_SIIT_TRANSLATED_PREFIX = ipaddress.ip_network('::ffff:0:0:0/96')  # RFC 2765 IPv4-translated
_IPV4_COMPATIBLE_PREFIX = ipaddress.ip_network('::/96')            # RFC 4291, deprecated
# A local-use NAT64 operator may choose any RFC 6052 prefix length inside 64:ff9b:1::/48, so every
# placement such a prefix allows is checked.
_NAT64_LOCAL_USE_PREFIX_LENGTHS = (48, 56, 64, 96)
# Interface identifier of an ISATAP address (RFC 5214): 0000:5efe:<IPv4> or, with the
# universal/local bit set, 0200:5efe:<IPv4>.
_ISATAP_IDENTIFIER = 0x00005EFE
_ISATAP_IDENTIFIER_MASK = 0xFDFFFFFF
_IPV4_BITS = 0xFFFFFFFF

# Dangerous URL schemes
BLOCKED_SCHEMES = frozenset({
    'javascript', 'data', 'vbscript', 'file',
    'ftp', 'gopher', 'ldap', 'dict', 'sftp',
})

# Allowed URL schemes
ALLOWED_SCHEMES = frozenset({'http', 'https'})


def is_ip_blocked(ip_str: str, allow_private_ips: bool = False) -> bool:
    """
    Check if an IP address is in a blocked network.

    Args:
        ip_str: IP address string
        allow_private_ips: If True, permit RFC1918/CGNAT/ULA private ranges (for authorized
            internal scanning); loopback / link-local / multicast / reserved and every cloud
            metadata address (CLOUD_METADATA_NETWORKS, also inside those ranges) stay blocked.

    Returns:
        True if blocked, False if allowed

    An IPv6 address that embeds an IPv4 address (NAT64, SIIT, 6to4, Teredo server and client,
    ISATAP, IPv4-compatible) is blocked when the IPv6 address itself or any IPv4 address it can
    deliver to is blocked; an ordinary global IPv6 address embeds none and is judged on its own.
    """
    ip = _parse_ip_literal(ip_str)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return _is_address_blocked(ip.ipv4_mapped, allow_private_ips)
        return _is_address_blocked(ip, allow_private_ips) or any(
            _is_address_blocked(embedded, allow_private_ips)
            for embedded in _embedded_ipv4_addresses(ip)
        )
    return _is_address_blocked(ip, allow_private_ips)


def _is_address_blocked(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allow_private_ips: bool,
) -> bool:
    # Membership is by address value, so an IPv6 zone identifier cannot hide a metadata address.
    if any(ip in network for network in CLOUD_METADATA_NETWORKS):
        return True
    for network in BLOCKED_NETWORKS:
        if ip in network:
            # BLOCKED_NETWORKS are disjoint, so a private-range match cannot also be a loopback or
            # link-local match, and the metadata addresses inside private ranges were refused above
            # -- skipping it here safely allows only ordinary private IPs.
            if allow_private_ips and network in PRIVATE_NETWORKS:
                continue
            return True
    return False


def _rfc6052_embedded_ipv4(value: int, prefix_length: int) -> ipaddress.IPv4Address:
    """The IPv4 address an RFC 6052 IPv4-embedded IPv6 address carries after its prefix.

    Bits 64-71 (the reserved "u" octet) never hold address bits, so they are removed first;
    the 32 bits that follow the prefix are then the embedded address.
    """
    if prefix_length == 96:
        return ipaddress.IPv4Address(value & _IPV4_BITS)
    squeezed = ((value >> 64) << 56) | (value & ((1 << 56) - 1))
    return ipaddress.IPv4Address((squeezed >> (120 - prefix_length - 32)) & _IPV4_BITS)


def _embedded_ipv4_addresses(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Every IPv4 address a translator or tunnel may deliver a packet for ``ip`` to."""
    value = int(ip)
    embedded: list[ipaddress.IPv4Address] = []
    if (
        ip in _NAT64_WELL_KNOWN_PREFIX
        or ip in _SIIT_TRANSLATED_PREFIX
        or ip in _IPV4_COMPATIBLE_PREFIX
    ):
        embedded.append(ipaddress.IPv4Address(value & _IPV4_BITS))
    if ip in _NAT64_LOCAL_USE_PREFIX:
        embedded.extend(
            _rfc6052_embedded_ipv4(value, prefix_length)
            for prefix_length in _NAT64_LOCAL_USE_PREFIX_LENGTHS
        )
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        # (server, client); ipaddress already removes the client address obfuscation.
        embedded.extend(ip.teredo)
    if ((value >> 32) & _ISATAP_IDENTIFIER_MASK) == _ISATAP_IDENTIFIER:
        embedded.append(ipaddress.IPv4Address(value & _IPV4_BITS))
    return embedded


def _parse_ip_literal(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal, tolerating the alternate numeric encodings (decimal 2130706433, hex
    0x7f000001, octal 0177.0.0.1, short forms) that inet_aton-based HTTP clients dial but
    ipaddress.ip_address REJECTS -- so a loopback/metadata literal in a non-canonical encoding is
    still classified as an IP (hence blockable) even without DNS. Returns None for a real hostname."""
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(ip_str))
    except (OSError, ValueError):
        return None


def is_host_blocked(hostname: str, allow_private_ips: bool = False) -> bool:
    """
    Check if a hostname is blocked.

    Args:
        hostname: Hostname to check
        allow_private_ips: If True, permit a direct private-range IP literal. The BLOCKED_HOSTS
            name list (localhost, cloud-metadata hostnames, ...) stays blocked regardless.

    Returns:
        True if blocked, False if allowed
    """
    if not hostname:
        return True

    hostname_lower = hostname.lower().strip('.')

    # Check exact match -- localhost / metadata hostnames stay blocked even with allow_private_ips.
    if hostname_lower in BLOCKED_HOSTS:
        return True

    # Check if it's a direct IP address
    if is_ip_blocked(hostname, allow_private_ips):
        return True

    return False


def resolve_and_validate_host(hostname: str, allow_private_ips: bool = False) -> bool:
    """
    Resolve hostname and validate the resulting IP is safe.

    This prevents DNS rebinding attacks by checking the resolved IP.

    Args:
        hostname: Hostname to resolve and validate

    Returns:
        True if safe, False if blocked
    """
    if is_host_blocked(hostname, allow_private_ips):
        return False

    try:
        # Try to parse as IP first
        ip = ipaddress.ip_address(hostname)
        return not is_ip_blocked(str(ip), allow_private_ips)
    except ValueError:
        pass

    # Resolve hostname
    try:
        results = socket.getaddrinfo(
            hostname, None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        if not results:
            return False

        for _family, _socktype, _proto, _canonname, sockaddr in results:
            ip_str = str(sockaddr[0])
            if is_ip_blocked(ip_str, allow_private_ips):
                logger.warning(
                    "ssrf_blocked_resolved_ip",
                    hostname=hostname,
                    resolved_ip=ip_str,
                )
                return False

        return True

    except (socket.gaierror, UnicodeError):
        # Cannot resolve - block unresolvable hosts. UnicodeError: the host's IDNA encoding failed
        # (a label over 63 characters, an empty label, a surrogate code point) before any query.
        return False


def is_url_safe(
    url: str,
    resolve_dns: bool = True,
    allow_private_ips: bool = False,
) -> tuple[bool, str]:
    """
    Check if a URL is safe to request (SSRF protection).

    Args:
        url: URL to validate
        resolve_dns: Whether to resolve and validate DNS
        allow_private_ips: Opt-in for authorized internal scanning -- permit RFC1918/CGNAT/ULA
            private ranges while keeping loopback / link-local / multicast / reserved, every cloud
            metadata address (CLOUD_METADATA_NETWORKS) and the blocked-hostname list (localhost,
            ...) blocked.

    Returns:
        Tuple of (is_safe, reason)
    """
    if not url:
        return False, "Empty URL"

    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, f"Invalid URL: {e}"

    # Check scheme
    scheme = (parsed.scheme or '').lower()
    if scheme in BLOCKED_SCHEMES:
        return False, f"Blocked scheme: {scheme}"

    if scheme not in ALLOWED_SCHEMES:
        return False, f"Unsupported scheme: {scheme}"

    # Check hostname
    hostname = parsed.hostname
    if not hostname:
        return False, "No hostname in URL"

    if is_host_blocked(hostname, allow_private_ips):
        return False, f"Blocked host: {hostname}"

    # Optionally resolve and validate DNS
    if resolve_dns:
        if not resolve_and_validate_host(hostname, allow_private_ips):
            return False, f"Resolved IP is blocked for: {hostname}"

    return True, "OK"


def ssrf_block_hint(reason: str) -> str:
    """Map an is_url_safe() block reason to an actionable remedy shown next to the warning.

    Honest and conditional: a resolved private IP CAN be scanned with --allow-private-ips (for an
    authorized internal target), but loopback / cloud-metadata / non-http schemes stay blocked by
    design, so those never recommend the flag."""
    r = (reason or "").lower()
    if "resolved ip is blocked" in r:
        return ("if this is an AUTHORIZED internal/dev target on a private network, re-run with "
                "--allow-private-ips (loopback & cloud-metadata stay blocked regardless)")
    if "blocked host" in r:
        return "localhost / cloud-metadata hostnames are blocked by design and cannot be scanned"
    if "scheme" in r:
        return "only http:// and https:// URLs are scanned"
    if "hostname" in r or "empty url" in r or "invalid url" in r:
        return "check the URL -- missing or invalid hostname"
    return "verify the target is authorized and reachable"


def sanitize_url(url: str) -> str | None:
    """
    Sanitize and validate a URL.

    Args:
        url: URL to sanitize

    Returns:
        Sanitized URL or None if invalid/blocked
    """
    is_safe, reason = is_url_safe(url, resolve_dns=False)

    if not is_safe:
        logger.warning("url_blocked", url=url[:100], reason=reason, hint=ssrf_block_hint(reason))
        return None

    return url


# =============================================================================
# Session-ending navigation
# =============================================================================

# Navigation a scanner must never start on its own initiative because it would end the session
# the scan runs with (or the account behind it): logout / sign-off / de-authentication, an
# ended, invalidated or cleared session or token, a revocation, an account or profile deletion.
# A target is read as words: path segments, query names and values and the fragment are split at
# separators, digits and camel-case boundaries, so the word may sit anywhere in a segment
# (`do-logout`, `logout-all`, `logoutAll`, `logout.html`) while words that merely contain the
# letters stay navigable (`catalog`, `logo`, `dialog`, `signup`, `login`). Every pattern is a
# single bounded pass (no nested repetition).
#
# Only the first _SESSION_TARGET_MAX_CHARS characters are ever read. A longer target could hide
# its ending word past that bound, so it is treated as session-ending: it is never opened.
_SESSION_TARGET_MAX_CHARS = 16384
_SESSION_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_SESSION_PART_SEPARATORS = re.compile(r"[/?#&=;]+")
_SESSION_AUTHORITY = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]{0,31}:)?//[^/?#]*")
_SESSION_ENDING_WORDS = frozenset({
    "logout", "logoff", "signout", "signoff", "endsession", "revoke",
    "deauth", "deauthenticate", "deauthorize",
})
_SESSION_ENDING_WORD_PAIRS = frozenset({
    ("log", "out"), ("log", "off"), ("sign", "out"), ("sign", "off"),
    ("de", "auth"), ("de", "authenticate"), ("de", "authorize"),
})
# What ends a session, an authentication or a token.
_SESSION_ACTIONS = frozenset({
    "end", "destroy", "terminate", "kill", "delete", "invalidate", "clear", "expire", "close",
    "remove",
})
# (subject words, action words): adjacent in either order, at most one word apart
# (`session/end`, `end-session`, `sessions/42/invalidate`, `clear-session`, `auth/invalidate`,
# `accounts/42/delete`, `users/me/delete`, `deleteAccount`, `profile/delete`).
_SESSION_ENDING_ACTIONS = (
    (frozenset({"session", "sessions", "auth", "token", "tokens"}), _SESSION_ACTIONS),
    (
        frozenset({"account", "accounts", "profile", "profiles", "user", "users", "me"}),
        frozenset({"delete", "deletion", "destroy", "remove", "close", "deactivate", "terminate"}),
    ),
)


def _session_words(text: str) -> list[str]:
    return [word.lower() for word in _SESSION_WORD.findall(text)]


def _ends_session(parts: list[list[str]]) -> bool:
    """Whether the lower-case words of a navigation target name a session-ending action."""
    stream: list[str] = []
    for words in parts:
        for index, word in enumerate(words):
            if word in _SESSION_ENDING_WORDS or (
                index and (words[index - 1], word) in _SESSION_ENDING_WORD_PAIRS
            ):
                return True
        stream.extend(words)
    for subjects, actions in _SESSION_ENDING_ACTIONS:
        for index, word in enumerate(stream):
            if word in subjects and any(
                neighbour in actions
                for neighbour in (*stream[max(0, index - 2):index], *stream[index + 1:index + 3])
            ):
                return True
    return False


def _bounded_session_text(text: str) -> str | None:
    """``text`` in NFKC form (as a normalizing server reads it), or None past the read bound."""
    if len(text) > _SESSION_TARGET_MAX_CHARS:
        return None
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
        if len(text) > _SESSION_TARGET_MAX_CHARS:
            return None
    return text


def is_session_ending_target(target: str) -> bool:
    """True for a URL / path whose navigation would end the scan's session.

    Only what selects the resource counts: the scheme and authority are dropped, the rest is
    percent-decoded, NFKC-normalized and read part by part (path segments, query names and values,
    fragment). A target longer than the bound the predicate reads is session-ending.
    """
    if not isinstance(target, str) or not target:
        return False
    if len(target) > _SESSION_TARGET_MAX_CHARS:
        return True
    text = _bounded_session_text(unquote(_SESSION_AUTHORITY.sub("", target, count=1)))
    if text is None:
        return True
    return _ends_session([
        _session_words(part)
        for part in _SESSION_PART_SEPARATORS.split(text)
        if part
    ])


def is_session_ending_label(label: str) -> bool:
    """True when a control's visible or accessible name announces a session-ending action.

    A name longer than the bound the predicate reads counts as announcing one.
    """
    if not isinstance(label, str) or not label:
        return False
    text = _bounded_session_text(label)
    if text is None:
        return True
    return _ends_session([_session_words(text)])


# =============================================================================
# Path Traversal Protection
# =============================================================================

def is_path_safe(
    path: Path,
    allowed_bases: list[Path],
    allow_symlinks: bool = False,
) -> tuple[bool, str]:
    """
    Check if a path is safe (no traversal outside allowed directories).

    Args:
        path: Path to validate
        allowed_bases: List of allowed base directories
        allow_symlinks: Whether to allow symlinks

    Returns:
        Tuple of (is_safe, reason)
    """
    if not allowed_bases:
        return False, "No allowed base directories specified"

    try:
        # Resolve to absolute path
        if allow_symlinks:
            # Collapse '..'/'.' LEXICALLY (without following symlinks) -- path.absolute() alone
            # PRESERVES '..', and is_relative_to compares parts positionally, so a traversal like
            # `base/../../etc/passwd` would read as "inside base". normpath closes that hole while
            # still not resolving symlinks (the point of allow_symlinks).
            resolved = Path(os.path.normpath(str(path.absolute())))
        else:
            resolved = path.resolve()  # Resolves symlinks

        # Check if resolved path is within any allowed base
        for base in allowed_bases:
            try:
                base_resolved = (
                    base.resolve() if not allow_symlinks
                    else Path(os.path.normpath(str(base.absolute())))
                )

                # Normalize case/separators so containment holds on Windows, where
                # paths are case-insensitive and .absolute() does not canonicalize
                # case (e.g. "c:\proj\app.js" vs base "C:\Proj"). No-op on POSIX.
                resolved_cmp = Path(os.path.normcase(str(resolved)))
                base_cmp = Path(os.path.normcase(str(base_resolved)))

                # Use is_relative_to (Python 3.9+)
                if resolved_cmp.is_relative_to(base_cmp):
                    return True, "OK"

            except (ValueError, OSError):
                continue

        return False, f"Path {resolved} is outside allowed directories"

    except (ValueError, OSError) as e:
        return False, f"Invalid path: {e}"


def sanitize_path(
    path: str | Path,
    allowed_bases: list[Path],
    allow_symlinks: bool = False,
) -> Path | None:
    """
    Sanitize and validate a file path.

    Args:
        path: Path to sanitize
        allowed_bases: List of allowed base directories
        allow_symlinks: Whether to allow symlinks

    Returns:
        Sanitized Path or None if invalid/blocked
    """
    path = Path(path)

    is_safe, reason = is_path_safe(path, allowed_bases, allow_symlinks)

    if not is_safe:
        logger.warning(
            "path_blocked",
            path=str(path),
            reason=reason,
        )
        return None

    return path.resolve()


# =============================================================================
# Input Sanitization
# =============================================================================

# Maximum lengths for various inputs
MAX_URL_LENGTH = 2048
MAX_PATH_LENGTH = 4096
MAX_PATTERN_LENGTH = 256


def sanitize_string_input(
    value: str,
    max_length: int = 1000,
    allow_newlines: bool = False,
) -> str:
    """
    Sanitize a string input.

    Args:
        value: String to sanitize
        max_length: Maximum allowed length
        allow_newlines: Whether to allow newline characters

    Returns:
        Sanitized string
    """
    if not value:
        return ""

    # Truncate to max length
    value = value[:max_length]

    # Remove null bytes
    value = value.replace('\x00', '')

    # Optionally remove newlines
    if not allow_newlines:
        value = value.replace('\n', ' ').replace('\r', ' ')

    return value


def mask_sensitive_value(
    value: str,
    visible_start: int = 4,
    visible_end: int = 4,
    mask_char: str = '*',
) -> str:
    """Compatibility helper: values are no longer masked."""
    return value
