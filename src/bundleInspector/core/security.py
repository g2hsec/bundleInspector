"""
Security utilities for BundleInspector.

Provides request-URL validation, session-ending navigation checks, path traversal protection,
and input sanitization.
"""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlparse

import structlog

logger = structlog.get_logger()


# =============================================================================
# Request URL validation
# =============================================================================

# The only URL schemes the scanner requests.
ALLOWED_SCHEMES = frozenset({'http', 'https'})


def is_url_safe(url: str) -> tuple[bool, str]:
    """
    Check that a URL can be requested by the scanner.

    The URL must parse, use ``http`` or ``https`` and name a host. Destinations are not
    restricted by IP address or host name: loopback, private, link-local and cloud-metadata
    hosts are requested like any other host the scope admits. Nothing is resolved here.

    Args:
        url: URL to validate

    Returns:
        Tuple of (is_safe, reason)
    """
    if not url:
        return False, "Empty URL"

    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, f"Invalid URL: {e}"

    scheme = (parsed.scheme or '').lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"Unsupported scheme: {scheme}"

    if not parsed.hostname:
        return False, "No hostname in URL"

    return True, "OK"


def url_block_hint(reason: str) -> str:
    """Map an is_url_safe() refusal reason to an actionable remedy shown next to the warning."""
    r = (reason or "").lower()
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
        Sanitized URL or None if it cannot be requested
    """
    is_safe, reason = is_url_safe(url)

    if not is_safe:
        logger.warning("url_blocked", url=url[:100], reason=reason, hint=url_block_hint(reason))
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
