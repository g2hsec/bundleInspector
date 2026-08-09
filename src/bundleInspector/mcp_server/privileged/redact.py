"""Shared credential-safe text redaction for the privileged tier.

One place for the exact fail-closed redaction used by both the finding projection and the source-slice
engine, so a credential can never cross the boundary (doc 09 MCP-AI-040/042): the report's
secret-replacement index, then the scheme-agnostic userinfo strip shared with canonical
``redact_text``, then ``redact_text`` itself (token patterns + URL sanitization + truncation), retaining
host/path for the privileged tier (``public=False``).

:func:`redact_source_slice_bytes` adds one defense specific to raw source slices. A slice is cut to a
byte budget at an offset the caller can influence (``max_utf8_bytes``), so a detected secret can be
split by the slice boundary — leaving a *prefix* (trailing edge), a *suffix* (leading edge), or, for a
multi-line secret such as a PEM key, a strict *interior* fragment — none of which the whole-string
replacement index can match. Rather than pattern-match partials on the decoded text, this function masks
at the **byte level**: it locates every occurrence of each detected secret in the immutable asset bytes
and blanks the intersection of that occurrence with the requested span *before* decoding. That covers
prefix, suffix, interior and whole overlaps uniformly, keeping VAL-039 ("no raw credential bytes may
ever cross") absolute for cut slices regardless of where the cut falls.
"""

from __future__ import annotations

import re
import unicodedata
from array import array
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from bundleInspector.parser.js_string_codec import (
    MAX_JS_LITERAL_SOURCE_CHARACTERS,
    JSStringCodecLimitError,
    iter_js_literal_decodes,
    slice_decoded_source_spans,
)
from bundleInspector.reporter.redaction import (
    REDACTED,
    _percent_decoded_contains_known_secret,
    _replace_known_secrets,
    _SecretReplacementIndex,
    _SecretReplacements,
    redact_known_secret_uri_tokens,
    redact_text,
    strip_uri_userinfo,
    uri_transform_contains_known_secret,
)

__all__ = [
    "SourceSliceRedaction",
    "redact_scalar",
    "redact_source_slice_bytes",
    "redact_source_slice_bytes_result",
    "strip_local_paths",
]

_LOCAL_RESOURCE = "[local-resource]"
_LOCAL_SCHEME_PREFIXES = ("file:", "webpack:", "webpack-internal:")
_WINDOWS_ROOT_NAMES = frozenset(
    {
        "documents",
        "home",
        "program files",
        "program files (x86)",
        "programdata",
        "root",
        "users",
        "windows",
    }
)
_POSIX_SYSTEM_ROOTS = frozenset(
    {
        "bin",
        "boot",
        "etc",
        "lib",
        "lib64",
        "media",
        "mnt",
        "nix",
        "opt",
        "proc",
        "root",
        "run",
        "sbin",
        "snap",
        "srv",
        "sys",
        "tmp",
        "usr",
        "var",
        "workspace",
    }
)
_MACOS_SYSTEM_ROOTS = frozenset(
    {
        "Applications",
        "Library",
        "System",
        "Volumes",
        "private",
    }
)
_PERCENT_DECODE_PASSES = 2
_PERCENT_CLASSIFICATION_PREFIX = 4096
_REMOTE_URL_CANDIDATE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])(?:https?://|//)[^\s\"'<>]+"
)
_SIMPLE_PATH_LABEL = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*[:=]")
_URI_SCHEME_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}:")
_LOCAL_PATH_LABELS = frozenset({"initiator", "path", "source"})
_ENCODED_LOCAL_SCHEME_PREFIXES = tuple(
    f"{prefix[:-1]}{encoded_colon}"
    for prefix in _LOCAL_SCHEME_PREFIXES
    for encoded_colon in ("%3a", "%253a")
)
_UNQUOTED_GENERIC_ROOT_PREFIX = 512


def _is_valid_remote_url(value: str) -> bool:
    lower = value.casefold()
    if not (lower.startswith(("http://", "https://")) or value.startswith("//")):
        return False
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False
    if host is None or not parsed.netloc:
        return False
    if value.startswith("//"):
        return parsed.scheme == ""
    return parsed.scheme.casefold() in {"http", "https"}


def _is_unc_path(value: str) -> bool:
    if not value.startswith(("\\\\", "//")):
        return False
    remainder = value[2:]
    segments = [segment for segment in re.split(r"[\\/]+", remainder) if segment]
    return len(segments) >= 2


def _is_windows_rooted_path(value: str) -> bool:
    if not value.startswith("\\") or value.startswith("\\\\"):
        return False
    segments = [segment for segment in re.split(r"[\\/]+", value[1:]) if segment]
    if not segments:
        return False
    return segments[0].casefold() in _WINDOWS_ROOT_NAMES or len(segments) >= 2


def _is_posix_local_path(value: str) -> bool:
    if not value.startswith("/") or value.startswith("//"):
        return False
    home = re.match(r"^/(home|Users)/+([^/]+)", value)
    if home is not None:
        return True
    root_end = value.find("/", 1)
    root = value[1:] if root_end == -1 else value[1:root_end]
    if root in _POSIX_SYSTEM_ROOTS or root in _MACOS_SYSTEM_ROOTS:
        return True
    if root == "dev":
        remainder = "" if root_end == -1 else value[root_end + 1 :]
        return re.match(r"^register(?:[/?#\s]|$)", remainder) is None
    return False


def _is_direct_local_path(value: str) -> bool:
    if not value or _is_valid_remote_url(value):
        return False
    lower = value.casefold()
    if lower.startswith(_LOCAL_SCHEME_PREFIXES):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", value) is not None:
        return True
    if _is_unc_path(value) or _is_windows_rooted_path(value):
        return True
    return _is_posix_local_path(value)


def _is_local_path_value(value: str) -> bool:
    if _is_direct_local_path(value):
        return True
    candidate = value[:_PERCENT_CLASSIFICATION_PREFIX]
    for _ in range(_PERCENT_DECODE_PASSES):
        if "%" not in candidate:
            break
        try:
            decoded = unquote(candidate, encoding="utf-8", errors="strict")
        except UnicodeDecodeError:
            return False
        if decoded == candidate:
            break
        candidate = decoded
        if _is_direct_local_path(candidate):
            return True
    return False


def _quote_is_escaped(value: str, index: int) -> bool:
    backslashes = 0
    cursor = index - 1
    while cursor >= 0 and value[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return backslashes % 2 == 1


def _closing_quote(value: str, start: int) -> int | None:
    quote = value[start]
    escaped_fallback: int | None = None
    cursor = start + 1
    while cursor < len(value):
        if value[cursor] == quote:
            if not _quote_is_escaped(value, cursor):
                return cursor
            escaped_fallback = cursor
        cursor += 1
    return escaped_fallback


def _remote_url_end(value: str, start: int) -> int | None:
    match = _REMOTE_URL_CANDIDATE.match(value, start)
    if match is None or not _is_valid_remote_url(match.group(0)):
        return None
    return match.end()


def _path_value_boundary(value: str, start: int, token_start: int) -> bool:
    if start == token_start:
        return True
    prefix = value[token_start:start]
    if not prefix or prefix in {"(", "[", "{", "<"}:
        return True
    if _SIMPLE_PATH_LABEL.fullmatch(prefix) is None:
        return False
    if prefix.endswith(":"):
        return prefix[:-1].casefold() in _LOCAL_PATH_LABELS
    return True


def _unquoted_path_end(value: str, start: int) -> int:
    cursor = start
    while cursor < len(value) and value[cursor] not in "\"'\r\n":
        cursor += 1
    return cursor


def _classification_token_end(value: str, start: int) -> int:
    limit = min(len(value), start + _PERCENT_CLASSIFICATION_PREFIX)
    cursor = start
    while cursor < limit and value[cursor] not in " \t\r\n\"'":
        cursor += 1
    return cursor


def _could_start_boundary_candidate(value: str, start: int) -> bool:
    current = value[start]
    if current in "/\\%":
        return True
    if not current.isascii() or not current.isalpha():
        return False
    if (
        start + 2 < len(value)
        and value[start + 1] == ":"
        and value[start + 2] in "\\/"
    ):
        return True
    preview = value[start : start + 20].casefold()
    if preview.startswith(_LOCAL_SCHEME_PREFIXES):
        return True
    return "%" in preview


def _is_local_label_tail(value: str, start: int, token_start: int) -> bool:
    label_length = start + 1 - token_start
    return any(
        label_length == len(label)
        and value[token_start : start + 1].casefold() == label
        for label in _LOCAL_PATH_LABELS
    )


def _ends_local_path_label(value: str, end: int) -> bool:
    for label in _LOCAL_PATH_LABELS:
        start = end - len(label)
        if start < 0 or value[start:end].casefold() != label:
            continue
        if start == 0 or not (
            value[start - 1].isalnum() or value[start - 1] in "_.-"
        ):
            return True
    return False


def _starts_uri_route(value: str, start: int, token_start: int) -> bool:
    prefix = value[token_start:start]
    if _URI_SCHEME_PREFIX.fullmatch(prefix) is not None:
        return True
    if (
        start + 2 < len(value)
        and value[start].isalpha()
        and value[start + 1] == ":"
        and value[start + 2] == "/"
    ):
        return (
            _URI_SCHEME_PREFIX.fullmatch(value[token_start : start + 2])
            is not None
        )
    return False


def _starts_local_only_scheme(value: str, start: int) -> bool:
    if start > 0 and (
        value[start - 1].isalnum() or value[start - 1] in "+.-"
    ):
        return False
    preview = value[start : start + 32].casefold()
    return preview.startswith(
        _LOCAL_SCHEME_PREFIXES + _ENCODED_LOCAL_SCHEME_PREFIXES
    )


def _starts_unambiguous_local_uri(value: str, start: int) -> bool:
    preview = value[start : start + 64]
    for _ in range(_PERCENT_DECODE_PASSES + 1):
        lower = preview.casefold()
        for prefix in _LOCAL_SCHEME_PREFIXES:
            if not lower.startswith(prefix):
                continue
            remainder = preview[len(prefix) :]
            if remainder.startswith("//") or _is_posix_local_path(remainder):
                return True
            if re.match(r"^[A-Za-z]:[\\/]", remainder) is not None:
                return True
            if remainder and not remainder.startswith("/"):
                return True
        if "%" not in preview:
            return False
        try:
            decoded = unquote(preview, encoding="utf-8", errors="strict")
        except UnicodeDecodeError:
            return False
        if decoded == preview:
            return False
        preview = decoded
    return False


def _embedded_backslash_drive_end(
    value: str,
    start: int,
    token_start: int,
) -> int | None:
    if (
        start + 2 < len(value)
        and value[start].isalpha()
        and value[start + 1] == ":"
        and value[start + 2] == "\\"
    ):
        if _is_local_label_tail(value, start, token_start):
            return None
        return _unquoted_path_end(value, start)
    return None


def _is_unquoted_local_path_start(value: str, start: int) -> bool:
    token_end = _classification_token_end(value, start)
    preview = value[start:token_end]
    if not preview:
        return False
    if _is_direct_local_path(preview):
        return True
    if value[start] == "\\":
        generic_end = min(len(value), start + _UNQUOTED_GENERIC_ROOT_PREFIX)
        for delimiter in "\"'\r\n":
            found = value.find(delimiter, start, generic_end)
            if found != -1:
                generic_end = min(generic_end, found)
        if _is_windows_rooted_path(value[start:generic_end]):
            return True
    return "%" in preview and _is_local_path_value(preview)


def _could_start_remote_url(value: str, start: int) -> bool:
    current = value[start]
    if current == "/":
        return start + 1 < len(value) and value[start + 1] == "/"
    if current not in "hH":
        return False
    return value[start : start + 8].casefold().startswith(("http://", "https://"))


def strip_local_paths(text: str) -> str:
    """Replace unambiguous absolute path / local-resource references with one fixed token.

    Used on projected free text (finding titles, request URLs, flow steps) so no tool discloses a
    filesystem path (OS user, project, layout) while URL routes are preserved. Opaque projected
    resource references are the only supported cross-row join; path-derived equality is intentionally
    discarded to prevent offline candidate verification.
    """
    if not text:
        return text
    if _is_local_path_value(text):
        return _LOCAL_RESOURCE

    output: list[str] = []
    cursor = 0
    token_start = 0
    boundary_candidate_checked = False
    route_locked = False
    while cursor < len(text):
        current = text[cursor]
        if current in " \t\r\n":
            output.append(current)
            cursor += 1
            token_start = cursor
            boundary_candidate_checked = False
            route_locked = False
            continue

        if current in "\"'":
            end = _closing_quote(text, cursor)
            if end is not None:
                quoted_value = text[cursor + 1 : end]
                if _is_local_path_value(quoted_value):
                    output.extend((current, _LOCAL_RESOURCE, current))
                else:
                    output.append(text[cursor : end + 1])
                cursor = end + 1
                token_start = cursor
                boundary_candidate_checked = False
                route_locked = False
                continue

        if current == "=":
            output.append(current)
            cursor += 1
            if not route_locked or _ends_local_path_label(text, cursor - 1):
                token_start = cursor
                boundary_candidate_checked = False
                route_locked = False
            continue

        if current == ":" and _ends_local_path_label(text, cursor):
            output.append(current)
            cursor += 1
            token_start = cursor
            boundary_candidate_checked = False
            route_locked = False
            continue

        if (
            not boundary_candidate_checked
            and _could_start_remote_url(text, cursor)
        ):
            remote_end = _remote_url_end(text, cursor)
            if remote_end is not None:
                output.append(text[cursor:remote_end])
                cursor = remote_end
                boundary_candidate_checked = True
                route_locked = True
                continue

        if (
            _starts_local_only_scheme(text, cursor)
            and (
                not route_locked
                or _starts_unambiguous_local_uri(text, cursor)
            )
            and _is_unquoted_local_path_start(text, cursor)
        ):
            output.append(_LOCAL_RESOURCE)
            cursor = _unquoted_path_end(text, cursor)
            continue

        drive_end = _embedded_backslash_drive_end(text, cursor, token_start)
        if drive_end is not None:
            output.append(_LOCAL_RESOURCE)
            cursor = drive_end
            continue

        if (
            not boundary_candidate_checked
            and not _is_local_label_tail(text, cursor, token_start)
            and _could_start_boundary_candidate(text, cursor)
        ):
            boundary_candidate_checked = True
            has_boundary = _path_value_boundary(text, cursor, token_start)
            if has_boundary and _is_unquoted_local_path_start(text, cursor):
                output.append(_LOCAL_RESOURCE)
                cursor = _unquoted_path_end(text, cursor)
                continue
            if (
                (current == "/" and cursor == token_start)
                or _starts_uri_route(text, cursor, token_start)
            ):
                route_locked = True

        output.append(current)
        cursor += 1
    return "".join(output)

_MASK_BYTES = REDACTED.encode("utf-8")
_Range = tuple[int, int]
_MAX_SOURCE_SECRET_SPANS = 4_096
_MAX_SOURCE_SECRET_PATTERNS = 4_096
_MAX_SOURCE_SECRET_PATTERN_BYTES = 16 * 1_024
_MAX_SOURCE_TRANSFORM_DECODE_BYTES = 1 * 1_024 * 1_024
_MAX_JS_LITERAL_SCAN_UTF8_BYTES = MAX_JS_LITERAL_SOURCE_CHARACTERS * 4
_SOURCE_TRANSFORM_PASSES = 2
_SOURCE_TRANSFORM_EXPANSION = 3 ** _SOURCE_TRANSFORM_PASSES
_CANONICAL_SOURCE_EXPANSION = 4
_SOURCE_TRANSFORM_SLACK = 8
_URI_TOKEN_BYTE_LIMIT = 16_384
_URI_SCHEME_BYTES = re.compile(
    rb"(?i)(?<![A-Za-z0-9+.\-])(?:[a-z][a-z0-9+.\-]{0,31})://"
)
_URI_TOKEN_DELIMITERS = frozenset(b"\t\n\r \"'`<>")
_SOURCE_TRANSFORM_DELIMITERS = frozenset(b"\t\n\r \"'`<>[]{}(),;|")
_VALID_PERCENT_ESCAPE_BYTES = re.compile(rb"%[0-9A-Fa-f]{2}")
_ENCODED_PLUS_BYTES = re.compile(rb"(?i)(?:%2b|%252b)")
_JS_SIMPLE_PLUS_EXPRESSION = re.compile(
    rb"^(?:[A-Za-z_$][A-Za-z0-9_$]*|(?:0|[1-9][0-9]*))"
    rb"(?:\+(?:[A-Za-z_$][A-Za-z0-9_$]*|(?:0|[1-9][0-9]*)))+$"
)
_JS_SIMPLE_PLUS_ASSIGNMENT = re.compile(
    rb"^(?:[A-Za-z_$][A-Za-z0-9_$]*)="
    rb"(?P<expression>.+)$"
)


@dataclass(frozen=True)
class SourceSliceRedaction:
    """Credential-safe source text plus whether its UTF-8 output was clipped."""

    text: str
    truncated: bool


@dataclass
class _SourceTransformBudget:
    remaining: int

    def consume(self, amount: int) -> bool:
        if amount < 0 or amount > self.remaining:
            return False
        self.remaining -= amount
        return True


@dataclass(frozen=True)
class _SourceTransformView:
    data: bytes
    source_base: int
    source_starts: array[int] | None = None
    source_ends: array[int] | None = None

    def origin_start(self, index: int) -> int:
        if self.source_starts is None:
            return self.source_base + index
        return int(self.source_starts[index])

    def origin_end(self, index: int) -> int:
        if self.source_ends is None:
            return self.source_base + index + 1
        return int(self.source_ends[index])

    def subview(self, start: int, end: int) -> _SourceTransformView:
        if start < 0 or end > len(self.data) or start >= end:
            raise ValueError("source transform subview is out of bounds")
        if self.source_starts is None or self.source_ends is None:
            return _SourceTransformView(
                data=self.data[start:end],
                source_base=self.source_base + start,
            )
        return _SourceTransformView(
            data=self.data[start:end],
            source_base=self.origin_start(start),
            source_starts=self.source_starts[start:end],
            source_ends=self.source_ends[start:end],
        )


class _ByteSecretMatcher:
    """Bounded byte Aho-Corasick matcher for the already-capped replacement index."""

    def __init__(self, patterns: tuple[bytes, ...]) -> None:
        transitions: list[dict[int, int]] = [{}]
        terminals = [0]
        for pattern in patterns:
            state = 0
            for byte in pattern:
                next_state = transitions[state].get(byte)
                if next_state is None:
                    next_state = len(transitions)
                    transitions[state][byte] = next_state
                    transitions.append({})
                    terminals.append(0)
                state = next_state
            terminals[state] = max(terminals[state], len(pattern))

        failures = [0] * len(transitions)
        best_outputs = terminals.copy()
        pending: deque[int] = deque(transitions[0].values())
        while pending:
            state = pending.popleft()
            for byte, child in transitions[state].items():
                pending.append(child)
                fallback = failures[state]
                while fallback and byte not in transitions[fallback]:
                    fallback = failures[fallback]
                failures[child] = transitions[fallback].get(byte, 0)
                best_outputs[child] = max(
                    best_outputs[child],
                    best_outputs[failures[child]],
                )
        self._transitions = transitions
        self._failures = failures
        self._best_outputs = best_outputs

    def matches(self, value: bytes) -> list[tuple[int, int]]:
        matches: list[tuple[int, int]] = []
        state = 0
        for end, byte in enumerate(value, start=1):
            while state and byte not in self._transitions[state]:
                state = self._failures[state]
            state = self._transitions[state].get(byte, 0)
            width = self._best_outputs[state]
            if width:
                matches.append((end - width, end))
                if len(matches) > _MAX_SOURCE_SECRET_SPANS:
                    break
        return matches


def redact_scalar(
    value: str,
    replacements: _SecretReplacements,
    *,
    max_length: int | None,
    replacement_output_limit: int | None = None,
    semantic_assignments: bool = True,
    js_literal_semantics: bool = True,
) -> str:
    output_limit = (
        max_length
        if replacement_output_limit is None
        else replacement_output_limit
    )
    masked = _replace_known_secrets(
        value,
        replacements,
        max_output_length=output_limit,
    )
    masked = strip_uri_userinfo(masked)
    return redact_text(
        masked,
        replacements,
        public=False,
        max_length=max_length,
        _semantic_assignments=semantic_assignments,
        _js_literal_semantics=js_literal_semantics,
    )


def redact_source_slice_bytes(
    data: bytes,
    start: int,
    end: int,
    replacements: _SecretReplacements,
    *,
    max_length: int,
    protected_intervals: tuple[tuple[int, int], ...] = (),
) -> str:
    """Redact the source slice ``data[start:end]``, masking any detected secret that overlaps the span.

    Secret occurrences (prefix/suffix/interior/whole relative to the span) are blanked at the byte level
    before decoding; the decoded result then passes through the standard scalar redaction (whole-string
    index for any secret not present as literal bytes, plus token/URL patterns).
    """
    return redact_source_slice_bytes_result(
        data,
        start,
        end,
        replacements,
        max_utf8_bytes=max_length,
        protected_intervals=protected_intervals,
    ).text


def redact_source_slice_bytes_result(
    data: bytes,
    start: int,
    end: int,
    replacements: _SecretReplacements,
    *,
    max_utf8_bytes: int,
    protected_intervals: tuple[tuple[int, int], ...] = (),
) -> SourceSliceRedaction:
    """Redact completely, then bound serialized source text by UTF-8 bytes.

    The source capability advertises bytes, not Unicode scalar count. Clipping therefore happens only
    after all credential masking and includes the truncation marker inside the byte budget.
    """
    if max_utf8_bytes < 1:
        raise ValueError("source-slice UTF-8 byte limit must be positive")
    masked_bytes = _mask_secret_spans(
        data,
        start,
        end,
        _raw_secrets(replacements),
        replacements=replacements,
        protected_intervals=protected_intervals,
    )
    text = masked_bytes.decode("utf-8", errors="replace")
    redacted = redact_scalar(
        text,
        replacements,
        max_length=None,
        replacement_output_limit=max_utf8_bytes,
        semantic_assignments=False,
        js_literal_semantics=False,
    )
    bounded, truncated = _truncate_utf8(redacted, max_utf8_bytes)
    closed, closure_truncated = _close_bounded_source_text(
        bounded,
        replacements,
        max_utf8_bytes=max_utf8_bytes,
    )
    return SourceSliceRedaction(
        text=closed,
        truncated=truncated or closure_truncated,
    )


def _close_bounded_source_text(
    value: str,
    replacements: _SecretReplacements,
    *,
    max_utf8_bytes: int,
) -> tuple[str, bool]:
    encoded_value = value.encode("utf-8")
    remasked = _mask_secret_spans(
        encoded_value,
        0,
        len(encoded_value),
        _raw_secrets(replacements),
        replacements=replacements,
        contextual_form=False,
        javascript_literals=False,
    )
    closed = remasked.decode("utf-8", errors="replace")
    closed = redact_known_secret_uri_tokens(closed, replacements)
    closed = _replace_known_secrets(
        closed,
        replacements,
        max_output_length=max_utf8_bytes,
    )
    if _percent_decoded_contains_known_secret(closed, replacements):
        closed = REDACTED
    encoded = closed.encode("utf-8")
    if len(encoded) <= max_utf8_bytes:
        return closed, False
    fallback = (
        REDACTED
        if len(_MASK_BYTES) <= max_utf8_bytes
        and not (
            isinstance(replacements, _SecretReplacementIndex)
            and replacements.contains(REDACTED)
        )
        else ""
    )
    return fallback, True


def _truncate_utf8(value: str, max_utf8_bytes: int) -> tuple[str, bool]:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_utf8_bytes:
        return value, False
    marker = b"..."[:max_utf8_bytes]
    prefix = encoded[: max_utf8_bytes - len(marker)].decode("utf-8", errors="ignore")
    return prefix + marker.decode("ascii"), True


def _raw_secrets(replacements: _SecretReplacements) -> tuple[str, ...]:
    if isinstance(replacements, _SecretReplacementIndex):
        return replacements._patterns
    return tuple(raw for raw, _masked in replacements)


def _source_secret_matcher(
    secrets: tuple[str, ...],
) -> tuple[_ByteSecretMatcher | None, int, bool]:
    patterns: list[bytes] = []
    seen: set[bytes] = set()
    pattern_bytes = 0
    maximum_width = 0
    for secret in secrets:
        if len(secret) < 2:
            continue
        try:
            encoded = secret.encode("utf-8")
        except UnicodeEncodeError:
            continue
        if not encoded or encoded in seen:
            continue
        seen.add(encoded)
        patterns.append(encoded)
        pattern_bytes += len(encoded)
        maximum_width = max(maximum_width, len(encoded))
        if (
            len(patterns) > _MAX_SOURCE_SECRET_PATTERNS
            or pattern_bytes > _MAX_SOURCE_SECRET_PATTERN_BYTES
        ):
            return None, 0, True
    if not patterns:
        return None, 0, False
    return _ByteSecretMatcher(tuple(patterns)), maximum_width, False


def _hex_byte(first: int, second: int) -> int | None:
    def nibble(value: int) -> int | None:
        if 48 <= value <= 57:
            return value - 48
        if 65 <= value <= 70:
            return value - 55
        if 97 <= value <= 102:
            return value - 87
        return None

    high = nibble(first)
    low = nibble(second)
    if high is None or low is None:
        return None
    return (high << 4) | low


def _view_has_transform(view: _SourceTransformView, *, form_plus: bool) -> bool:
    return (
        _VALID_PERCENT_ESCAPE_BYTES.search(view.data) is not None
        or (form_plus and b"+" in view.data)
    )


def _decode_source_transform_view(
    view: _SourceTransformView,
    *,
    form_plus: bool,
    budget: _SourceTransformBudget,
) -> tuple[_SourceTransformView | None, bool]:
    """Decode one percent/form pass while retaining exact source-byte provenance."""
    if not _view_has_transform(view, form_plus=form_plus):
        return None, False
    if not budget.consume(len(view.data)):
        return None, True

    output = bytearray()
    starts: array[int] = array("I")
    ends: array[int] = array("I")
    cursor = 0
    changed = False
    while cursor < len(view.data):
        if cursor + 2 < len(view.data) and view.data[cursor] == 0x25:
            decoded = _hex_byte(view.data[cursor + 1], view.data[cursor + 2])
            if decoded is not None:
                output.append(decoded)
                starts.append(view.origin_start(cursor))
                ends.append(view.origin_end(cursor + 2))
                cursor += 3
                changed = True
                continue
        if form_plus and view.data[cursor] == 0x2B:
            output.append(0x20)
            starts.append(view.origin_start(cursor))
            ends.append(view.origin_end(cursor))
            cursor += 1
            changed = True
            continue
        output.append(view.data[cursor])
        starts.append(view.origin_start(cursor))
        ends.append(view.origin_end(cursor))
        cursor += 1

    if not changed:
        return None, False
    return (
        _SourceTransformView(
            data=bytes(output),
            source_base=view.source_base,
            source_starts=starts,
            source_ends=ends,
        ),
        False,
    )


def _source_scalar_cleanup_view(
    view: _SourceTransformView,
    *,
    budget: _SourceTransformBudget,
) -> tuple[_SourceTransformView | None, bool]:
    """Apply bounded scalar deletions while retaining their original-byte influence span."""
    if b"\x00" in view.data:
        # Normalized source rejects NUL before authority/disclosure. A direct caller that bypasses
        # that contract receives the global fail-closed marker instead of a stitchable deletion.
        return None, True
    if b"://" not in view.data:
        return None, False

    deletions: list[tuple[int, int]] = []
    examined_until = 0
    for match in _URI_SCHEME_BYTES.finditer(view.data):
        if match.start() < examined_until:
            continue
        authority_start = match.end()
        token_end = authority_start
        limit = min(len(view.data), authority_start + _URI_TOKEN_BYTE_LIMIT)
        while (
            token_end < limit
            and view.data[token_end] not in _URI_TOKEN_DELIMITERS
        ):
            token_end += 1
        examined_until = token_end
        if (
            token_end == limit
            and token_end < len(view.data)
            and view.data[token_end] not in _URI_TOKEN_DELIMITERS
        ):
            return None, True
        token = view.data[authority_start:token_end]
        normal_end = len(token)
        for delimiter in (b"/", b"?", b"#"):
            candidate = token.find(delimiter)
            if candidate >= 0:
                normal_end = min(normal_end, candidate)
        at = token.rfind(b"@", 0, normal_end)
        colon = token.find(b":", 0, at if at >= 0 else normal_end)
        if at < 0:
            malformed_at = token.rfind(b"@")
            malformed_colon = token.find(b":", 0, normal_end)
            username = (
                token[:malformed_colon]
                if malformed_colon >= 0
                else b""
            )
            if (
                malformed_at > malformed_colon >= 0
                and b"." not in username
                and b"[" not in username
                and b"]" not in username
            ):
                at = malformed_at
                colon = malformed_colon
        if at >= 0 and colon >= 0 and colon <= at:
            deletions.append(
                (
                    authority_start,
                    authority_start + at + 1,
                )
            )
        fragment = token.find(b"#")
        if fragment >= 0:
            deletions.append((authority_start + fragment, token_end))

    if not deletions:
        return None, False
    merged = _merge_ranges(deletions)
    output_length = len(view.data) - sum(end - start for start, end in merged)
    if output_length < 0 or not budget.consume(len(view.data) + output_length):
        return None, True

    output = bytearray(output_length)
    starts: array[int] = array("I")
    ends: array[int] = array("I")
    output_cursor = 0
    deletion_index = 0
    for source_index, byte in enumerate(view.data):
        while (
            deletion_index < len(merged)
            and source_index >= merged[deletion_index][1]
        ):
            deletion_index += 1
        if (
            deletion_index < len(merged)
            and merged[deletion_index][0]
            <= source_index
            < merged[deletion_index][1]
        ):
            continue
        output[output_cursor] = byte
        starts.append(view.origin_start(source_index))
        ends.append(view.origin_end(source_index))
        output_cursor += 1
    return (
        _SourceTransformView(
            data=bytes(output),
            source_base=view.source_base,
            source_starts=starts,
            source_ends=ends,
        ),
        False,
    )


def _is_source_transform_delimiter(value: int) -> bool:
    return value <= 0x20 or value in _SOURCE_TRANSFORM_DELIMITERS


def _source_query_plus_bounds(token: bytes) -> tuple[int, int] | None:
    query_start = token.find(b"?")
    if query_start < 0:
        return None
    fragment_start = token.find(b"#", query_start + 1)
    query_end = len(token) if fragment_start < 0 else fragment_start
    query = token[query_start + 1 : query_end]
    if b"+" not in query and _ENCODED_PLUS_BYTES.search(query) is None:
        return None
    prefix = token[:query_start]
    explicit_reference = (
        b"://" in prefix
        or prefix.startswith((b"/", b"./", b"../", b"\\"))
        or b"/" in prefix
        or b"\\" in prefix
    )
    query_field_shape = b"=" in query or b"&" in query
    if not (explicit_reference or query_field_shape):
        return None
    if not explicit_reference and b":" in query:
        return None
    return query_start + 1, query_end


def _source_token_is_uri_path(token: bytes) -> bool:
    if b"://" in token or token.startswith((b"/", b"./", b"../", b"\\")):
        return True
    first_equal = token.find(b"=")
    separators = tuple(
        position
        for position in (token.find(b"/"), token.find(b"\\"))
        if position >= 0
    )
    if not separators:
        return False
    first_separator = min(separators)
    return first_equal < 0 or first_separator < first_equal


def _source_context_is_known_js_code(
    view: _SourceTransformView,
    candidate_start: int,
) -> bool:
    window = view.data
    line_start = window.rfind(b"\n", 0, candidate_start) + 1
    if line_start == 0 and view.origin_start(0) > 0:
        return False
    state = "code"
    escaped = False
    cursor = line_start
    while cursor < candidate_start:
        byte = window[cursor]
        following = window[cursor + 1] if cursor + 1 < candidate_start else -1
        if state in {"single", "double", "template"}:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif (
                (state == "single" and byte == 0x27)
                or (state == "double" and byte == 0x22)
                or (state == "template" and byte == 0x60)
            ):
                state = "code"
            cursor += 1
            continue
        if state == "line-comment":
            return False
        if state == "block-comment":
            if byte == 0x2A and following == 0x2F:
                state = "code"
                cursor += 2
            else:
                cursor += 1
            continue
        if byte == 0x2F and following == 0x2F:
            state = "line-comment"
            cursor += 2
            continue
        if byte == 0x2F and following == 0x2A:
            state = "block-comment"
            cursor += 2
            continue
        if byte == 0x27:
            state = "single"
        elif byte == 0x22:
            state = "double"
        elif byte == 0x60:
            state = "template"
        cursor += 1
    return state == "code"


def _is_positive_js_plus_expression(
    view: _SourceTransformView,
    *,
    candidate_start: int,
    candidate_end: int,
    token: bytes,
) -> bool:
    if not _source_context_is_known_js_code(view, candidate_start):
        return False
    assignment = _JS_SIMPLE_PLUS_ASSIGNMENT.fullmatch(token)
    expression = assignment.group("expression") if assignment is not None else token
    if _JS_SIMPLE_PLUS_EXPRESSION.fullmatch(expression) is None:
        return False

    window = view.data
    line_start = window.rfind(b"\n", 0, candidate_start) + 1
    line_end = window.find(b"\n", candidate_end)
    if line_end < 0:
        line_end = len(window)
    prefix = window[line_start:candidate_start].rstrip()
    suffix = window[candidate_end:line_end].lstrip()
    if assignment is not None:
        return (
            not suffix
            or suffix.startswith((b";", b",", b")", b"]", b"}"))
        )
    if re.search(rb"(?:^|[;{}])\s*(?:return|throw|yield)\s*$", prefix):
        return not suffix or suffix.startswith((b";", b",", b")", b"]", b"}"))
    previous = prefix[-1:] if prefix else b""
    if previous == b"(":
        return suffix.startswith((b")", b","))
    if previous == b"[":
        return suffix.startswith((b"]", b","))
    return False


def _source_transform_tokens(
    view: _SourceTransformView,
) -> Iterator[_SourceTransformView]:
    window = view.data
    cursor = 0
    while cursor < len(window):
        while cursor < len(window) and _is_source_transform_delimiter(window[cursor]):
            cursor += 1
        start = cursor
        while cursor < len(window) and not _is_source_transform_delimiter(window[cursor]):
            cursor += 1
        if cursor <= start:
            continue
        token = window[start:cursor]
        has_plus = b"+" in token
        has_encoded_plus = _ENCODED_PLUS_BYTES.search(token) is not None
        if not has_plus and not has_encoded_plus:
            continue

        candidate_start = start
        candidate_end = cursor
        if token.startswith((b"//", b"/*")):
            candidate_start += 2
            if token.startswith(b"/*") and token.endswith(b"*/"):
                candidate_end -= 2
            if candidate_start >= candidate_end:
                continue
            token = window[candidate_start:candidate_end]

        query_bounds = _source_query_plus_bounds(token)
        if query_bounds is not None:
            query_start, query_end = query_bounds
            if query_start < query_end:
                yield view.subview(
                    candidate_start + query_start,
                    candidate_start + query_end,
                )
            continue
        if _source_token_is_uri_path(token):
            continue

        if b"?" in token and b":" in token:
            continue

        if _is_positive_js_plus_expression(
            view,
            candidate_start=candidate_start,
            candidate_end=candidate_end,
            token=token,
        ):
            continue
        yield view.subview(candidate_start, candidate_end)


def _append_view_matches(
    spans: set[_Range],
    view: _SourceTransformView,
    matcher: _ByteSecretMatcher,
    *,
    start: int,
    end: int,
) -> bool:
    matches = matcher.matches(view.data)
    if len(matches) > _MAX_SOURCE_SECRET_SPANS:
        return False
    for match_start, match_end in matches:
        source_start = view.origin_start(match_start)
        source_end = view.origin_end(match_end - 1)
        overlap = (max(source_start, start), min(source_end, end))
        if overlap[0] < overlap[1]:
            spans.add(overlap)
            if len(spans) > _MAX_SOURCE_SECRET_SPANS:
                return False
    return True


def _append_view_overlap(
    spans: set[_Range],
    view: _SourceTransformView,
    *,
    start: int,
    end: int,
) -> bool:
    if not view.data:
        return True
    overlap = (
        max(view.origin_start(0), start),
        min(view.origin_end(len(view.data) - 1), end),
    )
    if overlap[0] < overlap[1]:
        spans.add(overlap)
    return len(spans) <= _MAX_SOURCE_SECRET_SPANS


def _utf8_unit(data: bytes, cursor: int) -> tuple[str, int]:
    first = data[cursor]
    if first < 0x80:
        return chr(first), 1
    if 0xC2 <= first <= 0xDF:
        width = 2
    elif 0xE0 <= first <= 0xEF:
        width = 3
    elif 0xF0 <= first <= 0xF4:
        width = 4
    else:
        return "\ufffd", 1
    end = cursor + width
    if end > len(data):
        return "\ufffd", 1
    chunk = data[cursor:end]
    try:
        return chunk.decode("utf-8", errors="strict"), width
    except UnicodeDecodeError:
        return "\ufffd", 1


def _canonical_source_view(
    view: _SourceTransformView,
    *,
    budget: _SourceTransformBudget,
) -> tuple[_SourceTransformView | None, bool]:
    if not any(byte >= 0x80 or 0x41 <= byte <= 0x5A for byte in view.data):
        return None, False

    def clusters() -> Iterator[tuple[int, int, bytes]]:
        cursor = 0
        while cursor < len(view.data):
            cluster_start = cursor
            characters: list[str] = []
            character, width = _utf8_unit(view.data, cursor)
            characters.append(character)
            cursor += width
            while cursor < len(view.data):
                character, width = _utf8_unit(view.data, cursor)
                if unicodedata.combining(character) == 0:
                    break
                characters.append(character)
                cursor += width
            canonical = unicodedata.normalize(
                "NFKD",
                unicodedata.normalize("NFKD", "".join(characters)).casefold(),
            ).encode("utf-8")
            yield cluster_start, cursor, canonical

    if len(view.data) > budget.remaining:
        return None, True
    normalized_length = 0
    changed = False
    for cluster_start, cluster_end, canonical in clusters():
        normalized_length += len(canonical)
        if normalized_length > budget.remaining - len(view.data):
            return None, True
        if canonical != view.data[cluster_start:cluster_end]:
            changed = True
    if not changed:
        return None, False
    if not budget.consume(len(view.data) + normalized_length):
        return None, True

    output = bytearray(normalized_length)
    starts: array[int] = array("I")
    ends: array[int] = array("I")
    output_cursor = 0
    for cluster_start, cluster_end, canonical in clusters():
        canonical_end = output_cursor + len(canonical)
        output[output_cursor:canonical_end] = canonical
        source_start = view.origin_start(cluster_start)
        source_end = view.origin_end(cluster_end - 1)
        starts.extend((source_start,) * len(canonical))
        ends.extend((source_end,) * len(canonical))
        output_cursor = canonical_end

    normalized = bytes(output)
    return (
        _SourceTransformView(
            data=normalized,
            source_base=view.source_base,
            source_starts=starts,
            source_ends=ends,
        ),
        False,
    )


def _transformed_secret_spans(
    data: bytes,
    start: int,
    end: int,
    matcher: _ByteSecretMatcher,
    maximum_pattern_width: int,
    *,
    contextual_form: bool,
) -> tuple[list[_Range], bool]:
    lookaround = (
        max(
            _SOURCE_TRANSFORM_EXPANSION
            * _CANONICAL_SOURCE_EXPANSION
            * maximum_pattern_width,
            _URI_TOKEN_BYTE_LIMIT + maximum_pattern_width,
        )
        + _SOURCE_TRANSFORM_SLACK
    )
    window_start = max(0, start - lookaround)
    window_end = min(len(data), end + lookaround)
    window = data[window_start:window_end]
    budget = _SourceTransformBudget(_MAX_SOURCE_TRANSFORM_DECODE_BYTES)
    spans: set[_Range] = set()
    root = _SourceTransformView(data=window, source_base=window_start)

    def visit_form(
        view: _SourceTransformView,
        *,
        depth: int,
        normalized: bool,
        scalar_cleaned: bool,
        match_current: bool,
    ) -> bool:
        if match_current and not _append_view_matches(
            spans,
            view,
            matcher,
            start=start,
            end=end,
        ):
            return False
        if not scalar_cleaned:
            cleaned, incomplete = _source_scalar_cleanup_view(
                view,
                budget=budget,
            )
            if incomplete:
                return False
            if cleaned is not None and not visit_form(
                cleaned,
                depth=depth,
                normalized=normalized,
                scalar_cleaned=True,
                match_current=True,
            ):
                return False
        if not normalized:
            canonical, incomplete = _canonical_source_view(view, budget=budget)
            if incomplete:
                return False
            if canonical is not None and not visit_form(
                canonical,
                depth=depth,
                normalized=True,
                scalar_cleaned=False,
                match_current=True,
            ):
                return False
        form_plus = b"+" in view.data
        if depth >= _SOURCE_TRANSFORM_PASSES:
            if _view_has_transform(view, form_plus=form_plus):
                return _append_view_overlap(spans, view, start=start, end=end)
            return True
        decoded, incomplete = _decode_source_transform_view(
            view,
            form_plus=form_plus,
            budget=budget,
        )
        if incomplete:
            return False
        if decoded is None:
            return True
        return visit_form(
            decoded,
            depth=depth + 1,
            normalized=False,
            scalar_cleaned=False,
            match_current=True,
        )

    def visit_global(
        view: _SourceTransformView,
        *,
        depth: int,
        normalized: bool,
        scalar_cleaned: bool,
        match_current: bool,
    ) -> bool:
        if match_current and not _append_view_matches(
            spans,
            view,
            matcher,
            start=start,
            end=end,
        ):
            return False
        if not scalar_cleaned:
            cleaned, incomplete = _source_scalar_cleanup_view(
                view,
                budget=budget,
            )
            if incomplete:
                return False
            if cleaned is not None and not visit_global(
                cleaned,
                depth=depth,
                normalized=normalized,
                scalar_cleaned=True,
                match_current=True,
            ):
                return False
        if not normalized:
            canonical, incomplete = _canonical_source_view(view, budget=budget)
            if incomplete:
                return False
            if canonical is not None and not visit_global(
                canonical,
                depth=depth,
                normalized=True,
                scalar_cleaned=False,
                match_current=True,
            ):
                return False
        if contextual_form:
            for form_view in _source_transform_tokens(view):
                if not visit_form(
                    form_view,
                    depth=depth,
                    normalized=normalized,
                    scalar_cleaned=False,
                    match_current=False,
                ):
                    return False
        if _VALID_PERCENT_ESCAPE_BYTES.search(view.data) is None:
            return True
        if depth >= _SOURCE_TRANSFORM_PASSES:
            return _append_view_overlap(spans, view, start=start, end=end)
        decoded, incomplete = _decode_source_transform_view(
            view,
            form_plus=False,
            budget=budget,
        )
        if incomplete:
            return False
        if decoded is None:
            return True
        return visit_global(
            decoded,
            depth=depth + 1,
            normalized=False,
            scalar_cleaned=False,
            match_current=True,
        )

    if not visit_global(
        root,
        depth=0,
        normalized=False,
        scalar_cleaned=False,
        match_current=False,
    ):
        return [], True
    return sorted(spans), False


def _mask_secret_spans(
    data: bytes,
    start: int,
    end: int,
    secrets: tuple[str, ...],
    *,
    replacements: _SecretReplacements = (),
    contextual_form: bool = True,
    javascript_literals: bool = True,
    protected_intervals: tuple[tuple[int, int], ...] = (),
) -> bytes:
    """Return ``data[start:end]`` with every overlapping detected-secret occurrence blanked."""
    if start >= end:
        return b""
    protected_spans = _protected_interval_overlaps(
        protected_intervals,
        data_length=len(data),
        start=start,
        end=end,
    )
    if protected_spans is None:
        return _MASK_BYTES
    matcher, maximum_pattern_width, pattern_work_incomplete = _source_secret_matcher(
        secrets
    )
    if pattern_work_incomplete:
        return _MASK_BYTES
    spans, uri_work_incomplete = _semantic_uri_spans(
        data,
        start,
        end,
        replacements,
    )
    if uri_work_incomplete:
        return _MASK_BYTES
    spans.extend(protected_spans)
    if javascript_literals:
        javascript_spans, javascript_work_incomplete = (
            _javascript_literal_secret_spans(
                data,
                start=start,
                end=end,
                replacements=replacements,
                has_secret_patterns=matcher is not None,
            )
        )
        if javascript_work_incomplete:
            return _MASK_BYTES
        spans = list(set(spans).union(javascript_spans))
        if len(spans) > _MAX_SOURCE_SECRET_SPANS:
            return _MASK_BYTES
    if matcher is not None:
        literal_window_start = max(0, start - maximum_pattern_width + 1)
        literal_window_end = min(len(data), end + maximum_pattern_width - 1)
        literal_view = _SourceTransformView(
            data=data[literal_window_start:literal_window_end],
            source_base=literal_window_start,
        )
        literal_spans: set[_Range] = set()
        if not _append_view_matches(
            literal_spans,
            literal_view,
            matcher,
            start=start,
            end=end,
        ):
            return _MASK_BYTES
        spans = list(set(spans).union(literal_spans))
        if len(spans) > _MAX_SOURCE_SECRET_SPANS:
            return _MASK_BYTES
    if matcher is not None:
        transformed_spans, transform_work_incomplete = _transformed_secret_spans(
            data,
            start,
            end,
            matcher,
            maximum_pattern_width,
            contextual_form=contextual_form,
        )
        if transform_work_incomplete:
            return _MASK_BYTES
        spans = list(set(spans).union(transformed_spans))
        if len(spans) > _MAX_SOURCE_SECRET_SPANS:
            return _MASK_BYTES
    if not spans:
        return data[start:end]
    out = bytearray()
    cursor = start
    for range_start, range_end in _merge_ranges(spans):
        out += data[cursor:range_start]
        out += _MASK_BYTES
        cursor = range_end
    out += data[cursor:end]
    return bytes(out)


def _javascript_literal_secret_spans(
    data: bytes,
    *,
    start: int,
    end: int,
    replacements: _SecretReplacements,
    has_secret_patterns: bool,
) -> tuple[list[_Range], bool]:
    """Map bounded cooked-literal secret matches back to immutable source bytes."""

    if not has_secret_patterns:
        return [], False
    if len(data) > _MAX_JS_LITERAL_SCAN_UTF8_BYTES:
        lookaround_start = max(0, start - _MAX_JS_LITERAL_SCAN_UTF8_BYTES)
        lookaround_end = min(len(data), end + _MAX_JS_LITERAL_SCAN_UTF8_BYTES)
        return (
            [],
            _bounded_source_byte_present(
                data,
                value=0x5C,
                start=lookaround_start,
                end=lookaround_end,
            ),
        )
    if not _bounded_source_byte_present(
        data,
        value=0x5C,
        start=0,
        end=len(data),
    ):
        return [], False
    try:
        source = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return [], True
    if len(source) > MAX_JS_LITERAL_SOURCE_CHARACTERS:
        return [], "\\" in source

    try:
        literals = tuple(iter_js_literal_decodes(source))
    except (JSStringCodecLimitError, ValueError):
        return [], True
    if type(replacements) is _SecretReplacementIndex:
        replacement_index = replacements
    else:
        replacement_index = _SecretReplacementIndex(tuple(replacements))

    byte_boundaries = array("I", [0])
    byte_cursor = 0
    for character in source:
        byte_cursor += len(character.encode("utf-8"))
        byte_boundaries.append(byte_cursor)
    if byte_cursor != len(data):
        return [], True

    spans: list[_Range] = []
    for literal in literals:
        decoded = literal.result
        if (
            not decoded.valid
            or not decoded.complete
            or not decoded.provenance_complete
        ):
            return [], True
        matches = replacement_index._merged_match_intervals(decoded.value)
        if matches is None:
            return [], True
        for value_start, value_end, _pattern_index in matches:
            projected = slice_decoded_source_spans(
                decoded.source_spans,
                value_start,
                value_end,
            )
            if (
                not projected
                or projected[0].value_start != value_start
                or projected[-1].value_end != value_end
            ):
                return [], True
            value_cursor = value_start
            for segment in projected:
                if (
                    segment.value_start != value_cursor
                    or segment.source_start >= len(byte_boundaries)
                    or segment.source_end >= len(byte_boundaries)
                ):
                    return [], True
                value_cursor = segment.value_end
                byte_start = int(byte_boundaries[segment.source_start])
                byte_end = int(byte_boundaries[segment.source_end])
                if byte_start < end and byte_end > start:
                    spans.append((max(start, byte_start), min(end, byte_end)))
                    if len(spans) > _MAX_SOURCE_SECRET_SPANS:
                        return [], True
            if value_cursor != value_end:
                return [], True
    return spans, False


def _bounded_source_byte_present(
    data: bytes,
    *,
    value: int,
    start: int,
    end: int,
) -> bool:
    cursor = start
    while cursor < end:
        chunk_end = min(end, cursor + 16_384)
        if value in data[cursor:chunk_end]:
            return True
        cursor = chunk_end
    return False


def _protected_interval_overlaps(
    intervals: tuple[tuple[int, int], ...],
    *,
    data_length: int,
    start: int,
    end: int,
) -> list[_Range] | None:
    """Validate canonical authenticated intervals and project their requested overlap."""

    if len(intervals) > _MAX_SOURCE_SECRET_SPANS:
        return None
    overlaps: list[_Range] = []
    previous_end = -1
    for interval in intervals:
        if (
            type(interval) is not tuple
            or len(interval) != 2
            or isinstance(interval[0], bool)
            or not isinstance(interval[0], int)
            or isinstance(interval[1], bool)
            or not isinstance(interval[1], int)
        ):
            return None
        interval_start, interval_end = interval
        if (
            interval_start < 0
            or interval_end <= interval_start
            or interval_end > data_length
            or interval_start <= previous_end
        ):
            return None
        previous_end = interval_end
        overlap_start = max(start, interval_start)
        overlap_end = min(end, interval_end)
        if overlap_start < overlap_end:
            overlaps.append((overlap_start, overlap_end))
    return overlaps


def _semantic_uri_spans(
    data: bytes,
    start: int,
    end: int,
    replacements: _SecretReplacements,
) -> tuple[list[_Range], bool]:
    if not isinstance(replacements, _SecretReplacementIndex):
        return [], False
    window_start = max(0, start - _URI_TOKEN_BYTE_LIMIT)
    window_end = min(len(data), end + _URI_TOKEN_BYTE_LIMIT)
    window = data[window_start:window_end]
    if b"://" not in window:
        return [], False
    spans: list[_Range] = []
    examined_until = 0
    for match in _URI_SCHEME_BYTES.finditer(window):
        if match.start() < examined_until:
            continue
        token_end = match.end()
        limit = min(len(window), match.end() + _URI_TOKEN_BYTE_LIMIT)
        while token_end < limit and window[token_end] not in _URI_TOKEN_DELIMITERS:
            token_end += 1
        examined_until = token_end
        absolute_token_end = window_start + token_end
        if (
            token_end == limit
            and absolute_token_end < len(data)
            and data[absolute_token_end] not in _URI_TOKEN_DELIMITERS
        ):
            return [], True
        absolute_match_start = window_start + match.start()
        if absolute_token_end <= start or absolute_match_start >= end:
            continue
        try:
            token = window[match.start():token_end].decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return [], True
        if not uri_transform_contains_known_secret(token, replacements):
            continue
        spans.append(
            (
                max(absolute_match_start, start),
                min(absolute_token_end, end),
            )
        )
        if len(spans) > _MAX_SOURCE_SECRET_SPANS:
            return [], True
    return spans, False


def _merge_ranges(ranges: list[_Range]) -> list[_Range]:
    merged: list[_Range] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged
