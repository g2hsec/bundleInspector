"""Closed runtime evidence primitives shared by collectors, checkpoints, and reports."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Any, Literal, cast
from urllib.parse import urlunsplit

from bundleInspector.core.url_utils import safe_urlparse as urlparse
from bundleInspector.storage.models import Report

RUNTIME_OBSERVATION_CONFIG_KEY = "runtime_observation"
RUNTIME_OBSERVATION_REVISION = "runtime-observation-marker-v2"
RUNTIME_EVIDENCE_VERSION = 2
RuntimeObservationState = Literal["collected", "not_collected", "partial"]

MAX_IJSON_INTEGER = (1 << 53) - 1
HTTP_RESPONSE_EVIDENCE = frozenset(
    {
        "response_absent",
        "response_auth",
        "response_client_error",
        "response_redirect",
        "response_server_error",
        "response_success",
        "response_unknown",
    }
)
HTTP_REQUEST_EVIDENCE = HTTP_RESPONSE_EVIDENCE | frozenset(
    {"request_blocked", "request_dispatched", "state_change_blocked"}
)
WEBSOCKET_EVIDENCE = frozenset(
    {
        "frame_received",
        "frame_sent",
        "handshake_confirmed",
        "request_sent",
        "socket_error",
    }
)
_MARKER_REASON_BY_STATE: dict[RuntimeObservationState, frozenset[str]] = {
    "collected": frozenset({"collector_evidence_complete"}),
    "not_collected": frozenset(
        {"analysis_mode_local", "collector_evidence_unavailable"}
    ),
    "partial": frozenset(
        {
            "collector_evidence_incomplete",
            "legacy_resume_runtime_observation_unknown",
        }
    ),
}


def is_ijson_string(value: Any, *, max_length: int | None = None) -> bool:
    """Return whether a value is a bounded Unicode-scalar string safe for I-JSON."""
    return (
        isinstance(value, str)
        and (max_length is None or len(value) <= max_length)
        and not any(0xD800 <= ord(char) <= 0xDFFF for char in value)
    )


def _canonical_authority(value: str) -> tuple[str, str, int, str] | None:
    if not is_ijson_string(value):
        return None
    try:
        parsed = urlparse(value.strip())
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError, UnicodeError):
        return None
    if scheme not in {"http", "https", "ws", "wss"} or not hostname:
        return None
    try:
        canonical_host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if not canonical_host or not is_ijson_string(canonical_host):
        return None
    default_port = 443 if scheme in {"https", "wss"} else 80
    effective_port = port if port is not None else default_port
    if not 1 <= effective_port <= 65535:
        return None
    try:
        is_ipv6 = ipaddress.ip_address(canonical_host).version == 6
    except ValueError:
        is_ipv6 = False
    authority_host = f"[{canonical_host}]" if is_ipv6 else canonical_host
    authority = (
        authority_host
        if effective_port == default_port
        else f"{authority_host}:{effective_port}"
    )
    return scheme, canonical_host, effective_port, authority


def canonical_origin_identity(value: Any) -> str | None:
    """Return a scheme/IDNA-host/effective-port origin key without credentials."""
    if not isinstance(value, str):
        return None
    authority = _canonical_authority(value)
    if authority is None:
        return None
    scheme, canonical_host, effective_port, _ = authority
    network_scheme = {"ws": "http", "wss": "https"}.get(scheme, scheme)
    try:
        is_ipv6 = ipaddress.ip_address(canonical_host).version == 6
    except ValueError:
        is_ipv6 = False
    host = f"[{canonical_host}]" if is_ipv6 else canonical_host
    return f"{network_scheme}://{host}:{effective_port}"


def canonical_runtime_url_identity(
    value: Any,
    *,
    websocket: bool,
    max_length: int,
) -> str | None:
    """Return a bounded credential-free URL identity with canonical origin and path."""
    if not is_ijson_string(value, max_length=max_length):
        return None
    normalized = value.strip()
    if not normalized or any(ord(char) < 32 or ord(char) == 127 for char in normalized):
        return None
    authority = _canonical_authority(normalized)
    if authority is None:
        return None
    scheme, _, _, rendered_authority = authority
    allowed_schemes = {"ws", "wss"} if websocket else {"http", "https"}
    if scheme not in allowed_schemes:
        return None
    try:
        parsed = urlparse(normalized)
    except ValueError:
        return None
    path = parsed.path or "/"
    if not is_ijson_string(path, max_length=max_length):
        return None
    identity = urlunsplit((scheme, rendered_authority, path, "", ""))
    return identity if len(identity) <= max_length else None


def runtime_evidence_order_key(value: object) -> tuple[str, str, str]:
    """Canonical total order for validated request and WebSocket identities."""
    if (
        isinstance(value, tuple)
        and len(value) == 2
        and all(isinstance(part, str) for part in value)
    ):
        return ("request", value[0], value[1])
    if isinstance(value, str):
        return ("websocket", "", value)
    raise TypeError("runtime evidence identity must be a request pair or WebSocket URL")


def normalize_evidence_facts(
    value: Any,
    *,
    allowed: frozenset[str],
) -> frozenset[str] | None:
    """Validate one bounded closed evidence fact set."""
    if isinstance(value, str):
        raw: Iterable[Any] = (value,)
    elif isinstance(value, (list, tuple, set, frozenset)):
        raw = value
    else:
        return None
    facts: set[str] = set()
    try:
        for index, item in enumerate(raw):
            if index >= len(allowed):
                return None
            if not isinstance(item, str) or item not in allowed:
                return None
            facts.add(item)
    except Exception:
        return None
    return frozenset(facts) if facts else None


def join_evidence_facts(
    current: Iterable[str] | None,
    incoming: Iterable[str],
    *,
    allowed: frozenset[str],
) -> frozenset[str]:
    """Commutative, associative, idempotent join for one endpoint's facts."""
    joined = frozenset({*(current or ()), *incoming})
    if not joined or not joined <= allowed:
        raise ValueError("runtime evidence contains a non-canonical fact")
    return joined


def _validated_marker_tuple(
    *,
    state: object,
    observed_request_count: object,
    reason_code: object,
) -> tuple[RuntimeObservationState, int, str]:
    if not isinstance(state, str) or state not in _MARKER_REASON_BY_STATE:
        raise ValueError("state must be a canonical runtime observation state")
    canonical_state = cast(RuntimeObservationState, state)
    if (
        isinstance(observed_request_count, bool)
        or not isinstance(observed_request_count, int)
        or observed_request_count < 0
    ):
        raise ValueError("observed_request_count must be a non-negative integer")
    if observed_request_count > MAX_IJSON_INTEGER:
        raise ValueError("observed_request_count exceeds the I-JSON exact-integer range")
    if (
        not isinstance(reason_code, str)
        or reason_code not in _MARKER_REASON_BY_STATE[canonical_state]
    ):
        raise ValueError("reason_code is not canonical for the runtime observation state")
    if canonical_state == "not_collected" and observed_request_count != 0:
        raise ValueError("not_collected runtime observation count must be zero")
    return canonical_state, observed_request_count, reason_code


def mark_runtime_observation(
    report: Report,
    *,
    state: RuntimeObservationState,
    observed_request_count: int,
    reason_code: str,
) -> None:
    """Record collection evidence without embedding request URLs or other runtime payloads."""
    state, observed_request_count, reason_code = _validated_marker_tuple(
        state=state,
        observed_request_count=observed_request_count,
        reason_code=reason_code,
    )
    config = report.config if isinstance(report.config, dict) else {}
    updated = dict(config)
    updated[RUNTIME_OBSERVATION_CONFIG_KEY] = {
        "revision": RUNTIME_OBSERVATION_REVISION,
        "state": state,
        "observed_request_count": observed_request_count,
        "reason_code": reason_code,
    }
    report.config = updated


def runtime_observation_marker(report: Report) -> dict[str, object] | None:
    """Return a validated marker, or ``None`` for legacy/unsupported report metadata."""
    marker = report.config.get(RUNTIME_OBSERVATION_CONFIG_KEY)
    if not isinstance(marker, dict) or set(marker) != {
        "revision",
        "state",
        "observed_request_count",
        "reason_code",
    }:
        return None
    if marker.get("revision") != RUNTIME_OBSERVATION_REVISION:
        return None
    try:
        state, count, reason = _validated_marker_tuple(
            state=marker.get("state"),
            observed_request_count=marker.get("observed_request_count"),
            reason_code=marker.get("reason_code"),
        )
    except ValueError:
        return None
    return {
        "revision": RUNTIME_OBSERVATION_REVISION,
        "state": state,
        "observed_request_count": count,
        "reason_code": reason,
    }
