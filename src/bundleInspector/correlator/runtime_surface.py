"""enh7: runtime endpoint surfacing.

The complement of dormant detection ([[dormant]]): endpoints the running app ACTUALLY
called at runtime (xhr/fetch/WebSocket, captured by the headless collector) but that the
static EndpointDetector never found -- typically because the URL was assembled dynamically
in a way static evaluation can't resolve. These are real, reachable endpoints that would
otherwise be missed entirely, so we surface them as first-class findings.

Design guarantees:
  * PURELY ADDITIVE -- only appends new findings; never modifies or drops existing ones.
  * FALSE-POSITIVE SAFE -- scoped to first-party origins (third-party/analytics/CDN calls
    are ignored) and de-duplicated against the static endpoint findings, so it never
    re-reports something already found.
  * SCAN-ONLY / GATE-NEUTRAL -- with no runtime observations (local `analyze`, or the
    static detection-invariance gate) it is a NO-OP, so it cannot perturb static detection.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from bundleInspector.core.finding_semantics import (
    is_replayable_http_finding,
    is_websocket_endpoint_finding,
)
from bundleInspector.core.runtime_observation import (
    HTTP_RESPONSE_EVIDENCE,
    canonical_runtime_url_identity,
    join_evidence_facts,
    normalize_evidence_facts,
)
from bundleInspector.correlator.dormant import (
    _SENSITIVE_RE,
    _finding_runtime_origin,
    _origin_host,
    _primary_origin_contract,
    _split,
)
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)


def surface_runtime_endpoints(
    findings: list[Finding] | JournalFindings,
    observed: Iterable[Any] | None,
    observed_websockets: Iterable[Any] | None = None,
    config: Any | None = None,
    primary_hosts: Iterable[str] | None = None,
    *,
    observed_request_evidence: Mapping[Any, Iterable[str]] | None = None,
) -> int:
    """Append endpoint findings for first-party HTTP/WS URLs observed at runtime that are
    not already present as static endpoint findings.

    Returns the number of findings added. No-op (returns 0) when disabled or when there is
    no runtime observation baseline.
    """
    enabled = (
        getattr(config, "runtime_endpoint_surfacing_enabled", True) if config is not None else True
    )
    categories = getattr(config, "enabled_categories", (Category.ENDPOINT,))
    if not enabled or not any(category.strip().lower() == Category.ENDPOINT for category in categories):
        return 0
    if not observed and not observed_websockets:
        return 0
    high_only = getattr(config, "min_confidence", "low").strip().lower() == Confidence.HIGH

    primary_origins, primary_legacy_hosts = _primary_origin_contract(primary_hosts)
    primary_known = bool(primary_origins or primary_legacy_hosts)

    # Endpoints already covered by static findings, so we never duplicate. DQ-H02: keyed by verb (and
    # host for absolute findings), NOT path only -- else a static GET would suppress a runtime DELETE
    # on the same path, and a static third-party URL would suppress a first-party call. A relative
    # static finding is host-agnostic (resolves against the app origin), so it still suppresses a
    # first-party absolute runtime call of the same verb.
    # Transport is part of the identity: route/import inventory and a static WebSocket must not
    # suppress an observed HTTP request (or vice versa).
    known_rel: set[tuple[str, str, str]] = set()  # (transport, METHOD, path)
    known_host: set[tuple[str, str, str, str]] = set()  # (transport, host, METHOD, path)
    for f in findings:
        if not f.extracted_value:
            continue
        if is_replayable_http_finding(f):
            transport = "http"
        elif is_websocket_endpoint_finding(f):
            transport = "websocket"
        else:
            continue
        try:
            fhost, fpath = _split(f.extracted_value)
        except Exception:
            continue
        fmethod = str((f.metadata or {}).get("method") or "GET").upper()
        if fhost:
            known_host.add((transport, fhost, fmethod, fpath))
        else:
            source_origin = _finding_runtime_origin(f)
            if not source_origin and len(primary_origins) == 1:
                source_origin = next(iter(primary_origins))
            if source_origin:
                known_host.add((transport, source_origin, fmethod, fpath))
            else:
                # Missing/ambiguous provenance suppresses duplicates conservatively.
                known_rel.add((transport, fmethod, fpath))

    def _in_scope(host: str) -> bool:
        # Relative (host-less) or first-party only; when no primary set is known, keep the
        # relative ones and skip absolute third-party hosts to stay FP-safe.
        if not host:
            return True
        if not primary_known:
            return False
        return host in primary_origins or _origin_host(host) in primary_legacy_hosts

    added = 0
    seen_new: set[tuple[str, str, str, str]] = set()

    def _emit(
        url: str,
        method: str,
        transport: str,
        response_facts: frozenset[str] | None = None,
    ) -> None:
        nonlocal added
        canonical_url = canonical_runtime_url_identity(
            url,
            websocket=transport == "websocket",
            max_length=8192,
        )
        if canonical_url is None:
            return
        try:
            host, path = _split(canonical_url)
        except Exception:
            return
        if path in ("", "/") or not _in_scope(host):
            return
        m = str(method or "GET").upper()
        request_identity = (transport, host, m, path)
        if (
            (transport, m, path) in known_rel
            or request_identity in known_host
            or request_identity in seen_new
        ):
            return

        facts = response_facts or frozenset({"response_success"})
        confirmed = bool(
            facts & {"response_success", "response_redirect", "response_auth"}
        )
        if not confirmed and (high_only or facts <= {"response_absent"}):
            return
        seen_new.add(request_identity)

        sensitive = bool(_SENSITIVE_RE.search(path))
        severity = Severity.MEDIUM if sensitive else Severity.LOW
        label = "WebSocket" if transport == "websocket" else method
        if transport == "websocket":
            description = (
                "Endpoint completed a WebSocket handshake and exchanged at least one frame "
                "but static analysis did not surface it."
            )
        elif confirmed:
            description = (
                "Endpoint returned success, redirect, or access-control evidence at runtime "
                "but static analysis did not surface it."
            )
        else:
            description = (
                "Endpoint returned only inconclusive client, server, or legacy response "
                "evidence at runtime and was not found statically."
            )
        findings.append(
            Finding(
                rule_id="runtime_observed_endpoint",
                category=Category.ENDPOINT,
                severity=severity,
                confidence=Confidence.HIGH if confirmed else Confidence.MEDIUM,
                title=f"Runtime-observed endpoint: {label} {path}",
                description=description,
                evidence=Evidence(file_url=canonical_url, file_hash="", line=0),
                extracted_value=canonical_url,
                value_type="websocket_url" if transport == "websocket" else "api_endpoint",
                tags=["runtime-observed", "dynamically-discovered"],
                metadata={
                    "observed_at_runtime": True,
                    "method": method,
                    "transport": transport,
                    "runtime_sensitive": sensitive,
                    "is_first_party": True,
                    "runtime_response_evidence": sorted(facts),
                },
            )
        )
        added += 1

    normalized_evidence: dict[tuple[str, str], frozenset[str]] = {}
    for raw_identity, raw_facts in (observed_request_evidence or {}).items():
        if not isinstance(raw_identity, (tuple, list)):
            continue
        try:
            raw_method, raw_url = raw_identity
        except (TypeError, ValueError, RuntimeError):
            continue
        canonical_url = canonical_runtime_url_identity(
            raw_url,
            websocket=False,
            max_length=8192,
        )
        facts = normalize_evidence_facts(raw_facts, allowed=HTTP_RESPONSE_EVIDENCE)
        if canonical_url is not None and facts is not None:
            identity = (str(raw_method or "GET").upper(), canonical_url)
            normalized_evidence[identity] = join_evidence_facts(
                normalized_evidence.get(identity),
                facts,
                allowed=HTTP_RESPONSE_EVIDENCE,
            )

    for item in observed or []:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            method, url = str(item[0] or "GET").upper(), item[1]
        else:
            method, url = "GET", item
        if isinstance(url, str) and url.strip():
            canonical_url = canonical_runtime_url_identity(
                url,
                websocket=False,
                max_length=8192,
            )
            facts = (
                normalized_evidence.get((method, canonical_url))
                if canonical_url is not None and observed_request_evidence is not None
                else frozenset({"response_success"})
            )
            if facts is None:
                facts = frozenset({"response_unknown"})
            _emit(url, method, "http", facts)

    for url in observed_websockets or []:
        if isinstance(url, str) and url.strip():
            _emit(url, "WS", "websocket")

    return added
