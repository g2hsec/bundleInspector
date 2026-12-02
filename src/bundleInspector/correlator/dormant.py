"""
enh2: dormant / hidden endpoint detection.

Cross-references endpoints DECLARED in the JS bundle (static EndpointDetector findings)
against endpoints the running app ACTUALLY called during the headless crawl (network
capture). An endpoint present in the code but never exercised by normal UI flow is a
*dormant* / *hidden* endpoint -- classic bypass surface: the request can still be replayed
by hand (crafted AJAX) even though nothing in the rendered UI triggers it. Admin, internal,
debug and legacy routes commonly hide here.

Design guarantees:
  * PURELY ADDITIVE -- only tags + (for sensitive paths) raises severity; never drops a
    finding, never lowers severity.
  * FALSE-POSITIVE SAFE -- if there is no observation baseline (headless disabled, crawl
    captured nothing) it is a NO-OP, because "never observed" is meaningless without a
    crawl. Endpoints on hosts the crawl never contacted are left alone (could be a legit
    third-party API we simply did not trigger), not flagged as hidden.
  * ORCHESTRATOR-LEVEL / GATE-NEUTRAL -- runs after the rule engine using runtime data, so
    it does not perturb the static detection-invariance gate.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import Any

from bundleInspector.core.finding_semantics import (
    REPLAYABLE_HTTP_VALUE_TYPES,
    is_replayable_http_finding,
)
from bundleInspector.core.runtime_observation import canonical_origin_identity
from bundleInspector.core.url_utils import safe_urlsplit as urlsplit
from bundleInspector.storage.models import Finding, Severity

_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Endpoint value_types that represent a replayable HTTP request (dormancy applies). GraphQL
# operations, WebSocket messages and client routes are handled by their own enhancements.
_HTTP_VALUE_TYPES = REPLAYABLE_HTTP_VALUE_TYPES

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEXID_RE = re.compile(r"^[0-9a-f]{24,}$", re.I)
_NUMERIC_RE = re.compile(r"^\d+$")

# Paths whose exposure is inherently higher value when hidden from the UI.
_SENSITIVE_RE = re.compile(
    r"(admin|internal|debug|superuser|root|manage|console|priv|secret|"
    r"delete|remove|drop|purge|export|import|config|setting|token|key|"
    r"impersonat|sudo|backend|ops|dashboard)",
    re.I,
)


def _norm_segment(seg: str) -> str:
    if not seg:
        return seg
    if seg.startswith("$") or seg.startswith("{") or seg == "FUZZ":
        return "{id}"
    if _NUMERIC_RE.match(seg) or _UUID_RE.match(seg) or _HEXID_RE.match(seg):
        return "{id}"
    return seg


def _split(value: str) -> tuple[str, str]:
    """Return (canonical origin, normalized path); origin is empty for relative values."""
    value = (value or "").strip()
    # Collapse a template expression to a NON-slash placeholder so it stays within its path segment.
    # A slash-wrapped `/{id}/` would split a PARTIAL-segment template (`${API_BASE}/x` -> `/{id}//x`,
    # or `v${version}` -> `v/{id}/`), keying the declared path differently from the concrete observed
    # one -- which falsely tagged a LIVE endpoint dormant AND re-surfaced it as a duplicate runtime
    # finding. `{id}` keeps the segment whole (matches api_map's `{param}`); a whole-segment
    # `/x/${id}` -> `/x/{id}` still matches a concrete id.
    value = re.sub(r"\$\{[^}]{0,1024}\}", "{id}", value)
    if value.startswith(("http://", "https://", "ws://", "wss://")):
        parts = urlsplit(value)
        host = canonical_origin_identity(value) or "<invalid-origin>"
        path = parts.path or "/"
    elif value.startswith("//"):
        parts = urlsplit("https:" + value)
        host = canonical_origin_identity("https:" + value) or "<invalid-origin>"
        path = parts.path or "/"
    else:
        host = ""
        path = value.split("?", 1)[0].split("#", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
    norm = "/" + "/".join(_norm_segment(s) for s in path.split("/") if s)
    return host, norm


def _primary_origin_contract(
    values: Iterable[str] | None,
) -> tuple[set[str], set[str]]:
    origins: set[str] = set()
    legacy_hosts: set[str] = set()
    for value in values or ():
        if not isinstance(value, str) or not value.strip():
            continue
        origin = canonical_origin_identity(value)
        if origin is not None:
            origins.add(origin)
            continue
        candidate = value.strip().lower().rstrip(".")
        if "://" not in candidate and "/" not in candidate:
            try:
                legacy_hosts.add(candidate.encode("idna").decode("ascii"))
            except UnicodeError:
                continue
    return origins, legacy_hosts


def _origin_host(origin: str) -> str:
    if not origin or origin == "<invalid-origin>":
        return ""
    try:
        return (urlsplit(origin).hostname or "").lower()
    except ValueError:
        return ""


def _finding_runtime_origin(finding: Finding) -> str:
    """Prefer the page execution context; fall back to the asset's own origin."""
    metadata = finding.metadata or {}
    for candidate in (metadata.get("load_context"), finding.evidence.file_url):
        if not isinstance(candidate, str):
            continue
        origin = canonical_origin_identity(candidate)
        if origin is not None:
            return origin
    return ""


def build_observed_index(
    observed: Iterable[Any] | None,
    primary_hosts: Iterable[str] | None = None,
) -> dict[str, Any]:
    """
    Build a lookup index from raw observations.

    ``observed`` is an iterable of either ``url`` strings or ``(method, url)`` tuples
    (method is recorded but path-level matching is used -- a path the app fetched is not
    hidden regardless of verb).

    ``primary_hosts`` (optional) is the set of first-party origin hosts. When given, only
    requests to those hosts (or host-less/relative observations) contribute to the
    host-agnostic ``rel_paths`` set, so a relative declared endpoint is not falsely marked
    exercised just because an unrelated third-party host hit the same path. When omitted,
    every observed path contributes (backward-compatible, host-agnostic).
    """
    primary_origins, primary_legacy_hosts = _primary_origin_contract(primary_hosts)
    primary_known = bool(primary_origins or primary_legacy_hosts)
    hosts: set[str] = set()
    rel_paths: set[str] = set()
    host_paths: set[tuple[str, str]] = set()
    # DQ-H01: method-aware sets so an observed GET does not mark a declared DELETE on the same path
    # exercised. A verbless observation (bare-string, method unknown) can be any verb, so it credits
    # every method (kept separately and OR'd in).
    rel_method_paths: set[tuple[str, str]] = set()  # (METHOD, path)
    host_method_paths: set[tuple[str, str, str]] = set()  # (host, METHOD, path)
    verbless_rel_paths: set[str] = set()
    verbless_host_paths: set[tuple[str, str]] = set()
    for item in observed or []:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            method = str(item[0]).upper() if item[0] else ""
            url = item[1]
        else:
            method = ""
            url = item
        if not isinstance(url, str) or not url.strip():
            continue
        host, path = _split(url)
        first_party = (
            not primary_known
            or not host
            or host in primary_origins
            or _origin_host(host) in primary_legacy_hosts
        )
        if host:
            hosts.add(host)
            host_paths.add((host, path))
            if method:
                host_method_paths.add((host, method, path))
            else:
                verbless_host_paths.add((host, path))
        # A relative declaration resolves against the app's own origin, so only credit
        # the host-agnostic path when the request was first-party (or host-less).
        if first_party:
            rel_paths.add(path)
            if method:
                rel_method_paths.add((method, path))
            else:
                verbless_rel_paths.add(path)
    return {
        "hosts": hosts,
        "rel_paths": rel_paths,
        "host_paths": host_paths,
        "rel_method_paths": rel_method_paths,
        "host_method_paths": host_method_paths,
        "verbless_rel_paths": verbless_rel_paths,
        "verbless_host_paths": verbless_host_paths,
    }


def _is_exercised(
    host: str,
    path: str,
    index: dict[str, Any],
    method: str = "",
    relative_origin: str = "",
) -> tuple[bool, bool]:
    """
    Returns (exercised, in_scope).

    * relative endpoint  -> in scope whenever any request was observed; exercised if the
      normalized path was requested against any host.
    * absolute endpoint  -> in scope only if its host was contacted at all (otherwise we have
      no baseline and must not guess); exercised if (host, path) was requested.

    DQ-H01: when the declared endpoint carries a CONFIDENT HTTP verb, exercised requires the SAME verb
    was observed (or a verbless observation, whose method is unknown). Only a NON-GET verb is
    confident: EndpointDetector defaults an unresolvable verb to 'GET', so a declared 'GET' may
    actually be POST/PUT/DELETE at runtime -- matching it method-exact would falsely mark a live
    endpoint dormant, so 'GET' (and a verbless declaration) fall back to path-only matching.
    """
    confident = method if method and method != "GET" else ""
    if not host:
        if relative_origin:
            if not confident:
                return ((relative_origin, path) in index["host_paths"], True)
            exercised = (
                (relative_origin, confident, path) in index["host_method_paths"]
                or (relative_origin, path) in index["verbless_host_paths"]
            )
            return exercised, True
        if not confident:
            return (path in index["rel_paths"], True)
        exercised = (confident, path) in index["rel_method_paths"] or path in index[
            "verbless_rel_paths"
        ]
        return (exercised, True)
    if host not in index["hosts"]:
        return (True, False)  # no baseline for this host -> treat as "not hidden"
    if not confident:
        return ((host, path) in index["host_paths"], True)
    exercised = (host, confident, path) in index["host_method_paths"] or (host, path) in index[
        "verbless_host_paths"
    ]
    return (exercised, True)


def annotate_dormant_endpoints(
    findings: list[Finding],
    observed: Iterable[Any] | None,
    config: Any | None = None,
    primary_hosts: Iterable[str] | None = None,
    *,
    baseline_complete: bool = True,
    inconclusive: Iterable[Any] | None = None,
) -> int:
    """
    Tag endpoint findings that were declared in JS but never called during the crawl.

    Returns the number of findings newly tagged as dormant. No-op (returns 0) when the
    feature is disabled or there is no observation baseline. ``primary_hosts`` (the app's
    first-party origins) scopes relative-path matching -- see ``build_observed_index``. A partial
    baseline can annotate positive observations but never proves that an unobserved endpoint is
    dormant.
    """
    if not findings:
        return 0
    annotate = prepare_dormant_endpoint_annotator(
        observed, config, primary_hosts,
        baseline_complete=baseline_complete, inconclusive=inconclusive,
    )
    return sum(annotate(finding) for finding in findings) if annotate is not None else 0


def prepare_dormant_endpoint_annotator(
    observed: Iterable[Any] | None,
    config: Any | None = None,
    primary_hosts: Iterable[str] | None = None,
    *,
    baseline_complete: bool = True,
    inconclusive: Iterable[Any] | None = None,
) -> Callable[[Finding], int] | None:
    """Build one observation baseline for independent finding transformations."""
    enabled = (
        getattr(config, "dormant_endpoint_detection_enabled", True) if config is not None else True
    )
    if not enabled:
        return None
    index = build_observed_index(observed, primary_hosts=primary_hosts)
    inconclusive_index = build_observed_index(
        inconclusive,
        primary_hosts=primary_hosts,
    )
    primary_origins, primary_legacy_hosts = _primary_origin_contract(primary_hosts)
    if (
        not index["rel_paths"]
        and not index["host_paths"]
        and not (baseline_complete and (primary_origins or primary_legacy_hosts))
    ):
        return None  # no crawl baseline -> cannot distinguish hidden from un-crawled

    def annotate(finding: Finding) -> int:
        if not is_replayable_http_finding(finding):
            return 0
        if "dormant_endpoint" in finding.tags:
            return 0
        md = finding.metadata or {}
        # Only replayable HTTP endpoints; skip graphql/ws/route surfaces (own enhancements).
        if md.get("transport") in ("graphql", "websocket") or md.get("operation_type"):
            return 0
        value = finding.extracted_value or ""
        if not value or value.startswith(("ws://", "wss://")):
            return 0

        host, path = _split(value)
        if host == "<invalid-origin>":
            return 0
        if path in ("", "/"):
            return 0
        # DQ-H01: match on the declared HTTP verb when known, so a runtime GET does not clear a
        # declared DELETE on the same path.
        method = str(md.get("method") or "").upper()
        relative_origin = ""
        if not host:
            relative_origin = _finding_runtime_origin(finding)
            if not relative_origin and len(primary_origins) == 1:
                relative_origin = next(iter(primary_origins))
            elif not relative_origin and (
                len(primary_origins) + len(primary_legacy_hosts) > 1
            ):
                # Ambiguous source provenance across multiple seed origins cannot prove absence.
                return 0
        exercised, in_scope = _is_exercised(
            host,
            path,
            index,
            method,
            relative_origin=relative_origin,
        )
        if not in_scope:
            return 0
        if exercised:
            # Preserve the static finding and annotate the comparison result instead of creating a
            # duplicate runtime finding. The dashboard can then distinguish "both" from scans where
            # no runtime baseline existed at all. This key remains internal to Finding.metadata.
            finding.metadata["observed_at_runtime"] = True
            return 0
        inconclusive_match, inconclusive_in_scope = _is_exercised(
            host,
            path,
            inconclusive_index,
            method,
            relative_origin=relative_origin,
        )
        if inconclusive_in_scope and inconclusive_match:
            finding.metadata["runtime_observation_inconclusive"] = True
            return 0
        if not baseline_complete:
            return 0

        finding.tags.append("dormant_endpoint")
        if "hidden-candidate" not in finding.tags:
            finding.tags.append("hidden-candidate")
        finding.metadata["dormant"] = True
        finding.metadata["observed_at_runtime"] = False
        finding.metadata["dormancy_reason"] = "declared_in_js_never_called"

        # Sensitive hidden endpoints are the high-value bypass targets -> raise to at least
        # MEDIUM (never lower an already-higher severity, e.g. an enh1-gated HIGH).
        if _SENSITIVE_RE.search(path):
            finding.metadata["dormant_sensitive"] = True
            if _SEVERITY_RANK.get(finding.severity, 0) < _SEVERITY_RANK[Severity.MEDIUM]:
                finding.severity = Severity.MEDIUM
        return 1

    return annotate
