"""Build the precomputed dashboard view model embedded as the second JSON island.

The input is the reporter's isolated Report copy: sanitized in the default mask-on mode and
intentionally raw when the caller explicitly selects mask-off mode. Derived catalogs, search text,
and presentation fragments repeat selected fields from that copy; canonical finding/asset collections
remain in Island 1, and derived records retain their canonical indexes for drill-down.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping, Sized
from types import FunctionType
from typing import TYPE_CHECKING, Any, Protocol, TypeGuard
from urllib.parse import urlsplit

from bundleInspector.core.completeness_semantics import (
    confidence_threshold_summary,
    coverage_signal,
)
from bundleInspector.core.correlation_quality import correlation_quality_marker
from bundleInspector.core.finding_semantics import (
    is_replayable_http_finding,
    is_route_inventory_finding,
    replayable_http_request_contract,
)
from bundleInspector.core.report_context import (
    dashboard_join_references,
)
from bundleInspector.core.runtime_observation import (
    canonical_origin_identity,
    runtime_observation_marker,
)
from bundleInspector.core.triage import (
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.correlator.api_map import (
    build_api_map,
    report_target_origins,
    target_endpoint_urls,
)
from bundleInspector.correlator.dormant import _split as split_runtime_endpoint
from bundleInspector.reporter.chain_view import build_chains
from bundleInspector.reporter.dashboard_i18n import build_i18n_contract
from bundleInspector.reporter.explain import (
    explain_finding,
    explanation_key,
    explanation_params,
    flow_steps,
    highlight_snippet,
)
from bundleInspector.reporter.poc import (
    absolute_urls_from,
    order_absolute_urls,
    request_fragment,
    url_entry,
)
from bundleInspector.reporter.public_view import (
    PublicAsset,
    PublicCluster,
    PublicCorrelation,
    PublicEvidence,
    PublicFinding,
)
from bundleInspector.reporter.streaming import iter_json_chunks
from bundleInspector.reporter.wordlist_reporter import generate_wordlists
from bundleInspector.storage.models import (
    Category,
    Cluster,
    Correlation,
    Evidence,
    Finding,
    JSAsset,
    Report,
)

if TYPE_CHECKING:
    from bundleInspector.core.ownership_migration_canary import (
        OwnershipMigrationCanaryResultV1,
        OwnershipMigrationFindingV1,
        OwnershipMigrationRollupV1,
    )
    from bundleInspector.reporter.fragment_spool import FragmentSpool

_SEV_NAMES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEV_RANK: dict[str, int] = {name: rank for rank, name in enumerate(_SEV_NAMES)}
_CONF_NAMES: tuple[str, ...] = ("high", "medium", "low")
_CONF_RANK: dict[str, int] = {name: rank for rank, name in enumerate(_CONF_NAMES)}
_DASHBOARD_SOFT_LIMIT_BYTES = 32 * 1024 * 1024

# Enhancement tags surfaced as findings-table facets (the IA cross-cut set).
_FACET_TAGS: tuple[str, ...] = (
    "decoded-base64",
    "idor_candidate",
    "client_side_gated_endpoint",
    "dormant_endpoint",
    "runtime-observed",
    "hidden-candidate",
    "access-control",
)

_GENERIC_SECRET_TYPES: frozenset[str] = frozenset(
    {
        "api_key",
        "secret_key",
        "session_token",
        "access_token",
        "auth_token",
        "auth_header",
        "generic_secret",
    }
)
_SECRET_PROVIDER_PREFIXES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("cloud", ("aws_", "azure_", "google_", "digitalocean_", "cloudflare_")),
    ("ai", ("openai_", "anthropic_", "huggingface_", "replicate_")),
    (
        "vcs_ci",
        (
            "github_",
            "gitlab_",
            "bitbucket_",
            "npm_",
            "pypi_",
            "vercel_",
            "circleci_",
            "travis_",
        ),
    ),
    ("payment", ("stripe_", "square_", "paypal_", "shopify_")),
    (
        "communications",
        (
            "twilio_",
            "slack_",
            "discord_",
            "telegram_",
            "sendgrid_",
            "mailgun_",
            "mailchimp_",
        ),
    ),
    (
        "database_backend",
        (
            "firebase_",
            "supabase_",
            "mongodb_",
            "postgres_",
            "mysql_",
            "redis_",
            "planetscale_",
            "database_",
        ),
    ),
    ("monitoring", ("newrelic_", "sentry_")),
    ("productivity", ("linear_", "notion_", "airtable_", "asana_", "figma_")),
    (
        "auth_security",
        ("jwt_", "auth0_", "okta_", "private_key", "pgp_", "ssh_"),
    ),
)


def _enum_value(value: Any, default: str = "") -> str:
    raw = getattr(value, "value", value)
    return raw if isinstance(raw, str) else default


def _metadata(finding: Finding) -> dict[str, Any]:
    return finding.metadata if isinstance(finding.metadata, dict) else {}


def _active_ownership_migration(
    report: Report,
    result: OwnershipMigrationCanaryResultV1 | None,
) -> tuple[dict[str, OwnershipMigrationFindingV1] | None, OwnershipMigrationRollupV1 | None]:
    """Accept only one complete, already-validated canary result for this report copy."""

    if result is None:
        return None, None
    from bundleInspector.core.ownership_migration_canary import (
        OwnershipMigrationCanaryResultV1,
        OwnershipMigrationCanaryStatus,
        OwnershipMigrationRollupV1,
    )

    if (
        type(result) is not OwnershipMigrationCanaryResultV1
        or result.telemetry.status is not OwnershipMigrationCanaryStatus.ACTIVE
        or type(result.rollup) is not OwnershipMigrationRollupV1
    ):
        return None, None
    finding_ids = tuple(finding.id for finding in report.findings)
    if tuple(item.finding_id for item in result.findings) != finding_ids:
        return None, None
    return {item.finding_id: item for item in result.findings}, result.rollup


def _is_runtime(finding: Finding) -> bool:
    md = _metadata(finding)
    return bool(
        md.get("observed_at_runtime")
        or finding.rule_id == "runtime_observed_endpoint"
        or "runtime-observed" in (finding.tags or [])
    )


def _is_runtime_only(finding: Finding) -> bool:
    return finding.rule_id == "runtime_observed_endpoint"


def _is_hidden(finding: Finding) -> bool:
    md = _metadata(finding)
    tags = finding.tags or []
    return bool(
        md.get("dormant")
        or md.get("hidden")
        or "hidden-candidate" in tags
        or "dormant_endpoint" in tags
    )


def _is_sensitive(finding: Finding) -> bool:
    md = _metadata(finding)
    tags = finding.tags or []
    return bool(
        md.get("runtime_sensitive")
        or md.get("dormant_sensitive")
        or md.get("sensitive")
        or "sensitive" in tags
    )


def _record_derived_error(errors: list[dict[str, str]], component: str, exc: Exception) -> None:
    """Record a safe, bounded derivation failure without embedding exception/report values."""
    for item in errors:
        if item["component"] == component and item["error_type"] == type(exc).__name__:
            return
    errors.append(
        {
            "component": component,
            "error_type": type(exc).__name__,
            "message": "Derived dashboard data could not be built; canonical report data is intact.",
        }
    )


def _add_index(index_map: dict[str, list[int]], key: str, i: int) -> None:
    index_map.setdefault(key, []).append(i)


def _party_state(
    finding: Finding,
    canonical: OwnershipMigrationFindingV1 | None = None,
) -> str:
    if canonical is not None:
        return canonical.asset_party.value.replace("_", "-")
    metadata = _metadata(finding)
    explicit = metadata.get("is_first_party")
    if type(explicit) is bool:
        return "first-party" if explicit else "third-party"
    third_party_file = metadata.get("third_party_file")
    if type(third_party_file) is str and third_party_file.strip():
        return "third-party"
    return "unknown"


def _review_state(
    finding: Finding,
    canonical: OwnershipMigrationFindingV1 | None = None,
) -> str:
    if canonical is not None:
        return canonical.review_state
    metadata = _metadata(finding)
    if metadata.get("confirmed") is True:
        return "confirmed_signal"
    if is_noise(finding):
        return "likely_noise"
    return "needs_review"


def _presentation_severity(
    finding: Finding,
    canonical: OwnershipMigrationFindingV1 | None,
) -> str:
    return finding.severity.value if canonical is not None else finding_effective_severity(finding)


def _presentation_risk_tier(
    finding: Finding,
    canonical: OwnershipMigrationFindingV1 | None,
) -> str | None:
    if canonical is not None:
        return finding.risk_tier.value if finding.risk_tier else None
    return finding_effective_risk_tier(finding)


def _presentation_risk_score(
    finding: Finding,
    canonical: OwnershipMigrationFindingV1 | None,
) -> float:
    if canonical is not None:
        return float(finding.risk_score or 0.0)
    return finding_effective_risk_score(finding)


def _stable_reason_code(value: Any) -> str:
    if type(value) is not str or not value or value != value.lower():
        return ""
    compact = value.replace("_", "")
    return value if compact.isalnum() and not compact[0].isdigit() else ""


def _valid_secret_group_id(value: object) -> TypeGuard[str]:
    return (
        type(value) is str
        and len(value) == 9
        and value.startswith("sv-")
        and value[3:].isdigit()
    )


def _build_occurrence_groups(
    findings: list[Finding],
    secret_group_refs: dict[int, str] | None,
    ownership_by_finding_id: dict[str, OwnershipMigrationFindingV1] | None = None,
) -> tuple[dict[str, list[Any]], dict[int, dict[str, Any]], dict[str, int]]:
    supplied_refs = secret_group_refs or {}
    used_secret_ids = {
        group_id for group_id in supplied_refs.values() if _valid_secret_group_id(group_id)
    }
    next_secret_ordinal = 1
    next_public_ordinal = 1
    next_occurrence_ordinal = 1
    public_ids: dict[tuple[str, str, str], str] = {}
    groups_by_id: dict[str, dict[str, Any]] = {}
    ordered_groups: list[dict[str, Any]] = []
    finding_group_ids: dict[int, str] = {}

    def allocate_secret_id() -> str:
        nonlocal next_secret_ordinal
        while True:
            group_id = f"sv-{next_secret_ordinal:06d}"
            next_secret_ordinal += 1
            if group_id not in used_secret_ids:
                used_secret_ids.add(group_id)
                return group_id

    for index, finding in enumerate(findings):
        category = _enum_value(finding.category, "unknown")
        value_type = finding.value_type or ""
        display_value: str | None = None
        if finding.category == Category.SECRET:
            supplied = supplied_refs.get(index)
            group_id = (
                supplied
                if isinstance(supplied, str) and _valid_secret_group_id(supplied)
                else allocate_secret_id()
            )
            group_kind = "secret_value"
        elif finding.category in {Category.ENDPOINT, Category.FLAG}:
            display_value = finding.extracted_value
            public_key = (category, value_type, display_value)
            group_id = public_ids.get(public_key, "")
            if not group_id:
                group_id = f"pv-{next_public_ordinal:06d}"
                next_public_ordinal += 1
                public_ids[public_key] = group_id
            group_kind = "public_value"
        else:
            group_id = f"oc-{next_occurrence_ordinal:06d}"
            next_occurrence_ordinal += 1
            group_kind = "occurrence"

        group = groups_by_id.get(group_id)
        if group is None:
            group = {
                "id": group_id,
                "kind": group_kind,
                "category": category,
                "value_type": value_type,
                "occurrence_indexes": [],
            }
            if display_value is not None:
                group["display_value"] = display_value
            groups_by_id[group_id] = group
            ordered_groups.append(group)
        group["occurrence_indexes"].append(index)
        finding_group_ids[index] = group_id

    finding_refs: dict[int, dict[str, Any]] = {}
    group_indexes: dict[str, int] = {}
    for group_index, group in enumerate(ordered_groups):
        occurrence_count = len(group["occurrence_indexes"])
        group["occurrence_count"] = occurrence_count
        group_indexes[group["id"]] = group_index
        for index in group["occurrence_indexes"]:
            finding_refs[index] = {
                "group_id": group["id"],
                "group_kind": group["kind"],
                "group_occurrence_count": occurrence_count,
            }

    review_states = tuple(
        _review_state(
            finding,
            ownership_by_finding_id.get(finding.id) if ownership_by_finding_id else None,
        )
        for finding in findings
    )
    raw_occurrences = len(review_states)
    confirmed_occurrences = review_states.count("confirmed_signal")
    demoted_occurrences = review_states.count("likely_noise")
    effective_candidate_occurrences = review_states.count("needs_review")
    summary = {
        "raw_occurrences": raw_occurrences,
        "confirmed_occurrences": confirmed_occurrences,
        "effective_candidate_occurrences": effective_candidate_occurrences,
        "demoted_occurrences": demoted_occurrences,
        # Compatibility alias for one deprecation period. Despite its historical name, this is the
        # raw detector inventory rather than the effective candidate count.
        "candidate_occurrences": raw_occurrences,
        "unique_public_values": sum(
            1 for group in ordered_groups if group["kind"] == "public_value"
        ),
        "secret_value_groups": sum(
            1 for group in ordered_groups if group["kind"] == "secret_value"
        ),
        "review_needed_occurrences": effective_candidate_occurrences,
        "group_occurrence_total": sum(group["occurrence_count"] for group in ordered_groups),
    }
    columnar_groups: dict[str, list[Any]] = {
        "group_ids": [group["id"] for group in ordered_groups],
        "group_kinds": [group["kind"] for group in ordered_groups],
        "categories": [group["category"] for group in ordered_groups],
        "value_types": [group["value_type"] for group in ordered_groups],
        "display_values": [group.get("display_value") for group in ordered_groups],
        "occurrence_counts": [group["occurrence_count"] for group in ordered_groups],
        "finding_group_indexes": [
            group_indexes[finding_group_ids[index]] for index in range(len(findings))
        ],
    }
    return columnar_groups, finding_refs, summary


class _FindingJoinReferences(Protocol):
    @property
    def finding_refs(self) -> tuple[str, ...]: ...


class _ReportCollectionSizes(Protocol):
    @property
    def findings(self) -> Sized: ...

    @property
    def assets(self) -> Sized: ...

    @property
    def correlations(self) -> Sized: ...

    @property
    def clusters(self) -> Sized: ...


def _build_facets_and_fragments(
    report: Report,
    findings: list[Finding],
    errors: list[dict[str, str]],
    join_references: _FindingJoinReferences | None,
    finding_group_refs: dict[int, dict[str, Any]],
    ownership_by_finding_id: dict[str, OwnershipMigrationFindingV1] | None = None,
    *,
    fragment_spool: FragmentSpool | None = None,
    explanation_catalog: Mapping[str, object] | None = None,
) -> tuple[dict[str, dict[str, list[int]]], Mapping[str, dict[str, Any]]]:
    """Build the finding-index facet map (for bitset filtering in the browser) and the per-finding
    presentation fragments (the tested explain.* outputs). Both inherit the reporter's selected
    mask-on/mask-off copy; the front end renders these verbatim and never re-derives them.
    """
    facets: dict[str, dict[str, list[int]]] = {
        "severity": {},
        "confidence": {},
        "tier": {},
        "risk_tier": {},
        "category": {},
        "value_type": {},
        "party": {},
        "status": {},
        "review_state": {},
        "tag": {},
        "first_party": {},
        "confirmed": {},
        "static_runtime": {},
        "sensitive_hidden": {},
    }
    if ownership_by_finding_id is not None:
        facets.update({"asset_party": {}, "code_origin": {}, "triage_state": {}})
    fragments: dict[str, dict[str, Any]] = {}
    for i, finding in enumerate(findings):
        md = _metadata(finding)
        canonical = (
            ownership_by_finding_id.get(finding.id) if ownership_by_finding_id else None
        )
        _add_index(
            facets["severity"], _presentation_severity(finding, canonical), i
        )
        _add_index(
            facets["confidence"], getattr(getattr(finding, "confidence", None), "value", "low"), i
        )
        tier = _presentation_risk_tier(finding, canonical) or "untiered"
        _add_index(facets["tier"], tier, i)
        _add_index(facets["risk_tier"], tier, i)
        _add_index(facets["category"], getattr(getattr(finding, "category", None), "value", "?"), i)
        _add_index(facets["value_type"], finding.value_type or "?", i)
        party = _party_state(finding, canonical)
        _add_index(
            facets["party"],
            "vendor" if canonical is None and party == "third-party" else party,
            i,
        )
        _add_index(facets["first_party"], party, i)
        review_state = _review_state(finding, canonical)
        _add_index(facets["review_state"], review_state, i)
        if canonical is not None:
            _add_index(facets["asset_party"], canonical.asset_party.value, i)
            _add_index(facets["code_origin"], canonical.code_origin.value, i)
            _add_index(facets["triage_state"], canonical.triage_state.value, i)
        if review_state == "confirmed_signal":
            _add_index(facets["status"], "confirmed", i)
            _add_index(facets["confirmed"], "confirmed", i)
        else:
            _add_index(facets["confirmed"], "candidate", i)
        if review_state == "likely_noise":
            _add_index(facets["status"], "demoted", i)
        elif review_state == "needs_review":
            _add_index(facets["status"], "candidate", i)
        if not _is_runtime_only(finding):
            _add_index(facets["static_runtime"], "static", i)
        if _is_runtime(finding):
            _add_index(facets["static_runtime"], "runtime", i)
        sensitive = _is_sensitive(finding)
        hidden = _is_hidden(finding)
        if sensitive:
            _add_index(facets["sensitive_hidden"], "sensitive", i)
        if hidden:
            _add_index(facets["sensitive_hidden"], "hidden", i)
        if not sensitive and not hidden:
            _add_index(facets["sensitive_hidden"], "standard", i)
        for t in finding.tags or []:
            if t in _FACET_TAGS:
                _add_index(facets["tag"], t, i)

        try:
            explanation = explain_finding(finding)
            snippet_html = highlight_snippet(finding)
            flow = flow_steps(finding)
        except Exception as exc:
            _record_derived_error(errors, "finding_fragments", exc)
            explanation = {"why": "", "impact": "", "fix": ""}
            snippet_html = ""
            flow = []
        reason = (
            md.get("fp_reason")
            if canonical is None and type(md.get("fp_reason")) is str
            else ""
        )
        reason_code = _stable_reason_code(md.get("fp_reason_code")) or _stable_reason_code(reason)
        fragment = {
            "snippet_html": snippet_html,
            "why": explanation["why"],
            "impact": explanation["impact"],
            "fix": explanation["fix"],
            "flow": flow,
            "confirmed": (
                canonical.review_state == "confirmed_signal"
                if canonical is not None
                else bool(md.get("confirmed"))
            ),
            "noise": (
                canonical.review_state == "likely_noise"
                if canonical is not None
                else is_noise(finding)
            ),
            "likely_fp": bool(md.get("likely_fp")),
            "fp_reason": md.get("fp_reason") or "",
            "third_party": md.get("third_party_file") or "",
            "raw_severity": finding.severity.value,
            "effective_severity": _presentation_severity(finding, canonical),
            "raw_risk_tier": finding.risk_tier.value if finding.risk_tier else None,
            "effective_risk_tier": _presentation_risk_tier(finding, canonical),
            "raw_risk_score": float(finding.risk_score or 0.0),
            "effective_risk_score": _presentation_risk_score(finding, canonical),
            "danger_value": md.get("sink_source") or "",
            "download": md.get("download_surface") or None,
        }
        descriptor_key = explanation_key(finding)
        conventional_key = (
            f"finding.explanation.{finding.value_type}" if finding.value_type else None
        )
        if descriptor_key is not None and descriptor_key != conventional_key:
            fragment["explanation_key"] = descriptor_key
            descriptor_params = explanation_params(finding)
            if descriptor_params:
                fragment["explanation_params"] = descriptor_params
        if (
            descriptor_key is not None and explanation_catalog is not None
            and not explanation_params(finding)
            and all(explanation[field] == explanation_catalog.get(f"{descriptor_key}.{field}")
                    for field in ("why", "impact", "fix"))
        ):
            # The same validated English text is already embedded in the locale
            # catalog. Keep custom/different explanations inline; native ones use
            # the existing localization descriptor without repeating the prose.
            fragment["explanation_key"] = descriptor_key
            for field in ("why", "impact", "fix"):
                del fragment[field]
        if canonical is not None:
            fragment.update(
                {
                    "party": party,
                    "asset_party": canonical.asset_party.value,
                    "code_origin": canonical.code_origin.value,
                    "triage_state": canonical.triage_state.value,
                    "review_state": review_state,
                }
            )
        elif party != "unknown":
            fragment["party"] = party
        if canonical is None and review_state != "needs_review":
            fragment["review_state"] = review_state
        if reason_code:
            fragment["review_reason_code"] = reason_code
        if reason:
            fragment["review_reason"] = reason
        group_ref = finding_group_refs[i]
        if finding.category == Category.SECRET or group_ref["group_occurrence_count"] > 1:
            fragment.update(group_ref)
        if join_references is not None:
            fragment["ai_finding_ref"] = join_references.finding_refs[i]
        # F02 §15.5: the request the drawer, the endpoint table and the exports show, with its
        # texts rendered here so both dashboard builders emit the same bytes. Built from
        # `request_reconstruction`, or the legacy contract for an older report.
        try:
            request = request_fragment(finding)
        except Exception as exc:
            _record_derived_error(errors, "endpoint_request", exc)
        else:
            if request is not None:
                fragment["request"] = request
        if fragment_spool is None:
            fragments[str(i)] = fragment
        else:
            fragment_spool.append(fragment)
        del fragment
    if fragment_spool is not None:
        fragment_spool.seal()
        return facets, fragment_spool.view
    return facets, fragments


def _build_api_map(report: Report, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Reconstructed API map (domain -> path tree -> methods/params). Built on demand, defensively."""
    try:
        parsed = json.loads(
            build_api_map(
                report,
                include_finding_indexes=True,
            ).to_json()
        )
        return parsed if isinstance(parsed, dict) else {}
    except Exception as exc:
        _record_derived_error(errors, "api_map", exc)
        return {}


def _build_taint_chains(report: Report, errors: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Confirmed/candidate source->sink chains derived from the reporter's isolated copy."""
    try:
        return build_chains(report)
    except Exception as exc:
        _record_derived_error(errors, "chains", exc)
        return []


# Correlation edge types that are undirected (rendered without arrows). env is defined but never
# produced by the correlator; kept here only so the classification stays exhaustive.
_SYMMETRIC_EDGE_TYPES: frozenset[str] = frozenset({"same_file", "config", "env"})


def _build_correlation_graph(report: Report, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Node graph for section F: nodes = findings (by index), edges = correlations aggregated per
    (source, target) pair, clusters mapped to finding indexes. Derived from the isolated copy."""
    try:
        id_to_index = {f.id: i for i, f in enumerate(report.findings)}
        agg: dict[tuple[int, int], dict[str, Any]] = {}
        for corr in report.correlations:
            s = id_to_index.get(corr.source_finding_id)
            t = id_to_index.get(corr.target_finding_id)
            if s is None or t is None or s == t:
                continue
            edge_type = _enum_value(corr.edge_type)
            # ENV is retained by the canonical report for compatibility but is intentionally not a
            # dashboard edge type (the correlator never emits it in the supported pipeline).
            if not edge_type or edge_type == "env":
                continue
            if edge_type in _SYMMETRIC_EDGE_TYPES and t < s:
                s, t = t, s
            key = (s, t)
            edge = agg.get(key)
            if edge is None:
                edge = {
                    "source": s,
                    "target": t,
                    "types": set(),
                    "weight": 0,
                    "directed": False,
                    "reasons": set(),
                    "confidences": set(),
                    "correlation_ids": [],
                }
                agg[key] = edge
            edge["types"].add(edge_type)
            edge["weight"] += 1
            if corr.reasoning:
                edge["reasons"].add(corr.reasoning)
            confidence = _enum_value(corr.confidence, "low")
            edge["confidences"].add(confidence)
            edge["correlation_ids"].append(corr.id)
            if edge_type not in _SYMMETRIC_EDGE_TYPES:
                edge["directed"] = True
        edges = [
            {
                "source": e["source"],
                "target": e["target"],
                "types": sorted(e["types"]),
                "weight": e["weight"],
                "directed": e["directed"],
                "reasons": sorted(e["reasons"]),
                "confidence": min(e["confidences"], key=lambda value: _CONF_RANK.get(value, 99)),
                "confidences": sorted(
                    e["confidences"], key=lambda value: _CONF_RANK.get(value, 99)
                ),
                "correlation_ids": sorted(e["correlation_ids"]),
            }
            for e in agg.values()
        ]
        clusters: list[dict[str, Any]] = [
            {
                "id": cl.id,
                "name": cl.name,
                "description": cl.description,
                "common_traits": dict(cl.common_traits),
                "size": cl.size,
                "finding_indexes": [
                    id_to_index[fid] for fid in cl.finding_ids if fid in id_to_index
                ],
            }
            for cl in report.clusters
        ]
        # Avoid duplicating every finding in common reports that have no drawable graph and no
        # clusters. Canonical findings remain complete in Island 1.
        if not edges and not clusters:
            return {"nodes": [], "edges": [], "clusters": []}
        referenced_indexes = {index for edge in edges for index in (edge["source"], edge["target"])}
        referenced_indexes.update(
            index for cluster in clusters for index in cluster["finding_indexes"]
        )
        nodes: list[dict[str, Any]] = []
        for i in sorted(referenced_indexes):
            finding = report.findings[i]
            md = _metadata(finding)
            nodes.append(
                {
                    "index": i,
                    "category": _enum_value(finding.category),
                    "severity": finding_effective_severity(finding),
                    "value_type": finding.value_type or "",
                    "risk_score": finding_effective_risk_score(finding),
                    "file": finding.evidence.file_url or "",
                    "first_party": not md.get("third_party_file"),
                    "confirmed": bool(md.get("confirmed")),
                    "noise": is_noise(finding),
                }
            )
        return {"nodes": nodes, "edges": edges, "clusters": clusters}
    except Exception as exc:
        _record_derived_error(errors, "correlation_graph", exc)
        return {"nodes": [], "edges": [], "clusters": []}


def _build_file_graph(report: Report, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Build the exact-asset dependency graph rendered by the shared Canvas engine."""
    try:
        asset_keys = {
            (asset.url, asset.content_hash or "")
            for asset in report.assets
            if asset.url
        }
        finding_keys = {
            (finding.evidence.file_url, finding.evidence.file_hash or "")
            for finding in report.findings
            if finding.evidence.file_url
        }
        ordered_keys = sorted(asset_keys | finding_keys)
        hashes_by_url: dict[str, list[str]] = {}
        for url, file_hash in ordered_keys:
            hashes_by_url.setdefault(url, []).append(file_hash)

        def variant_token(file_hash: str, siblings: list[str]) -> str:
            if not file_hash:
                return "no-hash"
            width = min(12, len(file_hash))
            while width < len(file_hash):
                prefix = file_hash[:width]
                if sum(other.startswith(prefix) for other in siblings) == 1:
                    break
                width += 1
            return file_hash[:width]

        files: dict[tuple[str, str], dict[str, Any]] = {}
        for index, (url, file_hash) in enumerate(ordered_keys):
            basename = url.rsplit("/", 1)[-1] or url
            variants = hashes_by_url[url]
            label = (
                f"{basename} [{variant_token(file_hash, variants)}]"
                if len(variants) > 1
                else basename
            )
            files[(url, file_hash)] = {
                "index": index,
                "file": url,
                "file_hash": file_hash,
                "label": label,
                "count": 0,
                "category": "file",
                "severity": "info",
                "max_severity": None,
                "severity_counts": dict.fromkeys(_SEV_NAMES, 0),
                "risk_score": 0.0,
                "confirmed": False,
                "noise": False,
                "first_party": True,
                "load_context": "",
                "load_contexts": [],
                "load_method": "",
                "load_methods": [],
                "provenance": [],
                "asset_index": None,
                "asset_indexes": [],
                "finding_indexes": [],
            }

        # Assets are the file inventory source of truth. Include them even when they produced no
        # finding, so a clean/failed-to-parse file remains visible in the dependency view.
        for asset_index, asset in enumerate(report.assets):
            if not asset.url:
                continue
            node = files[(asset.url, asset.content_hash or "")]
            node["asset_indexes"].append(asset_index)
            node["first_party"] = bool(node["first_party"] and asset.is_first_party)
            load_contexts = {
                value
                for value in [asset.load_context, *(p.load_context for p in asset.provenance)]
                if value
            }
            load_methods = {
                value
                for value in [
                    _enum_value(asset.load_method),
                    *(_enum_value(p.method) for p in asset.provenance),
                ]
                if value
            }
            node["load_contexts"] = sorted(set(node["load_contexts"]) | load_contexts)
            node["load_methods"] = sorted(set(node["load_methods"]) | load_methods)
            node["load_context"] = node["load_contexts"][0] if node["load_contexts"] else ""
            node["load_method"] = node["load_methods"][0] if node["load_methods"] else ""
            node["provenance"].extend(
                {
                    "url": provenance.url,
                    "initiator": provenance.initiator,
                    "load_context": provenance.load_context,
                    "method": _enum_value(provenance.method),
                }
                for provenance in asset.provenance
            )

        file_of: list[tuple[str, str] | None] = []
        for finding_index, f in enumerate(report.findings):
            ev = getattr(f, "evidence", None)
            url = (getattr(ev, "file_url", "") or "") if ev else ""
            file_hash = (getattr(ev, "file_hash", "") or "") if ev else ""
            identity = (url, file_hash) if url else None
            file_of.append(identity)
            if url:
                node = files[(url, file_hash)]
                node["count"] += 1
                node["finding_indexes"].append(finding_index)
                md = _metadata(f)
                severity = finding_effective_severity(f)
                node["severity_counts"][severity] += 1
                current = node["max_severity"]
                if current is None or _SEV_RANK.get(severity, 99) < _SEV_RANK.get(current, 99):
                    node["max_severity"] = severity
                    node["severity"] = severity
                if md.get("third_party_file") and not node["asset_indexes"]:
                    node["first_party"] = False
                finding_context = md.get("load_context")
                if isinstance(finding_context, str) and finding_context:
                    node["load_contexts"] = sorted(set(node["load_contexts"]) | {finding_context})
                    node["load_context"] = node["load_contexts"][0]

        id_to_index = {f.id: i for i, f in enumerate(report.findings)}
        agg: dict[tuple[int, int], dict[str, Any]] = {}
        for corr in report.correlations:
            s = id_to_index.get(corr.source_finding_id)
            t = id_to_index.get(corr.target_finding_id)
            if s is None or t is None:
                continue
            sf, tf = file_of[s], file_of[t]
            if not sf or not tf or sf == tf:
                continue
            edge_type = _enum_value(corr.edge_type)
            md = corr.metadata if isinstance(corr.metadata, dict) else {}
            proof: Any = None
            if edge_type == "import":
                proof = md.get("import_source")
            elif edge_type == "runtime":
                proof = md.get("context")
            elif edge_type == "call_chain":
                proof = md.get("chain")
            else:
                continue
            if isinstance(proof, list):
                proof = " -> ".join(str(part) for part in proof if str(part))
            if not isinstance(proof, str) or not proof.strip():
                continue
            proof = proof.strip()
            key = (files[sf]["index"], files[tf]["index"])
            edge = agg.get(key)
            if edge is None:
                edge = {
                    "source": key[0],
                    "target": key[1],
                    "types": set(),
                    "weight": 0,
                    "directed": False,
                    "contexts": set(),
                    "reasons": set(),
                    "confidences": set(),
                }
                agg[key] = edge
            edge["types"].add(edge_type)
            edge["weight"] += 1
            edge["contexts"].add(proof)
            if corr.reasoning:
                edge["reasons"].add(corr.reasoning)
            edge["confidences"].add(_enum_value(corr.confidence, "low"))
            if edge_type not in _SYMMETRIC_EDGE_TYPES:
                edge["directed"] = True

        nodes = sorted(files.values(), key=lambda n: n["index"])
        max_count = max((n["count"] for n in nodes), default=1) or 1
        for n in nodes:
            n["risk_score"] = n["count"] / max_count
            n["asset_index"] = (
                n["asset_indexes"][0] if len(n["asset_indexes"]) == 1 else None
            )
            seen_provenance: set[tuple[str, str, str, str]] = set()
            provenance = []
            for record in sorted(
                n["provenance"],
                key=lambda item: (
                    item["url"],
                    item["initiator"],
                    item["load_context"],
                    item["method"],
                ),
            ):
                provenance_key = (
                    record["url"],
                    record["initiator"],
                    record["load_context"],
                    record["method"],
                )
                if provenance_key not in seen_provenance:
                    seen_provenance.add(provenance_key)
                    provenance.append(record)
            n["provenance"] = provenance
        edges = [
            {
                "source": e["source"],
                "target": e["target"],
                "types": sorted(e["types"]),
                "weight": e["weight"],
                "directed": e["directed"],
                "contexts": sorted(e["contexts"]),
                "reasons": sorted(e["reasons"]),
                "confidence": min(e["confidences"], key=lambda value: _CONF_RANK.get(value, 99)),
            }
            for _, e in sorted(agg.items())
        ]
        return {"nodes": nodes, "edges": edges}
    except Exception as exc:
        _record_derived_error(errors, "file_graph", exc)
        return {"nodes": [], "edges": []}


def is_noise(finding: Finding) -> bool:
    """Presentation-layer noise predicate -- identical to the previous HTML reporter's ``_noise``:
    a confirmed source->sink flow is never noise; otherwise a likely-FP or third-party-file finding
    is demoted. This is a pure sort/flag signal and never drops a finding."""
    return finding_is_noise(finding)


def _primary_target(report: Report) -> str:
    for url in ([report.targets[0].origin] if report.targets else report.seed_urls):
        try:
            host = urlsplit(url).hostname
        except (TypeError, ValueError):
            continue
        if host:
            return host
    return report.seed_urls[0] if report.seed_urls else ""


def _primary_hosts(report: Report) -> set[str]:
    hosts: set[str] = set()
    for value in report.seed_urls:
        try:
            parsed = urlsplit(value)
            host = (parsed.hostname or "").lower()
            port = parsed.port
        except (TypeError, ValueError):
            continue
        if host:
            hosts.add(f"{host}:{port}" if port else host)
    return hosts


def _runtime_target_hosts(report: Report) -> dict[str, list[str]] | None:
    """G10: each recorded target's own canonical origins; None for a single-site report.

    A multi-target report keeps every endpoint's host in the reconciliation identity, so one site's
    ``GET /api/x`` never merges with another's. The browser hides only the selected target's own
    hosts (these sets) when a single target is in scope.
    """
    if not report.targets:
        return None
    hosts: dict[str, list[str]] = {}
    for target in report.targets:
        found = {
            canonical_origin_identity(url)
            for url in (target.origin, *target.entry_urls, *target.final_urls)
        }
        hosts[target.id] = sorted(host for host in found if host is not None)
    return hosts


def _runtime_placements(
    target_origins: Mapping[str, str], finding: Finding, value: str, host: str, path: str,
) -> list[tuple[str, str, list[str]]]:
    """Return the ``(host, path, target ids)`` reconciliation rows one endpoint finding joins.

    An absolute endpoint keeps its host and is attributed to the finding's targets. A relative one is
    placed under the site(s) that requested it (`target_endpoint_urls`); one nothing attributes
    keeps the empty host.
    """
    own = [tid for tid in finding.target_ids if tid in target_origins]
    if host:
        return [(host, path, own)]
    placed: dict[tuple[str, str], list[str]] = {}
    for url, target_ids in target_endpoint_urls(finding, value, target_origins):
        try:
            placed_host, placed_path = split_runtime_endpoint(url)
        except (TypeError, ValueError):
            continue
        ids = placed.setdefault((placed_host, placed_path), [])
        ids.extend(tid for tid in target_ids if tid not in ids)
    if not placed:
        return [("", path, own)]
    return [(key[0], key[1], sorted(ids)) for key, ids in placed.items()]


# A template whose origin is the executing page's own (README §4.4 location parts, written in the
# legacy `${...}` notation an `extracted_value` keeps): its path is page-relative.
_PAGE_LOCATION = r"\$\{(?:(?:window|self|globalThis|document)\.)?location\."
_PAGE_ORIGIN_PREFIX_RE = re.compile(
    rf"(?:{_PAGE_LOCATION}origin\}}|{_PAGE_LOCATION}protocol\}}//{_PAGE_LOCATION}host\}})"
)


def _endpoint_parts(value: str) -> dict[str, Any]:
    """Return stable URL fields for absolute, protocol-relative, and path-only endpoints."""
    try:
        page_origin = _PAGE_ORIGIN_PREFIX_RE.match(value)
        if page_origin and value[page_origin.end():].startswith("/"):
            # `${location.origin}/api` is a path on whatever page runs it, like `/api`.
            value = value[page_origin.end():]
        if value.startswith("//"):
            parsed = urlsplit(f"https:{value}")
            relative = False
        elif value.startswith(("http://", "https://", "ws://", "wss://")):
            parsed = urlsplit(value)
            relative = False
        elif value.startswith("/"):
            parsed = urlsplit(f"https://relative.invalid{value}")
            relative = True
        else:
            return {
                "path": value,
                "base_url": "",
                "host": "",
                "relative": True,
                "protocol": "relative",
            }
        host = "" if relative else (parsed.hostname or "")
        port = None if relative else parsed.port
        authority = f"{host}:{port}" if host and port else host
        base_url = f"{parsed.scheme}://{authority}" if authority and not relative else ""
        return {
            "path": parsed.path or "/",
            "base_url": base_url,
            "host": authority,
            "relative": relative,
            "protocol": parsed.scheme or "relative",
        }
    except (TypeError, ValueError):
        return {
            "path": value,
            "base_url": "",
            "host": "",
            "relative": True,
            "protocol": "relative",
        }


def _parameter_names(metadata: dict[str, Any], contract: dict[str, Any]) -> list[str]:
    names: set[str] = set()
    query = contract.get("query_params")
    if isinstance(query, dict):
        names.update(str(key) for key in query if str(key))
    for key in ("parameters", "parameter_names"):
        value = metadata.get(key)
        if isinstance(value, dict):
            names.update(str(item) for item in value if str(item))
        elif isinstance(value, (list, tuple, set)):
            names.update(str(item) for item in value if isinstance(item, (str, int, float)))
    idor_params = metadata.get("idor_params")
    if isinstance(idor_params, list):
        for item in idor_params:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("segment") or item.get("parameter")
            if isinstance(name, str) and name:
                names.add(name)
    return sorted(names)


def _base_url_entry(finding: Finding, md: dict[str, Any]) -> dict[str, Any]:
    """F-03 §8.3: a base URL definition, its variants and the URL it becomes on each page."""
    resolution = md.get("url_resolution")
    resolution = resolution if isinstance(resolution, dict) else {}
    value = finding.extracted_value or ""
    template = resolution.get("template")
    variants = resolution.get("variants")
    readers = md.get("readers")
    urls = order_absolute_urls(absolute_urls_from(resolution.get("absolute")))
    total = resolution.get("absolute_total")
    definition_target = md.get("definition_target")
    return {
        "value": value,
        "definition_target": definition_target if isinstance(definition_target, str) else "",
        "template": template if isinstance(template, str) and template else value,
        "variant_count": (
            sum(1 for item in variants if isinstance(item, dict))
            if isinstance(variants, list) else 0
        ),
        "urls": [url_entry(item) for item in urls],
        "absolute_total": max(total if type(total) is int else 0, len(urls)),
        "reader_count": (
            sum(1 for item in readers if isinstance(item, dict)) if isinstance(readers, list) else 0
        ),
        "confidence": _enum_value(finding.confidence, "low"),
    }


def _build_catalogs(
    report: Report,
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    catalogs: dict[str, Any] = {
        "endpoints": [],
        "base_urls": [],
        "routes": [],
        "realtime": {
            "graphql": [],
            "websocket_endpoints": [],
            "websocket_messages": [],
        },
        "access_control": {"gated": [], "dormant": [], "runtime": []},
        "debug": [],
    }
    try:
        for index, finding in enumerate(report.findings):
            md = _metadata(finding)
            value_type = finding.value_type or ""
            value = finding.extracted_value or ""
            tags = sorted(set(finding.tags or []))
            file, line = finding.evidence.reported_location
            source = {
                "finding_index": index,
                "file": file,
                "line": line,
            }

            if is_route_inventory_finding(finding):
                catalogs["routes"].append(
                    {
                        **source,
                        "path": value,
                        "raw_path": md.get("raw_path") or value,
                        "parent_path": md.get("parent_path") or "",
                        "framework": md.get("framework") or "",
                        "component": md.get("component") or "",
                        "chunk": md.get("chunk") or "",
                        "redirect_to": md.get("redirect_to") or "",
                        "kind": md.get("kind") or value_type,
                        "hidden": _is_hidden(finding),
                        "sensitive": _is_sensitive(finding),
                        "tags": tags,
                    }
                )
            elif value_type == "graphql_operation":
                catalogs["realtime"]["graphql"].append(
                    {
                        **source,
                        "operation_type": md.get("operation_type") or "",
                        "operation_name": md.get("operation_name") or "",
                        "fields": list(md.get("fields") or []),
                        "source": md.get("source") or "",
                    }
                )
            elif value_type == "websocket_url":
                parts = _endpoint_parts(value)
                catalogs["realtime"]["websocket_endpoints"].append(
                    {
                        **source,
                        "url": value,
                        "transport": md.get("transport") or "websocket",
                        "protocol": md.get("protocol") or parts["protocol"],
                        "method": str(md.get("method") or "WS").upper(),
                    }
                )
            elif value_type == "ws_message":
                catalogs["realtime"]["websocket_messages"].append(
                    {
                        **source,
                        "message_key": md.get("message_key") or "",
                        "transport": md.get("transport") or "websocket",
                        "receiver": md.get("receiver") or "",
                        "protocol": md.get("protocol") or "",
                        "value": value,
                    }
                )
            elif value_type == "base_url" and finding.category == Category.ENDPOINT:
                catalogs["base_urls"].append({**source, **_base_url_entry(finding, md)})
            elif is_replayable_http_finding(finding):
                contract = replayable_http_request_contract(finding) or {}
                parts = _endpoint_parts(value)
                method = str(contract.get("method") or md.get("method") or "GET").upper()
                catalogs["endpoints"].append(
                    {
                        **source,
                        "method": method,
                        "value": value,
                        "path": parts["path"],
                        "base_url": md.get("base_url") or parts["base_url"],
                        "host": parts["host"],
                        "relative": parts["relative"],
                        "transport": md.get("transport") or "http",
                        "auth": contract.get("auth") or md.get("auth") or "none",
                        "parameters": _parameter_names(md, contract),
                        "request_contract": contract,
                        "static_runtime": (
                            "observed_only"
                            if _is_runtime_only(finding)
                            else "both"
                            if _is_runtime(finding)
                            else "declared_only"
                        ),
                        "sensitive": _is_sensitive(finding),
                        "hidden": _is_hidden(finding),
                        "tags": tags,
                    }
                )

            access_entry = {
                **source,
                "kind": value_type,
                "guard_kind": md.get("guard_kind") or "",
                "guard_expr": md.get("guard_expr") or "",
                "dormancy_reason": md.get("dormancy_reason") or "",
                "sensitive": _is_sensitive(finding),
                "hidden": _is_hidden(finding),
            }
            if md.get("client_side_gated") or "client_side_gated_endpoint" in tags:
                catalogs["access_control"]["gated"].append(access_entry)
            if md.get("dormant") or "dormant_endpoint" in tags:
                catalogs["access_control"]["dormant"].append(access_entry)
            if _is_runtime(finding):
                catalogs["access_control"]["runtime"].append(access_entry)

            if finding.category == Category.DEBUG:
                catalogs["debug"].append(
                    {
                        **source,
                        "value_type": value_type,
                        "title": finding.title,
                        "value": value,
                    }
                )
    except Exception as exc:
        _record_derived_error(errors, "catalogs", exc)
    return catalogs


def _secret_provider_group(finding: Finding) -> str:
    md = _metadata(finding)
    hint = str(md.get("provider") or finding.value_type or "").lower().replace("-", "_")
    for group, prefixes in _SECRET_PROVIDER_PREFIXES:
        if any(hint == prefix.rstrip("_") or hint.startswith(prefix) for prefix in prefixes):
            return group
    return "other"


def _build_secret_views(
    report: Report,
    errors: list[dict[str, str]],
    finding_group_refs: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    provider_groups: dict[str, list[dict[str, Any]]] = {
        name: []
        for name in (
            "cloud",
            "ai",
            "vcs_ci",
            "payment",
            "communications",
            "database_backend",
            "monitoring",
            "productivity",
            "auth_security",
            "other",
        )
    }
    result: dict[str, Any] = {
        "provider_groups": provider_groups,
        "generic": [],
        "entropy": [],
    }
    try:
        for index, finding in enumerate(report.findings):
            if finding.category != Category.SECRET:
                continue
            md = _metadata(finding)
            tags = finding.tags or []
            file, line = finding.evidence.reported_location
            entry = {
                "finding_index": index,
                "value_type": finding.value_type or "",
                "severity": finding_effective_severity(finding),
                "confidence": _enum_value(finding.confidence, "low"),
                "extracted_value": finding.extracted_value,
                "masked_value": finding.extracted_value,
                "file": file,
                "line": line,
                "tags": sorted(set(tags)),
                **finding_group_refs[index],
            }
            if (
                finding.value_type in _GENERIC_SECRET_TYPES
                or finding.value_type == "potential_secret"
            ):
                result["generic"].append(entry)
            else:
                provider_groups[_secret_provider_group(finding)].append(entry)
            if "entropy" in tags or isinstance(md.get("entropy"), (int, float)):
                result["entropy"].append(
                    {
                        **entry,
                        "entropy": md.get("entropy"),
                        "normalized_entropy": md.get("normalized_entropy"),
                        "bigram_entropy": md.get("bigram_entropy"),
                        "char_class_diversity": md.get("char_class_diversity"),
                        "no_context": "entropy-no-context" in tags,
                    }
                )
    except Exception as exc:
        _record_derived_error(errors, "secrets", exc)
    return result


def _is_private_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def _build_infrastructure(
    report: Report, errors: list[dict[str, str]]
) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {
        "internal": [],
        "private": [],
        "cloud_metadata": [],
        "buckets": [],
        "config": [],
    }
    try:
        for index, finding in enumerate(report.findings):
            value_type = finding.value_type or ""
            value = finding.extracted_value or ""
            md = _metadata(finding)
            tags = finding.tags or []
            file, line = finding.evidence.reported_location
            entry = {
                "finding_index": index,
                "value_type": value_type,
                "value": value,
                "file": file,
                "line": line,
                "bucket": md.get("bucket") or "",
            }
            if "internal" in value_type or value_type in {
                "staging_domain",
                "development_domain",
                "localhost_domain",
                "k8s_service",
                "k8s_reference",
            }:
                result["internal"].append(entry)
            if "private_ip" in value_type or value_type in {"loopback_ip", "link_local_ip"}:
                result["private"].append(entry)
            elif finding.category == Category.DOMAIN and _is_private_address(value):
                result["private"].append(entry)
            if value_type in {"cloud_metadata_ip", "gcp_metadata_host"} or "cloud-metadata" in tags:
                result["cloud_metadata"].append(entry)
            if value_type in {
                "s3_bucket",
                "gcs_bucket",
                "azure_blob",
                "firebase_storage",
                "firebase_storage_url",
            }:
                result["buckets"].append(entry)
            if finding.category in {Category.CONFIG, Category.FLAG} or value_type == "config_endpoint":
                result["config"].append(entry)
    except Exception as exc:
        _record_derived_error(errors, "infrastructure", exc)
    return result


def _build_static_runtime(report: Report, errors: list[dict[str, str]]) -> dict[str, Any]:
    marker = runtime_observation_marker(report)
    observation = (
        {
            "state": marker["state"],
            "reason_code": marker["reason_code"],
            "observed_request_count": marker["observed_request_count"],
        }
        if marker is not None
        else {
            "state": "unavailable",
            "reason_code": "runtime_observation_marker_missing",
            "observed_request_count": None,
        }
    )
    result: dict[str, Any] = {
        "observation": observation,
        "declared_only": [],
        "observed_only": [],
        "both": [],
        "not_measured": [],
        "counts": {
            "declared_only": 0,
            "observed_only": 0,
            "both": 0,
            "not_measured": 0,
        },
    }
    target_hosts = _runtime_target_hosts(report)
    if target_hosts is not None:
        result["target_hosts"] = target_hosts
    try:
        primary_hosts = _primary_hosts(report)
        target_origins = report_target_origins(report)
        grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
        for index, finding in enumerate(report.findings):
            if not is_replayable_http_finding(finding):
                continue
            md = _metadata(finding)
            contract = replayable_http_request_contract(finding) or {}
            method = str(contract.get("method") or md.get("method") or "GET").upper()
            value = finding.extracted_value or ""
            try:
                host, path = split_runtime_endpoint(value)
            except (TypeError, ValueError):
                parts = _endpoint_parts(value)
                host, path = parts["host"], parts["path"]
            placements: list[tuple[str, str, list[str] | None]]
            if target_hosts is None:
                scope_host = "" if not host or host in primary_hosts else host
                placements = [(scope_host, path, None)]
            else:
                placements = list(
                    _runtime_placements(target_origins, finding, value, host, path)
                )
            for scope_host, placed_path, target_ids in placements:
                key = (method, scope_host, placed_path)
                item = grouped.get(key)
                if item is None:
                    item = {
                        "identity": f"{method} {scope_host}{placed_path}"
                        if scope_host
                        else f"{method} {placed_path}",
                        "method": method,
                        "host": scope_host,
                        "path": placed_path,
                    }
                    if target_ids is not None:
                        item["target_ids"] = []
                    item.update(
                        {"declared_indexes": [], "runtime_indexes": [], "not_measured_indexes": []}
                    )
                    grouped[key] = item
                if target_ids is not None:
                    item["target_ids"] = sorted({*item["target_ids"], *target_ids})
                if _is_runtime_only(finding):
                    item["runtime_indexes"].append(index)
                    continue
                item["declared_indexes"].append(index)
                observed = md.get("observed_at_runtime")
                if observed is True:
                    item["runtime_indexes"].append(index)
                elif observed is not False:
                    item["not_measured_indexes"].append(index)
        for item in grouped.values():
            if item["declared_indexes"] and item["runtime_indexes"]:
                bucket = "both"
            elif item["runtime_indexes"]:
                bucket = "observed_only"
            elif item["not_measured_indexes"]:
                bucket = "not_measured"
            else:
                bucket = "declared_only"
            result[bucket].append(item)
        for bucket in ("declared_only", "observed_only", "both", "not_measured"):
            result[bucket].sort(key=lambda item: item["identity"])
            result["counts"][bucket] = len(result[bucket])
    except Exception as exc:
        _record_derived_error(errors, "static_runtime", exc)
    return result


def _build_fuzzing(report: Report, errors: list[dict[str, str]]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {
        "endpoints": [],
        "paths": [],
        "parameters": [],
        "domains": [],
        "directories": [],
    }
    aliases = {"params": "parameters", "dirs": "directories"}
    try:
        for mode, content in generate_wordlists(report).items():
            key = aliases.get(mode, mode)
            if key in result:
                result[key] = sorted(
                    {line.strip() for line in content.splitlines() if line.strip()}
                )
    except Exception as exc:
        _record_derived_error(errors, "fuzzing", exc)
    return result


def _build_search_index(report: Report, errors: list[dict[str, str]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    try:
        for index, finding in enumerate(report.findings):
            md = _metadata(finding)
            fields = [
                finding.title,
                finding.description,
                finding.extracted_value,
                finding.value_type,
                _enum_value(finding.category),
                finding.severity.value,
                finding_effective_severity(finding),
                finding.evidence.file_url,
                finding.evidence.file_hash,
                *finding.tags,
                md.get("method"),
                md.get("base_url"),
                md.get("framework"),
                md.get("guard_kind"),
            ]
            text_value = " ".join(str(value) for value in fields if isinstance(value, (str, int)))
            result.append(
                {
                    "kind": "finding",
                    "index": index,
                    "finding_index": index,
                    "text": text_value.casefold(),
                }
            )
        for index, asset in enumerate(report.assets):
            fields = [
                asset.url,
                asset.content_hash,
                _enum_value(asset.source),
                _enum_value(asset.load_method),
                asset.load_context,
                asset.initiator,
            ]
            text_value = " ".join(value for value in fields if value)
            result.append(
                {
                    "kind": "asset",
                    "index": index,
                    "asset_index": index,
                    "text": text_value.casefold(),
                }
            )
    except Exception as exc:
        _record_derived_error(errors, "search_index", exc)
    return result


def _build_coverage(report: Report) -> dict[str, Any]:
    completeness = report.completeness
    # CMP-03: additive coverage signal. `status` keeps the report contract; `signal` separates
    # coverage loss from analysis notes and `issue_classes` is index-aligned with `issues` (the
    # issue objects themselves stay byte-identical to the report island).
    signal = coverage_signal(completeness)
    threshold = confidence_threshold_summary(completeness)
    coverage: dict[str, Any] = {
        "status": _enum_value(completeness.status, "complete"),
        "is_complete": completeness.is_complete,
        "retryable": completeness.retryable,
        "issues": [
            issue.model_dump(mode="json", exclude_none=True) for issue in completeness.issues
        ],
        "issue_classes": list(signal.issue_classes),
        "signal": signal.to_dict(),
        "warnings": list(report.warnings),
        "errors": list(report.errors),
    }
    if threshold is not None:
        # R3-06: what the configured `rules.min_confidence` removed (its notes, summed).
        coverage["confidence_threshold"] = threshold.to_dict()
    return coverage


def _build_correlation_quality(report: Report) -> dict[str, object]:
    marker = correlation_quality_marker(report)
    if marker is None:
        return {
            "state": "unavailable",
            "reason_code": "correlation_quality_marker_missing",
            "candidate_attempts": None,
            "emitted": None,
            "duplicate_dropped": None,
            "truncated_candidates": None,
            "truncated_candidates_lower_bound": None,
            "truncated_candidates_unknown": None,
        }
    return {
        key: value
        for key, value in marker.items()
        if key != "revision"
    }


def _analysis_revision(report: Report) -> str | int | None:
    for key in ("analysis_revision", "revision"):
        value = report.config.get(key)
        if isinstance(value, (str, int)):
            return value
    return None


def _json_bytes(value: Any) -> int:
    return sum(
        len(chunk.encode("utf-8", "replace"))
        for chunk in iter_json_chunks(value, ensure_ascii=False, bounded_native_records=True)
    )


def _apply_size_telemetry(model: dict[str, Any], *, defer_measurement: bool = False) -> None:
    size: dict[str, Any] = {
        "soft_limit_bytes": _DASHBOARD_SOFT_LIMIT_BYTES,
        "status": "within_soft_limit",
        "truncated": False,
        "all_findings_embedded": True,
        "top_level_json_bytes": {},
        "view_model_json_bytes_estimate": 0,
    }
    model["size"] = size
    if defer_measurement:
        # The native HTML renderer measures the finalized model, including its
        # snapshot binding. Its intermediate model never leaves that renderer.
        return
    fixed_sizes = {key: _json_bytes(value) for key, value in model.items() if key != "size"}
    # Only the size object changes while its digit widths converge. Measure each
    # other value once, including lazy fragments, and retain just byte counts.
    object_overhead = _json_bytes(dict.fromkeys(model)) - 4 * len(model)
    # The telemetry describes a JSON object that includes the telemetry itself. Iterate until the
    # digit widths settle; this is deterministic and normally converges in two passes.
    for _ in range(12):
        size_bytes = _json_bytes(size)
        top_level = {key: size_bytes if key == "size" else fixed_sizes[key] for key in model}
        estimate = object_overhead + sum(top_level.values())
        updated = {
            **size,
            "status": (
                "exceeds_soft_limit"
                if estimate > _DASHBOARD_SOFT_LIMIT_BYTES
                else "within_soft_limit"
            ),
            "top_level_json_bytes": top_level,
            "view_model_json_bytes_estimate": estimate,
        }
        if updated == size:
            break
        size = updated
        model["size"] = size


# IA section H — the public/shared projection boundary. Each entry pairs the internal storage model
# with the frozen public model (`public_view.py` allowlist); the field lists are read from the models
# themselves so this stays in sync if the allowlist changes. Only field NAMES and counts are surfaced —
# never a value — so the preview cannot itself leak what the projection withholds.
#
# Some internal fields DO cross the boundary, but under a renamed / redacted / derived public key
# (verified against `public_view.py`'s *_payload methods). Classifying these as "withheld" would be a
# false security claim (e.g. a source URL's host still leaves via the sanitized `uri`, and three flags
# derived from Finding.metadata are exported), so they get their own "exposed (transformed)" bucket.
#
# Keyed PER internal model, because the same field name differs by model: Finding.metadata is partially
# exported (confirmed/likely_fp/third_party_file) while Correlation.metadata is GENUINELY withheld (the
# public projection never reads it). Value: internal field name -> (public field(s), how it transforms).
_TRANSFORMED_EXPOSURE: dict[str, dict[str, tuple[str, str]]] = {
    # URI fields retain their original values under the existing scalar length limits.
    "Finding": {
        "metadata": (
            "confirmed, likely_false_positive, third_party_file",
            "only these three derived fields are exported (third_party_file retains its URI). "
            "The raw metadata dict (PoC, matched_text, sink details, original "
            "snippets) is withheld.",
        ),
    },
    "Evidence": {
        "file_url": (
            "uri",
            "original URI, bounded to the field length limit",
        ),
        "original_file_url": (
            "original_uri",
            "original URI, bounded to the field length limit",
        ),
    },
    "JSAsset": {
        "url": (
            "uri",
            "original URI, bounded to the field length limit",
        ),
        "parse_errors": ("parse_error_count", "count only"),
    },
    "Cluster": {
        "size": ("finding_count", "count only"),  # Cluster.size (computed) -> finding_count
    },
    # Correlation intentionally absent: Correlation.metadata is never read by the public projection.
}
_PRIVATE_MODEL_FIELDS = frozenset({"dashboard_join_context"})


def _classify_fields(
    internal_model: Any, public_names: set[str]
) -> tuple[list[str], list[dict[str, str]]]:
    """Split a model's internal fields (regular AND computed) into the ones exposed under a renamed /
    redacted / derived public key vs the ones genuinely withheld from every public form. The transform
    map is per-model so a partially-exported field (Finding.metadata) is not conflated with a genuinely
    withheld same-named field on another model (Correlation.metadata)."""
    transform_map = _TRANSFORMED_EXPOSURE.get(internal_model.__name__, {})
    withheld: list[str] = []
    transformed: list[dict[str, str]] = []
    names = [
        name
        for name in (
            *internal_model.model_fields,
            *internal_model.model_computed_fields,
        )
        if name not in _PRIVATE_MODEL_FIELDS
    ]
    for name in names:
        if name in public_names:
            continue
        mapped = transform_map.get(name)
        if mapped is not None:
            transformed.append({"field": name, "exposed_as": mapped[0], "note": mapped[1]})
        else:
            withheld.append(name)
    return withheld, transformed


def _build_access_scope(report: _ReportCollectionSizes, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Public/shared-view projection preview: which fields survive the `public_view.py` allowlist
    verbatim, which survive under a renamed/redacted form, and which internal-only fields are withheld
    from any shared/API export."""
    try:
        specs: list[tuple[str, int, Any, Any, list[tuple[str, Any, Any]]]] = [
            (
                "findings",
                len(report.findings),
                Finding,
                PublicFinding,
                [("evidence", Evidence, PublicEvidence)],
            ),
            ("assets", len(report.assets), JSAsset, PublicAsset, []),
            ("correlations", len(report.correlations), Correlation, PublicCorrelation, []),
            ("clusters", len(report.clusters), Cluster, PublicCluster, []),
        ]
        kinds: list[dict[str, Any]] = []
        for label, count, internal_model, public_model, nested in specs:
            public_names = set(public_model.model_fields)
            withheld, transformed = _classify_fields(internal_model, public_names)
            nested_out = []
            for nname, nint, npub in nested:
                npub_names = set(npub.model_fields)
                n_withheld, n_transformed = _classify_fields(nint, npub_names)
                nested_out.append(
                    {
                        "field": nname,
                        "public_fields": sorted(npub_names),
                        "transformed_fields": n_transformed,
                        "withheld_fields": n_withheld,
                    }
                )
            kinds.append(
                {
                    "kind": label,
                    "count": count,
                    "public_fields": sorted(public_names),
                    "transformed_fields": transformed,
                    "withheld_fields": withheld,
                    "nested": nested_out,
                }
            )
        return {
            "available": True,
            "kinds": kinds,
            "transforms": [
                "Identifiers become opaque, non-reversible HMAC tokens (no raw IDs cross the boundary).",
                "Original extracted values, including credentials, are exposed within field length limits; "
                "masked_value is a compatibility alias containing the same value.",
                "File and original-source URIs retain paths, userinfo, query values, and fragments.",
                "Pages use HMAC-signed cursors; every public model is frozen with extra fields forbidden.",
            ],
            "withheld_classes": [
                "Code snippets and highlighted matched text (evidence.snippet, metadata.matched_text)",
                "Finding metadata: PoC / request contracts, sink details, IDOR params, original snippets",
                "Raw asset bytes and sourcemap content (content, sourcemap_content)",
                "Response headers, server information, provenance, and load context",
                "Correlation edge metadata (import source, chain, context)",
                "The raw-secret hash (value_hash) and cluster common traits",
            ],
        }
    except Exception as exc:
        _record_derived_error(errors, "access_scope", exc)
        return {"available": False, "kinds": [], "transforms": [], "withheld_classes": []}


def _build_server_info(report: Report, errors: list[dict[str, str]]) -> dict[str, Any] | None:
    """Counts and host indexes of `report.server_info`; the evidence itself stays in Island 1.

    Facet values are closed-set members or catalog slugs only: they become object keys in the browser.
    """
    info = report.server_info
    if info is None:
        return None
    try:
        levels = dict.fromkeys(("confirmed", "high", "medium", "low"), 0)
        by_target: dict[str, list[int]] = {}
        facets: dict[str, dict[str, list[int]]] = {"category": {}, "product": {}, "level": {}, "note": {}}
        products = evidence = 0
        for index, host in enumerate(info.hosts):
            for target_id in host.target_ids:
                _add_index(by_target, target_id, index)
            for note in dict.fromkeys(host.notes):
                _add_index(facets["note"], note, index)
            evidence += len(host.evidence)
            for product in host.products:
                products += 1
                levels[product.level] += 1
                for axis, values in (
                    ("category", product.categories), ("product", [product.product_id]),
                    ("level", [product.level]), ("note", product.notes),
                ):
                    for value in values:
                        members = facets[axis].setdefault(value, [])
                        if not members or members[-1] != index:
                            members.append(index)
        return {
            "state": info.state,
            "reason_code": info.reason_code,
            "counts": {
                "hosts": len(info.hosts), "products": products, "evidence": evidence,
                "probe_requests": info.counts.probe_requests,
            },
            "levels": levels,
            "by_target": by_target,
            "facets": facets,
        }
    except Exception as exc:
        _record_derived_error(errors, "server_info", exc)
        return {
            "state": "error", "reason_code": None,
            "counts": {"hosts": 0, "products": 0, "evidence": 0, "probe_requests": 0},
            "levels": dict.fromkeys(("confirmed", "high", "medium", "low"), 0),
            "by_target": {}, "facets": {"category": {}, "product": {}, "level": {}, "note": {}},
        }


def build_view_model(
    report: Report,
    *,
    secret_group_refs: dict[int, str] | None = None,
    default_locale: str = "en",
    ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None = None,
) -> dict[str, Any]:
    """Return the precomputed view model for the dashboard's second JSON island."""
    return _build_view_model(
        report, secret_group_refs=secret_group_refs, default_locale=default_locale,
        ownership_migration_canary=ownership_migration_canary,
    )


def _build_spooled_view_model(
    report: Report,
    fragment_spool: FragmentSpool,
    *,
    secret_group_refs: dict[int, str] | None = None,
    default_locale: str = "en",
    ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None = None,
    defer_size_measurement: bool = False,
) -> dict[str, Any]:
    """Build native fragments directly into a caller-owned disposable spool.

    The caller supplies an isolated already-sanitized Report, owns the spool
    through every lazy output pass, and handles unsupported/limit fallback
    before publication. This helper grants no sanitization or source authority.
    """
    from bundleInspector.reporter.fragment_spool import FragmentSpool, FragmentSpoolUnsupported

    if (
        type(report) is not Report or type(fragment_spool) is not FragmentSpool
        or not _native_spooled_view_model_available()
    ):
        raise FragmentSpoolUnsupported("native spooled dashboard projection is unavailable")
    return _build_view_model(
        report, secret_group_refs=secret_group_refs, default_locale=default_locale,
        ownership_migration_canary=ownership_migration_canary,
        fragment_spool=fragment_spool,
        defer_size_measurement=defer_size_measurement,
    )


def _build_render_view_model(
    report: Report,
    *,
    secret_group_refs: dict[int, str] | None = None,
    default_locale: str = "en",
    ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None = None,
) -> dict[str, Any]:
    """Build a native intermediate model whose renderer supplies exact sizes."""
    return _build_view_model(
        report, secret_group_refs=secret_group_refs, default_locale=default_locale,
        ownership_migration_canary=ownership_migration_canary, defer_size_measurement=True,
    )


def _build_view_model(
    report: Report,
    *,
    secret_group_refs: dict[int, str] | None = None,
    default_locale: str = "en",
    ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None = None,
    fragment_spool: FragmentSpool | None = None,
    defer_size_measurement: bool = False,
) -> dict[str, Any]:
    """Share the ordinary projection while changing only fragment retention."""
    findings = report.findings
    i18n = build_i18n_contract(default_locale)
    explanation_catalog = i18n["catalogs"]["en"]
    join_references = dashboard_join_references(report)
    # Keep direct callers correct without mutating the input Report. The production reporter already
    # computes its copied report summary, but builders and tests are also valid standalone consumers.
    summary = report.model_copy(deep=False).compute_summary()
    derived_errors: list[dict[str, str]] = []
    ownership_by_finding_id, ownership_rollup = _active_ownership_migration(
        report,
        ownership_migration_canary,
    )

    first_party_sev: dict[str, int] = {}
    demoted_sev: dict[str, int] = {}
    effective_severity_counts: dict[str, int] = dict.fromkeys(
        summary.findings_by_severity,
        0,
    )
    effective_tier_counts: dict[str, int] = dict.fromkeys(
        summary.findings_by_tier,
        0,
    )
    counts: dict[str, int] = {category.value: 0 for category in Category}
    first_party = 0
    demoted = 0
    for finding in findings:
        canonical = (
            ownership_by_finding_id.get(finding.id) if ownership_by_finding_id else None
        )
        sev = _presentation_severity(finding, canonical)
        effective_severity_counts[sev] = effective_severity_counts.get(sev, 0) + 1
        tier = _presentation_risk_tier(finding, canonical)
        if tier is not None:
            effective_tier_counts[tier] = effective_tier_counts.get(tier, 0) + 1
        noisy = (
            canonical.triage_state.value == "demoted"
            if canonical is not None
            else is_noise(finding)
        )
        bucket = demoted_sev if noisy else first_party_sev
        bucket[sev] = bucket.get(sev, 0) + 1
        cat = getattr(getattr(finding, "category", None), "value", None)
        if cat in counts:
            counts[cat] += 1
        if noisy:
            demoted += 1
        else:
            first_party += 1

    severity_split = []
    for sev in _SEV_NAMES:
        focused_count = first_party_sev.get(sev, 0)
        demoted_count = demoted_sev.get(sev, 0)
        if focused_count + demoted_count <= 0:
            continue
        row = {
            "sev": sev,
            "demoted": demoted_count,
            "total": focused_count + demoted_count,
        }
        row["primary" if ownership_rollup is not None else "first_party"] = focused_count
        severity_split.append(row)

    assets_total = len(report.assets)
    assets_parsed = sum(1 for asset in report.assets if getattr(asset, "parse_success", False))
    parse_rate = (assets_parsed / assets_total) if assets_total else None

    finding_groups, finding_group_refs, occurrence_summary = _build_occurrence_groups(
        findings,
        secret_group_refs,
        ownership_by_finding_id,
    )
    facets, fragments = _build_facets_and_fragments(
        report, findings, derived_errors, join_references,
        finding_group_refs, ownership_by_finding_id, fragment_spool=fragment_spool,
        explanation_catalog=explanation_catalog,
    )
    catalogs = _build_catalogs(report, derived_errors)
    secret_views = _build_secret_views(report, derived_errors, finding_group_refs)
    infrastructure = _build_infrastructure(report, derived_errors)
    static_runtime = _build_static_runtime(report, derived_errors)
    fuzzing = _build_fuzzing(report, derived_errors)
    graph = _build_correlation_graph(report, derived_errors)
    file_graph = _build_file_graph(report, derived_errors)

    counts.update(
        {
            "routes": len(catalogs["routes"]),
            "runtime_observed": len(catalogs["access_control"]["runtime"]),
            "dormant": len(catalogs["access_control"]["dormant"]),
            "gated": len(catalogs["access_control"]["gated"]),
            "graphql": len(catalogs["realtime"]["graphql"]),
            "websocket": (
                len(catalogs["realtime"]["websocket_endpoints"])
                + len(catalogs["realtime"]["websocket_messages"])
            ),
        }
    )

    meta: dict[str, Any] = {
        "report_id": report.id,
        "job_id": report.job_id,
        "revision": _analysis_revision(report),
        "target": _primary_target(report),
        "completeness_status": getattr(
            getattr(report.completeness, "status", None), "value", "complete"
        ),
        "created_at": report.created_at.isoformat() if report.created_at else None,
        "completed_at": report.completed_at.isoformat() if report.completed_at else None,
        "duration_seconds": report.duration_seconds,
        "seed_urls": list(report.seed_urls),
        "total_findings": summary.total_findings,
        "total_js_files": summary.total_js_files,
    }
    if join_references is not None:
        meta["ai_analysis_ref"] = join_references.analysis_ref

    rollups: dict[str, Any] = {
        "by_severity": effective_severity_counts,
        "by_effective_severity": dict(effective_severity_counts),
        "by_raw_severity": dict(summary.findings_by_severity),
        "by_category": dict(summary.findings_by_category),
        "by_tier": effective_tier_counts,
        "counts": counts,
    }
    if ownership_rollup is None:
        rollups["first_party_vs_demoted"] = {
            "first_party": first_party,
            "demoted": demoted,
        }
    else:
        rollups.update(
            {
                "primary_vs_demoted": {"primary": first_party, "demoted": demoted},
                "by_asset_party": dict(ownership_rollup.by_asset_party),
                "by_code_origin": dict(ownership_rollup.by_code_origin),
                "by_triage_state": dict(ownership_rollup.by_triage_state),
                "ownership_triage_cross_tab": [
                    {
                        "asset_party": party,
                        "code_origin": origin,
                        "triage_state": triage,
                        "count": count,
                    }
                    for party, origin, triage, count in (
                        ownership_rollup.ownership_triage_cross_tab
                    )
                ],
                "ownership_reconciliation": {
                    "canonical_total": ownership_rollup.canonical_finding_count,
                    "delta": ownership_rollup.reconciliation_delta,
                },
            }
        )
    rollups.update(
        {
            "assets_total": assets_total,
            "assets_parsed": assets_parsed,
            "parse_success_rate": parse_rate,
            "severity_split": severity_split,
        }
    )

    model: dict[str, Any] = {
        "schema": 1,
        "i18n": i18n,
        "facets": facets,
        "fragments": fragments,
        "finding_groups": finding_groups,
        "occurrences": occurrence_summary,
        "api_map": _build_api_map(report, derived_errors),
        "chains": _build_taint_chains(report, derived_errors),
        "graph": graph,
        "file_graph": file_graph,
        "access_scope": _build_access_scope(report, derived_errors),
        "catalogs": catalogs,
        "secrets": secret_views,
        "infrastructure": infrastructure,
        "static_runtime": static_runtime,
        "fuzzing": fuzzing,
        "search_index": _build_search_index(report, derived_errors),
        "coverage": _build_coverage(report),
        "correlation_quality": _build_correlation_quality(report),
        "derived_errors": derived_errors,
        "meta": meta,
        "rollups": rollups,
    }
    if report.targets:
        from bundleInspector.core.targets import dashboard_target_fields

        model["schema"] = 2
        model.update(dashboard_target_fields(report, finding_group_refs, facets))
    server_info = _build_server_info(report, derived_errors)
    if server_info is not None:
        model["server_info"] = server_info
    if defer_size_measurement:
        _apply_size_telemetry(model, defer_measurement=True)
    else:
        _apply_size_telemetry(model)
    return model


def _native_spooled_view_model_available() -> bool:
    """Keep custom builders/helpers on the public ordinary-dictionary path."""
    return (
        Report is _NATIVE_VIEW_MODEL_REPORT
        and Report.model_copy is _NATIVE_VIEW_MODEL_COPY
        and Report.compute_summary is _NATIVE_VIEW_MODEL_SUMMARY
        and all(globals().get(name) is function for name, function in _SPOOLED_VIEW_MODEL_HOOKS)
    )


_NATIVE_VIEW_MODEL_REPORT = Report
_NATIVE_VIEW_MODEL_COPY = Report.model_copy
_NATIVE_VIEW_MODEL_SUMMARY = Report.compute_summary
# Include imported semantic/derived helpers as well as this module's builders.
# Capture identities only; no arbitrary callable or custom object is invoked.
_SPOOLED_VIEW_MODEL_HOOKS = tuple(
    (name, value) for name, value in tuple(globals().items())
    if type(value) is FunctionType
)
