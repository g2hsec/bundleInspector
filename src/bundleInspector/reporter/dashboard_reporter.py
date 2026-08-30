"""Self-contained enterprise dashboard reporter.

Emits ONE offline HTML file with two embedded JSON islands plus one inline ``<style>`` and one inline
``<script>`` (the hand-authored, dependency-free front end):

* Island 1 (``bundleInspector-report-data``) -- the canonical redacted report plus an additive
  snapshot binding; the ``convert`` round-trip ignores that binding and keeps consuming the report.
* Island 2 (``bundleInspector-dashboard-model``) -- the precomputed view model and the identical
  binding, derived from the same isolated copy. The default sanitized copy inherits masking;
  explicit mask-off mode remains raw.

No external asset, font, or network request: it opens and functions from ``file://`` on an air-gapped
host. In default mode secrets are masked in Python before serialization; the front end performs no
redaction, and ``mask_secrets=False`` intentionally embeds the unmasked report copy.
"""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING

from bundleInspector.core.finding_semantics import (
    is_semantic_occurrence_incomplete_candidate,
    project_semantic_occurrence_incomplete_details,
    replayable_http_request_contract,
)
from bundleInspector.core.report_finalizer import normalize_report_completeness
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.dashboard_assets import load_dashboard_assets
from bundleInspector.reporter.dashboard_i18n import normalize_locale
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.publication import SanitizedReportSnapshotV1
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.storage.models import Category, Report

if TYPE_CHECKING:
    from bundleInspector.core.ownership_migration_canary import (
        OwnershipMigrationCanaryResultV1,
    )

_REPORT_ISLAND_ID = "bundleInspector-report-data"
_MODEL_ISLAND_ID = "bundleInspector-dashboard-model"
_BINDING_KEY = "dashboard_binding"
_BINDING_MARKER = f', "{_BINDING_KEY}": '
_BINDING_VERSION = 1
_MAX_BINDING_ID_LENGTH = 4096
_EMPTY_REVISION = "sha256-" + ("0" * 64)
_GENERIC_RULE_ANALYSIS_INCOMPLETE = "rule_analysis_incomplete"


def _escape_json_for_html(payload: str) -> str:
    """Escape every ``<`` as its JSON unicode escape so no tag (``</script``, ``<script``, ``<!--``)
    can break out of the ``<script type="application/json">`` block. ``<`` only occurs inside JSON
    string values, where ``\\u003c`` is a valid escape that parses back to ``<``."""
    return payload.replace("<", "\\u003c")


def _utf8_safe(payload: str) -> str:
    """Replace lone surrogate code points while preserving every valid Unicode scalar unchanged."""
    return payload.encode("utf-8", "replace").decode("utf-8")


def _json_byte_size(value: object) -> int:
    return len(_utf8_safe(json.dumps(value, ensure_ascii=False)).encode("utf-8"))


def _json_text(value: object, *, compact: bool = False) -> str:
    separators = (",", ":") if compact else None
    return _utf8_safe(json.dumps(value, ensure_ascii=False, separators=separators))


def _sha256_revision(payload: str) -> str:
    return "sha256-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _snapshot_source(island_json: str) -> str:
    """Recover the exact serialized object committed by an island, excluding its binding."""
    marker_index = island_json.rfind(_BINDING_MARKER)
    if marker_index <= 0 or not island_json.endswith("}"):
        raise RuntimeError("dashboard binding must be the final JSON property")
    return island_json[:marker_index] + "}"


def _append_binding(snapshot_json: str, binding: dict[str, object]) -> str:
    if not snapshot_json.endswith("}"):
        raise RuntimeError("dashboard snapshot JSON must be an object")
    binding_json = _escape_json_for_html(_json_text(binding))
    return snapshot_json[:-1] + _BINDING_MARKER + binding_json + "}"


def _binding_record(
    *,
    report_id: str,
    job_id: str,
    report_revision: str,
    projection_revision: str,
    finding_count: int,
    join_context_state: str,
    join_context_revision: str,
) -> dict[str, object]:
    material: list[object] = [
        _BINDING_VERSION,
        report_id,
        job_id,
        report_revision,
        projection_revision,
        finding_count,
        join_context_state,
        join_context_revision,
    ]
    return {
        "version": _BINDING_VERSION,
        "report_id": report_id,
        "job_id": job_id,
        "report_revision": report_revision,
        "projection_revision": projection_revision,
        "finding_count": finding_count,
        "join_context_state": join_context_state,
        "join_context_revision": join_context_revision,
        "binding_revision": _sha256_revision(_json_text(material, compact=True)),
    }


def _join_context_binding(view_model: dict[str, object], finding_count: int) -> tuple[str, str]:
    meta = view_model.get("meta")
    fragments = view_model.get("fragments")
    if not isinstance(meta, dict) or not isinstance(fragments, dict):
        raise RuntimeError("dashboard model is missing join-reference containers")
    analysis_ref = meta.get("ai_analysis_ref")
    finding_refs: list[str] = []
    for index in range(finding_count):
        fragment = fragments.get(str(index))
        if not isinstance(fragment, dict):
            raise RuntimeError("dashboard model is missing a finding fragment")
        finding_ref = fragment.get("ai_finding_ref")
        if isinstance(finding_ref, str):
            finding_refs.append(finding_ref)

    if isinstance(analysis_ref, str) and len(finding_refs) == finding_count:
        material: list[object] = ["available", analysis_ref, finding_refs]
        return "available", _sha256_revision(_json_text(material, compact=True))
    if analysis_ref is None and not finding_refs:
        return "unavailable", _sha256_revision(_json_text(["unavailable"], compact=True))
    raise RuntimeError("dashboard join references must be complete or unavailable")


def _project_semantic_cap_completeness(report: Report) -> None:
    """Close semantic-cap diagnostics on the dashboard's isolated report copy."""

    for issue in report.completeness.issues:
        projected = project_semantic_occurrence_incomplete_details(
            issue.code,
            issue.stage,
            issue.details,
        )
        if projected is not None:
            code, details = projected
        elif is_semantic_occurrence_incomplete_candidate(
            issue.code,
            issue.details,
        ):
            code = _GENERIC_RULE_ANALYSIS_INCOMPLETE
            details = {}
        else:
            continue
        issue.code = code
        issue.stage = "analyze"
        issue.message = f"Analysis coverage was reduced ({code})"
        issue.details = details


def _serialize_view_model(
    view_model: dict[str, object],
    *,
    report_json_bytes: int,
    graph_engine_included: bool,
) -> str:
    """Finalize exact size telemetry, including the telemetry object's own serialized bytes."""
    size = view_model.get("size")
    if not isinstance(size, dict):
        size = {}
        view_model["size"] = size
    size.update(
        {
            "report_json_bytes": report_json_bytes,
            "graph_engine_included": graph_engine_included,
            "truncated": False,
            "all_findings_embedded": True,
            "ceiling_action": "telemetry_only",
        }
    )
    soft_limit = size.get("soft_limit_bytes")
    if not isinstance(soft_limit, int):
        soft_limit = 32 * 1024 * 1024
        size["soft_limit_bytes"] = soft_limit

    # Sizes alter their own digit widths. Iterate to a fixed point so the embedded byte counts and
    # per-key amplification telemetry are exact rather than estimates.
    for _ in range(32):
        before = json.dumps(size, ensure_ascii=False, sort_keys=True)
        size["top_level_json_bytes"] = {
            key: _json_byte_size(value) for key, value in view_model.items()
        }
        raw_json = _utf8_safe(json.dumps(view_model, ensure_ascii=False))
        escaped_json = _escape_json_for_html(raw_json)
        raw_bytes = len(raw_json.encode("utf-8"))
        escaped_bytes = len(escaped_json.encode("utf-8"))
        embedded_bytes = report_json_bytes + escaped_bytes
        size.update(
            {
                "view_model_json_bytes_estimate": raw_bytes,
                "view_model_json_bytes": escaped_bytes,
                "embedded_json_bytes": embedded_bytes,
                "status": (
                    "exceeds_soft_limit" if embedded_bytes > soft_limit else "within_soft_limit"
                ),
            }
        )
        if json.dumps(size, ensure_ascii=False, sort_keys=True) == before:
            return escaped_json

    # Convergence is bounded to keep report generation predictable. Integer-width fixed points are
    # expected well before this branch; one final serialization keeps the artifact complete.
    return _escape_json_for_html(_utf8_safe(json.dumps(view_model, ensure_ascii=False)))


def _report_local_secret_group_refs(report: Report) -> dict[int, str]:
    """Assign report-local opaque IDs without retaining raw secret material."""
    raw_groups: dict[tuple[str, bytes], str] = {}
    refs: dict[int, str] = {}
    next_ordinal = 1
    for index, finding in enumerate(report.findings):
        if finding.category != Category.SECRET:
            continue
        raw = finding.extracted_value
        family = finding.value_type or finding.rule_id
        raw_is_available = (
            type(raw) is str
            and raw != ""
            and not (type(finding.masked_value) is str and finding.masked_value == raw)
        )
        if raw_is_available:
            key = (family, raw.encode("utf-8", errors="surrogatepass"))
            group_id = raw_groups.get(key)
            if group_id is None:
                group_id = f"sv-{next_ordinal:06d}"
                next_ordinal += 1
                raw_groups[key] = group_id
        else:
            group_id = f"sv-{next_ordinal:06d}"
            next_ordinal += 1
        refs[index] = group_id
    raw_groups.clear()
    return refs


class DashboardReporter(BaseReporter):
    """Generate the self-contained enterprise dashboard (the default / ``html`` output)."""

    name = "html"
    extension = ".html"

    def __init__(
        self,
        mask_secrets: bool = True,
        secret_visible_chars: int = 4,
        locale: str = "en",
        ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None = None,
    ) -> None:
        self.mask_secrets = mask_secrets
        self.secret_visible_chars = secret_visible_chars
        self.locale = normalize_locale(locale)
        self.ownership_migration_canary = ownership_migration_canary

    def generate(self, report: Report | SanitizedReportSnapshotV1) -> str:
        # The production path receives nominal proof of sanitization and never re-enters the raw
        # sanitizer. Raw Report support remains only as a compatibility adapter for direct callers.
        if isinstance(report, SanitizedReportSnapshotV1):
            admitted = report
            report = admitted.report_copy()
            secret_group_refs = admitted.secret_group_refs_for(report)
        else:
            # Render from a copy in both modes so masking + compute_summary never mutate the
            # caller's report (input-immutability contract), mirroring the previous reporters.
            secret_group_refs = _report_local_secret_group_refs(report)
            if self.mask_secrets:
                report = sanitize_report_copy(
                    report,
                    visible_chars=self.secret_visible_chars,
                    honor_existing_mask=False,
                )
            else:
                report = report.model_copy(deep=True)
        if not self.mask_secrets:
            for finding in report.findings:
                if (
                    replayable_http_request_contract(finding) is None
                    and type(finding.metadata) is dict
                ):
                    dict.pop(finding.metadata, "request_contract", None)
        normalize_report_completeness(report)
        _project_semantic_cap_completeness(report)
        report.compute_summary()

        # Island 1: canonical report JSON plus an additive binding ignored by Report validation, so
        # `convert` and every machine round-trip keep working. Asset byte payloads are excluded.
        report_data = report.model_dump(
            mode="json",
            exclude_none=True,
            exclude={"assets": {"__all__": {"content", "sourcemap_content"}}},
        )
        report_snapshot_json = _escape_json_for_html(_json_text(report_data))
        report_revision = _sha256_revision(report_snapshot_json)

        # Island 2: precomputed view model from the same isolated mask-on/mask-off report copy.
        view_model = build_view_model(
            report,
            secret_group_refs=secret_group_refs,
            default_locale=self.locale,
            ownership_migration_canary=self.ownership_migration_canary,
        )
        raw_report_id = report_data.get("id")
        raw_job_id = report_data.get("job_id")
        if not isinstance(raw_report_id, str) or not isinstance(raw_job_id, str):
            raise RuntimeError("dashboard report identity must be textual")
        report_id = _utf8_safe(raw_report_id)
        job_id = _utf8_safe(raw_job_id)
        if (
            len(report_id.encode("utf-8")) > _MAX_BINDING_ID_LENGTH
            or len(job_id.encode("utf-8")) > _MAX_BINDING_ID_LENGTH
        ):
            raise ValueError("dashboard report identity exceeds the binding limit")
        finding_count = len(report.findings)
        join_context_state, join_context_revision = _join_context_binding(
            view_model,
            finding_count,
        )
        placeholder_binding = _binding_record(
            report_id=report_id,
            job_id=job_id,
            report_revision=report_revision,
            projection_revision=_EMPTY_REVISION,
            finding_count=finding_count,
            join_context_state=join_context_state,
            join_context_revision=join_context_revision,
        )
        placeholder_report_json = _append_binding(report_snapshot_json, placeholder_binding)
        view_model[_BINDING_KEY] = placeholder_binding
        graph = view_model.get("graph")
        file_graph = view_model.get("file_graph")
        graph_edges = graph.get("edges", []) if isinstance(graph, dict) else []
        file_edges = file_graph.get("edges", []) if isinstance(file_graph, dict) else []
        include_graph = bool(graph_edges or file_edges)
        placeholder_view_json = _serialize_view_model(
            view_model,
            report_json_bytes=len(placeholder_report_json.encode("utf-8")),
            graph_engine_included=include_graph,
        )
        projection_revision = _sha256_revision(_snapshot_source(placeholder_view_json))
        binding = _binding_record(
            report_id=report_id,
            job_id=job_id,
            report_revision=report_revision,
            projection_revision=projection_revision,
            finding_count=finding_count,
            join_context_state=join_context_state,
            join_context_revision=join_context_revision,
        )
        report_json = _append_binding(report_snapshot_json, binding)
        view_model[_BINDING_KEY] = binding
        view_json = _serialize_view_model(
            view_model,
            report_json_bytes=len(report_json.encode("utf-8")),
            graph_engine_included=include_graph,
        )
        if (
            len(report_json.encode("utf-8")) != len(placeholder_report_json.encode("utf-8"))
            or _sha256_revision(_snapshot_source(view_json)) != projection_revision
        ):
            raise RuntimeError("dashboard binding serialization did not converge")

        css, js = load_dashboard_assets(include_graph=include_graph)

        # Built by concatenation, NOT str.format/f-string: css/js contain literal { } braces.
        return "".join(
            [
                "<!DOCTYPE html>\n",
                '<html lang="en">\n',
                "<head>\n",
                '<meta charset="utf-8">\n',
                '<meta name="viewport" content="width=device-width, initial-scale=1">\n',
                "<title>BundleInspector Report</title>\n",
                "<style>\n",
                css,
                "\n</style>\n",
                "</head>\n",
                "<body>\n",
                '<div id="app"></div>\n',
                '<script id="',
                _REPORT_ISLAND_ID,
                '" type="application/json">',
                report_json,
                "</script>\n",
                '<script id="',
                _MODEL_ISLAND_ID,
                '" type="application/json">',
                view_json,
                "</script>\n",
                "<script>\n",
                js,
                "\n</script>\n",
                "</body>\n",
                "</html>\n",
            ]
        )
