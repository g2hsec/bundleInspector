"""Self-contained enterprise dashboard reporter.

Emits ONE offline HTML file with two embedded JSON islands plus one inline ``<style>`` and one inline
``<script>`` (the hand-authored, dependency-free front end):

* Island 1 (``bundleInspector-report-data``) -- the canonical report plus an additive
  snapshot binding; the ``convert`` round-trip ignores that binding and keeps consuming the report.
* Island 2 (``bundleInspector-dashboard-model``) -- the precomputed view model and the identical
  binding, derived from the same isolated copy with original extracted values.

No external asset, font, or network request: it opens and functions from ``file://`` on an air-gapped
host. Reports preserve original values, with HTML/JSON escaping applied during serialization.
Legacy mask options are accepted but have no effect.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, Sized
from contextlib import AbstractContextManager, ExitStack, nullcontext
from typing import TYPE_CHECKING, Any, Protocol, TypedDict

from pydantic import TypeAdapter

from bundleInspector.core.finding_semantics import (
    is_semantic_occurrence_incomplete_candidate,
    project_semantic_occurrence_incomplete_details,
    replayable_http_request_contract,
)
from bundleInspector.core.report_finalizer import (
    normalize_report_completeness,
    warn_reporter_legacy_masking_options,
)
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.dashboard_assets import load_dashboard_assets
from bundleInspector.reporter.dashboard_i18n import normalize_locale
from bundleInspector.reporter.dashboard_viewmodel import (
    _build_render_view_model,
    _build_spooled_view_model,
    _native_spooled_view_model_available,
    build_view_model,
)
from bundleInspector.reporter.fragment_spool import (
    FragmentSpool,
    FragmentSpoolLimitError,
    FragmentSpoolUnsupported,
)
from bundleInspector.reporter.prepared_snapshot import (
    prepare_renderer_report,
    renderer_preparation_key,
    secret_group_refs,
)
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.render_cache import reuse_renderer_output
from bundleInspector.reporter.streaming import (
    ProjectedArray,
    ProjectedObject,
    iter_json_chunks,
    iter_text_chunks,
)
from bundleInspector.storage.models import Report, report_field_type

if TYPE_CHECKING:
    from bundleInspector.core.ownership_migration_canary import (
        OwnershipMigrationCanaryResultV1,
    )
    from bundleInspector.storage.report_source_reader import ReportSourceReader


class _FindingCountSource(Protocol):
    @property
    def findings(self) -> Sized: ...


class _DigestSink(Protocol):
    def update(self, value: bytes, /) -> None: ...


class _ViewModelOptions(TypedDict):
    secret_group_refs: dict[int, str] | None
    default_locale: str
    ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None


class _SanitizationSources(TypedDict, total=False):
    source_reader: ReportSourceReader

_REPORT_ISLAND_ID = "bundleInspector-report-data"
_MODEL_ISLAND_ID = "bundleInspector-dashboard-model"
_BINDING_KEY = "dashboard_binding"
_BINDING_MARKER = f', "{_BINDING_KEY}": '
_BINDING_VERSION = 1
_MAX_BINDING_ID_LENGTH = 4096
_EMPTY_REVISION = "sha256-" + ("0" * 64)
_GENERIC_RULE_ANALYSIS_INCOMPLETE = "rule_analysis_incomplete"
_PROJECTION_REVISION = "dashboard-encoded-v2"
_ARRAY_ADAPTERS: dict[str, TypeAdapter[Any]] = {
    name: TypeAdapter(report_field_type(name))
    for name in ("assets", "findings", "correlations", "clusters")
}
_NATIVE_ARRAY_ADAPTERS = tuple(_ARRAY_ADAPTERS.items())
_NATIVE_ASSET_LOADER = load_dashboard_assets


def _escape_json_for_html(payload: str) -> str:
    """Escape every ``<`` as its JSON unicode escape so no tag (``</script``, ``<script``, ``<!--``)
    can break out of the ``<script type="application/json">`` block. ``<`` only occurs inside JSON
    string values, where ``\\u003c`` is a valid escape that parses back to ``<``."""
    return payload.replace("<", "\\u003c")


def _utf8_safe(payload: str) -> str:
    """Replace lone surrogate code points while preserving every valid Unicode scalar unchanged."""
    if type(payload) is str and payload.isascii():
        return payload
    return payload.encode("utf-8", "replace").decode("utf-8")


def _json_byte_size(value: object) -> int:
    return sum(len(chunk.encode("utf-8")) for chunk in _iter_json_text(value))


def _iter_json_text(
    value: object, *, compact: bool = True, html: bool = False,
) -> Iterator[str]:
    """Repeatably encode a snapshot without retaining its complete JSON text."""
    separators = (",", ":") if compact else None
    for chunk in iter_json_chunks(
        value, ensure_ascii=False, separators=separators, bounded_native_records=True,
    ):
        safe = _utf8_safe(chunk)
        yield _escape_json_for_html(safe) if html else safe


def _json_revision(value: object, *, compact: bool = True, html: bool = False) -> str:
    digest = hashlib.sha256()
    for chunk in _iter_json_text(value, compact=compact, html=html):
        digest.update(chunk.encode("utf-8"))
    return "sha256-" + digest.hexdigest()


def _json_sizes(
    value: object, *, projection_digest: _DigestSink | None = None,
) -> tuple[int, int]:
    raw_bytes = escaped_bytes = 0
    for chunk in _iter_json_text(value):
        count = len(chunk.encode("utf-8"))
        raw_bytes += count
        escaped_bytes += count + 5 * chunk.count("<")
        if projection_digest is not None:
            projection_digest.update(_escape_json_for_html(chunk).encode("utf-8"))
    return raw_bytes, escaped_bytes


def _snapshot_measure(value: object) -> tuple[int, str]:
    """Measure and bind the same escaped record stream in one traversal."""
    digest = hashlib.sha256()
    size = 0
    for chunk in _iter_json_text(value, html=True):
        encoded = chunk.encode("utf-8")
        size += len(encoded)
        digest.update(encoded)
    return size, "sha256-" + digest.hexdigest()


def _iter_bound_snapshot(
    snapshot: object, binding: dict[str, object], *, expected_revision: str | None = None,
) -> Iterator[str]:
    # Keep only the final fragment so the last object brace can be replaced.
    # Appending rather than modifying the projection also preserves custom
    # Report serializers that already emit a dashboard_binding property.
    last = ""
    digest = hashlib.sha256() if expected_revision is not None else None
    for chunk in _iter_json_text(snapshot, html=True):
        if digest is not None:
            digest.update(chunk.encode("utf-8"))
        if last:
            yield last
        last = chunk
    if not last.endswith("}"):
        raise RuntimeError("dashboard snapshot JSON must be an object")
    if digest is not None and "sha256-" + digest.hexdigest() != expected_revision:
        raise RuntimeError("dashboard snapshot changed during final encoding")
    yield last[:-1]
    yield _BINDING_MARKER
    yield from _iter_json_text(binding, html=True)
    yield "}"


def _bound_snapshot_size(snapshot_bytes: int, binding: dict[str, object]) -> int:
    # The final brace is replaced by the binding field and another final brace.
    return snapshot_bytes + len(_BINDING_MARKER.encode("utf-8")) + _json_sizes(binding)[1]


def _snapshot_projection(view_model: dict[str, object]) -> dict[str, object]:
    if next(reversed(view_model), None) != _BINDING_KEY:
        raise RuntimeError("dashboard binding must be the final JSON property")
    return {key: value for key, value in view_model.items() if key != _BINDING_KEY}


def _report_projection(report: Report) -> dict[str, object]:
    """Project native report arrays one record at a time on every encoding pass."""
    if type(report) is not Report:
        return report.model_dump(
            mode="json", exclude_none=True,
            exclude={"assets": {"__all__": {"content", "sourcemap_content"}}},
        )
    header = report.model_dump(mode="json", exclude_none=True, exclude=set(_ARRAY_ADAPTERS))
    data: dict[str, object] = {}
    for field in Report.model_fields:
        if field in _ARRAY_ADAPTERS:
            adapter = _ARRAY_ADAPTERS[field]
            exclusion = {"__all__": {"content", "sourcemap_content"}} if field == "assets" else None

            def project(
                record: object, adapter: TypeAdapter[Any] = adapter,
                exclusion: dict[str, set[str]] | None = exclusion,
            ) -> Any:
                return adapter.dump_python(
                    [record], mode="json", exclude_none=True, exclude=exclusion,
                )[0]

            data[field] = ProjectedArray(getattr(report, field), project)
        elif field in header:
            data[field] = header.pop(field)
    data.update(header)
    return data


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
        "binding_revision": _json_revision(material, compact=True),
    }


def _join_context_binding(view_model: dict[str, object], finding_count: int) -> tuple[str, str]:
    meta = view_model.get("meta")
    fragments = view_model.get("fragments")
    if not isinstance(meta, dict) or not isinstance(fragments, (dict, ProjectedObject)):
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
        return "available", _json_revision(material, compact=True)
    if analysis_ref is None and not finding_refs:
        return "unavailable", _json_revision(["unavailable"], compact=True)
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


def _finalize_view_model(
    view_model: dict[str, object],
    *,
    report_json_bytes: int,
    graph_engine_included: bool,
    legacy_json: bool = False,
    bind_projection: bool = False,
) -> str | None:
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

    fixed_sizes: dict[str, tuple[int, int]] = {}
    raw_overhead = escaped_overhead = 0
    # Native builders append size and then binding. Hash their fixed prefix
    # during the size pass; append the small size record after convergence.
    # Arbitrary custom field orders retain the separate full snapshot pass.
    projection_digest = (
        hashlib.sha256() if bind_projection and not legacy_json
        and all(type(key) is str for key in view_model)
        and tuple(view_model)[-2:] == ("size", _BINDING_KEY) else None
    )
    if not legacy_json:
        if projection_digest is not None:
            projection_digest.update(b"{")
        first = True
        for key, value in view_model.items():
            if key == "size":
                continue
            if projection_digest is not None and key != _BINDING_KEY:
                if not first:
                    projection_digest.update(b",")
                first = False
                for chunk in _iter_json_text(key, html=True):
                    projection_digest.update(chunk.encode("utf-8"))
                projection_digest.update(b":")
                fixed_sizes[key] = _json_sizes(value, projection_digest=projection_digest)
            else:
                fixed_sizes[key] = _json_sizes(value)
        raw_overhead, escaped_overhead = _json_sizes(dict.fromkeys(view_model))
        raw_overhead -= 4 * len(view_model)
        escaped_overhead -= 4 * len(view_model)
        raw_overhead += sum(value[0] for value in fixed_sizes.values())
        escaped_overhead += sum(value[1] for value in fixed_sizes.values())
        if _BINDING_KEY in view_model:
            # The final binding deliberately keeps its legacy whitespace marker
            # so existing offline readers can locate the authenticated snapshot.
            binding_spacing = len(_BINDING_MARKER) - len(f',"{_BINDING_KEY}":')
            raw_overhead += binding_spacing
            escaped_overhead += binding_spacing

    # Sizes alter their own digit widths. Iterate to a fixed point so the embedded byte counts and
    # per-key amplification telemetry are exact rather than estimates.
    for _ in range(32):
        # Nested telemetry maps are replaced, never mutated, during a pass.
        before = json.dumps(size, ensure_ascii=False, sort_keys=True) if legacy_json else size.copy()
        if legacy_json:
            size["top_level_json_bytes"] = {
                key: len(_json_text(value).encode("utf-8")) for key, value in view_model.items()
            }
            raw_json = _json_text(view_model)
            escaped_json = _escape_json_for_html(raw_json)
            raw_bytes, escaped_bytes = len(raw_json.encode("utf-8")), len(escaped_json.encode("utf-8"))
        else:
            size_bytes = _json_sizes(size)[0]
            size["top_level_json_bytes"] = {
                key: size_bytes if key == "size" else fixed_sizes[key][0] for key in view_model
            }
            raw_size, escaped_size = _json_sizes(size)
            raw_bytes = raw_overhead + raw_size
            escaped_bytes = escaped_overhead + escaped_size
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
        after = json.dumps(size, ensure_ascii=False, sort_keys=True) if legacy_json else size
        if after == before:
            if projection_digest is not None:
                projection_digest.update(b'"size":' if first else b',"size":')
                for chunk in _iter_json_text(size, html=True):
                    projection_digest.update(chunk.encode("utf-8"))
                projection_digest.update(b"}")
                return "sha256-" + projection_digest.hexdigest()
            return escaped_json if legacy_json else None

    # Convergence is bounded to keep report generation predictable. Integer-width fixed points are
    # expected well before this branch; the output pass still emits the complete artifact.
    return _escape_json_for_html(_json_text(view_model)) if legacy_json else None


def _serialize_view_model(
    view_model: dict[str, object],
    *,
    report_json_bytes: int,
    graph_engine_included: bool,
) -> str:
    """Preserve the one-shot encoder for arbitrary custom projection values."""
    encoded = _finalize_view_model(
        view_model, report_json_bytes=report_json_bytes,
        graph_engine_included=graph_engine_included, legacy_json=True,
    )
    assert encoded is not None
    return encoded


def _report_local_secret_group_refs(report: Report) -> dict[int, str]:
    """Assign report-local opaque IDs without retaining raw secret material."""
    return secret_group_refs(report)


class DashboardReporter(BaseReporter):
    """Generate the self-contained enterprise dashboard (the default / ``html`` output)."""

    name = "html"
    extension = ".html"

    def __init__(
        self,
        mask_secrets: bool = False,
        secret_visible_chars: int = 4,
        locale: str = "en",
        ownership_migration_canary: OwnershipMigrationCanaryResultV1 | None = None,
        *,
        recordwise_redaction: bool = False,
    ) -> None:
        # Accepted for configuration compatibility; output always preserves original values.
        # A non-default legacy option is ignored, never silently (OUT-01).
        warn_reporter_legacy_masking_options(type(self).__name__, mask_secrets, secret_visible_chars)
        self.mask_secrets = False
        self.secret_visible_chars = secret_visible_chars
        self.locale = normalize_locale(locale)
        self.ownership_migration_canary = ownership_migration_canary
        self.recordwise_redaction = recordwise_redaction

    def generate(self, report: Report) -> str:
        return "".join(self._generate_parts(report))

    def iter_generate(self, report: Report) -> Iterator[str]:
        if type(self).generate is not DashboardReporter.generate or "generate" in vars(self):
            return iter((self.generate(report),))
        return iter_text_chunks(self._generate_parts(report))

    def _generate_parts(self, report: Report) -> Iterator[str]:
        if (
            type(self) is not DashboardReporter or type(report) is not Report
            or self.ownership_migration_canary is not None
            or any(name in vars(self) for name in ("_render_parts", "_render_built_parts", "generate"))
        ):
            yield from self._render_parts(report)
            return

        def policy() -> tuple[object, ...]:
            return (
                self.mask_secrets, self.secret_visible_chars, self.recordwise_redaction,
                self.locale, self.ownership_migration_canary,
            )

        def revision() -> tuple[object, ...]:
            return (
                _PROJECTION_REVISION, _BINDING_VERSION, sanitize_report_copy,
                _MAX_BINDING_ID_LENGTH, _REPORT_ISLAND_ID, _MODEL_ISLAND_ID,
                _BINDING_KEY, _BINDING_MARKER, _EMPTY_REVISION,
                normalize_report_completeness, _project_semantic_cap_completeness,
                Report.compute_summary, Report.model_copy, Report.model_dump,
                _report_projection, build_view_model, _build_render_view_model,
                _finalize_view_model, _json_revision, _snapshot_measure, _iter_bound_snapshot,
                TypeAdapter.dump_python, DashboardReporter._render_parts,
                DashboardReporter._render_built_parts, _build_spooled_view_model,
                _native_fragment_projection_available,
            )

        initial_policy, initial_revision = policy(), revision()

        def key() -> tuple[object, ...] | None:
            if (
                policy() != initial_policy or revision() != initial_revision
                or any(name in vars(self) for name in ("_render_parts", "_render_built_parts", "generate"))
                or not _native_fragment_projection_available()
                or load_dashboard_assets is not _NATIVE_ASSET_LOADER
                or type(_ARRAY_ADAPTERS) is not dict
                or len(_ARRAY_ADAPTERS) != len(_NATIVE_ARRAY_ADAPTERS)
                or any(_ARRAY_ADAPTERS.get(name) is not adapter
                       for name, adapter in _NATIVE_ARRAY_ADAPTERS)
            ):
                return None
            prepared_key = renderer_preparation_key(
                report, sanitizer=sanitize_report_copy,
                visible_chars=self.secret_visible_chars,
                recordwise_redaction=self.recordwise_redaction, renderer="html",
                locale=self.locale, projection_options=(self.recordwise_redaction,),
            )
            return None if prepared_key is None else (initial_revision, prepared_key)

        yield from reuse_renderer_output(report, key, lambda: self._render_parts(report))

    def _render_parts(self, report: Report) -> Iterator[str]:
        """Prepare binding and exact sizes with repeatable JSON fragment passes.

        The isolated Report, view model and largest projected record remain
        resident. Serialized islands and string tokens are emitted incrementally;
        this is not a bound on the complete dashboard's working memory.
        """
        # Prepare an isolated projection so rendering and summary updates preserve caller ownership.
        prepared = (
            prepare_renderer_report(
                report, sanitizer=sanitize_report_copy,
                recordwise_redaction=self.recordwise_redaction,
                renderer="html", visible_chars=self.secret_visible_chars,
                locale=self.locale, projection_options=(self.recordwise_redaction,),
            ) if type(self) is DashboardReporter and type(report) is Report
            and self.ownership_migration_canary is None else None
        )
        secret_group_refs = (
            prepared.secret_groups if prepared is not None else _report_local_secret_group_refs(report)
        )
        if prepared is not None:
            report = prepared.report
        elif type(report) is not Report:
            report = report.model_copy(deep=True)
            for finding in report.findings:
                if replayable_http_request_contract(finding) is None and type(finding.metadata) is dict:
                    dict.pop(finding.metadata, "request_contract", None)
                    dict.pop(finding.metadata, "request_reconstruction", None)
        else:
            source_context: AbstractContextManager[ReportSourceReader | None]
            if type(self) is DashboardReporter and self.ownership_migration_canary is None:
                from bundleInspector.reporter.source_session import checked_report_sources

                source_context = checked_report_sources(report)
            else:
                source_context = nullcontext(None)
            with source_context as reader:
                source_options: _SanitizationSources = {"source_reader": reader} if reader is not None else {}
                report = sanitize_report_copy(
                    report,
                    visible_chars=self.secret_visible_chars,
                    honor_existing_mask=False,
                    recordwise_redaction=self.recordwise_redaction,
                    **source_options,
                )
        normalize_report_completeness(report)
        _project_semantic_cap_completeness(report)
        report.compute_summary()

        # Island 1: canonical report JSON plus an additive binding ignored by Report validation, so
        # `convert` and every machine round-trip keep working. Asset byte payloads are excluded.
        custom_projection = type(report) is not Report
        report_data = _report_projection(report)
        report_snapshot_json = ""
        if custom_projection:
            # Keep the old one-shot C encoder semantics for arbitrary custom
            # dump results, including container/scalar subclasses and hooks.
            report_snapshot_json = _escape_json_for_html(_json_text(report_data))
            report_snapshot_bytes = len(report_snapshot_json.encode("utf-8"))
            report_revision = _sha256_revision(report_snapshot_json)
        else:
            report_snapshot_bytes, report_revision = _snapshot_measure(report_data)

        # Island 2 inherits the same isolated report. Only the native isolated
        # policy uses the private fragment sink; public/custom builders still
        # receive and return their ordinary dictionaries.
        options: _ViewModelOptions = {
            "secret_group_refs": secret_group_refs,
            "default_locale": self.locale,
            "ownership_migration_canary": self.ownership_migration_canary,
        }
        with ExitStack() as resources:
            native_builder = (
                type(self) is DashboardReporter and type(report) is Report
                and "_render_built_parts" not in vars(self)
                and _native_fragment_projection_available()
            )
            ordinary_builder = _build_render_view_model if native_builder else build_view_model
            use_spool = (
                type(self) is DashboardReporter and type(report) is Report
                and self.recordwise_redaction is True
                and self.ownership_migration_canary is None and bool(report.findings)
                and "_render_built_parts" not in vars(self)
                and _native_fragment_projection_available()
            )
            if use_spool:
                try:
                    spool = resources.enter_context(FragmentSpool())
                    view_model = _build_spooled_view_model(
                        report, spool, defer_size_measurement=True, **options,
                    )
                except (FragmentSpoolUnsupported, FragmentSpoolLimitError):
                    # Finish cleanup before compatibility reconstruction. An
                    # integrity, I/O or cleanup failure cannot select fallback.
                    resources.close()
                    view_model = ordinary_builder(report, **options)
            else:
                view_model = ordinary_builder(report, **options)
            yield from self._render_built_parts(
                report, report_data, view_model,
                custom_projection=custom_projection,
                report_snapshot_json=report_snapshot_json,
                report_snapshot_bytes=report_snapshot_bytes,
                report_revision=report_revision,
            )

    def _render_built_parts(
        self,
        report: _FindingCountSource,
        report_data: dict[str, object],
        view_model: dict[str, object],
        *,
        custom_projection: bool,
        report_snapshot_json: str,
        report_snapshot_bytes: int,
        report_revision: str,
        prepared_join_binding: tuple[str, str] | None = None,
    ) -> Iterator[str]:
        """Bind and emit a prepared model while its fragment owner is alive."""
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
        join_context_state, join_context_revision = (
            _join_context_binding(view_model, finding_count)
            if prepared_join_binding is None else prepared_join_binding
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
        if custom_projection:
            placeholder_report_json = _append_binding(report_snapshot_json, placeholder_binding)
            placeholder_report_bytes = len(placeholder_report_json.encode("utf-8"))
        else:
            placeholder_report_bytes = _bound_snapshot_size(report_snapshot_bytes, placeholder_binding)
        view_model[_BINDING_KEY] = placeholder_binding
        graph = view_model.get("graph")
        file_graph = view_model.get("file_graph")
        graph_edges = graph.get("edges", []) if isinstance(graph, dict) else []
        file_edges = file_graph.get("edges", []) if isinstance(file_graph, dict) else []
        include_graph = bool(graph_edges or file_edges)
        if custom_projection:
            placeholder_view_json = _serialize_view_model(
                view_model,
                report_json_bytes=placeholder_report_bytes,
                graph_engine_included=include_graph,
            )
            projection_revision = _sha256_revision(_snapshot_source(placeholder_view_json))
        else:
            measured_revision = None
            if _native_fragment_projection_available():
                measured_revision = _finalize_view_model(
                    view_model,
                    report_json_bytes=placeholder_report_bytes,
                    graph_engine_included=include_graph,
                    bind_projection=True,
                )
            else:
                _finalize_view_model(
                    view_model,
                    report_json_bytes=placeholder_report_bytes,
                    graph_engine_included=include_graph,
                )
            projection_revision = (
                measured_revision if measured_revision is not None
                else _json_revision(_snapshot_projection(view_model), html=True)
            )
        binding = _binding_record(
            report_id=report_id,
            job_id=job_id,
            report_revision=report_revision,
            projection_revision=projection_revision,
            finding_count=finding_count,
            join_context_state=join_context_state,
            join_context_revision=join_context_revision,
        )
        view_model[_BINDING_KEY] = binding
        if custom_projection:
            report_json = _append_binding(report_snapshot_json, binding)
            report_json_bytes = len(report_json.encode("utf-8"))
            view_json = _serialize_view_model(
                view_model,
                report_json_bytes=report_json_bytes,
                graph_engine_included=include_graph,
            )
            final_projection_revision = _sha256_revision(_snapshot_source(view_json))
        else:
            report_json_bytes = _bound_snapshot_size(report_snapshot_bytes, binding)
            if _json_sizes(binding) != _json_sizes(placeholder_binding):
                raise RuntimeError("dashboard binding serialization changed size")
            # Only fixed-width digest values changed. The projection excludes
            # this binding, and final emission rechecks its complete digest before
            # the atomic writer can publish. Repeating all size/hash passes here
            # adds no stronger final-output check.
            final_projection_revision = projection_revision
        if (
            report_json_bytes != placeholder_report_bytes
            or final_projection_revision != projection_revision
        ):
            raise RuntimeError("dashboard binding serialization did not converge")

        css, js = load_dashboard_assets(include_graph=include_graph)

        # Literal fragments preserve CSS/JS braces and the existing artifact bytes.
        yield from (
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
        )
        if custom_projection:
            yield report_json
        else:
            yield from _iter_bound_snapshot(report_data, binding, expected_revision=report_revision)
        yield from (
            "</script>\n",
            '<script id="',
            _MODEL_ISLAND_ID,
            '" type="application/json">',
        )
        if custom_projection:
            yield view_json
        else:
            yield from _iter_bound_snapshot(
                _snapshot_projection(view_model), binding, expected_revision=projection_revision,
            )
        yield from (
            "</script>\n",
            "<script>\n",
            js,
            "\n</script>\n",
            "</body>\n",
            "</html>\n",
        )


def _native_fragment_projection_available() -> bool:
    """Keep custom consumers away from the disposable dictionary view."""
    return (
        FragmentSpool is _NATIVE_FRAGMENT_SPOOL
        and all(getattr(FragmentSpool, name) is method for name, method in _NATIVE_SPOOL_HOOKS)
        and all(globals().get(name) is function for name, function in _NATIVE_FRAGMENT_PROJECTORS)
        and DashboardReporter._render_built_parts is _NATIVE_RENDER_BUILT_PARTS
        and _native_spooled_view_model_available()
    )


_NATIVE_FRAGMENT_SPOOL = FragmentSpool
_NATIVE_SPOOL_HOOKS = tuple(
    (name, getattr(FragmentSpool, name))
    for name in ("__init__", "append", "seal", "view", "close", "__enter__", "__exit__")
)
_NATIVE_RENDER_BUILT_PARTS = DashboardReporter._render_built_parts
_NATIVE_FRAGMENT_PROJECTORS = tuple(
    (name, globals()[name]) for name in (
        "build_view_model", "_build_render_view_model", "_build_spooled_view_model",
        "_native_spooled_view_model_available",
        "_report_projection", "_join_context_binding", "_json_byte_size", "_iter_json_text",
        "_iter_bound_snapshot", "_bound_snapshot_size", "_snapshot_projection",
        "_binding_record", "_finalize_view_model", "_json_revision", "_json_sizes", "_snapshot_measure",
        "_utf8_safe", "_escape_json_for_html", "iter_json_chunks",
    )
)
