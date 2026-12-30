"""Native dashboard output from a pinned package and disposable disk indexes.

The complete report and derived arrays are never reconstructed in Python.
The bounded header, current records, SQLite cache and consumer-owned output
remain; the temporary-file quota is not a process-memory limit.
"""

from __future__ import annotations

from collections.abc import Generator
from types import SimpleNamespace
from typing import Any

from pydantic import TypeAdapter

from bundleInspector.reporter import dashboard_reporter as renderer
from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.package_html_data import HTMLRecordSource, _header
from bundleInspector.reporter.package_html_graphs import build_graphs
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.package_html_views import build_views
from bundleInspector.reporter.package_output import StoredPackageSnapshot, _admit_snapshot
from bundleInspector.reporter.record_source import _PackageRecordSource, _RecordSource
from bundleInspector.reporter.streaming import ProjectedArray, iter_text_chunks
from bundleInspector.storage.models import Report

_REPORTER = renderer.DashboardReporter
_INIT = _REPORTER.__init__
_RENDER = _REPORTER._render_built_parts
_HELPERS = tuple((name, getattr(renderer, name)) for name in (
    "_json_revision", "_json_sizes", "_iter_bound_snapshot", "_finalize_view_model",
    "_project_semantic_cap_completeness", "_snapshot_projection", "_binding_record",
    "_bound_snapshot_size", "_iter_json_text", "load_dashboard_assets",
))
_FIELD_ORDER = (
    "schema", "i18n", "facets", "fragments", "finding_groups", "occurrences",
    "api_map", "chains", "graph", "file_graph", "access_scope", "catalogs",
    "secrets", "infrastructure", "static_runtime", "fuzzing", "search_index",
    "coverage", "correlation_quality", "derived_errors", "meta", "rollups",
    "targets", "rollups_by_target", "rollups_by_group", "coverage_by_target", "coverage_run_wide",
    "server_info",
)


def _check_native() -> None:
    if (
        renderer.DashboardReporter is not _REPORTER
        or _REPORTER.__init__ is not _INIT or _REPORTER._render_built_parts is not _RENDER
        or any(getattr(renderer, name) is not function for name, function in _HELPERS)
        or not renderer._native_fragment_projection_available()
    ):
        raise ValueError("native package HTML projection changed")


def _report_projection(source: HTMLRecordSource) -> dict[str, Any]:
    header = source.header.model_dump(
        mode="json", exclude_none=True, exclude=set(renderer._ARRAY_ADAPTERS),
    )
    result: dict[str, Any] = {}
    for name in Report.model_fields:
        if name in renderer._ARRAY_ADAPTERS:
            adapter = renderer._ARRAY_ADAPTERS[name]
            exclusion = {"__all__": {"content", "sourcemap_content"}} if name == "assets" else None

            def project(
                record: object, adapter: TypeAdapter[Any] = adapter,
                exclusion: dict[str, set[str]] | None = exclusion,
            ) -> Any:
                # HTML retains both normalized and original evidence. This is
                # deliberately the native HTML serializer, not the JSON helper.
                return adapter.dump_python(
                    [record], mode="json", exclude_none=True, exclude=exclusion,
                )[0]

            result[name] = ProjectedArray(source.array(name), project)
        elif name in header:
            result[name] = header.pop(name)
    result.update(header)
    return result


def _view_model(source: HTMLRecordSource, locale: str) -> dict[str, Any]:
    views = build_views(
        source.index, source.header, records=source.records,
        finding_ref_at=source.finding_ref_at, analysis_ref=source.analysis_ref,
        counts=source.counts, default_locale=locale,
        secret_group_refs=source.secret_group_refs,
    )
    graphs = build_graphs(
        source.index, source.header, records=source.records, counts=source.counts,
    )
    # Native construction derives fragments/catalogs/secret/infrastructure
    # before graphs, then access scope and search. Preserve error encounter
    # order even though the independent sections have separate producers.
    trailing = {"access_scope", "search_index", "server_info"}
    errors = (
        [error for error in views["derived_errors"] if error["component"] not in trailing]
        + graphs.pop("derived_errors")
        + [error for error in views["derived_errors"] if error["component"] in trailing]
    )
    views.update(graphs)
    views["derived_errors"] = errors
    return {name: views[name] for name in _FIELD_ORDER if name in views}


def _join_binding(source: HTMLRecordSource) -> tuple[str, str]:
    if source.analysis_ref is None:
        return "unavailable", renderer._json_revision(["unavailable"], compact=True)
    refs = source.index.array(
        "SELECT ref FROM join_refs ORDER BY ordinal", count=source.counts["findings"],
    )
    return "available", renderer._json_revision(
        ["available", source.analysis_ref, refs], compact=True,
    )


def iter_package_html(snapshot: StoredPackageSnapshot, *, locale: str | None = "en") -> Generator[str, None, None]:
    """Emit fixed masked HTML; index lifetime includes all binding/output passes."""
    selected_locale = renderer.normalize_locale(locale) if locale is not None else None

    def chunks() -> Generator[str, None, None]:
        package = _admit_snapshot(snapshot)
        _check_native()
        package.validate_pages()

        def validate() -> None:
            package.validate_pages()
            _admit_snapshot(snapshot)

        yield from iter_record_html(
            _PackageRecordSource(package, _header(package), validate), locale=selected_locale,
        )

    return chunks()


def iter_record_html(source: _RecordSource, *, locale: str | None = "en") -> Generator[str, None, None]:
    """Render private completed records with command-owned source lifetime."""
    selected_locale = renderer.normalize_locale(locale) if locale is not None else None

    def chunks() -> Generator[str, None, None]:
        _check_native()
        with HTMLIndex() as index:
            indexed = HTMLRecordSource.from_records(source, index)
            effective_locale = selected_locale
            if effective_locale is None:
                output_options = indexed.header.config.get("output")
                stored_locale = output_options.get("locale") if type(output_options) is dict else None
                try:
                    if not isinstance(stored_locale, str):
                        raise ValueError("stored locale is unavailable")
                    effective_locale = renderer.normalize_locale(stored_locale)
                except ValueError:
                    effective_locale = "en"
            renderer._project_semantic_cap_completeness(indexed.header)
            report_data = _report_projection(indexed)
            view_model = _view_model(indexed, effective_locale)
            index.finish()
            # `_render_built_parts` measures the final model, with its binding.
            native._apply_size_telemetry(view_model, defer_measurement=True)
            snapshot_bytes, revision = renderer._snapshot_measure(report_data)
            binding = _join_binding(indexed)
            reporter = _REPORTER(locale=effective_locale, recordwise_redaction=True)
            _check_native()
            yield from reporter._render_built_parts(
                SimpleNamespace(findings=indexed.array("findings")), report_data, view_model,
                custom_projection=False, report_snapshot_json="",
                report_snapshot_bytes=snapshot_bytes, report_revision=revision,
                prepared_join_binding=binding,
            )
            index.validate()
            # The index is a disposable projection, never a replacement for
            # the pinned native package authority at the atomic output boundary.
            source.validate()
            _check_native()

    return iter_text_chunks(chunks())
