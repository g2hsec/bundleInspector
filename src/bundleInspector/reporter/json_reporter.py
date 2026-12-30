"""
JSON report generator.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Generator, Iterator
from contextlib import AbstractContextManager, nullcontext
from typing import TYPE_CHECKING, Any, TypedDict, cast

from pydantic import TypeAdapter

from bundleInspector.core.report_finalizer import (
    normalize_report_completeness,
    warn_reporter_legacy_masking_options,
)
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.streaming import ProjectedArray, iter_json_chunks
from bundleInspector.storage.models import Cluster, Finding, JSAsset, Report, report_field_type

if TYPE_CHECKING:
    from bundleInspector.storage.report_source_reader import ReportSourceReader


class _SanitizationSources(TypedDict, total=False):
    source_reader: ReportSourceReader


_ARRAY_ADAPTERS: dict[str, TypeAdapter[Any]] = {
    name: TypeAdapter(report_field_type(name))
    for name in ("assets", "findings", "correlations", "clusters")
}
_NATIVE_ARRAY_ADAPTERS = tuple(_ARRAY_ADAPTERS.items())
_NATIVE_ARRAY_SERIALIZERS = tuple(
    (name, adapter.serializer, adapter.serializer.to_python)
    for name, adapter in _NATIVE_ARRAY_ADAPTERS
)


class JSONReporter(BaseReporter):
    """Generate JSON reports."""

    name = "json"
    extension = ".json"

    def __init__(
        self,
        indent: int | None = 2,
        include_raw: bool = False,
        mask_secrets: bool = False,
        secret_visible_chars: int = 4,
        *,
        recordwise_redaction: bool = False,
    ) -> None:
        self.indent = indent
        self.include_raw = include_raw
        # Accepted for configuration compatibility; output always preserves original values.
        # A non-default legacy option is ignored, never silently (OUT-01).
        warn_reporter_legacy_masking_options(type(self).__name__, mask_secrets, secret_visible_chars)
        self.mask_secrets = False
        self.secret_visible_chars = secret_visible_chars
        self.recordwise_redaction = recordwise_redaction

    def generate(self, report: Report) -> str:
        """Keep the existing whole-string serializer for compatibility callers."""
        if self._cacheable_output(report):
            return "".join(self._iter_cached_json(report))
        report = self._prepare_report(report)
        return json.dumps(self._dump_full_report(report), indent=self.indent, ensure_ascii=False)

    def iter_generate(self, report: Report) -> Iterator[str]:
        # Existing reporter subclasses may customize only generate(). Preserve
        # that contract, including subclasses that call super().generate().
        if type(self).generate is not JSONReporter.generate or "generate" in vars(self):
            return iter((self.generate(report),))
        if self._cacheable_output(report):
            return self._iter_cached_json(report)
        return self._iter_json(report)

    def _cacheable_output(self, report: Report) -> bool:
        return (
            type(self) is JSONReporter and type(report) is Report
            and self.include_raw is False
            and type(self.secret_visible_chars) is int
            and type(self.recordwise_redaction) is bool
            and JSONReporter._dump_full_report is _NATIVE_FULL_REPORT_DUMP
            and type(_ARRAY_ADAPTERS) is dict and len(_ARRAY_ADAPTERS) == len(_NATIVE_ARRAY_ADAPTERS)
            and all(_ARRAY_ADAPTERS.get(name) is adapter for name, adapter in _NATIVE_ARRAY_ADAPTERS)
            and (
                self.indent is None or type(self.indent) is int
                or (type(self.indent) is str and len(self.indent) <= 64)
            )
            and not any(name in vars(self) for name in (
                "generate", "iter_generate", "_prepare_report", "_iter_json",
                "_dump_full_report", "_prefer_original_evidence",
            ))
        )

    def _output_revision(self) -> tuple[object, ...]:
        return (
            "json-render-v1", self.indent, self.secret_visible_chars, self.recordwise_redaction,
            JSONReporter._prepare_report, JSONReporter._iter_json,
            JSONReporter._prefer_original_evidence, normalize_report_completeness,
            Report.compute_summary, Report.model_dump, Report.model_copy,
            iter_json_chunks, TypeAdapter.dump_python,
        )

    def _iter_cached_json(self, report: Report) -> Iterator[str]:
        from bundleInspector.reporter.prepared_snapshot import renderer_preparation_key
        from bundleInspector.reporter.redaction import sanitize_report_copy
        from bundleInspector.reporter.render_cache import reuse_renderer_output

        revision = self._output_revision()

        def key() -> tuple[object, ...] | None:
            if (
                not self._cacheable_output(report) or self._output_revision() != revision
                or not _native_array_projection_available()
                or not _native_record_descriptors_available()
                or Report.__copy__ is not _NATIVE_REPORT_COPY
                or Report.__deepcopy__ is not _NATIVE_REPORT_DEEPCOPY
            ):
                return None
            prepared = renderer_preparation_key(
                report, sanitizer=sanitize_report_copy, renderer="json",
                visible_chars=self.secret_visible_chars,
                recordwise_redaction=self.recordwise_redaction,
                projection_options=(self.indent, self.recordwise_redaction),
            )
            return (prepared, revision) if prepared is not None else None

        return reuse_renderer_output(report, key, lambda: self._iter_json(report))

    def _prepare_report(self, report: Report) -> Report:
        from bundleInspector.reporter.redaction import sanitize_report_copy
        if type(report) is not Report:
            # Preserve the explicit custom serializer contract on an isolated copy.
            report = report.model_copy(deep=True)
        elif type(self) is JSONReporter and not self.include_raw:
            from bundleInspector.reporter.prepared_snapshot import prepare_renderer_report

            report = prepare_renderer_report(
                report, sanitizer=sanitize_report_copy, renderer="json",
                visible_chars=self.secret_visible_chars,
                recordwise_redaction=self.recordwise_redaction,
                projection_options=(self.indent, self.recordwise_redaction),
            ).report
        else:
            source_context: AbstractContextManager[ReportSourceReader | None]
            if type(self) is JSONReporter and not self.include_raw:
                from bundleInspector.reporter.source_session import checked_report_sources

                source_context = checked_report_sources(report)
            else:
                source_context = nullcontext(None)
            with source_context as reader:
                source_options: _SanitizationSources = {"source_reader": reader} if reader is not None else {}
                report = sanitize_report_copy(
                    report, visible_chars=self.secret_visible_chars, include_raw_assets=self.include_raw,
                    honor_existing_mask=False, recordwise_redaction=self.recordwise_redaction,
                    **source_options,
                )
        normalize_report_completeness(report)
        # Compute summary
        report.compute_summary()
        return report

    def _dump_full_report(self, report: Report) -> dict[str, Any]:
        data = report.model_dump(
            mode="json", exclude_none=True,
            exclude=None if self.include_raw else {
                "assets": {"__all__": {"content", "sourcemap_content"}},
            },
        )
        for finding in data.get("findings", []):
            self._prefer_original_evidence(finding)
        return data

    def _iter_json(self, report: Report) -> Iterator[str]:
        """Prepare with the existing redactor, then serialize one array record at a time.

        The Report and its sanitized copy still reside in memory. This removes
        the additional whole-report JSON tree/string from the file-write path;
        it is not a bound on source hydration, redaction or the largest record.
        """
        if (
            self._cacheable_output(report) and _native_projection_available()
            and not any(name in vars(self) for name, _method in _NATIVE_JSON_METHODS)
        ):
            from bundleInspector.reporter.prepared_snapshot import _prepare_native_json

            prepared = _prepare_native_json(
                report, visible_chars=self.secret_visible_chars,
                recordwise_redaction=self.recordwise_redaction, indent=self.indent,
            )
            if prepared is not None:
                return prepared
        report = self._prepare_report(report)

        array_fields = {"assets", "findings", "correlations", "clusters"}
        if type(report) is not Report:
            # Preserve custom Report serializers without assuming field-wise
            # projection is equivalent to their full model serializer. The
            # one-shot encoder also retains its native subclass semantics for
            # arbitrary values returned by an overridden model_dump().
            data = self._dump_full_report(report)
            return iter((json.dumps(data, indent=self.indent, ensure_ascii=False),))
        else:
            header = report.model_dump(mode="json", exclude_none=True, exclude=array_fields)

            def project_finding(finding: Finding) -> dict[str, Any]:
                value = _ARRAY_ADAPTERS["findings"].dump_python(
                    [finding], mode="json", exclude_none=True,
                )[0]
                self._prefer_original_evidence(value)
                return cast(dict[str, Any], value)

            def project_asset(asset: JSAsset) -> Any:
                # Exclude raw byte payloads during projection, not after
                # unnecessarily serializing them for a raw-off report.
                return _ARRAY_ADAPTERS["assets"].dump_python(
                    [asset],
                    mode="json", exclude_none=True,
                    exclude=None if self.include_raw else {
                        "__all__": {"content", "sourcemap_content"},
                    },
                )[0]

            def project_records(field: str) -> Callable[[object], Any]:
                return lambda record: _ARRAY_ADAPTERS[field].dump_python(
                    [record], mode="json", exclude_none=True,
                )[0]

            projections: dict[str, Callable[[Any], Any]] = {"assets": project_asset, "findings": project_finding}
            data = {}
            for field in Report.model_fields:
                if field in array_fields:
                    data[field] = ProjectedArray(
                        getattr(report, field), projections.get(field) or project_records(field),
                    )
                elif field in header:
                    data[field] = header.pop(field)
            data.update(header)

        # Keep standard whitespace, escaping, scalar and circular checks. The
        # largest projected record remains resident; string escaping is bounded.
        return iter_json_chunks(data, indent=self.indent, ensure_ascii=False)

    def _prefer_original_evidence(self: JSONReporter | None, finding: dict[str, Any]) -> None:
        """Replace normalized evidence with source-map-backed original evidence when available."""
        evidence = finding.get("evidence")
        if not isinstance(evidence, dict):
            return

        metadata = finding.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
            finding["metadata"] = metadata

        original_file_url = evidence.get("original_file_url")
        original_line = evidence.get("original_line")
        original_column = evidence.get("original_column")
        original_snippet = metadata.get("original_snippet")
        original_snippet_lines = metadata.get("original_snippet_lines")

        if not any([original_file_url, original_line, original_snippet]):
            return

        metadata.setdefault(
            "normalized_evidence",
            {
                "file_url": evidence.get("file_url"),
                "line": evidence.get("line"),
                "column": evidence.get("column"),
                "snippet": evidence.get("snippet"),
                "snippet_lines": evidence.get("snippet_lines"),
            },
        )

        if original_file_url:
            evidence["file_url"] = original_file_url
        if original_line:
            evidence["line"] = original_line
        if original_column is not None:
            evidence["column"] = original_column
        if original_snippet:
            evidence["snippet"] = original_snippet
        if original_snippet_lines:
            evidence["snippet_lines"] = original_snippet_lines

    def _mask_secret_finding(self, finding: dict[str, Any]) -> None:
        """Compatibility hook: the original finding remains unchanged."""
        return None

    def _mask_nested_value(
        self,
        value: Any,
        raw_value: str,
        masked_value: str,
        field_overrides: dict[str, Any],
    ) -> Any:
        """Compatibility hook: do not replace original field values."""
        return value

    def _mask_value(self, value: str) -> str:
        """Compatibility hook: masking has been removed."""
        return value


_NATIVE_FULL_REPORT_DUMP = JSONReporter._dump_full_report
_NATIVE_JSON_METHODS = tuple(
    (name, getattr(JSONReporter, name)) for name in (
        "generate", "iter_generate", "_cacheable_output", "_output_revision",
        "_iter_cached_json", "_prepare_report", "_dump_full_report", "_iter_json",
        "_prefer_original_evidence",
    )
)
_NATIVE_MODEL_COPY = Report.model_copy
_NATIVE_REPORT_COPY = Report.__copy__
_NATIVE_REPORT_DEEPCOPY = Report.__deepcopy__
_NATIVE_MODEL_DUMP = Report.model_dump
_NATIVE_MODEL_SERIALIZER = Report.__pydantic_serializer__
_NATIVE_COMPUTE_SUMMARY = Report.compute_summary
_NATIVE_NORMALIZE_COMPLETENESS = normalize_report_completeness
_NATIVE_ADAPTER_DUMP = TypeAdapter.dump_python
_NATIVE_PROJECTED_ARRAY = ProjectedArray
_NATIVE_JSON_CHUNKS = iter_json_chunks
_NATIVE_PREFER_ORIGINAL_EVIDENCE = JSONReporter._prefer_original_evidence
_NATIVE_RECORD_DESCRIPTORS = tuple(
    (model, name, vars(model)[name])
    for model in (JSAsset, Finding, Cluster)
    for name in model.model_computed_fields
)


def _native_record_descriptors_available() -> bool:
    return all(
        vars(model).get(name) is descriptor
        for model, name, descriptor in _NATIVE_RECORD_DESCRIPTORS
    )


def _native_array_projection_available() -> bool:
    return (
        TypeAdapter.dump_python is _NATIVE_ADAPTER_DUMP
        and type(_ARRAY_ADAPTERS) is dict
        and len(_ARRAY_ADAPTERS) == len(_NATIVE_ARRAY_ADAPTERS)
        and all(
            _ARRAY_ADAPTERS.get(name) is adapter and "dump_python" not in vars(adapter)
            and adapter.serializer is serializer
            for (name, adapter), (_field, serializer, _project) in zip(
                _NATIVE_ARRAY_ADAPTERS, _NATIVE_ARRAY_SERIALIZERS, strict=True,
            )
        )
    )


def _native_projection_available() -> bool:
    """Admit only the fixed projection that never gives records to custom hooks."""
    return (
        all(getattr(JSONReporter, name) is method for name, method in _NATIVE_JSON_METHODS)
        and Report.model_copy is _NATIVE_MODEL_COPY
        and Report.__copy__ is _NATIVE_REPORT_COPY
        and Report.__deepcopy__ is _NATIVE_REPORT_DEEPCOPY
        and Report.model_dump is _NATIVE_MODEL_DUMP
        and Report.__pydantic_serializer__ is _NATIVE_MODEL_SERIALIZER
        and Report.compute_summary is _NATIVE_COMPUTE_SUMMARY
        and normalize_report_completeness is _NATIVE_NORMALIZE_COMPLETENESS
        and _native_array_projection_available()
        and _native_record_descriptors_available()
        and ProjectedArray is _NATIVE_PROJECTED_ARRAY
        and iter_json_chunks is _NATIVE_JSON_CHUNKS
    )


def _project_native_json(report: Report, *, indent: int | str | None) -> Generator[str, None, None]:
    """Project a private sanitized generation; only independent JSON text escapes.

    The summary reads the records, then the header loses every record reference
    before its deep copy and completeness normalization. Lazy record projectors
    bind compiled native serializers instead of consulting mutable adapters or
    reporter hooks after iteration starts.
    """
    if type(report) is not Report or not _native_projection_available():
        raise ValueError("native JSON projection is unavailable")
    array_fields = frozenset(name for name, _adapter in _NATIVE_ARRAY_ADAPTERS)
    arrays = {name: getattr(report, name) for name in array_fields}
    header_report = _NATIVE_MODEL_COPY(report, deep=False)
    header_report.source_redaction_authority = None
    _NATIVE_COMPUTE_SUMMARY(header_report)
    for name in array_fields:
        setattr(header_report, name, [])
    header_report = _NATIVE_MODEL_COPY(header_report, deep=True)
    _NATIVE_NORMALIZE_COMPLETENESS(header_report)
    header = _NATIVE_MODEL_DUMP(
        header_report, mode="json", exclude_none=True, exclude=set(array_fields),
    )
    prefer_original = _NATIVE_PREFER_ORIGINAL_EVIDENCE
    descriptors_available = _native_record_descriptors_available

    def project_record(field: str, serialize: Callable[..., Any]) -> Callable[[object], dict[str, Any]]:
        def project(record: object) -> dict[str, Any]:
            if not descriptors_available():
                raise ValueError("native JSON record projection changed during iteration")
            value = serialize(
                [record], mode="json", exclude_none=True,
                exclude={"__all__": {"content", "sourcemap_content"}} if field == "assets" else None,
            )[0]
            if field == "findings":
                # This native transform only changes its emitted dictionary;
                # it does not read reporter state or touch the source Finding.
                prefer_original(None, value)
            return cast(dict[str, Any], value)

        return project

    projections = {
        name: project_record(name, serialize)
        for name, _serializer, serialize in _NATIVE_ARRAY_SERIALIZERS
    }
    data = {}
    for name in Report.model_fields:
        if name in array_fields:
            data[name] = _NATIVE_PROJECTED_ARRAY(arrays[name], projections[name])
        elif name in header:
            data[name] = header.pop(name)
    data.update(header)
    return _NATIVE_JSON_CHUNKS(data, indent=indent, ensure_ascii=False)


class CompactJSONReporter(JSONReporter):
    """Generate compact JSON reports."""

    name = "json_compact"

    def __init__(self) -> None:
        super().__init__(indent=None, include_raw=False)
