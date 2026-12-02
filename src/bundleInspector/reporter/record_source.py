"""Private native model records for presentation, without storage authority.

The command preparation context owns finalized spool lifetime. Package callers
retain their existing authenticated snapshot admission and completion checks.
Neither adapter reconstructs report arrays or grants access to source bodies.
"""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping
from contextlib import closing
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from bundleInspector.storage.models import Cluster, Correlation, Finding, JSAsset, Report

if TYPE_CHECKING:
    from bundleInspector.storage.report_package import AuthenticatedReportPackageV2

_MODELS = {"assets": JSAsset, "findings": Finding, "correlations": Correlation, "clusters": Cluster}


class _RecordSource:
    counts: Mapping[str, int]
    secret_group_refs: Mapping[int, str] | None = None

    def header(self) -> Report:
        raise NotImplementedError

    def records(self, kind: str) -> Generator[Any, None, None]:
        raise NotImplementedError

    def validate(self) -> None:
        raise NotImplementedError


class _PackageRecordSource(_RecordSource):
    """Adapt an already-admitted package; its wrapper keeps the authority check."""

    def __init__(self, package: AuthenticatedReportPackageV2, header: Report, validate: Callable[[], object]) -> None:
        self._package = package
        self._header = header
        self._validate = validate
        self.counts = MappingProxyType(dict(package.manifest.record_counts))

    def header(self) -> Report:
        return self._header.model_copy(deep=True)

    def records(self, kind: str) -> Generator[Any, None, None]:
        from bundleInspector.reporter.package_output import _record_model

        with closing(self._package.iter_records(kind)) as records:
            for record in records:
                model = _record_model(kind, record)
                del record
                yield model
                del model

    def validate(self) -> None:
        self._validate()


class _FinalizedRecordSource(_RecordSource):
    """Read completed encrypted presentation records while their owner is alive."""

    def __init__(self, projected: object, *, secret_group_refs: Mapping[int, str] | None = None) -> None:
        from bundleInspector.reporter.redaction import _FinalizedSpooledReport

        if type(projected) is not _FinalizedSpooledReport:
            raise ValueError("native presentation records are unavailable")
        projected.validate_completed()
        self._projected = projected
        self.counts = MappingProxyType({kind: projected.count(kind) for kind in _MODELS})
        self._header = projected.header.model_copy(deep=True)
        self._header.source_redaction_authority = None
        if secret_group_refs is not None and any(
            type(ordinal) is not int or not 0 <= ordinal < self.counts["findings"]
            or type(reference) is not str
            for ordinal, reference in secret_group_refs.items()
        ):
            raise ValueError("native presentation secret groups are invalid")
        self.secret_group_refs = (
            MappingProxyType(dict(secret_group_refs)) if secret_group_refs is not None else None
        )

    def header(self) -> Report:
        self.validate()
        return self._header.model_copy(deep=True)

    def records(self, kind: str) -> Generator[Any, None, None]:
        self.validate()
        if kind not in _MODELS:
            raise ValueError("unknown presentation record kind")
        with closing(self._projected.iter_records(kind)) as records:
            for record in records:
                if type(record) is not _MODELS[kind]:
                    raise ValueError("native presentation record type changed")
                if type(record) is JSAsset and (record.content or record.sourcemap_content):
                    raise ValueError("native presentation asset contains a source body")
                yield record
                del record

    def validate(self) -> None:
        self._projected.validate_completed()
        for kind, count in self.counts.items():
            if self._projected.count(kind) != count:
                raise ValueError("native presentation record count changed")
