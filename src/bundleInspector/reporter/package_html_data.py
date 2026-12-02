"""Private record source for HTML from one authenticated sanitized package.

The caller owns the disposable index. Only the bounded header and current
record are retained here; private join labels never become source authority.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import closing
from typing import Any, cast

from pydantic import ValidationError

from bundleInspector.core.report_context import _analysis_context, _finding_ref_for_context
from bundleInspector.core.report_finalizer import normalize_report_completeness
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.package_output import _ARRAY_MODELS, _record_model
from bundleInspector.reporter.record_source import _PackageRecordSource, _RecordSource
from bundleInspector.reporter.redaction import _mark_finding_redaction_proof
from bundleInspector.storage.models import Category, Report, ReportSummary, RiskTier, Severity
from bundleInspector.storage.report_package import AuthenticatedReportPackageV2


def _header(package: AuthenticatedReportPackageV2) -> Report:
    metadata = package.metadata()
    profile = metadata.pop("_redaction_profile_version", None)
    if type(profile) is not int or profile not in {2, 3}:
        raise ValueError("stored report package redaction profile is unavailable")
    metadata.pop("source_redaction_authority", None)
    metadata.pop("_redaction_profile", None)
    for kind in _ARRAY_MODELS:
        metadata[kind] = []
    try:
        header = Report.model_validate(metadata)
    except (TypeError, ValueError, ValidationError):
        raise ValueError("stored report package HTML header is invalid") from None
    if header.id != package.manifest.report_id or header.job_id != package.manifest.job_id:
        raise ValueError("stored report package header identity is inconsistent")
    normalize_report_completeness(header)
    return header


class HTMLRecordSource:
    """Fresh native models and SQL lookups for the fixed package projection."""

    def __init__(self, package: AuthenticatedReportPackageV2, index: HTMLIndex) -> None:
        self._initialize(_PackageRecordSource(package, _header(package), package.validate_pages), index)

    @classmethod
    def from_records(cls, source: _RecordSource, index: HTMLIndex) -> HTMLRecordSource:
        result = cls.__new__(cls)
        result._initialize(source, index)
        return result

    def _initialize(self, source: _RecordSource, index: HTMLIndex) -> None:
        self.index = index
        self.header = source.header()
        self.counts = dict(source.counts)
        self.secret_group_refs = source.secret_group_refs
        self.analysis_ref: str | None = None
        statements = (
            "CREATE TABLE assets (ordinal INTEGER PRIMARY KEY, url BLOB NOT NULL, "
            "digest BLOB NOT NULL, id BLOB NOT NULL, payload BLOB NOT NULL)",
            "CREATE INDEX asset_key ON assets(url,digest,ordinal)",
            "CREATE TABLE findings (ordinal INTEGER PRIMARY KEY, id BLOB NOT NULL, "
            "category TEXT NOT NULL, url BLOB NOT NULL, digest BLOB NOT NULL, payload BLOB NOT NULL)",
            "CREATE INDEX finding_asset ON findings(url,digest,ordinal)",
            "CREATE TABLE finding_ids (id BLOB PRIMARY KEY, ordinal INTEGER NOT NULL) WITHOUT ROWID",
            "CREATE TABLE correlations (ordinal INTEGER PRIMARY KEY, payload BLOB NOT NULL)",
            "CREATE TABLE clusters (ordinal INTEGER PRIMARY KEY, payload BLOB NOT NULL)",
            "CREATE TABLE join_refs (ordinal INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE)",
        )
        for statement in statements:
            index.execute(statement).close()
        context = _analysis_context(self.header)
        joins_valid = context is not None
        severity = {item.value: 0 for item in Severity}
        category = {item.value: 0 for item in Category}
        tier = {item.value: 0 for item in RiskTier}
        for kind in _ARRAY_MODELS:
            observed = 0
            for ordinal, model in enumerate(source.records(kind)):
                if kind == "assets" and (model.content or model.sourcemap_content):
                    raise ValueError("stored report package HTML asset contains a source body")
                # Store validated fields only. Keep the excluded private join
                # labels/intervals explicitly, but never copy ignored fields or
                # asset bodies into this presentation workspace.
                value = model.model_dump(
                    mode="json", exclude_none=True,
                    exclude={"content", "sourcemap_content"} if kind == "assets" else None,
                )
                if kind == "findings":
                    if model.dashboard_join_context is not None:
                        value["dashboard_join_context"] = model.dashboard_join_context.model_dump(mode="json")
                    if model.source_protection_intervals:
                        value["source_protection_intervals"] = [
                            interval.model_dump(mode="json") for interval in model.source_protection_intervals
                        ]
                payload = index.dump(value)
                del value
                if kind == "assets":
                    index.execute(
                        "INSERT INTO assets VALUES (?,?,?,?,?)",
                        (ordinal, index.key(model.url), index.key(model.content_hash),
                         index.key(model.id), payload),
                    ).close()
                elif kind == "findings":
                    index.execute(
                        "INSERT INTO findings VALUES (?,?,?,?,?,?)",
                        (ordinal, index.key(model.id), model.category.value,
                         index.key(model.evidence.file_url), index.key(model.evidence.file_hash),
                         payload),
                    ).close()
                    index.execute(
                        "INSERT INTO finding_ids VALUES (?,?) ON CONFLICT(id) "
                        "DO UPDATE SET ordinal=excluded.ordinal",
                        (index.key(model.id), ordinal),
                    ).close()
                    severity[model.severity.value] += 1
                    category[model.category.value] += 1
                    if model.risk_tier is not None:
                        tier[model.risk_tier.value] += 1
                    if context is not None:
                        reference = _finding_ref_for_context(model, context)
                        if reference is None:
                            joins_valid = False
                        else:
                            cursor = index.execute(
                                "INSERT OR IGNORE INTO join_refs VALUES (?,?)", (ordinal, reference),
                            )
                            try:
                                if cursor.rowcount != 1:
                                    joins_valid = False
                            finally:
                                cursor.close()
                else:
                    index.execute(f"INSERT INTO {kind} VALUES (?,?)", (ordinal, payload)).close()
                observed += 1
                del model, payload
            if observed != self.counts[kind]:
                raise ValueError("stored report package record count is inconsistent")
        if joins_valid and context is not None:
            self.analysis_ref = context.analysis_ref
        else:
            index.execute("DELETE FROM join_refs").close()
            self.header.dashboard_join_context = None
        self.header.summary = ReportSummary(
            total_js_files=self.counts["assets"], total_findings=self.counts["findings"],
            findings_by_severity=severity, findings_by_category=category, findings_by_tier=tier,
            total_correlations=self.counts["correlations"], total_clusters=self.counts["clusters"],
        )

    def decode(self, kind: str, payload: bytes) -> Any:
        model = _record_model(kind, self.index.load(payload))
        if kind == "findings":
            # Reissue only the same process-local proof as the authenticated
            # V1 decoder. No stored source authority or source reader is created.
            _mark_finding_redaction_proof(model)
        return model

    def records(self, kind: str) -> Iterator[Any]:
        if kind not in _ARRAY_MODELS:
            raise ValueError("unknown stored report record kind")
        with closing(self.index.rows(f"SELECT payload FROM {kind} ORDER BY ordinal")) as rows:
            for row in rows:
                model = self.decode(kind, row[0])
                del row
                yield model
                del model

    def array(self, kind: str) -> list:
        if kind not in _ARRAY_MODELS:
            raise ValueError("unknown stored report record kind")
        return self.index.array(
            f"SELECT payload FROM {kind} ORDER BY ordinal",
            project=lambda row: self.decode(kind, row[0]), count=self.counts[kind],
        )

    def finding_ref_at(self, ordinal: int) -> str | None:
        return cast(str | None, self.index.scalar("SELECT ref FROM join_refs WHERE ordinal=?", (ordinal,)))
