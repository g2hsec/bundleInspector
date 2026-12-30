"""Native CLI presentation from a completed, disposable encrypted spool.

Preparation owns one filtered sanitizer snapshot. Output owns only the finalized
records, header and renderer indexes. Unsupported preparation closes its files
before the established CLI/reporter fallback; output and integrity errors stay
fatal so the atomic writer can preserve its previous destination. An HTML or
SARIF index over its byte limit also takes that fallback; the output then
discloses the limit (`OutputIndexLimit`, `disclose_output_index_limit`).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, closing
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, TypeAlias, TypeGuard, cast

from pydantic import BaseModel

from bundleInspector.config import OutputConfig
from bundleInspector.core.completeness_semantics import OUTPUT_INDEX_LIMIT_CODE
from bundleInspector.reporter import (
    dashboard_reporter,
    json_reporter,
    output_policy,
    package_html,
    package_html_index,
    package_sarif,
    redaction,
    sarif_reporter,
)
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.output_policy import _OutputPolicy
from bundleInspector.reporter.source_session import checked_report_sources
from bundleInspector.storage import models
from bundleInspector.storage.models import CompletenessIssue, CompletenessStatus, Report

if TYPE_CHECKING:
    from bundleInspector.storage.analysis_finding_journal import JournalFindings

_NativeReporter: TypeAlias = (
    json_reporter.JSONReporter | sarif_reporter.SARIFReporter | dashboard_reporter.DashboardReporter
)
_REPORTERS = (
    json_reporter.JSONReporter, sarif_reporter.SARIFReporter, dashboard_reporter.DashboardReporter,
)
_CLASS_HOOKS = tuple(
    (cls, tuple((name, getattr(cls, name)) for name, value in vars(cls).items() if callable(value)))
    for cls in _REPORTERS
)
_COPY_HOOKS = tuple(
    (model, name, getattr(model, name))
    for model in vars(models).values()
    if isinstance(model, type) and issubclass(model, BaseModel) and model.__module__ == models.__name__
    for name in ("model_copy", "__copy__", "__deepcopy__")
)
_POLICY_HOOKS = tuple(
    (name, getattr(_OutputPolicy, name)) for name in ("keeps", "transform", "transform_stored", "project_finding")
)
_CROP = output_policy._crop_snippet
_SEVERITY = output_policy.finding_effective_severity
_TIER = output_policy.finding_effective_risk_tier
_SANITIZER = redaction._NATIVE_REPORT_SANITIZER


def _native_reporter(reporter: BaseReporter) -> TypeGuard[_NativeReporter]:
    return any(type(reporter) is cls for cls in _REPORTERS)


def _native_output_available(
    reporter: BaseReporter, report: object, policy: _OutputPolicy,
) -> TypeGuard[_NativeReporter]:
    kind = type(reporter)
    if (
        not _native_reporter(reporter) or type(report) is not Report or type(policy) is not _OutputPolicy
        or reporter.recordwise_redaction is not True
        or type(reporter.secret_visible_chars) is not int
        or not 0 <= reporter.secret_visible_chars <= redaction._MAX_CANONICAL_VISIBLE_CHARS
        or redaction.sanitize_report_copy is not _SANITIZER
        or sarif_reporter.sanitize_report_copy is not _SANITIZER
        or dashboard_reporter.sanitize_report_copy is not _SANITIZER
        or any(getattr(cls, name) is not hook for cls, hooks in _CLASS_HOOKS for name, hook in hooks)
        or any(getattr(model, name) is not hook for model, name, hook in _COPY_HOOKS)
        or any(getattr(_OutputPolicy, name) is not hook for name, hook in _POLICY_HOOKS)
        or output_policy._crop_snippet is not _CROP
        or output_policy.finding_effective_severity is not _SEVERITY
        or output_policy.finding_effective_risk_tier is not _TIER
        or not json_reporter._native_projection_available()
        or type(policy.include_snippets) is not bool or type(policy.include_ast) is not bool
        or type(policy.snippet_context_lines) is not int
    ):
        return False
    allowed = {"mask_secrets", "secret_visible_chars", "recordwise_redaction"}
    if type(reporter) is json_reporter.JSONReporter:
        allowed |= {"include_raw", "indent"}
        if reporter.include_raw is not False or not (
            reporter.indent is None or type(reporter.indent) is int
            or (type(reporter.indent) is str and len(reporter.indent) <= 64)
        ):
            return False
    elif type(reporter) is dashboard_reporter.DashboardReporter:
        allowed |= {"locale", "ownership_migration_canary"}
        if reporter.ownership_migration_canary is not None:
            return False
        if not dashboard_reporter._native_fragment_projection_available():
            return False
    if set(vars(reporter)) != allowed:
        return False
    try:
        if kind is sarif_reporter.SARIFReporter:
            package_sarif._check_native()
        elif kind is dashboard_reporter.DashboardReporter:
            package_html._check_native()
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class OutputIndexLimit:
    """A native HTML or SARIF output's disposable index exceeded one of its byte limits."""

    format: Literal["html", "sarif"]
    limit: Literal["index_bytes", "index_record_bytes"]
    limit_bytes: int

    def details(self) -> dict[str, object]:
        return {
            "format": self.format, "limit": self.limit, "limit_bytes": self.limit_bytes,
            "renderer": "ordinary",
        }

    def subject(self) -> str:
        return "an index record" if self.limit == "index_record_bytes" else "the index"


INDEX_LIMIT_ERRORS = (package_html_index.PackageHTMLIndexLimitError, package_sarif.PackageSARIFLimitError)


def output_index_limit(
    error: package_html_index.PackageHTMLIndexLimitError | package_sarif.PackageSARIFLimitError,
) -> OutputIndexLimit:
    """Which limit a native HTML / SARIF index error reports (the module limits in effect)."""
    if isinstance(error, package_html_index.PackageHTMLIndexRecordLimitError):
        return OutputIndexLimit("html", "index_record_bytes", package_html_index.MAX_RECORD_BYTES)
    if isinstance(error, package_html_index.PackageHTMLIndexLimitError):
        return OutputIndexLimit("html", "index_bytes", package_html_index.MAX_INDEX_BYTES)
    return OutputIndexLimit("sarif", "index_bytes", package_sarif.MAX_INDEX_BYTES)


def disclose_output_index_limit(report: Report, limit: OutputIndexLimit) -> None:
    """Record the limit in the report the ordinary renderer writes, once per limit.

    A note (`core.completeness_semantics.NOTE_CODES`): the output is complete. Like every recorded
    issue, it makes a complete report partial.
    """
    details = limit.details()
    if any(
        issue.code == OUTPUT_INDEX_LIMIT_CODE and issue.details == details
        for issue in report.completeness.issues
    ):
        return
    report.completeness.issues.append(CompletenessIssue(
        code=OUTPUT_INDEX_LIMIT_CODE, stage="report",
        message=(
            f"The native {limit.format.upper()} output exceeded its byte limit for {limit.subject()}; "
            "the ordinary renderer wrote this output from the same report"
        ),
        retryable=False, affected_count=1, details=details,
    ))
    if report.completeness.status is CompletenessStatus.COMPLETE:
        report.completeness.status = CompletenessStatus.PARTIAL


def output_index_limit_warning(limit: OutputIndexLimit) -> str:
    """The command's visible warning; it names the limit only, never report content."""
    return (
        f"Warning: the native {limit.format.upper()} output exceeded its {limit.limit_bytes}-byte limit "
        f"for {limit.subject()}; the ordinary renderer wrote the output, which discloses this "
        f"({OUTPUT_INDEX_LIMIT_CODE})."
    )


def _settings(reporter: _NativeReporter) -> tuple[object, ...]:
    return (
        reporter.secret_visible_chars, getattr(reporter, "indent", None),
        getattr(reporter, "locale", None),
    )


def try_native_command_output(
    reporter: BaseReporter,
    report: object,
    output: OutputConfig,
    *,
    fallback: Callable[[], Iterator[str]],
    journal_findings: JournalFindings | None = None,
    on_index_limit: Callable[[OutputIndexLimit], None] | None = None,
) -> Iterator[str] | None:
    """Select native preparation without opening resources until iteration starts.

    ``on_index_limit`` learns which index limit sent the output to ``fallback``, before it runs.
    """
    if type(output) is not OutputConfig:
        return None
    policy = _OutputPolicy.from_output(output)
    if not _native_output_available(reporter, report, policy):
        return None
    report = cast(Report, report)
    settings = _settings(reporter)

    def chunks() -> Iterator[str]:
        unsupported = False
        limit: OutputIndexLimit | None = None
        with ExitStack() as resources:
            if not _native_output_available(reporter, report, policy) or _settings(reporter) != settings:
                unsupported = True
            else:
                from bundleInspector.reporter.record_source import _FinalizedRecordSource
                from bundleInspector.reporter.spooled_preparation import lease_command_spool

                def prepare(preparation_resources: ExitStack) -> redaction._PreparedCommandSpool:
                    # A swallowed read failure stays fatal, including when
                    # preparation requests a codec fallback. An already stored
                    # complete generation does not reread its original sources.
                    with checked_report_sources(report) as source_reader:
                        try:
                            if journal_findings is not None:
                                from bundleInspector.reporter.journal_redaction import (
                                    prepare_journal_command_report,
                                )

                                prepared = prepare_journal_command_report(
                                    report, journal_findings, policy, preparation_resources,
                                    visible_chars=reporter.secret_visible_chars,
                                    source_reader=source_reader,
                                )
                            else:
                                prepared = redaction._prepare_command_spooled_report(
                                    report, policy, preparation_resources,
                                    visible_chars=reporter.secret_visible_chars,
                                    source_reader=source_reader,
                                )
                        except redaction.SpooledSanitizationUnsupported:
                            # Leave checked source validation before propagating
                            # fallback, preserving read-failure precedence.
                            prepared = None
                    if prepared is None:
                        raise redaction.SpooledSanitizationUnsupported(report)
                    return prepared

                try:
                    prepared = resources.enter_context(lease_command_spool(
                        report, policy, visible_chars=reporter.secret_visible_chars,
                        prepare=prepare, journal_findings=journal_findings,
                    ))
                except redaction.SpooledSanitizationUnsupported:
                    unsupported = True
                else:
                    source = _FinalizedRecordSource(
                        prepared.report, secret_group_refs=prepared.secret_groups,
                    )
                    del prepared
                if not unsupported:
                    if (
                        not _native_output_available(reporter, report, policy)
                        or _settings(reporter) != settings
                    ):
                        unsupported = True
                    else:
                        if type(reporter) is json_reporter.JSONReporter:
                            from bundleInspector.reporter.package_output import iter_record_json

                            producer = iter_record_json(source, indent=reporter.indent)
                        elif type(reporter) is sarif_reporter.SARIFReporter:
                            from bundleInspector.reporter.package_sarif import iter_record_sarif

                            producer = iter_record_sarif(source)
                        else:
                            from bundleInspector.reporter.package_html import iter_record_html

                            producer = iter_record_html(source, locale=cast(dashboard_reporter.DashboardReporter, reporter).locale)
                        with closing(producer):
                            try:
                                # The HTML and SARIF producers build their disposable index before
                                # their first chunk, and only that step has byte limits (an index
                                # record over 8 MiB, an index over 256 MiB). Over them, no byte has
                                # escaped yet: the ordinary renderer produces this output instead.
                                first = next(producer, None)
                            except INDEX_LIMIT_ERRORS as error:
                                unsupported = True
                                limit = output_index_limit(error)
                            else:
                                if first is not None:
                                    yield first
                                    yield from producer
                        if not unsupported:
                            source.validate()
                            if (
                                not _native_output_available(reporter, report, policy)
                                or _settings(reporter) != settings
                            ):
                                raise ValueError("native command output projection changed")
        if unsupported:
            # No byte has escaped, and all temporary resources are closed.
            if limit is not None and on_index_limit is not None:
                on_index_limit(limit)
            fallback_producer = fallback()
            try:
                yield from fallback_producer
            finally:
                close = getattr(fallback_producer, "close", None)
                if callable(close):
                    close()

    return chunks()
