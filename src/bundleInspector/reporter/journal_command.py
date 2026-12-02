"""Private command result retaining raw journal rows until explicit compatibility use."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import Finding, Report

_RETAIN = ContextVar("retain_command_finding_journal", default=False)


@contextmanager
def journal_command_output(enabled: bool) -> Iterator[None]:
    token = _RETAIN.set(enabled is True)
    try:
        yield
    finally:
        _RETAIN.reset(token)


@dataclass(slots=True)
class JournalCommandReport:
    """Keep the public Report model separate from its private replayable rows."""

    header: Report
    rows: JournalFindings
    _materialized: bool = field(default=False, init=False, repr=False)

    @property
    def findings(self) -> Sequence[Finding]:
        return self.header.findings if self._materialized else self.rows

    def __getattr__(self, name: str) -> Any:
        return getattr(self.header, name)

    def materialize(self) -> Report:
        if not self._materialized:
            self.header.findings = list(self.rows)
            self._materialized = True
        return self.header


def retain_journal_command_report(
    header: Report, findings: JournalFindings, *, allow_unstored: bool = False,
) -> JournalCommandReport | None:
    """Keep native command rows even when presentation-only persistence failed."""
    from bundleInspector.reporter.spooled_preparation import (
        has_storage_spool,
        storage_spool_session_active,
    )

    if (
        not _RETAIN.get() or type(header) is not Report or header.findings
        or type(findings) is not JournalFindings
    ):
        return None
    if not has_storage_spool(header) and not (
        allow_unstored is True and storage_spool_session_active()
    ):
        return None
    return JournalCommandReport(header, findings)
