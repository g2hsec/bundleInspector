from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from bundleInspector.core.orchestrator import Orchestrator


@pytest.mark.asyncio
async def test_report_findings_are_persisted_in_bounded_batches() -> None:
    class RecordingFindingStore:
        def __init__(self) -> None:
            self.active = 0
            self.max_active = 0
            self.finding_ids: list[str] = []
            self.report_stored = False

        async def store_finding(self, finding: SimpleNamespace) -> None:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            self.finding_ids.append(str(finding.id))
            await asyncio.sleep(0)
            self.active -= 1

        async def store_report(self, report: SimpleNamespace) -> None:
            assert self.active == 0
            assert len(self.finding_ids) == len(report.findings)
            self.report_stored = True

    store = RecordingFindingStore()
    orchestrator = object.__new__(Orchestrator)
    orchestrator._finding_store = store
    report = SimpleNamespace(
        id="bounded-persistence-report",
        findings=[SimpleNamespace(id=f"finding-{index}") for index in range(33)],
    )

    assert await orchestrator._persist_report(report) is True
    assert store.max_active == 16
    assert store.finding_ids == [finding.id for finding in report.findings]
    assert store.report_stored is True
