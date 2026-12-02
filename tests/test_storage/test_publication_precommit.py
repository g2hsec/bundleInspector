"""Publication checks run once before the native report commit mutates authority."""

from __future__ import annotations

import pytest

from bundleInspector.storage import atomic
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage.models import Report


class _Rejected(RuntimeError):
    pass


def _files(root):
    return {
        path.relative_to(root): path.read_bytes()
        for path in root.rglob("*") if path.is_file()
    }


def _assert_report_lock_held(job_path):
    with pytest.raises(atomic.AtomicLockReentryError):
        with atomic.atomic_file_transaction(storage.report_transaction_path(job_path)):
            pytest.fail("publication check must execute under the report transaction lock")


@pytest.mark.parametrize("stream_reports", [False, True], ids=["ordinary", "streaming"])
async def test_first_commit_check_runs_once_and_binds_actual_head(tmp_path, stream_reports):
    store = storage.FindingStore(tmp_path, stream_reports=stream_reports)
    assert storage._supports_staged_report_payload(store) is stream_reports
    report = Report(id="candidate", job_id="job", warnings=["original input"])
    report_before = report.model_dump()
    with atomic.atomic_file_transaction(storage.report_transaction_path(tmp_path)):
        pass
    before = _files(tmp_path)
    plans = []

    def inspect(plan):
        plans.append(plan)
        _assert_report_lock_held(tmp_path)
        assert type(plan) is storage.ReportCommitPlan
        assert plan.previous_head is None
        assert plan.existing_report is False
        assert (plan.head.job_id, plan.head.report_id, plan.head.sequence) == ("job", "candidate", 1)
        assert not storage.report_head_key_path(tmp_path).exists()
        assert not (tmp_path / "reports" / "candidate.json").exists()

    def reject(plan):
        inspect(plan)
        raise _Rejected("publication rejected")

    with pytest.raises(_Rejected, match="publication rejected"):
        await store.store_report(report, precommit_check=reject)
    assert len(plans) == 1
    assert _files(tmp_path) == before
    assert report.model_dump() == report_before
    plans.clear()

    await store.store_report(report, precommit_check=inspect)

    assert len(plans) == 1
    snapshot = storage.read_authenticated_report_snapshot(tmp_path, "candidate", expected_job_id="job")
    assert snapshot is not None
    assert snapshot.head == plans[0].head
    assert report.model_dump() == report_before
    assert not list((tmp_path / "findings").iterdir())


@pytest.mark.parametrize(
    ("phase", "same_report", "stream_reports"),
    [("active", False, True), ("active", True, False), ("pending", True, True)],
    ids=["active-new-streaming", "active-collision-ordinary", "pending-same-id-streaming"],
)
async def test_rejection_precedes_cleanup_repair_and_authority_mutation(
    tmp_path, monkeypatch, phase, same_report, stream_reports,
):
    store = storage.FindingStore(tmp_path, stream_reports=stream_reports)
    previous = Report(id="previous", job_id="job", warnings=["previous canonical report"])
    previous_head = None
    previous_snapshot = None
    if phase == "pending":
        state_path = storage.report_head_key_path(tmp_path)
        replace = atomic._replace_with_writer
        state_writes = 0

        def stop_before_active(path, writer):
            nonlocal state_writes
            if path == state_path:
                state_writes += 1
                if state_writes == 2:
                    raise OSError("injected pending commit")
            return replace(path, writer)

        with monkeypatch.context() as fault:
            fault.setattr(atomic, "_replace_with_writer", stop_before_active)
            with pytest.raises(OSError, match="injected pending commit"):
                await store.store_report(previous)
        assert state_writes == 2
        assert await store.get_report(previous.id) is None
    else:
        stable = await store.store_report(previous)
        previous_snapshot = storage.read_authenticated_report_snapshot(
            tmp_path, previous.id, expected_job_id="job",
        )
        assert previous_snapshot is not None
        previous_head = previous_snapshot.head
        # A valid stage allows recovery, but rejection must precede that repair.
        storage._report_stage_path(tmp_path, previous_head).write_bytes(previous_snapshot.payload)
        stable.write_bytes(b"damaged derived report")
    orphan = tmp_path / "reports" / f".report-stage-{'e' * 64}.payload"
    orphan.write_bytes(b"unreferenced stage awaiting cleanup")
    before = _files(tmp_path)
    candidate = Report(
        id=previous.id if same_report else "candidate", job_id="job", warnings=["new report"],
    )
    candidate_before = candidate.model_dump()
    plans = []

    def reject(plan):
        plans.append(plan)
        _assert_report_lock_held(tmp_path)
        assert plan.previous_head == previous_head
        assert plan.existing_report is (phase == "active" and same_report)
        assert plan.head.report_id == candidate.id
        assert plan.head.sequence == (2 if phase == "active" else 1)
        if previous_head is not None:
            assert plan.head.commit_nonce != previous_head.commit_nonce
        raise _Rejected("publication rejected")

    with pytest.raises(_Rejected, match="publication rejected"):
        await store.store_report(candidate, precommit_check=reject)

    assert len(plans) == 1
    assert _files(tmp_path) == before
    assert candidate.model_dump() == candidate_before
    assert not list((tmp_path / "findings").iterdir())
    if phase == "active":
        after = storage.read_authenticated_report_snapshot(tmp_path, previous.id, expected_job_id="job")
        assert after == previous_snapshot
    else:
        assert await store.get_report(previous.id) is None
        assert await store.get_latest_report() is None
