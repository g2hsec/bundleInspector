"""Stored presentation retries read native commits without changing cache state."""

from __future__ import annotations

import asyncio
import os
import subprocess
from contextlib import contextmanager
from pathlib import Path

import pytest

from bundleInspector.core import report_context, report_finalizer
from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import FINALIZATION_CONFIG_KEY, finalize_report
from bundleInspector.reporter import redaction, stored_output
from bundleInspector.storage import atomic as atomic_module
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import UnsafePathError, _lock_path, atomic_write_text
from bundleInspector.storage.finding_store import (
    FindingStore,
    ReportHeadIntegrityError,
    report_head_key_path,
    report_transaction_path,
)
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import CompletenessIssue, CompletenessStatus
from tests.test_storage.test_source_redaction_authority_v2_recipes import _escaped_report


def _report(*, report_id="stored-report", partial=False, marker="current"):
    report = _escaped_report()[2]
    report.id = report_id
    report.job_id = "stored-job"
    if partial:
        report.completeness.status = CompletenessStatus.PARTIAL
        report.completeness.issues = [CompletenessIssue(
            code="bounded_fixture", stage="parse", message="Existing coverage limit",
            retryable=True, affected_count=1, details={"preserved": "provenance"},
        )]
    finalize_report(report, provision_join_context=marker != "presentation")
    if marker == "older":
        report.config[FINALIZATION_CONFIG_KEY]["revision"] = "canonical-post-analysis-annotations-v1"
    elif marker == "absent":
        report.config.pop(FINALIZATION_CONFIG_KEY)
    report.compute_summary()
    return report


async def _commit(tmp_path, *, partial=False, marker="current", owner="local"):
    cache = tmp_path / "cache"
    report = _report(partial=partial, marker=marker)
    repository = JobRepository(cache)
    repository.register_owner(report.job_id, owner)
    store = FindingStore(cache / report.job_id, stream_reports=True)
    await store.store_report(report)
    return cache, report, store


def _tree(root):
    return {
        str(path.relative_to(root)): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in root.rglob("*") if path.is_file()
    }


def _directory_alias(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("directory aliases unavailable")
        created = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True, text=True, check=False,
        )
        if created.returncode:
            pytest.skip("directory junction creation unavailable")


@pytest.mark.parametrize("selector", ["exact", "latest"])
async def test_load_preserves_authenticated_partial_state_and_never_constructs_writers(
    tmp_path, monkeypatch, selector,
):
    cache, report, _store = await _commit(tmp_path, partial=True)
    before = _tree(cache)
    expected_join = dashboard_join_references(report)

    def forbidden(*_args, **_kwargs):
        pytest.fail("stored output invoked a writer, source hydrator, or finalizer")

    monkeypatch.setattr(FindingStore, "__init__", forbidden)
    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    monkeypatch.setattr(ArtifactStore, "__init__", forbidden)
    monkeypatch.setattr(report_finalizer, "finalize_report", forbidden)
    monkeypatch.setattr(report_finalizer, "finalize_report_for_output", forbidden)
    monkeypatch.setattr(report_context, "provision_dashboard_join_context", forbidden)
    selected = report.id if selector == "exact" else None
    snapshot = await stored_output.load_stored_report(cache, report.job_id, selected)
    repeated = await stored_output.load_stored_report(cache, report.job_id, selected)
    assert snapshot.report.id == report.id and snapshot.report.job_id == report.job_id
    assert snapshot.report.completeness.model_dump() == report.completeness.model_dump()
    assert dashboard_join_references(snapshot.report) == expected_join
    assert redaction._has_finding_redaction_proof(snapshot.report.findings[0])
    assert snapshot.report.findings[0].extracted_value == report.findings[0].extracted_value
    assert snapshot.report.assets[0].content == b""
    assert snapshot.report.source_redaction_authority is None
    assert snapshot.report_revision == repeated.report_revision
    assert snapshot.sequence == repeated.sequence == 1
    assert len(snapshot.report_revision) == 64
    assert not hasattr(snapshot, "report_head_key")
    assert not (cache / ".public-view-key").exists()
    assert _tree(cache) == before


@pytest.mark.parametrize("marker", ["older", "presentation", "absent"])
async def test_authenticated_older_or_presentation_annotations_are_not_upgraded(tmp_path, marker):
    cache, report, _store = await _commit(tmp_path, partial=True, marker=marker)
    before = _tree(cache)
    result = await stored_output.load_stored_report(cache, report.job_id)
    assert result.report.config == report.config
    assert result.report.completeness.model_dump() == report.completeness.model_dump()
    assert dashboard_join_references(result.report) == dashboard_join_references(report)
    assert _tree(cache) == before


async def test_latest_and_exact_follow_authenticated_heads(tmp_path):
    cache, first, store = await _commit(tmp_path)
    second = _report(report_id="second-report")
    await store.store_report(second)
    latest = await stored_output.load_stored_report(cache, first.job_id)
    exact = await stored_output.load_stored_report(cache, first.job_id, first.id)
    assert latest.report.id == second.id and latest.sequence == 2
    assert exact.report.id == first.id and exact.sequence == 1
    assert latest.report_revision != exact.report_revision


@pytest.mark.parametrize("kind", ["missing-cache", "missing-job", "missing-report", "owner"])
async def test_missing_or_foreign_state_fails_without_creating_storage(tmp_path, monkeypatch, kind):
    if kind == "missing-cache":
        cache = tmp_path / "absent-cache"

        def forbidden(*_args, **_kwargs):
            pytest.fail("repository was constructed before checking cache existence")

        monkeypatch.setattr(JobRepository, "__init__", forbidden)
        with pytest.raises(FileNotFoundError):
            await stored_output.load_stored_report(cache, "stored-job")
        assert not cache.exists()
        return
    cache, report, _store = await _commit(tmp_path, owner="other" if kind == "owner" else "local")
    before = _tree(cache)
    with pytest.raises(JobAccessError if kind == "owner" else FileNotFoundError):
        await stored_output.load_stored_report(
            cache, "missing-job" if kind == "missing-job" else report.job_id,
            "missing-report" if kind == "missing-report" else None,
        )
    assert _tree(cache) == before


async def test_cache_disappearing_after_validation_is_not_recreated(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    cache.mkdir()
    original = stored_output._existing_cache_directory

    def removed_after_validation(path):
        resolved = original(path)
        cache.rmdir()
        return resolved

    monkeypatch.setattr(stored_output, "_existing_cache_directory", removed_after_validation)
    with pytest.raises(FileNotFoundError):
        await stored_output.load_stored_report(cache, "stored-job")
    assert not cache.exists()


@pytest.mark.parametrize("lock_present", [False, True])
async def test_owned_legacy_json_never_becomes_a_native_retry(tmp_path, lock_present):
    cache = tmp_path / "cache"
    report = _report()
    JobRepository(cache).register_owner(report.job_id, "local")
    reports = cache / report.job_id / "reports"
    reports.mkdir()
    (reports / f"{report.id}.json").write_text(report.model_dump_json(), encoding="utf-8")
    if lock_present:
        _lock_path(report_transaction_path(cache / report.job_id)).touch()
    before = _tree(cache)
    with pytest.raises(FileNotFoundError):
        await stored_output.load_stored_report(cache, report.job_id)
    assert _tree(cache) == before


@pytest.mark.parametrize("lock", ["owner", "transaction"])
async def test_missing_native_read_lock_is_not_reprovisioned(tmp_path, lock):
    cache, report, _store = await _commit(tmp_path)
    job = cache / report.job_id
    lock_path = _lock_path(job / ".owner" if lock == "owner" else report_transaction_path(job))
    lock_path.unlink()
    before = _tree(cache)
    with pytest.raises(FileNotFoundError, match="read-lock state"):
        await stored_output.load_stored_report(cache, report.job_id)
    assert not lock_path.exists()
    assert _tree(cache) == before


@pytest.mark.parametrize("lock", ["owner", "transaction"])
async def test_read_lock_disappearing_after_preflight_is_not_recreated(tmp_path, monkeypatch, lock):
    cache, report, _store = await _commit(tmp_path)
    job = cache / report.job_id
    target = job / ".owner" if lock == "owner" else report_transaction_path(job)
    sidecar = _lock_path(target)
    original = stored_output._existing_read_lock

    def remove_after_check(path):
        original(path)
        if path == target:
            sidecar.unlink()

    monkeypatch.setattr(stored_output, "_existing_read_lock", remove_after_check)
    with pytest.raises(JobAccessError if lock == "owner" else FileNotFoundError):
        await stored_output.load_stored_report(cache, report.job_id)
    assert not sidecar.exists()


@pytest.mark.parametrize("lock", ["owner", "transaction"])
async def test_parent_disappearing_at_native_read_is_not_recreated(tmp_path, monkeypatch, lock):
    cache, report, _store = await _commit(tmp_path)
    job = cache / report.job_id
    target = job / ".owner" if lock == "owner" else report_transaction_path(job)
    original = atomic_module._path_lock
    moved = tmp_path / "moved-native-parent"

    @contextmanager
    def move_before_lock(path, **kwargs):
        if path == target:
            path.parent.rename(moved)
        with original(path, **kwargs):
            yield

    monkeypatch.setattr(atomic_module, "_path_lock", move_before_lock)
    with pytest.raises(JobAccessError if lock == "owner" else FileNotFoundError):
        await stored_output.load_stored_report(cache, report.job_id)
    assert moved.is_dir()
    assert not target.parent.exists()


@pytest.mark.parametrize("corrupt", ["head-key", "payload"])
async def test_corrupt_native_state_is_rejected_without_repair(tmp_path, corrupt):
    cache, report, _store = await _commit(tmp_path)
    job = cache / report.job_id
    if corrupt == "head-key":
        report_head_key_path(job).write_bytes(b"corrupt")
    else:
        (job / "reports" / f"{report.id}.json").write_bytes(b"corrupt")
        for stage in (job / "reports").glob(".report-stage-*.payload"):
            stage.write_bytes(b"corrupt")
    before = _tree(cache)
    with pytest.raises(ReportHeadIntegrityError):
        await stored_output.load_stored_report(cache, report.job_id)
    assert _tree(cache) == before


async def test_owner_is_rechecked_after_authenticated_read(tmp_path, monkeypatch):
    cache, report, _store = await _commit(tmp_path)
    original = stored_output.read_authenticated_report_snapshot

    def changed_owner(*args, **kwargs):
        result = original(*args, **kwargs)
        atomic_write_text(cache / report.job_id / ".owner", "other")
        return result

    monkeypatch.setattr(stored_output, "read_authenticated_report_snapshot", changed_owner)
    with pytest.raises(JobAccessError):
        await stored_output.load_stored_report(cache, report.job_id)


async def test_payload_and_revision_stay_pinned_when_latest_changes_after_read(tmp_path, monkeypatch):
    cache, report, store = await _commit(tmp_path)
    original = stored_output.read_authenticated_report_snapshot
    selected = []
    replacement = report.model_copy(deep=True)
    replacement.warnings.append("later committed generation")

    def advance_after_read(*args, **kwargs):
        result = original(*args, **kwargs)
        selected.append(result.head)
        asyncio.run(store.store_report(replacement))
        return result

    monkeypatch.setattr(stored_output, "read_authenticated_report_snapshot", advance_after_read)
    loaded = await stored_output.load_stored_report(cache, report.job_id)
    assert loaded.report_revision == selected[0].content_sha256
    assert loaded.sequence == selected[0].sequence == 1
    assert "later committed generation" not in loaded.report.warnings


def test_output_guard_allows_external_path_without_creating_output_parents(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    output = tmp_path / "new-output" / "report.json"
    assert stored_output.validate_stored_output_target(cache, output) == output.resolve()
    assert not output.parent.exists()


@pytest.mark.parametrize("relative", ["report.json", "stored-job/reports/new.json", "../cache/new.json"])
def test_output_guard_excludes_the_entire_configured_cache_tree(tmp_path, relative):
    cache = tmp_path / "cache"
    cache.mkdir()
    with pytest.raises(ValueError, match="outside the configured cache"):
        stored_output.validate_stored_output_target(cache, cache / relative)
    assert list(cache.iterdir()) == []


def test_output_guard_rejects_directory_aliases_into_cache(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    alias = tmp_path / "cache-alias"
    _directory_alias(alias, cache)
    with pytest.raises(ValueError, match="outside the configured cache"):
        stored_output.validate_stored_output_target(cache, alias / "nested" / "report.json")


@pytest.mark.parametrize("kind", ["directory", "hardlink"])
def test_output_guard_uses_existing_regular_file_boundary(tmp_path, kind):
    cache = tmp_path / "cache"
    cache.mkdir()
    output = tmp_path / "output.json"
    if kind == "directory":
        output.mkdir()
    else:
        existing = cache / "protected.json"
        existing.write_text("protected", encoding="utf-8")
        os.link(existing, output)
    with pytest.raises(UnsafePathError):
        stored_output.validate_stored_output_target(cache, output)
    if kind == "hardlink":
        assert output.read_text(encoding="utf-8") == "protected"


async def test_cache_root_alias_is_rejected_before_repository_construction(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    cache.mkdir()
    alias = tmp_path / "root-alias"
    _directory_alias(alias, cache)

    def forbidden(*_args, **_kwargs):
        pytest.fail("unsafe cache root reached repository construction")

    monkeypatch.setattr(JobRepository, "__init__", forbidden)
    with pytest.raises(UnsafePathError, match="without links or junctions"):
        await stored_output.load_stored_report(alias, "stored-job")
    with pytest.raises(UnsafePathError, match="without links or junctions"):
        stored_output.validate_stored_output_target(alias, tmp_path / "output.json")
