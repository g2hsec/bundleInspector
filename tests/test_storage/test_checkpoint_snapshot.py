"""Checkpoint retries pin authenticated bytes without provisioning storage state."""

from __future__ import annotations

import errno
import hashlib
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from bundleInspector.core import terminal_analysis
from bundleInspector.core.terminal_analysis import (
    capture_terminal_analysis,
    capture_terminal_analysis_journal,
    reconstruct_terminal_report,
)
from bundleInspector.reporter.redaction import _has_finding_redaction_proof, sanitize_finding_copy
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage import atomic, checkpoint_snapshot
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicReadLimitError, _lock_path, atomic_write_bytes
from bundleInspector.storage.checkpoint_snapshot import (
    AuthenticatedCheckpointSnapshot,
    CheckpointSnapshotError,
    load_authenticated_checkpoint,
    read_authenticated_checkpoint_snapshot,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import PipelineCheckpoint, TerminalAnalysisPublicationSnapshotV2
from tests.test_core.test_remote_checkpoint_schedule import _finding
from tests.test_core.test_terminal_analysis import _checkpoint, _terminal_report


def _tree(root):
    return {
        str(path.relative_to(root)): (path.read_bytes(), path.stat().st_mtime_ns)
        if path.is_file()
        else None
        for path in root.rglob("*")
    }


async def _persist(tmp_path, *, terminal=False, owner="local"):
    cache = tmp_path / "cache"
    checkpoint = (
        _checkpoint(capture_terminal_analysis(_terminal_report()))
        if terminal
        else PipelineCheckpoint(
            job_id="checkpoint-job",
            stage="analyze",
            stage_state={"generation": 1},
        )
    )
    JobRepository(cache).register_owner(checkpoint.job_id, owner)
    store = FindingStore(cache / checkpoint.job_id)
    await store.store_checkpoint(checkpoint)
    return cache, checkpoint, store


async def test_segmented_findings_materialize_only_for_explicit_snapshot(tmp_path):
    cache, checkpoint, store = await _persist(tmp_path)
    finding = sanitize_finding_copy(
        _finding("https://example.test/a.js", "a" * 64, "/private-fixture"),
    )
    journal = await store.create_analysis_finding_journal(checkpoint.job_id)
    blocks = journal.append([finding])
    referenced = checkpoint.model_copy(update={
        "schema_version": 3, "finding_blocks": blocks,
    })
    await store.store_checkpoint(referenced)
    before = _tree(cache)
    snapshot = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    assert snapshot.checkpoint.schema_version == 2
    assert snapshot.checkpoint.finding_blocks == []
    assert snapshot.checkpoint.findings[0].model_dump() == finding.model_dump()
    assert _has_finding_redaction_proof(snapshot.checkpoint.findings[0])
    snapshot.validate_contents()
    assert _tree(cache) == before
    snapshot.checkpoint.findings[0].title = "changed"
    with pytest.raises(CheckpointSnapshotError, match="changed"):
        snapshot.validate_contents()


@pytest.mark.parametrize("microsecond", [0, 754686])
def test_the_final_copy_of_a_finding_is_made_with_the_date_parser_of_python_3_10(monkeypatch, microsecond):
    """Python 3.10 cannot read the "Z" Pydantic writes for UTC: every analysis failed there at its end."""

    class DatetimeOfPython310(datetime):
        @classmethod
        def fromisoformat(cls, text):
            if text.endswith("Z"):
                raise ValueError(f"Invalid isoformat string: {text!r}")
            return datetime.fromisoformat(text)

    monkeypatch.setattr(terminal_analysis, "datetime", DatetimeOfPython310)
    created = datetime(2026, 12, 28, 5, 14, 54, microsecond, tzinfo=timezone.utc)
    finding = _finding("https://example.test/a.js", "a" * 64, "/private-fixture")
    copy = terminal_analysis._inert_terminal_finding(finding.model_copy(update={"created_at": created}))
    assert copy.created_at == created
    assert copy.created_at.tzinfo is timezone.utc


async def test_terminal_journal_checkpoint_is_compact_and_hydrates_equivalent_inputs(
    tmp_path, monkeypatch,
):
    monkeypatch.setattr(journal_module, "ANALYSIS_FINDING_BLOCK_MAX_RECORDS", 1)
    report = _terminal_report()
    report.findings[0] = sanitize_finding_copy(report.findings[0])
    expected = capture_terminal_analysis(report)
    cache = tmp_path / "cache"
    JobRepository(cache).register_owner(report.job_id, "local")
    store = FindingStore(cache / report.job_id)
    journal = await store.create_analysis_finding_journal(report.job_id)
    finalized = journal_module.JournalFindings(journal, journal.append(report.findings))
    compact = capture_terminal_analysis_journal(
        report.model_copy(update={"findings": []}), finalized,
    )
    assert type(compact) is TerminalAnalysisPublicationSnapshotV2
    assert type(compact.finding_blocks) is tuple
    assert "findings" not in compact.model_dump(mode="json")
    assert compact.finding_blocks != finalized.blocks
    checkpoint = _checkpoint(expected).model_copy(update={
        "schema_version": 4, "finding_blocks": list(compact.finding_blocks),
        "terminal_analysis_snapshot": compact,
    })
    checkpoint = PipelineCheckpoint.model_validate_json(checkpoint.model_dump_json())
    assert checkpoint.findings == []
    reordered = compact.model_copy(update={"finding_blocks": tuple(reversed(compact.finding_blocks))})
    with pytest.raises(ValueError, match="revision"):
        reordered.validate_snapshot()
    with pytest.raises(ValueError, match="finding blocks do not match"):
        checkpoint.model_copy(update={
            "finding_blocks": list(reversed(compact.finding_blocks)),
        }).model_dump_json()
    with pytest.raises(ValueError, match="inline findings"):
        checkpoint.model_copy(update={"findings": [report.findings[0]]}).model_dump_json()

    await store.store_checkpoint(checkpoint)
    before = _tree(cache)
    referenced = await store.get_checkpoint(referenced_findings=True)
    assert referenced.schema_version == 4 and referenced.findings == []
    assert referenced.terminal_analysis_snapshot == compact
    assert tuple(referenced.finding_blocks) == compact.finding_blocks
    replay = await store.get_checkpoint_findings(referenced)
    assert type(replay) is journal_module.JournalFindings
    for finding in replay:
        assert finding.dashboard_join_context is None
        assert not finding.source_protection_intervals
        assert not _has_finding_redaction_proof(finding)
        assert "__bundleinspector_redaction_proof" not in vars(finding)

    restored = await store.get_checkpoint()
    explicit = await load_authenticated_checkpoint(cache, report.job_id)
    explicit.validate_contents()
    assert _tree(cache) == before
    for hydrated in (restored, explicit.checkpoint):
        assert hydrated.schema_version == 2 and hydrated.finding_blocks == []
        assert hydrated.terminal_analysis_snapshot.analysis_revision == expected.analysis_revision
        assert hydrated.terminal_analysis_snapshot.model_dump() == expected.model_dump()
        assert [finding.model_dump() for finding in hydrated.findings] == [
            finding.model_dump() for finding in expected.findings
        ]
        assert reconstruct_terminal_report(hydrated.terminal_analysis_snapshot).model_dump() == (
            reconstruct_terminal_report(expected).model_dump()
        )

    page = journal.directory / (compact.finding_blocks[0].generation + ".block")
    payload = page.read_bytes()
    page.write_bytes(payload[:-1] + bytes((payload[-1] ^ 1,)))
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="digest"):
        await store.get_checkpoint_findings(referenced)
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="digest"):
        await load_authenticated_checkpoint(cache, report.job_id)


@pytest.mark.parametrize("terminal", [False, True])
async def test_native_generations_are_stable_and_read_without_writers(
    tmp_path,
    monkeypatch,
    terminal,
):
    cache, checkpoint, store = await _persist(tmp_path, terminal=terminal)
    before = _tree(cache)
    envelope = store._checkpoint_path.read_bytes()

    def forbidden(*_args, **_kwargs):
        pytest.fail("checkpoint read constructed or invoked a storage writer")

    monkeypatch.setattr(FindingStore, "__init__", forbidden)
    monkeypatch.setattr(FindingStore, "store_checkpoint", forbidden)
    monkeypatch.setattr(ArtifactStore, "__init__", forbidden)
    monkeypatch.setattr(JobRepository, "__init__", forbidden)
    snapshot = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    repeated = read_authenticated_checkpoint_snapshot(cache, checkpoint.job_id)

    assert snapshot.checkpoint.model_dump() == checkpoint.model_dump()
    assert snapshot.generation == repeated.generation
    assert snapshot.generation.principal_id == "local"
    assert snapshot.generation.job_id == checkpoint.job_id
    assert snapshot.generation.envelope_size_bytes == len(envelope)
    assert snapshot.generation.envelope_sha256 == hashlib.sha256(envelope).hexdigest()
    assert len(snapshot.generation.token) == 64
    assert not hasattr(snapshot, "key") and not hasattr(snapshot, "checkpoint_key")
    snapshot.validate_contents()
    assert _tree(cache) == before
    assert not (cache / ".public-view-key").exists()


@pytest.mark.parametrize(
    "missing",
    [
        "cache",
        "job",
        "owner",
        "checkpoint",
        "key",
        "owner-lock",
        "checkpoint-lock",
    ],
)
async def test_missing_state_is_never_created(tmp_path, missing):
    cache, checkpoint, store = await _persist(tmp_path)
    job_id = checkpoint.job_id
    if missing == "cache":
        cache = tmp_path / "absent-cache"
    elif missing == "job":
        job_id = "absent-job"
    else:
        job = cache / job_id
        path = {
            "owner": job / ".owner",
            "checkpoint": store._checkpoint_path,
            "key": job / ".checkpoint-key",
            "owner-lock": _lock_path(job / ".owner"),
            "checkpoint-lock": _lock_path(store._checkpoint_path),
        }[missing]
        path.unlink()
    before = _tree(tmp_path)
    with pytest.raises((FileNotFoundError, JobAccessError)):
        await load_authenticated_checkpoint(cache, job_id)
    assert _tree(tmp_path) == before


async def test_foreign_owner_rejected_without_storage_mutation(tmp_path):
    cache, checkpoint, _store = await _persist(tmp_path, owner="other")
    before = _tree(cache)
    with pytest.raises(JobAccessError):
        await load_authenticated_checkpoint(cache, checkpoint.job_id)
    assert _tree(cache) == before


@pytest.mark.parametrize("invalid_job", ["../escape", "nested/job", "C:\\escape", ""])
def test_invalid_job_identity_is_rejected_before_storage_access(tmp_path, invalid_job):
    cache = tmp_path / "absent-cache"
    with pytest.raises(ValueError):
        read_authenticated_checkpoint_snapshot(cache, invalid_job)
    assert not cache.exists()


@pytest.mark.parametrize(
    "damage",
    [
        "plaintext",
        "truncated",
        "ciphertext",
        "invalid-schema",
        "other-job",
        "wrong-key",
        "short-key",
        "long-key",
        "oversize",
    ],
)
async def test_unauthenticated_or_invalid_state_fails_without_repair(
    tmp_path,
    monkeypatch,
    damage,
):
    cache, checkpoint, store = await _persist(tmp_path)
    checkpoint_path = store._checkpoint_path
    key_path = store._checkpoint_key_path
    if damage == "plaintext":
        checkpoint_path.write_bytes(checkpoint.model_dump_json().encode("utf-8"))
    elif damage == "truncated":
        checkpoint_path.write_bytes(b"BICP1")
    elif damage == "ciphertext":
        payload = bytearray(checkpoint_path.read_bytes())
        payload[-1] ^= 1
        checkpoint_path.write_bytes(payload)
    elif damage == "invalid-schema":
        checkpoint_path.write_bytes(store._seal_checkpoint(b'{"schema_version":999}'))
    elif damage == "other-job":
        other = PipelineCheckpoint(job_id="other-job")
        checkpoint_path.write_bytes(store._seal_checkpoint(other.model_dump_json().encode("utf-8")))
    elif damage == "wrong-key":
        key_path.write_bytes(b"x" * 32)
    elif damage == "short-key":
        key_path.write_bytes(b"x" * 31)
    elif damage == "long-key":
        key_path.write_bytes(b"x" * 33)
    else:
        monkeypatch.setattr(
            checkpoint_snapshot, "_MAX_CHECKPOINT_BYTES", checkpoint_path.stat().st_size - 1
        )
    before = _tree(cache)
    expected = (
        AtomicReadLimitError if damage in {"long-key", "oversize"} else CheckpointSnapshotError
    )
    with pytest.raises(expected):
        await load_authenticated_checkpoint(cache, checkpoint.job_id)
    assert _tree(cache) == before


async def test_existing_read_only_lock_works_without_recreating_it(tmp_path, monkeypatch):
    cache, checkpoint, store = await _persist(tmp_path)
    sidecar = _lock_path(store._checkpoint_path)
    original = atomic._open_lock_handle
    attempted = []

    def reject_writable(path, *, writable, create):
        if path == sidecar:
            attempted.append((writable, create))
            if writable:
                raise PermissionError(errno.EACCES, "fixture read-only shard", str(path))
        return original(path, writable=writable, create=create)

    monkeypatch.setattr(atomic, "_open_lock_handle", reject_writable)
    before = _tree(cache)
    snapshot = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    snapshot.validate_contents()
    assert (False, False) in attempted
    assert all(not create for _writable, create in attempted)
    assert _tree(cache) == before


async def test_lock_disappearing_after_preflight_is_not_recreated(tmp_path, monkeypatch):
    cache, checkpoint, store = await _persist(tmp_path)
    sidecar = _lock_path(store._checkpoint_path)
    original = checkpoint_snapshot.atomic_file_transaction

    @contextmanager
    def remove_before_lock(path, **kwargs):
        sidecar.unlink()
        with original(path, **kwargs) as transaction:
            yield transaction

    monkeypatch.setattr(checkpoint_snapshot, "atomic_file_transaction", remove_before_lock)
    with pytest.raises(FileNotFoundError):
        await load_authenticated_checkpoint(cache, checkpoint.job_id)
    assert not sidecar.exists()


@pytest.mark.parametrize("change", ["bytes", "identity"])
async def test_key_changes_during_authentication_are_rejected(tmp_path, monkeypatch, change):
    cache, checkpoint, store = await _persist(tmp_path)
    original = checkpoint_snapshot._generation

    def change_key(*args, **kwargs):
        generation = original(*args, **kwargs)
        path = store._checkpoint_key_path
        if change == "bytes":
            path.write_bytes(b"x" * 32)
        else:
            replacement = path.with_name("replacement-key")
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
        return generation

    monkeypatch.setattr(checkpoint_snapshot, "_generation", change_key)
    with pytest.raises(CheckpointSnapshotError, match="key changed"):
        await load_authenticated_checkpoint(cache, checkpoint.job_id)


async def test_owner_change_during_capture_is_rechecked(tmp_path, monkeypatch):
    cache, checkpoint, _store = await _persist(tmp_path)
    original = checkpoint_snapshot._generation

    def change_owner(*args, **kwargs):
        generation = original(*args, **kwargs)
        (cache / checkpoint.job_id / ".owner").write_text("other", encoding="utf-8")
        return generation

    monkeypatch.setattr(checkpoint_snapshot, "_generation", change_owner)
    with pytest.raises(JobAccessError):
        await load_authenticated_checkpoint(cache, checkpoint.job_id)


async def test_later_same_key_write_preserves_captured_generation(tmp_path, monkeypatch):
    cache, checkpoint, store = await _persist(tmp_path)
    first = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    replacement = checkpoint.model_copy(deep=True)
    replacement.stage_state["generation"] = 2
    replacement_envelope = store._seal_checkpoint(replacement.model_dump_json().encode("utf-8"))
    original = checkpoint_snapshot.atomic_file_transaction

    @contextmanager
    def publish_after_capture(path, **kwargs):
        with original(path, **kwargs) as transaction:
            yield transaction
        atomic_write_bytes(path, replacement_envelope)

    with monkeypatch.context() as scoped:
        scoped.setattr(checkpoint_snapshot, "atomic_file_transaction", publish_after_capture)
        captured = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    current = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    assert captured.generation == first.generation
    assert captured.checkpoint.stage_state == {"generation": 1}
    assert current.checkpoint.stage_state == {"generation": 2}
    assert current.generation != captured.generation
    captured.validate_contents()
    first.validate_contents()


@pytest.mark.parametrize("change", ["nested", "excluded", "extra", "job", "cycle", "custom"])
async def test_mutable_decoded_graph_cannot_reuse_reader_authentication(tmp_path, change):
    cache, checkpoint, _store = await _persist(tmp_path, terminal=True)
    snapshot = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    terminal = snapshot.checkpoint.terminal_analysis_snapshot
    assert terminal is not None
    if change == "nested":
        terminal.report_config["changed"] = True
    elif change == "excluded":
        terminal.findings[0].source_protection_intervals = (object(),)
    elif change == "extra":
        terminal.findings[0].__dict__["injected-authority"] = object()
    elif change == "job":
        snapshot.checkpoint.job_id = "other-job"
    elif change == "cycle":
        snapshot.checkpoint.stage_state["cycle"] = snapshot.checkpoint.stage_state
    else:

        class ForeignCheckpoint(PipelineCheckpoint):
            pass

        object.__setattr__(snapshot, "checkpoint", ForeignCheckpoint(job_id=checkpoint.job_id))
    with pytest.raises(CheckpointSnapshotError):
        snapshot.validate_contents()


async def test_constructed_and_replaced_wrappers_do_not_establish_authentication(tmp_path):
    cache, checkpoint, _store = await _persist(tmp_path)
    snapshot = await load_authenticated_checkpoint(cache, checkpoint.job_id)
    for candidate in (
        AuthenticatedCheckpointSnapshot(snapshot.checkpoint, snapshot.generation),
        replace(snapshot),
        replace(snapshot, generation=replace(snapshot.generation, job_id="other-job")),
    ):
        with pytest.raises(CheckpointSnapshotError, match="not issued"):
            candidate.validate_contents()
