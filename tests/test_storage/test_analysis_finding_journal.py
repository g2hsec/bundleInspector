"""Raw analysis findings retain their exact fields in authenticated journal blocks."""

import hashlib
import weakref
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.reporter.redaction import (
    _has_finding_redaction_proof,
    _mark_finding_redaction_proof,
)
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.models import (
    Category,
    Confidence,
    DashboardFindingJoinContext,
    Evidence,
    Finding,
    FindingSourceProtectionInterval,
    PipelineCheckpoint,
    Report,
    Severity,
)
from bundleInspector.storage.report_record_spool import SpoolUnsupported

_JOB_ID = "journal-fixture-job"
_KEY = bytes(range(32))


def _finding(index):
    finding_id = f"finding-{index}"
    return Finding(
        id=finding_id,
        rule_id="journal-fixture",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"Raw finding {index}",
        extracted_value=f"raw-journal-value-{index}",
        evidence=Evidence(
            file_url=f"https://example.test/{index}.js",
            file_hash="a" * 64,
            line=index + 1,
            snippet=f"const value = 'raw-journal-value-{index}';",
        ),
        metadata={"raw": (b"\x00\xffjournal-bytes", [f"raw-journal-value-{index}"])},
        tags=["raw-fixture"],
        created_at=datetime(2026, 10, 1, tzinfo=timezone.utc),
        source_protection_intervals=(FindingSourceProtectionInterval(
            file_hash="a" * 64, codepoint_start=1, codepoint_end=3,
        ),),
        dashboard_join_context=DashboardFindingJoinContext(
            analysis_context_id="dashboard-context-" + "b" * 32,
            finding_ref="dashboard-finding-" + f"{index:032x}",
            finding_id=finding_id,
        ),
    )


def _tree(directory):
    return {
        str(path.relative_to(directory)): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in directory.rglob("*")
        if path.is_file()
    }


def test_raw_roundtrip_reopen_and_sequence_replays_are_independent(tmp_path):
    directory = tmp_path / "journal"
    originals = [_finding(index) for index in range(3)]
    journal = journal_module.AnalysisFindingJournal(
        directory, job_id=_JOB_ID, cipher=AESGCM(_KEY),
    )
    first_blocks = journal.append(iter(originals[:2]))
    findings = journal_module.JournalFindings(journal, first_blocks)
    first_snapshot = findings.blocks
    findings.extend(iter(originals[2:]))

    assert type(first_snapshot) is tuple
    assert findings.blocks[:len(first_snapshot)] == first_snapshot
    assert journal.count(first_snapshot) == 2
    assert journal.count(findings.blocks) == len(findings) == 3
    assert [finding.id for finding in findings] == [finding.id for finding in originals]
    assert [finding.id for finding in findings[1:]] == [finding.id for finding in originals[1:]]
    assert findings[-1].id == originals[-1].id

    before = _tree(directory)
    reopened = journal_module.AnalysisFindingJournal(
        directory, job_id=_JOB_ID, cipher=AESGCM(_KEY), existing_only=True,
    )
    replay = journal_module.JournalFindings(reopened, findings.blocks)
    for original, restored in zip(originals, replay, strict=True):
        assert type(restored) is Finding and restored is not original
        assert vars(restored) == vars(original)
        assert restored.source_protection_intervals == original.source_protection_intervals
        assert restored.dashboard_join_context == original.dashboard_join_context
        assert "__bundleinspector_redaction_proof" not in vars(restored)

    changed = replay[0]
    changed.metadata["raw"][1].append("consumer mutation")
    changed.tags.append("consumer mutation")
    assert replay[0].metadata == originals[0].metadata
    assert replay[0].tags == originals[0].tags
    assert _tree(directory) == before
    ciphertext = b"".join(content for content, _mtime in before.values())
    assert b"raw-journal-value" not in ciphertext
    assert b"journal-bytes" not in ciphertext


def test_pages_authenticate_before_yielding_and_reject_unsupported_state(tmp_path):
    directory = tmp_path / "journal"
    journal = journal_module.AnalysisFindingJournal(
        directory, job_id=_JOB_ID, cipher=AESGCM(_KEY),
    )
    blocks = journal.append([_finding(0), _finding(1)])
    assert len(blocks) == 1 and blocks[0].count == 2
    page = directory / (blocks[0].generation + ".block")
    original_bytes = page.read_bytes()

    foreign_job = journal_module.AnalysisFindingJournal(
        directory, job_id="other-job", cipher=AESGCM(_KEY), existing_only=True,
    )
    foreign_key = journal_module.AnalysisFindingJournal(
        directory, job_id=_JOB_ID, cipher=AESGCM(b"x" * 32), existing_only=True,
    )
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="authentication"):
        next(foreign_job.iter_findings(blocks))
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="authentication"):
        next(foreign_key.iter_findings(blocks))

    changed_descriptor = blocks[0].model_copy(update={"count": blocks[0].count + 1})
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="header"):
        next(journal.iter_findings([changed_descriptor]))
    damaged_bytes = original_bytes[:-1] + bytes([original_bytes[-1] ^ 1])
    page.write_bytes(damaged_bytes)
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="digest"):
        next(journal.iter_findings(blocks))
    matching_digest = blocks[0].model_copy(update={
        "sha256": hashlib.sha256(damaged_bytes).hexdigest(),
    })
    with pytest.raises(journal_module.AnalysisFindingIntegrityError, match="authentication"):
        next(journal.iter_findings([matching_digest]))
    page.write_bytes(original_bytes)

    proven = _finding(2)
    _mark_finding_redaction_proof(proven)
    proven_blocks = journal.append([proven])
    replayed = next(journal.iter_findings(proven_blocks))
    assert _has_finding_redaction_proof(replayed)
    replayed.extracted_value = "changed-after-proof"
    assert not _has_finding_redaction_proof(replayed)
    invalidated = next(journal.iter_findings(journal.append([replayed])))
    assert "__bundleinspector_redaction_proof" not in vars(invalidated)

    hidden_proof = _finding(2)
    hidden_proof.__dict__["__bundleinspector_redaction_proof"] = object()
    forged = next(journal.iter_findings(journal.append([hidden_proof])))
    assert not _has_finding_redaction_proof(forged)
    assert "__bundleinspector_redaction_proof" not in vars(forged)
    hidden_proof.__dict__["unsupported_extension"] = object()
    with pytest.raises(SpoolUnsupported, match="extension"):
        journal.append([hidden_proof])

    class CustomFinding(Finding):
        pass

    with pytest.raises(SpoolUnsupported, match="native findings"):
        journal.append([CustomFinding(**vars(_finding(2)))])

    calls = []

    class CustomValue:
        def __reduce__(self):
            calls.append("reduce")
            raise AssertionError("raw journal invoked an unsupported object hook")

    custom_metadata = _finding(2)
    custom_metadata.metadata = {"custom": CustomValue()}
    with pytest.raises(SpoolUnsupported):
        journal.append([custom_metadata])
    assert calls == []
    assert page.read_bytes() == original_bytes
    assert [finding.id for finding in journal.iter_findings(blocks)] == ["finding-0", "finding-1"]


def test_checkpoint_schema_exclusivity_and_existing_state_quota(tmp_path, monkeypatch):
    directory = tmp_path / "journal"
    journal = journal_module.AnalysisFindingJournal(
        directory, job_id=_JOB_ID, cipher=AESGCM(_KEY),
    )
    raw_finding = _finding(0)
    blocks = journal.append([raw_finding])
    legacy_finding = _finding(0)
    legacy_finding.metadata = {}
    for version in (1, 2):
        legacy = PipelineCheckpoint(
            schema_version=version, job_id=_JOB_ID, findings=[legacy_finding],
        )
        restored = PipelineCheckpoint.model_validate_json(legacy.model_dump_json())
        assert restored.schema_version == version
        assert restored.findings[0].extracted_value == legacy_finding.extracted_value
        assert restored.finding_blocks == []

    checkpoint = PipelineCheckpoint(
        schema_version=3, job_id=_JOB_ID, stage="parse", finding_blocks=blocks,
    )
    restored = PipelineCheckpoint.model_validate_json(checkpoint.model_dump_json())
    assert restored.finding_blocks == blocks and restored.findings == []
    invalid_descriptor = checkpoint.model_dump(mode="json")
    invalid_descriptor["finding_blocks"][0]["count"] = True
    with pytest.raises(ValidationError):
        PipelineCheckpoint.model_validate(invalid_descriptor)
    with pytest.raises(ValidationError, match="inline findings"):
        PipelineCheckpoint(
            schema_version=3, job_id=_JOB_ID, finding_blocks=blocks, findings=[legacy_finding],
        )
    with pytest.raises(ValidationError, match="schema v3"):
        PipelineCheckpoint(schema_version=2, job_id=_JOB_ID, finding_blocks=blocks)

    terminal = capture_terminal_analysis(Report(
        job_id=_JOB_ID,
        created_at=datetime(2026, 10, 1, tzinfo=timezone.utc),
        completed_at=datetime(2026, 10, 1, tzinfo=timezone.utc),
        config={"report_finalization": {"state": "presentation_only", "revision": "fixture"}},
    ))
    terminal_checkpoint = PipelineCheckpoint(
        schema_version=2, job_id=_JOB_ID, terminal_analysis_snapshot=terminal,
    )
    terminal_roundtrip = PipelineCheckpoint.model_validate_json(terminal_checkpoint.model_dump_json())
    assert terminal_roundtrip.terminal_analysis_snapshot == terminal
    with pytest.raises(ValidationError, match="schema v2"):
        PipelineCheckpoint(
            schema_version=3, job_id=_JOB_ID,
            finding_blocks=blocks, terminal_analysis_snapshot=terminal,
        )

    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        journal_module.AnalysisFindingJournal(
            missing, job_id=_JOB_ID, cipher=AESGCM(_KEY), existing_only=True,
        )
    assert not missing.exists()
    keyless = tmp_path / "keyless"
    with pytest.raises(TypeError, match="existing AESGCM cipher"):
        journal_module.AnalysisFindingJournal(keyless, job_id=_JOB_ID, cipher=None)
    assert not keyless.exists()

    page = directory / (blocks[0].generation + ".block")
    orphan_generation = "0" * 32 if blocks[0].generation != "0" * 32 else "1" * 32
    orphan = directory / (orphan_generation + ".block")
    orphan.write_bytes(page.read_bytes())
    before = {path.name: path.read_bytes() for path in directory.glob("*.block")}
    # One additional equal-sized page fits if either old or orphan bytes are omitted.
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 3 * blocks[0].size_bytes - 1)
    reopened = journal_module.AnalysisFindingJournal(
        directory, job_id=_JOB_ID, cipher=AESGCM(_KEY), existing_only=True,
    )
    assert next(reopened.iter_findings(blocks)).extracted_value == raw_finding.extracted_value
    # FIX-R4T3: a set that must hold exact copies (strict) still raises at the quota; an ordinary
    # append leaves the finding out and counts it, instead of ending the run.
    with pytest.raises(journal_module.AnalysisFindingLimitError, match="byte quota") as raised:
        reopened.append([raw_finding], record_limit_rule=False)
    assert raised.value.reason == journal_module.QUOTA_BYTES
    assert {path.name: path.read_bytes() for path in directory.glob("*.block")} == before
    assert reopened.append([raw_finding]) == []
    assert reopened.degradation_ledger.drain() == journal_module.AnalysisFindingDegradation(
        quota_dropped={journal_module.QUOTA_BYTES: 1},
    )
    assert {path.name: path.read_bytes() for path in directory.glob("*.block")} == before


def test_random_reader_snapshots_bounds_pages_cache_and_releases(tmp_path, monkeypatch):
    monkeypatch.setattr(journal_module, "_READER_CACHE_MAX_RECORDS", 16)
    monkeypatch.setattr(journal_module, "ANALYSIS_FINDING_BLOCK_MAX_RECORDS", 20)
    journal = journal_module.AnalysisFindingJournal(
        tmp_path / "journal", job_id=_JOB_ID, cipher=AESGCM(_KEY),
    )
    originals = [_finding(index) for index in range(23)]
    _mark_finding_redaction_proof(originals[0])
    findings = journal_module.JournalFindings(journal, journal.append(originals))
    assert [block.count for block in findings.blocks] == [20, 3]
    with pytest.raises(TypeError, match="native journal findings"):
        journal_module.AnalysisFindingReader(originals)

    reader = journal_module.AnalysisFindingReader(findings)
    loads = []
    authenticated_records = journal._authenticated_records

    def load(block):
        assert reader._records is None and reader._page_index is None
        loads.append(block.generation)
        return authenticated_records(block)

    monkeypatch.setattr(journal, "_authenticated_records", load)
    findings.append(_finding(23))
    with reader:
        first = reader.get(0)
        assert first is reader.get(0)
        assert _has_finding_redaction_proof(first)
        first_ref = weakref.ref(first)
        del first
        for index in range(1, 18):
            assert reader.get(index).id == originals[index].id
        assert first_ref() is None
        assert len(reader._cache) == 16
        assert len(loads) == 1

        budget = 3 * max(map(len, reader._records))
        monkeypatch.setattr(journal_module, "_READER_CACHE_MAX_BYTES", budget)
        assert reader.get(-1).id == originals[-1].id
        assert reader.get(0).id == originals[0].id
        assert _has_finding_redaction_proof(reader.get(0))
        assert reader.get(21).id == originals[21].id
        assert reader.get(19).id == originals[19].id
        assert len(loads) == 5
        assert len(reader._cache) <= 16
        assert reader._cache_bytes == sum(size for _finding, size in reader._cache.values())
        assert reader._cache_bytes <= budget
        for index in (23, -24):
            with pytest.raises(IndexError, match="out of range"):
                reader.get(index)
        with pytest.raises(TypeError, match="integer"):
            reader.get("0")
        cached_refs = [weakref.ref(finding) for finding, _size in reader._cache.values()]

    assert all(reference() is None for reference in cached_refs)
    assert reader._records is None and reader._page_index is None
    assert not reader._cache and reader._cache_bytes == 0
    assert reader._blocks == reader._ends == () and reader._journal is None
    reader.close()
    with pytest.raises(ValueError, match="closed"):
        reader.get(0)
    with pytest.raises(ValueError, match="closed"):
        with reader:
            pass
