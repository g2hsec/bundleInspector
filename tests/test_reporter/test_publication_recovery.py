"""WP-LSR-01 publication honesty and raw-free Tier-C regressions.

Every secret-shaped value in this module is synthetic test material and is not a credential.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from rich.console import Console

import bundleInspector.cli as cli_module
import bundleInspector.reporter.publication as publication_module
import bundleInspector.reporter.redaction as redaction_module
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.publication import (
    PublicationDegradedViewV1,
    PublicationFailureViewV1,
    PublicationPhase,
    SanitizedReportSnapshotV1,
    fail_publication_attempt,
    publication_result_for,
    sanitize_report_snapshot,
)
from bundleInspector.reporter.redaction import (
    REDACTED,
    SecretPatternBudgetExceeded,
    build_scalable_semantic_secret_index,
    build_semantic_secret_index,
)
from bundleInspector.reporter.redaction_spill import (
    DEFAULT_REDACTION_RESOURCE_ENVELOPE,
    LARGE_REDACTION_RESOURCE_ENVELOPE,
    AuthenticatedRedactionSpill,
    RedactionResourceEnvelopeV2,
    RedactionResourceExhausted,
    redaction_resource_envelope_for_profile,
)
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.atomic import atomic_publish_text
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _synthetic_over_budget_report(*, job_id: str, report_id: str) -> tuple[Report, list[str]]:
    synthetic_values: list[str] = []
    findings: list[Finding] = []
    for index in range(300):
        value = f"SYNTHETIC_PATTERN_{index:04d}_{'x' * 48}_{index:04d}"
        synthetic_values.append(value)
        finding = Finding(
            id=f"synthetic-pattern-{index:04d}",
            rule_id="secret-detector",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Synthetic publication pattern",
            evidence=Evidence(
                file_url="synthetic-publication-input.js",
                file_hash="0" * 64,
                line=index + 1,
            ),
            extracted_value=value,
            value_type="synthetic_test_pattern",
        )
        finding.mask_value()
        findings.append(finding)
    report = Report(id=report_id, job_id=job_id, findings=findings)
    finalize_report(report)
    report.compute_summary()
    return report, synthetic_values


@pytest.mark.parametrize(
    "fault_seam",
    ("candidate-enumeration", "dedup-sort", "shard-index-build", "scalar-scan"),
    ids=("candidate-enumeration", "dedup-sort", "shard-index-build", "scalar-scan"),
)
def test_injected_sanitization_boundary_failure_closes_raw_free(
    monkeypatch: pytest.MonkeyPatch,
    fault_seam: str,
) -> None:
    raw_canary = f"SYNTHETIC_{fault_seam.upper().replace('-', '_')}_CANARY_51E8"
    finding = Finding(
        id=f"{fault_seam}-finding",
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Synthetic publication fault",
        evidence=Evidence(
            file_url="synthetic-publication-fault.js",
            file_hash="5" * 64,
            line=1,
        ),
        extracted_value=raw_canary,
    )
    report = Report(
        id=f"{fault_seam}-report",
        job_id=f"{fault_seam}-job",
        findings=[finding],
    )

    def fail_boundary(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError(raw_canary)

    if fault_seam == "candidate-enumeration":
        monkeypatch.setattr(
            redaction_module,
            "build_semantic_secret_candidates",
            fail_boundary,
        )
    elif fault_seam == "dedup-sort":
        monkeypatch.setattr(redaction_module, "build_semantic_secret_index", fail_boundary)
    elif fault_seam == "shard-index-build":

        def force_scalable(*_args: object, **_kwargs: object) -> object:
            raise SecretPatternBudgetExceeded("count")

        def fail_scalable(*_args: object, **_kwargs: object) -> object:
            raise RedactionResourceExhausted("spill")

        monkeypatch.setattr(
            redaction_module,
            "build_semantic_secret_index",
            force_scalable,
        )
        monkeypatch.setattr(
            redaction_module,
            "build_scalable_semantic_secret_index",
            fail_scalable,
        )
    else:
        monkeypatch.setattr(redaction_module, "_redact_model_data", fail_boundary)

    if fault_seam == "shard-index-build":
        result = sanitize_report_snapshot(report)
        assert isinstance(result, PublicationDegradedViewV1)
        assert result.manifest.publication_state.value == "degraded"
        assert result.manifest.tier is not None and result.manifest.tier.value == "B"
    else:
        with pytest.raises(RuntimeError, match=raw_canary):
            sanitize_report_snapshot(report)
        result = publication_result_for(report)
        assert isinstance(result, PublicationFailureViewV1)
        assert result.manifest.publication_state.value == "failed"
        assert result.manifest.tier is not None and result.manifest.tier.value == "C"

    assert result.manifest.phase is PublicationPhase.SANITIZING
    assert not result.manifest.canonical
    assert not hasattr(result, "report")
    closed_payload = json.dumps(result.to_payload(requested_format="json"), sort_keys=True)
    assert raw_canary not in closed_payload


def test_snapshot_sealing_failure_closes_publication_attempt_raw_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "SYNTHETIC_SNAPSHOT_SEAL_FAILURE_CANARY_71C4"
    report = Report(
        id="snapshot-seal-failure-report",
        job_id="snapshot-seal-failure-job",
        seed_urls=[raw_canary],
        warnings=[raw_canary],
    )
    seal_calls = 0

    def fail_snapshot_sealing(
        raw_report: Report,
        sanitized_report: Report,
        **_kwargs: object,
    ) -> SanitizedReportSnapshotV1:
        nonlocal seal_calls
        seal_calls += 1
        assert raw_report is report
        assert sanitized_report is not report
        raise RuntimeError(raw_canary)

    monkeypatch.setattr(
        publication_module,
        "complete_sanitized_publication",
        fail_snapshot_sealing,
    )

    with pytest.raises(RuntimeError, match=raw_canary):
        sanitize_report_snapshot(report)

    assert seal_calls == 1
    failure = publication_result_for(report)
    assert isinstance(failure, PublicationFailureViewV1)
    assert failure.manifest.publication_state.value == "failed"
    assert failure.manifest.phase is PublicationPhase.SANITIZING
    assert failure.manifest.tier is not None and failure.manifest.tier.value == "C"
    assert failure.manifest.error_code is not None
    assert failure.manifest.error_code.value == "report_sanitization_failed"
    assert not failure.manifest.canonical
    assert not hasattr(failure, "report")
    closed_payload = json.dumps(failure.to_payload(requested_format="json"), sort_keys=True)
    assert raw_canary not in closed_payload


@pytest.mark.asyncio
async def test_over_budget_legacy_failure_publishes_tier_a_and_preserves_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = "wp-lsr-02-publication-job"
    principal = "local"
    repository = JobRepository(tmp_path / "cache")
    job_path, owned = repository.prepare_job(job_id, principal, create=True)
    assert owned and job_path is not None
    store = FindingStore(job_path)

    previous = Report(id="previous-canonical-report", job_id=job_id)
    finalize_report(previous)
    previous.compute_summary()
    await store.store_report(previous)
    before = await repository.get_report_snapshot(job_id, principal, previous.id)
    assert before is not None

    candidate, synthetic_values = _synthetic_over_budget_report(
        job_id=job_id,
        report_id="over-budget-candidate",
    )
    with pytest.raises(SecretPatternBudgetExceeded) as old_failure:
        build_semantic_secret_index((value, REDACTED) for value in synthetic_values)
    assert old_failure.value.kind == "bytes"

    stored_path = await store.store_report(candidate)
    publication = publication_result_for(candidate)
    assert isinstance(publication, SanitizedReportSnapshotV1)
    assert publication.manifest.tier.value == "A"

    sanitizer_calls = 0

    def forbidden_resanitization(*_args: object, **_kwargs: object) -> Report:
        nonlocal sanitizer_calls
        sanitizer_calls += 1
        raise AssertionError("admitted rendering must not enter raw sanitization")

    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_resanitization)
    artifact = DashboardReporter().generate_publication(publication)

    assert sanitizer_calls == 0
    assert all(value not in artifact for value in synthetic_values)
    assert all(value not in stored_path.read_text(encoding="utf-8") for value in synthetic_values)

    committed = await repository.get_report(job_id, principal, candidate.id)
    assert committed is not None
    assert await store.list_reports() == [candidate.id, previous.id]
    after = await repository.get_report_snapshot(job_id, principal, previous.id)
    assert after is not None
    assert after[0].id == previous.id
    assert after[1] == before[1]
    restarted = JobRepository(tmp_path / "cache")
    assert await restarted.get_report(job_id, principal, candidate.id) is not None
    restarted_previous = await restarted.get_report_snapshot(job_id, principal, previous.id)
    assert restarted_previous is not None and restarted_previous[1] == before[1]


@pytest.mark.asyncio
async def test_spill_exhaustion_writes_raw_free_tier_b_without_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = "wp-lsr-02-tier-b-job"
    principal = "local"
    repository = JobRepository(tmp_path / "cache")
    job_path, owned = repository.prepare_job(job_id, principal, create=True)
    assert owned and job_path is not None
    store = FindingStore(job_path)
    previous = Report(id="previous-tier-a", job_id=job_id)
    finalize_report(previous)
    previous.compute_summary()
    await store.store_report(previous)
    before = await repository.get_report_snapshot(job_id, principal, previous.id)
    assert before is not None

    candidate, synthetic_values = _synthetic_over_budget_report(
        job_id=job_id,
        report_id="degraded-candidate",
    )
    constrained = RedactionResourceEnvelopeV2(
        max_resident_bytes=16 * 1024,
        max_spill_bytes=16 * 1024,
    )
    monkeypatch.setattr(
        redaction_module,
        "DEFAULT_REDACTION_RESOURCE_ENVELOPE",
        constrained,
    )
    with pytest.raises(RedactionResourceExhausted) as exhausted:
        await store.store_report(candidate)
    assert exhausted.value.kind == "spill"
    degraded = publication_result_for(candidate)
    assert isinstance(degraded, PublicationDegradedViewV1)

    sanitizer_calls = 0

    def forbidden_resanitization(*_args: object, **_kwargs: object) -> Report:
        nonlocal sanitizer_calls
        sanitizer_calls += 1
        raise AssertionError("Tier-B rendering must not enter raw sanitization")

    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_resanitization)
    artifact_path = tmp_path / "publication-degraded.html"
    artifact = DashboardReporter().generate_publication(degraded)
    atomic_publish_text(artifact_path, artifact)
    observable = artifact_path.read_text(encoding="utf-8")

    assert sanitizer_calls == 0
    assert "bundleinspector_publication_degraded" in observable
    assert '"tier": "B"' in observable
    assert '"canonical_report": false' in observable
    assert '"dashboard": false' in observable
    assert '"mcp": false' in observable
    assert '"source": false' in observable
    assert '"findings": false' in observable
    assert "bundleInspector-report-data" not in observable
    assert all(value not in observable for value in synthetic_values)
    assert await repository.get_report(job_id, principal, candidate.id) is None
    assert await store.list_reports() == [previous.id]
    after = await repository.get_report_snapshot(job_id, principal, previous.id)
    assert after is not None and after[1] == before[1]
    restarted = JobRepository(tmp_path / "cache")
    assert await restarted.get_report(job_id, principal, candidate.id) is None
    restarted_previous = await restarted.get_report_snapshot(job_id, principal, previous.id)
    assert restarted_previous is not None and restarted_previous[1] == before[1]



def test_cli_tier_b_is_nonzero_raw_free_and_never_prints_complete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report, synthetic_values = _synthetic_over_budget_report(
        job_id="wp-lsr-02-tier-b-cli-job",
        report_id="wp-lsr-02-tier-b-cli-report",
    )
    constrained = RedactionResourceEnvelopeV2(
        max_resident_bytes=16 * 1024,
        max_spill_bytes=16 * 1024,
    )
    degraded = sanitize_report_snapshot(report, resource_envelope=constrained)
    assert isinstance(degraded, PublicationDegradedViewV1)

    async def degraded_scan(*_args: object, **_kwargs: object) -> Report:
        return report

    def forbidden_resanitization(*_args: object, **_kwargs: object) -> Report:
        raise AssertionError("Tier-B rendering must not enter raw sanitization")

    monkeypatch.setattr(cli_module, "_run_scan", degraded_scan)
    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_resanitization)
    cli_artifact = tmp_path / "tier-b-cli.html"
    config_path = tmp_path / "tier-b-config.json"
    config_path.write_text(
        json.dumps(
            {
                "cache_dir": str(tmp_path / "cli-cache"),
                "output": {"format": "html", "output_file": str(cli_artifact)},
            }
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--config",
            str(config_path),
            "--quiet",
            "--no-headless",
        ],
    )
    cli_observable = result.output + result.stderr + cli_artifact.read_text(encoding="utf-8")
    assert result.exit_code == 1
    assert "Analysis complete; report publication failed" in result.output
    assert "Complete" not in result.output
    assert all(value not in cli_observable for value in synthetic_values)
    assert not list((tmp_path / "cli-cache").rglob("*.json"))


@pytest.mark.parametrize("reverse", (False, True))
def test_scalable_shards_preserve_global_order_overlap_and_mask_closure(reverse: bool) -> None:
    entries = [
        ("alpha", "mask_contains_beta"),
        ("alphabet", "LONG_MASK"),
        ("beta", "BETA_MASK"),
        ("charlie", "CHARLIE_MASK"),
        ("alpha", "ZZZ_DUPLICATE_MASK"),
    ]
    if reverse:
        entries.reverse()
    legacy = build_semantic_secret_index(entries, retain_exact_masks=True)
    scalable = build_scalable_semantic_secret_index(entries)
    assert scalable
    assert scalable.shard_count >= 3
    try:
        for scalar in (
            "alphabet alpha beta charlie",
            "prefix-alpha-suffix",
            "nothing-to-redact",
            "alphabetbeta",
        ):
            assert scalable.replace(scalar) == legacy.replace(scalar)
        for raw, _masked in entries:
            assert scalable.mask_for_exact(raw) == legacy.mask_for_exact(raw)
    finally:
        scalable.close()


def test_scalable_index_releases_intermediate_spill_before_final_shards() -> None:
    envelope = RedactionResourceEnvelopeV2(
        max_resident_bytes=16 * 1024,
        max_spill_bytes=750_000,
    )

    def entries() -> object:
        for index in range(1_000):
            prefix = f"SYNTHETIC_SCALE_{index:06d}_"
            yield prefix + ("x" * (105 - len(prefix))), "MASKED_SCALE_VALUE"

    scalable = build_scalable_semantic_secret_index(entries(), envelope=envelope)
    assert scalable
    try:
        assert scalable.shard_count > 1
        assert 0 < scalable.peak_spill_bytes <= envelope.max_spill_bytes
        assert scalable.peak_spill_files > scalable.shard_count
    finally:
        scalable.close()


def test_scalable_matcher_loads_each_relevant_shard_once_per_pass(monkeypatch) -> None:
    envelope = RedactionResourceEnvelopeV2(
        max_resident_bytes=16 * 1024,
        max_spill_bytes=2 * 1024 * 1024,
    )
    entries = tuple(
        (f"SYNTHETIC_SHARED_PREFIX_{index:04d}_" + "x" * 80, "MASK")
        for index in range(400)
    )
    scalable = build_scalable_semantic_secret_index(entries, envelope=envelope)
    assert scalable
    assert scalable.shard_count > 1
    index_type = type(scalable)
    original_load = index_type._load
    loads: dict[int, int] = {}

    def counted_load(self, ordinal):
        loads[ordinal] = loads.get(ordinal, 0) + 1
        return original_load(self, ordinal)

    monkeypatch.setattr(index_type, "_load", counted_load)
    try:
        subject = entries[len(entries) // 2][0]
        assert scalable.replace(f"before {subject} after") == "before MASK after"
        assert loads
        assert len(loads) < scalable.shard_count
        # replace performs one match pass and one post-mask collision pass.
        assert max(loads.values()) <= 2
    finally:
        scalable.close()


def test_large_profile_only_expands_bounded_spill_capacity() -> None:
    desktop = redaction_resource_envelope_for_profile("desktop")
    large = redaction_resource_envelope_for_profile("large")

    assert desktop is DEFAULT_REDACTION_RESOURCE_ENVELOPE
    assert large is LARGE_REDACTION_RESOURCE_ENVELOPE
    assert large.max_spill_bytes == 128 * 1024 * 1024
    assert large.max_spill_bytes > desktop.max_spill_bytes
    assert large.max_resident_bytes == desktop.max_resident_bytes
    assert large.max_index_entries == desktop.max_index_entries
    assert large.max_single_pattern_bytes == desktop.max_single_pattern_bytes
    assert large.max_variant_expansion_per_subject == desktop.max_variant_expansion_per_subject
    assert large.max_scalar_bytes_per_section == desktop.max_scalar_bytes_per_section
    assert large.max_publication_wall_seconds == desktop.max_publication_wall_seconds
    with pytest.raises(ValueError, match="unknown redaction capacity profile"):
        redaction_resource_envelope_for_profile("unlimited")


def test_secret_shard_writer_closes_paused_source_on_write_failure() -> None:
    source_closed = False

    def pairs() -> object:
        nonlocal source_closed
        try:
            yield "alpha", "MASK"
            yield "beta", "MASK"
        finally:
            source_closed = True

    class FailingWorkspace:
        envelope = RedactionResourceEnvelopeV2()

        @staticmethod
        def write_chunk(*_args: object, **_kwargs: object) -> None:
            raise RedactionResourceExhausted("spill")

    with pytest.raises(RedactionResourceExhausted, match="spill"):
        redaction_module._write_secret_shards(FailingWorkspace(), pairs())
    assert source_closed


@pytest.mark.parametrize("fault", ("tamper", "truncate", "wrong_key"))
def test_authenticated_spill_fails_closed_and_cleans_up(
    fault: str,
    tmp_path: Path,
) -> None:
    del tmp_path  # pytest-owned path is intentionally not used for raw spill material
    envelope = RedactionResourceEnvelopeV2()
    spill = AuthenticatedRedactionSpill(envelope)
    root = spill.root
    chunk = spill.write_chunk(
        (("SYNTHETIC_SPILL_CANARY", "MASK"),),
        logical_bytes=30,
    )
    encoded = chunk.path.read_bytes()
    assert b"SYNTHETIC_SPILL_CANARY" not in encoded
    if fault == "tamper":
        damaged = bytearray(encoded)
        damaged[-1] ^= 1
        chunk.path.write_bytes(damaged)
    elif fault == "truncate":
        chunk.path.write_bytes(encoded[:-1])
    else:
        spill._cipher = AESGCM(os.urandom(32))
    try:
        with pytest.raises(RedactionResourceExhausted) as failure:
            tuple(spill.iter_chunk(chunk))
        assert failure.value.kind == "integrity"
    finally:
        spill.cleanup()
    assert not root.exists()


def test_authenticated_spill_quota_fails_closed_without_residue() -> None:
    envelope = RedactionResourceEnvelopeV2(
        max_resident_bytes=16 * 1024,
        max_spill_bytes=16 * 1024,
    )
    spill = AuthenticatedRedactionSpill(envelope)
    root = spill.root
    try:
        with pytest.raises(RedactionResourceExhausted) as failure:
            spill.write_chunk((("x" * 16_300, ""),), logical_bytes=16_300)
        assert failure.value.kind == "spill"
        assert not list(root.iterdir())
    finally:
        spill.cleanup()
    assert not root.exists()


@pytest.mark.parametrize(
    "reporter",
    (
        DashboardReporter(secret_visible_chars=2),
        JSONReporter(secret_visible_chars=2),
        SARIFReporter(secret_visible_chars=2),
    ),
    ids=("html", "json", "sarif"),
)
def test_below_limit_typed_snapshot_retains_legacy_renderer_semantics(reporter) -> None:
    synthetic_value = "SYNTHETIC_BELOW_LIMIT_VALUE_0123456789"
    finding = Finding(
        id="below-limit-finding",
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Synthetic below-limit pattern",
        evidence=Evidence(
            file_url="synthetic.js",
            file_hash="1" * 64,
            line=1,
            snippet=f'const value = "{synthetic_value}";',
        ),
        extracted_value=synthetic_value,
    )
    report = Report(id="below-limit-report", findings=[finding])
    before = report.model_dump(mode="python")

    legacy = reporter.generate(report)
    snapshot = sanitize_report_snapshot(report, visible_chars=2)
    assert isinstance(snapshot, SanitizedReportSnapshotV1)
    typed = reporter.generate_publication(snapshot)

    assert typed == legacy
    assert synthetic_value not in typed
    assert report.model_dump(mode="python") == before


def test_cli_tier_c_is_nonzero_raw_free_and_never_prints_complete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "PRIVATE_PUBLICATION_FAILURE_CANARY_8F21"
    report = Report(
        id="failed-publication-report",
        job_id="failed-publication-job",
        seed_urls=[raw_canary],
        warnings=[raw_canary],
    )
    failure = fail_publication_attempt(
        report,
        phase=PublicationPhase.SANITIZING,
        exc=RuntimeError(raw_canary),
    )
    assert isinstance(failure, PublicationFailureViewV1)

    async def failed_scan(*_args: object, **_kwargs: object) -> Report:
        return report

    def forbidden_resanitization(*_args: object, **_kwargs: object) -> Report:
        raise AssertionError(raw_canary)

    monkeypatch.setattr(cli_module, "_run_scan", failed_scan)
    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_resanitization)
    output_path = tmp_path / "tier-c.html"
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "cache_dir": str(tmp_path / "cache"),
                "output": {"format": "html", "output_file": str(output_path)},
            }
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--config",
            str(config_path),
            "--quiet",
            "--no-headless",
        ],
    )

    artifact = output_path.read_text(encoding="utf-8")
    observable = result.output + artifact
    assert result.exit_code == 1
    assert "Analysis complete; report publication failed" in result.output
    assert "Complete" not in result.output
    assert raw_canary not in observable
    assert '"canonical_report": false' in artifact
    assert '"mcp": false' in artifact
    assert not list((tmp_path / "cache").rglob("*.json"))


@pytest.mark.parametrize("command", ("scan", "analyze"))
def test_cli_prints_complete_only_after_requested_output_commit(
    command: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = io.StringIO()
    monkeypatch.setattr(
        cli_module,
        "console",
        Console(file=output, force_terminal=False, color_system=None),
    )

    async def completed_analysis(*_args: object, **_kwargs: object) -> Report:
        return Report(id=f"{command}-completed-report")

    if command == "scan":
        monkeypatch.setattr(cli_module, "_run_scan", completed_analysis)
        args = [
            "scan",
            "https://example.com",
            "--no-headless",
            "--no-banner",
        ]
    else:
        monkeypatch.setattr(cli_module, "_run_local_analysis", completed_analysis)
        source_dir = tmp_path / "bundle"
        source_dir.mkdir()
        args = ["analyze", str(source_dir), "--no-banner"]

    committed: list[Path] = []

    def commit(path: Path, _payload: str) -> None:
        assert "Complete" not in output.getvalue()
        committed.append(Path(path))

    monkeypatch.setattr(cli_module, "atomic_publish_text", commit)
    output_path = tmp_path / f"{command}.json"
    result = CliRunner().invoke(
        cli_module.main,
        [*args, "--format", "json", "--output", str(output_path)],
    )

    assert result.exit_code == 0, result.output
    assert committed == [output_path]
    assert "Complete" in output.getvalue()
