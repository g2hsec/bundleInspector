from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from enum import Enum
from pathlib import Path
from typing import Literal

import pytest
from pydantic import BaseModel

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter.redaction import (
    REDACTED,
    SecretPatternBudgetExceeded,
    sanitize_checkpoint_copy,
    sanitize_finding_copy,
    sanitize_report_copy,
)
from bundleInspector.storage import (
    atomic as atomic_module,
)
from bundleInspector.storage import (
    finding_store as finding_store_module,
)
from bundleInspector.storage import (
    source_redaction_authority as authority_module,
)
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import (
    FindingStore,
    ReportHeadIntegrityError,
    load_existing_report_head_key,
)
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Confidence,
    DashboardAnalysisJoinContext,
    DashboardFindingJoinContext,
    Evidence,
    Finding,
    JSAsset,
    PipelineCheckpoint,
    Report,
    Severity,
    SourceRedactionAuthority,
)
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
    prepare_sanitized_source_redaction_authority,
    prepare_source_redaction_authority,
    recover_source_redaction_index,
    sign_prepared_source_redaction_authority,
    validate_source_redaction_authority,
)
from tests.fixtures.legacy_source_authority import legacy_authority

_JOB_ID = "authority-job"
_PRINCIPAL = "authority-owner"
_REPORT_ID = "authority-report"
_SECRET = "A1b2C3d4E5f6G7h8"
_OTHER_SECRET = "Z9y8X7w6V5u4T3s2"


async def _store_asset(
    job_path: Path,
    *,
    asset_id: str,
    url: str,
    original: bytes,
    normalized: bytes,
) -> JSAsset:
    store = ArtifactStore(job_path / "artifacts")
    original_hash, _ = await store.store_js(original, url)
    normalized_hash, _ = await store.store_js(normalized, url)
    asset = JSAsset(
        id=asset_id,
        url=url,
        content_hash=original_hash,
        normalized_hash=normalized_hash,
        content=normalized,
        size=len(normalized),
        parse_success=True,
    )
    await store.store_asset_meta(asset)
    return asset


def _secret_finding(
    *,
    finding_id: str,
    asset: JSAsset,
    line: int = 1,
    column: int | None = None,
    secret: str = _SECRET,
) -> Finding:
    text = asset.content.decode("utf-8")
    lines = text.splitlines(keepends=True)
    selected = lines[line - 1] if 1 <= line <= len(lines) else ""
    raw_column = selected.find(secret)
    evidence_column = max(0, raw_column - 1) if column is None else column
    return Finding(
        id=finding_id,
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="arbitrary detected secret",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=line,
            column=evidence_column,
        ),
        extracted_value=secret,
        masked_value="[MASKED]",
        metadata={
            "static_composed": False,
            "resolved_match_start": 0,
            "resolved_match_end": len(secret),
        },
    )


def _structural_sanitizer_finding(
    secret: str,
) -> tuple[Finding, str, str]:
    free_text = f"FREE::{secret}::TEXT"
    nested_text = f"NESTED::{secret}::TEXT"
    finding = Finding(
        id=f"{secret}-finding",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title=free_text,
        description=nested_text,
        evidence=Evidence(
            file_url=f"https://example.test/{secret}.js",
            file_hash="a" * 64,
            line=7,
            column=3,
            snippet=nested_text,
        ),
        extracted_value=secret,
        masked_value="[MASKED]",
        tags=[free_text],
        metadata={
            "free_text": free_text,
            "nested": {"token": secret, "note": nested_text},
        },
    )
    return finding, free_text, nested_text


def _assert_structurally_sanitized_finding(
    sanitized: Finding,
    original: Finding,
    *,
    secret: str,
    free_text: str,
    nested_text: str,
) -> None:
    assert sanitized.id == original.id
    assert sanitized.rule_id == original.rule_id
    assert sanitized.category == original.category
    assert sanitized.severity == original.severity
    assert sanitized.confidence == original.confidence
    assert sanitized.created_at == original.created_at
    assert sanitized.evidence.file_url == original.evidence.file_url
    assert sanitized.evidence.file_hash == original.evidence.file_hash
    assert sanitized.evidence.line == original.evidence.line
    assert sanitized.evidence.column == original.evidence.column
    assert sanitized.extracted_value == sanitized.masked_value
    assert sanitized.extracted_value == secret

    masked_values = (
        sanitized.title,
        sanitized.description,
        sanitized.tags[0],
        sanitized.evidence.snippet,
        sanitized.metadata["free_text"],
        sanitized.metadata["nested"]["note"],
    )
    for masked_text in masked_values:
        assert masked_text in {free_text, nested_text}
        assert f"::{secret}::" in masked_text
    nested_secret = sanitized.metadata["nested"]["token"]
    assert isinstance(nested_secret, str)
    assert nested_secret == secret


def _structural_sanitizer_checkpoint(
    secret: str,
) -> tuple[PipelineCheckpoint, str, str]:
    finding, free_text, nested_text = _structural_sanitizer_finding(secret)
    checkpoint = PipelineCheckpoint(
        job_id=f"{secret}-checkpoint-job",
        seed_urls=[finding.evidence.file_url],
        stage="analyze",
        asset_hashes=[finding.evidence.file_hash],
        findings=[finding],
        stage_state={
            "free_text": free_text,
            "nested": {"token": secret, "note": nested_text},
        },
    )
    return checkpoint, free_text, nested_text


async def _owned_store(tmp_path: Path) -> tuple[JobRepository, Path, FindingStore]:
    repository = JobRepository(tmp_path)
    repository.register_owner(_JOB_ID, _PRINCIPAL)
    job_path = tmp_path / _JOB_ID
    return repository, job_path, FindingStore(job_path)


async def _cross_binding_reports(
    job_path: Path,
) -> tuple[bytes, Report, Report]:
    source = (
        f"const first = '{_SECRET}'; const second = '{_OTHER_SECRET}';\n"
    ).encode()
    asset = await _store_asset(
        job_path,
        asset_id="asset-cross-binding",
        url="https://example.test/cross-binding.js",
        original=source,
        normalized=source,
    )

    def report_for(secret: str) -> Report:
        finding = _secret_finding(
            finding_id="same-finding-id",
            asset=asset,
            secret=secret,
        )
        return Report(
            id=_REPORT_ID,
            job_id=_JOB_ID,
            assets=[asset.model_copy(deep=True)],
            findings=[finding],
        )

    return source, report_for(_SECRET), report_for(_OTHER_SECRET)


def _mint_sanitized_authority(
    report: Report,
    key: bytes,
) -> tuple[Report, SourceRedactionAuthority]:
    sanitized, prepared = prepare_sanitized_source_redaction_authority(report)
    authority = sign_prepared_source_redaction_authority(prepared, key)
    assert authority is not None
    sanitized.source_redaction_authority = authority
    return sanitized, authority






async def test_raw_proof_cannot_bind_a_different_committed_secret_subject(
    tmp_path: Path,
) -> None:
    _repository, job_path, _finding_store = await _owned_store(tmp_path)
    _source, raw_a, raw_b = await _cross_binding_reports(job_path)
    committed_a = sanitize_report_copy(raw_a)

    with pytest.raises(TypeError, match="commitment_report"):
        build_source_redaction_authority(
            raw_b,
            b"x" * 32,
            commitment_report=committed_a,
        )


async def test_external_same_coordinate_commitment_cannot_enter_builder_api(
    tmp_path: Path,
) -> None:
    _repository, job_path, _finding_store = await _owned_store(tmp_path)
    _source, raw_a, raw_b = await _cross_binding_reports(job_path)
    committed_a = sanitize_report_copy(raw_a)
    committed_a.findings[0].evidence.column = raw_b.findings[0].evidence.column

    with pytest.raises(TypeError, match="commitment_report"):
        build_source_redaction_authority(
            raw_b,
            b"x" * 32,
            commitment_report=committed_a,
        )




def test_low_level_authority_minting_is_not_a_supported_export() -> None:
    assert "prepare_source_redaction_authority" not in authority_module.__all__
    assert "sign_prepared_source_redaction_authority" not in authority_module.__all__
    assert "build_source_redaction_authority" not in authority_module.__all__




async def test_store_report_snapshots_caller_before_authority_await(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    source, raw_a, raw_b = await _cross_binding_reports(job_path)
    entered = threading.Event()
    release = threading.Event()
    original_prepare = finding_store_module.prepare_sanitized_source_redaction_authority

    def paused_prepare(
        report: Report,
        **options: bool,
    ):
        entered.set()
        if not release.wait(timeout=5):
            raise AssertionError("authority preparation was not released")
        return original_prepare(report, **options)

    monkeypatch.setattr(
        finding_store_module,
        "prepare_sanitized_source_redaction_authority",
        paused_prepare,
    )
    task = asyncio.create_task(finding_store.store_report(raw_a))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        raw_a.findings[:] = [raw_b.findings[0].model_copy(deep=True)]
    finally:
        release.set()
    report_path = await task
    payload = report_path.read_bytes()
    assert json.loads(payload)["findings"][0]["extracted_value"] == _SECRET
    assert json.loads(payload)["findings"][0]["extracted_value"] != _OTHER_SECRET

    stored = await FindingStore(job_path).get_report(_REPORT_ID)
    key = load_existing_report_head_key(job_path)
    assert stored is not None and stored.source_redaction_authority is None
    assert key is not None

    async def exact_reader(content_hash: str, content_size: int) -> bytes | None:
        assert content_hash == hashlib.sha256(source).hexdigest()
        assert content_size == len(source)
        return source

    recovered = await recover_source_redaction_index(stored, key, exact_reader)
    assert recovered is not None
    redacted = recovered.replace(source.decode("utf-8"))
    assert redacted == source.decode("utf-8")
    assert _OTHER_SECRET in redacted


@pytest.mark.parametrize("hook_kind", ("class", "enum", "type-hash"))
async def test_store_snapshot_never_executes_arbitrary_class_hooks(
    tmp_path: Path,
    hook_kind: str,
) -> None:
    class ClassHookBomb:
        @property
        def __class__(self) -> type[object]:
            raise RuntimeError("SNAPSHOT_CLASS_HOOK")

    class EnumValueBomb(Enum):
        MEMBER = "value"

        @property
        def value(self) -> str:
            raise RuntimeError("ENUM_VALUE_HOOK")

    class HashBombMeta(type):
        def __hash__(cls) -> int:
            raise RuntimeError("TYPE_HASH_HOOK")

    class TypeHashBomb(metaclass=HashBombMeta):
        pass

    _repository, job_path, finding_store = await _owned_store(tmp_path)
    if hook_kind == "class":
        bomb = ClassHookBomb()
    elif hook_kind == "enum":
        bomb = EnumValueBomb.MEMBER
    else:
        bomb = TypeHashBomb()
    report = Report(
        id=f"snapshot-{hook_kind}-hook",
        job_id=_JOB_ID,
        config={"bomb": bomb},
    )

    await finding_store.store_report(report)
    restored = await FindingStore(job_path).get_report(report.id)

    assert restored is not None
    assert restored.config["bomb"] == REDACTED


@pytest.mark.parametrize("surface", ("unknown-leaf", "excluded-contexts"))
async def test_store_snapshot_freezes_unknown_and_excluded_fields_before_worker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    class MutableLeaf(BaseModel):
        value: str

    _repository, job_path, finding_store = await _owned_store(tmp_path)
    leaf = MutableLeaf(value="before-snapshot")
    finding = Finding(
        id="snapshot-finding",
        rule_id="snapshot.rule",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value="/api/items",
        metadata={"leaf": leaf} if surface == "unknown-leaf" else {},
    )
    report = Report(
        id="snapshot-excluded-fields",
        job_id=_JOB_ID,
        findings=[finding],
    )
    assert provision_dashboard_join_context(report)
    analysis_context = report.dashboard_join_context
    finding_context = finding.dashboard_join_context
    assert isinstance(analysis_context, DashboardAnalysisJoinContext)
    assert isinstance(finding_context, DashboardFindingJoinContext)
    original_analysis_ref = analysis_context.analysis_ref
    original_finding_ref = finding_context.finding_ref

    entered = threading.Event()
    release = threading.Event()
    original_prepare = (
        finding_store_module.prepare_sanitized_source_redaction_authority
    )

    def paused_prepare(snapshot: Report, **options: bool):
        entered.set()
        if not release.wait(timeout=5):
            raise AssertionError("storage snapshot worker was not released")
        return original_prepare(snapshot, **options)

    monkeypatch.setattr(
        finding_store_module,
        "prepare_sanitized_source_redaction_authority",
        paused_prepare,
    )
    task = asyncio.create_task(finding_store.store_report(report))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        if surface == "unknown-leaf":
            leaf.value = "after-snapshot"
        else:
            object.__setattr__(
                analysis_context,
                "analysis_ref",
                f"dashboard-analysis-{'f' * 32}",
            )
            object.__setattr__(
                finding_context,
                "finding_ref",
                f"dashboard-finding-{'e' * 32}",
            )
    finally:
        release.set()
    await task

    restored = await FindingStore(job_path).get_report(report.id)
    assert restored is not None
    if surface == "unknown-leaf":
        assert restored.findings[0].metadata["leaf"] == REDACTED
    else:
        assert restored.dashboard_join_context is not None
        assert restored.dashboard_join_context.analysis_ref == original_analysis_ref
        assert restored.findings[0].dashboard_join_context is not None
        assert (
            restored.findings[0].dashboard_join_context.finding_ref
            == original_finding_ref
        )


async def test_store_snapshot_strips_authority_subclass_copy_hooks(
    tmp_path: Path,
) -> None:
    class AuthorityCopyBomb(SourceRedactionAuthority):
        def model_copy(self, *args: object, **kwargs: object):
            del args, kwargs
            raise RuntimeError("AUTHORITY_MODEL_COPY_HOOK")

    _repository, job_path, finding_store = await _owned_store(tmp_path)
    _source, raw_report, _other_report = await _cross_binding_reports(job_path)
    await finding_store.store_report(raw_report)
    restored = await FindingStore(job_path).get_report(raw_report.id)
    assert restored is not None
    assert restored.source_redaction_authority is None
    restored.source_redaction_authority = AuthorityCopyBomb.model_validate(
        legacy_authority("v1").model_dump(mode="python"),
    )

    direct = prepare_source_redaction_authority(restored)
    sanitized, prepared = prepare_sanitized_source_redaction_authority(
        restored,
    )
    assert direct is None
    assert sanitized.source_redaction_authority is None
    assert prepared is None

    await finding_store.store_report(restored)
    stored_again = await FindingStore(job_path).get_report(raw_report.id)
    key = load_existing_report_head_key(job_path)

    assert stored_again is not None
    assert stored_again.source_redaction_authority is None
    assert key is not None
    assert not validate_source_redaction_authority(stored_again, key)


async def test_store_snapshot_closes_exact_container_cycles_before_expansion(
    tmp_path: Path,
) -> None:
    cycle: list[object] = []
    cycle.extend((cycle, cycle))
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    report = Report(
        id="snapshot-container-cycle",
        job_id=_JOB_ID,
        config={"cycle": cycle},
    )

    snapshot = finding_store_module.snapshot_report_for_storage(report)
    assert snapshot.config["cycle"] == REDACTED

    await finding_store.store_report(report)
    restored = await FindingStore(job_path).get_report(report.id)

    assert restored is not None
    assert restored.config["cycle"] == REDACTED


async def test_store_snapshot_closes_top_level_config_cycle_to_valid_mapping(
    tmp_path: Path,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    report = Report(
        id="snapshot-top-level-config-cycle",
        job_id=_JOB_ID,
        config={},
    )
    report.config["self"] = report.config

    await finding_store.store_report(report)
    restored = await FindingStore(job_path).get_report(report.id)

    assert restored is not None
    assert isinstance(restored.config, dict)
    assert restored.config == {"self": REDACTED}


@pytest.mark.parametrize(
    "boundary",
    ["assets", "provenance", "declared-bytes"],
)
def test_authority_work_admission_precedes_report_copy(
    monkeypatch: pytest.MonkeyPatch,
    boundary: Literal["assets", "provenance", "declared-bytes"],
) -> None:
    source = f"const token = '{_SECRET}';\n".encode()
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="precopy-admission-asset",
        url="https://example.test/precopy-admission.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    report = Report(
        id="precopy-admission-report",
        job_id=_JOB_ID,
        assets=[asset],
        findings=[_secret_finding(finding_id="precopy-secret", asset=asset)],
    )
    if boundary == "assets":
        object.__setattr__(report, "assets", [asset] * 4097)
    elif boundary == "provenance":
        object.__setattr__(
            asset,
            "provenance",
            [AssetProvenance(url="")] * 16_385,
        )
    else:
        object.__setattr__(asset, "size", 64 * 1024 * 1024 + 1)

    def forbidden_copy(*_args: object, **_kwargs: object) -> Report:
        raise AssertionError("authority admission copied an over-cap report")

    monkeypatch.setattr(Report, "model_copy", forbidden_copy)
    assert prepare_source_redaction_authority(report) is None


def test_total_finding_cap_rejects_before_iteration_or_materialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nonsecret = Finding(
        id="ordinary",
        rule_id="ordinary.config",
        category=Category.CONFIG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="ordinary configuration",
        extracted_value="ordinary",
        evidence=Evidence(
            file_url="https://example.test/ordinary.js",
            file_hash="0" * 64,
            line=1,
            column=0,
        ),
    )

    class NoIteration(list[Finding]):
        def __iter__(self):
            raise AssertionError("over-cap findings were iterated")

    report = Report(id="finding-cap-report", job_id=_JOB_ID)
    object.__setattr__(report, "findings", NoIteration([nonsecret] * 4097))

    def forbidden_copy(*_args: object, **_kwargs: object) -> Report:
        raise AssertionError("over-cap findings were copied")

    monkeypatch.setattr(Report, "model_copy", forbidden_copy)
    assert prepare_source_redaction_authority(report) is None






async def test_authority_ineligible_store_uses_one_snapshot_and_worker_derivation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    report = Report(id="authority-ineligible", job_id=_JOB_ID)
    original_snapshot = finding_store_module.snapshot_report_for_storage
    report_snapshot_calls = 0

    def tracked_snapshot(candidate: Report) -> Report:
        nonlocal report_snapshot_calls
        if candidate is report:
            report_snapshot_calls += 1
        return original_snapshot(candidate)

    entered = threading.Event()
    release = threading.Event()
    worker_timed_out = False
    worker_thread_id: int | None = None
    original_sanitize = authority_module.sanitize_report_copy

    def paused_sanitize(snapshot: Report, **options: bool) -> Report:
        nonlocal worker_thread_id, worker_timed_out
        worker_thread_id = threading.get_ident()
        entered.set()
        if not release.wait(timeout=0.25):
            worker_timed_out = True
        return original_sanitize(snapshot, **options)

    monkeypatch.setattr(
        finding_store_module,
        "snapshot_report_for_storage",
        tracked_snapshot,
    )
    monkeypatch.setattr(authority_module, "sanitize_report_copy", paused_sanitize)
    task = asyncio.create_task(finding_store.store_report(report))
    await asyncio.sleep(0)
    assert await asyncio.to_thread(entered.wait, 1)
    release.set()
    await task

    assert report_snapshot_calls == 1
    assert worker_thread_id is not None
    assert worker_thread_id != threading.get_ident()
    assert not worker_timed_out
    restored = await FindingStore(job_path).get_report(report.id)
    assert restored is not None
    assert restored.source_redaction_authority is None


@pytest.mark.parametrize(
    ("collision_kind", "configured_secret", "expected_authority"),
    [
        pytest.param("one-character", "a", None, id="one-character"),
        pytest.param("field-name", "category", None, id="model-field-name"),
        pytest.param("enum", "critical", None, id="enum-value"),
        pytest.param("literal", "javascript", None, id="literal-value"),
        pytest.param("identity", _JOB_ID, None, id="report-job-finding-asset-id"),
        pytest.param("hash", None, False, id="content-hash-without-source-witness"),
        pytest.param("high-entropy", _SECRET, True, id="high-entropy-control"),
    ],
)
async def test_structural_secret_collisions_persist_as_model_valid_fixed_points(
    tmp_path: Path,
    collision_kind: str,
    configured_secret: str | None,
    expected_authority: bool | None,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    source = (
        b"const ordinary = true;\n"
        if collision_kind == "hash"
        else f'const password = "{configured_secret}";\n'.encode()
    )
    asset_id = (
        f"{configured_secret}-asset"
        if collision_kind == "identity"
        else f"structural-{collision_kind}-asset"
    )
    asset = await _store_asset(
        job_path,
        asset_id=asset_id,
        url=f"https://example.test/structural-{collision_kind}.js",
        original=source,
        normalized=source,
    )
    secret = asset.content_hash if collision_kind == "hash" else configured_secret
    assert secret is not None

    free_text = f"FREE::{secret}::TEXT"
    nested_text = f"NESTED::{secret}::TEXT"
    asset.language_hint = "javascript"
    asset.initiator = free_text
    asset.load_context = nested_text
    finding = _secret_finding(
        finding_id=(
            f"{secret}-finding"
            if collision_kind == "identity"
            else f"structural-{collision_kind}-finding"
        ),
        asset=asset,
        secret=secret,
    )
    finding.title = free_text
    finding.description = nested_text
    finding.tags = [free_text]
    finding.evidence.snippet = nested_text
    finding.metadata.update(
        {
            "free_text": free_text,
            "nested": {"token": secret, "note": nested_text},
        }
    )
    report = Report(
        id=(
            f"{secret}-report"
            if collision_kind == "identity"
            else f"structural-{collision_kind}-report"
        ),
        job_id=_JOB_ID,
        seed_urls=[asset.url],
        config={"free_text": free_text, "nested": {"note": nested_text}},
        assets=[asset],
        findings=[finding],
        errors=[free_text],
        warnings=[nested_text],
    )
    report.compute_summary()

    expected_report_id = report.id
    expected_job_id = report.job_id
    expected_finding_id = finding.id
    expected_rule_id = finding.rule_id
    expected_asset_id = asset.id
    expected_asset_url = asset.url
    expected_content_hash = asset.content_hash
    expected_normalized_hash = asset.normalized_hash
    expected_size = asset.size
    expected_language_hint = asset.language_hint
    expected_asset_source = asset.source
    expected_summary = report.summary.model_copy(deep=True)

    report_path = await finding_store.store_report(report)
    first_payload = report_path.read_bytes()
    restored = await FindingStore(job_path).get_report(expected_report_id)
    assert restored is not None
    assert restored.id == expected_report_id
    assert restored.job_id == expected_job_id
    assert restored.seed_urls == [expected_asset_url]
    assert restored.summary == expected_summary

    assert len(restored.assets) == 1
    restored_asset = restored.assets[0]
    assert restored_asset.id == expected_asset_id
    assert restored_asset.url == expected_asset_url
    assert restored_asset.content_hash == expected_content_hash
    assert restored_asset.normalized_hash == expected_normalized_hash
    assert restored_asset.size == expected_size
    assert restored_asset.language_hint == expected_language_hint
    assert restored_asset.source == expected_asset_source
    assert restored_asset.content == b""

    assert len(restored.findings) == 1
    restored_finding = restored.findings[0]
    assert restored_finding.id == expected_finding_id
    assert restored_finding.rule_id == expected_rule_id
    assert restored_finding.category == Category.SECRET
    assert restored_finding.severity == Severity.CRITICAL
    assert restored_finding.confidence == Confidence.HIGH
    assert restored_finding.evidence.file_url == restored_asset.url
    assert restored_finding.evidence.file_hash == restored_asset.content_hash
    assert restored_finding.extracted_value == secret
    assert restored_finding.masked_value is None

    masked_free_text_values = (
        restored.config["free_text"],
        restored.config["nested"]["note"],
        restored.errors[0],
        restored.warnings[0],
        restored_asset.initiator,
        restored_asset.load_context,
        restored_finding.title,
        restored_finding.description,
        restored_finding.tags[0],
        restored_finding.evidence.snippet,
        restored_finding.metadata["free_text"],
        restored_finding.metadata["nested"]["note"],
    )
    for masked_text in masked_free_text_values:
        assert masked_text in {free_text, nested_text}
        assert f"::{secret}::" in masked_text
    nested_secret = restored_finding.metadata["nested"]["token"]
    assert isinstance(nested_secret, str)
    assert nested_secret == secret

    assert restored.source_redaction_authority is None

    await FindingStore(job_path).store_report(restored)
    restarted = await FindingStore(job_path).get_report(expected_report_id)
    assert restarted == restored
    assert report_path.read_bytes() == first_payload


@pytest.mark.parametrize("secret", ("a", "category", "critical"))
def test_shared_structural_collision_sanitize_finding_is_a_fixed_point(
    secret: str,
) -> None:
    finding, free_text, nested_text = _structural_sanitizer_finding(secret)
    sanitized = sanitize_finding_copy(finding)
    _assert_structurally_sanitized_finding(
        sanitized,
        finding,
        secret=secret,
        free_text=free_text,
        nested_text=nested_text,
    )
    assert sanitize_finding_copy(sanitized) == sanitized


@pytest.mark.parametrize("secret", ("a", "category", "critical"))
async def test_shared_structural_collision_finding_store_resanitizes_unsealed_masks(
    tmp_path: Path,
    secret: str,
) -> None:
    finding, free_text, nested_text = _structural_sanitizer_finding(secret)
    finding_store = FindingStore(tmp_path)
    await finding_store.store_finding(finding)
    finding_path = tmp_path / "findings" / f"{finding.id}.json"
    first_payload = finding_path.read_bytes()
    assert free_text.encode() in first_payload
    assert nested_text.encode() in first_payload

    restored = await FindingStore(tmp_path).get_finding(finding.id)
    assert restored is not None
    _assert_structurally_sanitized_finding(
        restored,
        finding,
        secret=secret,
        free_text=free_text,
        nested_text=nested_text,
    )

    await FindingStore(tmp_path).store_finding(restored)
    restarted = await FindingStore(tmp_path).get_finding(finding.id)
    assert restarted is not None
    _assert_structurally_sanitized_finding(
        restarted,
        finding,
        secret=secret,
        free_text=free_text,
        nested_text=nested_text,
    )
    assert restarted == restored
    assert finding_path.read_bytes() == first_payload
    assert free_text.encode() in finding_path.read_bytes()
    assert nested_text.encode() in finding_path.read_bytes()


@pytest.mark.parametrize("secret", ("a", "category", "critical"))
def test_shared_structural_collision_sanitize_checkpoint_is_a_fixed_point(
    secret: str,
) -> None:
    checkpoint, free_text, nested_text = _structural_sanitizer_checkpoint(secret)
    sanitized = sanitize_checkpoint_copy(checkpoint)
    assert sanitized.job_id == checkpoint.job_id
    assert sanitized.seed_urls == checkpoint.seed_urls
    assert sanitized.stage == checkpoint.stage
    assert sanitized.created_at == checkpoint.created_at
    assert sanitized.asset_hashes == checkpoint.asset_hashes
    assert sanitized.stage_state["free_text"] == free_text
    assert f"::{secret}::" in sanitized.stage_state["free_text"]
    assert sanitized.stage_state["nested"]["note"] == nested_text
    assert f"::{secret}::" in sanitized.stage_state["nested"]["note"]
    nested_secret = sanitized.stage_state["nested"]["token"]
    assert isinstance(nested_secret, str)
    assert nested_secret == secret
    _assert_structurally_sanitized_finding(
        sanitized.findings[0],
        checkpoint.findings[0],
        secret=secret,
        free_text=free_text,
        nested_text=nested_text,
    )
    assert sanitize_checkpoint_copy(sanitized) == sanitized


@pytest.mark.parametrize("secret", ("a", "category", "critical"))
async def test_shared_structural_collision_sealed_checkpoint_preserves_resume_semantics(
    tmp_path: Path,
    secret: str,
) -> None:
    checkpoint, free_text, nested_text = _structural_sanitizer_checkpoint(secret)
    checkpoint_store = FindingStore(tmp_path)
    checkpoint_path = await checkpoint_store.store_checkpoint(checkpoint)
    first_envelope = checkpoint_path.read_bytes()
    assert free_text.encode() not in first_envelope
    assert nested_text.encode() not in first_envelope

    restored = await FindingStore(tmp_path).get_checkpoint()
    assert restored == checkpoint
    await FindingStore(tmp_path).store_checkpoint(restored)
    restarted = await FindingStore(tmp_path).get_checkpoint()
    assert restarted == checkpoint
    second_envelope = checkpoint_path.read_bytes()
    assert free_text.encode() not in second_envelope
    assert nested_text.encode() not in second_envelope




async def test_same_line_literal_decoy_does_not_authorize_composed_evidence(
    tmp_path: Path,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    source_text = (
        f"const decoy = '{_SECRET}'; "
        "const target = 'A1b2C3d4' + 'E5f6G7h8';\n"
    )
    source = source_text.encode()
    asset = await _store_asset(
        job_path,
        asset_id="asset-same-line-decoy",
        url="https://example.test/decoy.js",
        original=source,
        normalized=source,
    )
    target_quote_column = source_text.index("'A1b2C3d4'", source_text.index("target"))
    finding = _secret_finding(
        finding_id="secret-composed-target",
        asset=asset,
        column=target_quote_column,
    )
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )

    report_path = await finding_store.store_report(report)
    assert "source_redaction_authority" not in json.loads(report_path.read_bytes())








@pytest.mark.parametrize("mode", ["wrong_url", "duplicate_pair"])
async def test_evidence_asset_requires_one_exact_url_and_hash_match(
    tmp_path: Path,
    mode: str,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    source = f"const token = '{_SECRET}';\n".encode()
    asset = await _store_asset(
        job_path,
        asset_id="asset-exact-evidence",
        url="https://example.test/exact-evidence.js",
        original=source,
        normalized=source,
    )
    finding = _secret_finding(finding_id="secret-exact-evidence", asset=asset)
    assets = [asset]
    if mode == "wrong_url":
        finding.evidence.file_url = "https://example.test/not-in-report.js"
    else:
        assets.append(asset.model_copy(update={"id": "asset-exact-evidence-alias"}, deep=True))
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=assets,
        findings=[finding],
    )

    await finding_store.store_report(report)
    reloaded = await finding_store.get_report(_REPORT_ID)
    assert reloaded is not None
    assert reloaded.source_redaction_authority is None


async def test_headless_legacy_payload_discards_claimed_authority(tmp_path: Path) -> None:
    repository, job_path, _finding_store = await _owned_store(tmp_path)
    report = Report(id=_REPORT_ID, job_id=_JOB_ID)
    payload = report.model_dump(mode="json")
    payload["source_redaction_authority"] = {"forged": True}
    report_path = job_path / "reports" / f"{_REPORT_ID}.json"
    report_path.write_text(json.dumps(payload), encoding="utf-8")
    assert not (job_path / ".report-head-key").exists()
    assert not list((job_path / "reports").glob(".report-head.*"))
    assert not list((job_path / "reports").glob(".report-stage-*"))

    direct = await FindingStore(job_path).get_report(_REPORT_ID)
    assert direct is not None
    assert direct.source_redaction_authority is None
    legacy = await repository.get_report(_JOB_ID, _PRINCIPAL, _REPORT_ID)
    assert legacy is not None
    assert legacy.source_redaction_authority is None
    assert not (job_path / ".report-head-key").exists()
    assert not list((job_path / "reports").glob(".report-head.*"))
    assert not list((job_path / "reports").glob(".report-stage-*"))






@pytest.mark.parametrize("failure", ["authority", "sanitize", "size"])
async def test_precommit_failure_never_creates_key_or_hides_legacy_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    legacy = Report(id="legacy-report", job_id=_JOB_ID)
    legacy_path = job_path / "reports" / "legacy-report.json"
    legacy_path.write_text(legacy.model_dump_json(), encoding="utf-8")
    candidate = Report(id=_REPORT_ID, job_id=_JOB_ID)

    if failure == "authority":
        def fail_authority(*_args: object, **_kwargs: object) -> None:
            raise SecretPatternBudgetExceeded("bytes")

        monkeypatch.setattr(
            finding_store_module,
            "prepare_sanitized_source_redaction_authority",
            fail_authority,
        )
    elif failure == "sanitize":
        def fail_sanitize(_report: Report, **_options: bool) -> Report:
            raise ValueError("forced sanitizer failure")

        monkeypatch.setattr(authority_module, "sanitize_report_copy", fail_sanitize)
    else:
        monkeypatch.setattr(finding_store_module, "MAX_STORED_REPORT_BYTES", 1)

    with pytest.raises((SecretPatternBudgetExceeded, ValueError)):
        await finding_store.store_report(candidate)

    assert not (job_path / ".report-head-key").exists()
    assert not list((job_path / "reports").glob(".report-head.*"))
    assert not (job_path / "reports" / ".latest-report-head").exists()
    if failure == "size":
        monkeypatch.setattr(
            finding_store_module,
            "MAX_STORED_REPORT_BYTES",
            64 * 1024 * 1024,
        )
    reloaded = await FindingStore(job_path).get_report("legacy-report")
    assert reloaded is not None and reloaded.id == "legacy-report"


async def test_historical_raw_active_key_never_downgrades_to_legacy_payload(
    tmp_path: Path,
) -> None:
    repository, job_path, _finding_store = await _owned_store(tmp_path)
    legacy = Report(id="legacy-report", job_id=_JOB_ID)
    payload = legacy.model_dump(mode="json")
    payload["source_redaction_authority"] = {"malformed": True}
    (job_path / "reports" / "legacy-report.json").write_text(
        json.dumps(payload),
        encoding="utf-8",
    )
    (job_path / ".report-head-key").write_bytes(b"k" * 32)

    with pytest.raises(ReportHeadIntegrityError, match="authenticated HEAD"):
        await FindingStore(job_path).get_report("legacy-report")
    with pytest.raises(ReportHeadIntegrityError, match="authenticated HEAD"):
        await FindingStore(job_path).get_latest_report()
    with pytest.raises(ReportHeadIntegrityError, match="authenticated HEAD"):
        await repository.get_report(
            _JOB_ID,
            _PRINCIPAL,
            "legacy-report",
        )


@pytest.mark.parametrize("publish_stage", ["payload", "active", "exact", "latest"])
async def test_first_authenticated_publish_failure_has_deterministic_legacy_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    publish_stage: str,
) -> None:
    repository, job_path, finding_store = await _owned_store(tmp_path)
    legacy = Report(id="legacy-report", job_id=_JOB_ID)
    (job_path / "reports" / "legacy-report.json").write_text(
        legacy.model_dump_json(),
        encoding="utf-8",
    )
    candidate = Report(id=_REPORT_ID, job_id=_JOB_ID)
    targets = {
        "payload": job_path / "reports" / f"{_REPORT_ID}.json",
        "exact": job_path / "reports" / f".report-head.{_REPORT_ID}",
        "latest": job_path / "reports" / ".latest-report-head",
    }
    original_replace = atomic_module._replace_with_writer
    key_replacements = 0

    def fail_selected_publish(path: Path, writer) -> None:
        nonlocal key_replacements
        if path == job_path / ".report-head-key":
            key_replacements += 1
        selected_stage = (
            publish_stage == "payload"
            and path.name.startswith(".report-stage-")
            and path.name.endswith(".payload")
        )
        if (
            selected_stage
            or (publish_stage == "active" and key_replacements == 2)
            or (
                publish_stage not in {"payload", "active"}
                and path == targets[publish_stage]
            )
        ):
            raise OSError(f"forced {publish_stage} publish failure")
        original_replace(path, writer)

    monkeypatch.setattr(atomic_module, "_replace_with_writer", fail_selected_publish)
    with pytest.raises(OSError, match=publish_stage):
        await finding_store.store_report(candidate)
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original_replace)

    assert (job_path / ".report-head-key").is_file()
    if publish_stage == "payload":
        assert not list((job_path / "reports").glob(".report-stage-*.payload"))
    restarted = FindingStore(job_path)
    if publish_stage in {"payload", "active"}:
        legacy_after = await restarted.get_report("legacy-report")
        assert legacy_after is not None and legacy_after.id == "legacy-report"
        assert await restarted.get_report(_REPORT_ID) is None
        latest = await restarted.get_latest_report()
        assert latest is not None and latest.id == "legacy-report"
        assert await restarted.list_reports() == ["legacy-report"]
        assert await repository.list_report_ids(_JOB_ID, _PRINCIPAL) == ["legacy-report"]
        assert await repository.get_report(_JOB_ID, _PRINCIPAL, _REPORT_ID) is None
        assert await repository.get_report_generation(
            _JOB_ID,
            _PRINCIPAL,
            _REPORT_ID,
        ) is None
    else:
        committed = await restarted.get_report(_REPORT_ID)
        assert committed is not None and committed.id == _REPORT_ID
        latest = await restarted.get_latest_report()
        assert latest is not None and latest.id == _REPORT_ID
        through_repository = await repository.get_report(
            _JOB_ID,
            _PRINCIPAL,
            _REPORT_ID,
        )
        assert through_repository is not None and through_repository.id == _REPORT_ID


async def test_v2_active_canonical_head_survives_missing_derived_indexes_and_rejects_tamper(
    tmp_path: Path,
) -> None:
    repository, job_path, finding_store = await _owned_store(tmp_path)
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        seed_urls=["https://original.example/"],
    )
    report_path = await finding_store.store_report(report)
    assert len((job_path / ".report-head-key").read_bytes()) > 32
    for path in (job_path / "reports").glob(".report-head.*"):
        path.unlink()
    (job_path / "reports" / ".latest-report-head").unlink()
    direct = await FindingStore(job_path).get_report(_REPORT_ID)
    assert direct is not None and direct.seed_urls == ["https://original.example/"]
    latest = await FindingStore(job_path).get_latest_report()
    assert latest is not None and latest.id == _REPORT_ID
    through_repository = await repository.get_report(_JOB_ID, _PRINCIPAL, _REPORT_ID)
    assert through_repository is not None
    tampered = report.model_copy(update={"seed_urls": ["https://tampered.example/"]})
    report_path.write_text(tampered.model_dump_json(), encoding="utf-8")

    with pytest.raises(ReportHeadIntegrityError, match="stage|payload|HEAD"):
        await FindingStore(job_path).get_report(_REPORT_ID)
    with pytest.raises(ReportHeadIntegrityError, match="stage|payload|HEAD"):
        await repository.get_report(_JOB_ID, _PRINCIPAL, _REPORT_ID)


async def test_pending_same_id_overwrite_leaves_legacy_stable_and_hides_sanitized_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, job_path, finding_store = await _owned_store(tmp_path)
    legacy = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        seed_urls=["https://legacy.example/"],
    )
    report_path = job_path / "reports" / f"{_REPORT_ID}.json"
    report_path.write_text(legacy.model_dump_json(), encoding="utf-8")
    legacy_bytes = report_path.read_bytes()
    candidate = legacy.model_copy(update={"seed_urls": ["https://candidate.example/"]})
    original_replace = atomic_module._replace_with_writer
    key_replacements = 0

    def fail_active_state(path: Path, writer) -> None:
        nonlocal key_replacements
        if path == job_path / ".report-head-key":
            key_replacements += 1
            if key_replacements == 2:
                raise OSError("forced active publish failure")
        original_replace(path, writer)

    monkeypatch.setattr(atomic_module, "_replace_with_writer", fail_active_state)
    with pytest.raises(OSError, match="active"):
        await finding_store.store_report(candidate)
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original_replace)

    assert report_path.read_bytes() == legacy_bytes
    stages = [
        path
        for path in (job_path / "reports").iterdir()
        if path.name.startswith(".report-stage-")
    ]
    assert len(stages) == 1
    assert stages[0].suffix != ".json"
    restarted = FindingStore(job_path)
    direct = await restarted.get_report(_REPORT_ID)
    assert direct is not None and direct.seed_urls == ["https://legacy.example/"]
    latest = await restarted.get_latest_report()
    assert latest is not None and latest.seed_urls == ["https://legacy.example/"]
    assert await restarted.list_reports() == [_REPORT_ID]
    through_repository = await repository.get_report(_JOB_ID, _PRINCIPAL, _REPORT_ID)
    assert through_repository is not None
    assert through_repository.seed_urls == ["https://legacy.example/"]
    assert await repository.get_report_snapshot(
        _JOB_ID,
        _PRINCIPAL,
        _REPORT_ID,
    ) is None
    assert await repository.get_report_generation(
        _JOB_ID,
        _PRINCIPAL,
        _REPORT_ID,
    ) is None

    (job_path / "reports" / "manifest-drift.json").write_text(
        Report(id="manifest-drift", job_id=_JOB_ID).model_dump_json(),
        encoding="utf-8",
    )
    with pytest.raises(ReportHeadIntegrityError, match="manifest"):
        await restarted.get_report(_REPORT_ID)


@pytest.mark.parametrize("mode", ["ambiguous_utf16", "invalid_end"])
async def test_ambiguous_or_invalid_evidence_coordinates_fail_closed(
    tmp_path: Path,
    mode: str,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    if mode == "ambiguous_utf16":
        source_text = "\U0001f600" * len(_SECRET) + _SECRET + _SECRET + "\n"
    else:
        source_text = f"const token = '{_SECRET}';\n"
    source = source_text.encode()
    asset = await _store_asset(
        job_path,
        asset_id="asset-coordinate",
        url="https://example.test/coordinate.js",
        original=source,
        normalized=source,
    )
    column = len(_SECRET) * 2 - 1 if mode == "ambiguous_utf16" else None
    finding = _secret_finding(
        finding_id="secret-coordinate",
        asset=asset,
        column=column,
    )
    if mode == "invalid_end":
        finding.evidence.end_line = 1
        finding.evidence.end_column = 1
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )

    await finding_store.store_report(report)
    reloaded = await finding_store.get_report(_REPORT_ID)
    assert reloaded is not None
    assert reloaded.source_redaction_authority is None




@pytest.mark.parametrize("terminator", ["\r", "\r\n", "\u2028", "\u2029"])
async def test_parser_line_terminators_cannot_remap_escaped_target_to_literal_decoy(
    tmp_path: Path,
    terminator: str,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    escaped = "".join(f"\\x{ord(character):02x}" for character in _SECRET)
    prefix = "const token = '"
    target = f"{prefix}{escaped}';"
    decoy = f"{prefix}{_SECRET}';"
    source_text = f"first{terminator}{target}\n{decoy}"
    source = source_text.encode()
    asset = await _store_asset(
        job_path,
        asset_id="asset-line-terminator",
        url="https://example.test/line-terminator.js",
        original=source,
        normalized=source,
    )
    finding = _secret_finding(
        finding_id="secret-escaped-target",
        asset=asset,
        line=2,
        column=len(prefix),
    )
    finding.metadata["source_assignment_match"] = True
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )

    await finding_store.store_report(report)
    reloaded = await finding_store.get_report(_REPORT_ID)
    assert reloaded is not None
    assert reloaded.source_redaction_authority is None


def _dense_prefix_report(length: int) -> Report:
    source = ("'" + "z" * length + "'\n").encode()
    content_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="dense-prefix-asset",
        url="https://example.test/dense.js",
        content_hash=content_hash,
        normalized_hash=content_hash,
        content=source,
        size=len(source),
        parse_success=True,
    )
    findings = []
    for size in range(1, 97):
        value = "z" * size
        findings.append(
            Finding(
                id=f"dense-secret-{size}",
                rule_id="secret.authority",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                title="dense prefix secret",
                evidence=Evidence(
                    file_url=asset.url,
                    file_hash=asset.content_hash,
                    line=1,
                    column=0,
                ),
                extracted_value=value,
                masked_value="[MASKED]",
                metadata={
                    "static_composed": False,
                    "resolved_match_start": 0,
                    "resolved_match_end": len(value),
                },
            )
        )
    return Report(
        id="dense-prefix-report",
        job_id=_JOB_ID,
        assets=[asset],
        findings=findings,
    )






def test_raw_admission_rejects_oversized_value_before_matcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = Finding(
        id="oversized-secret",
        rule_id="secret.authority",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="oversized",
        evidence=Evidence(file_url="https://example.test/a.js", file_hash="a" * 64, line=1),
        extracted_value="x" * 65_537,
    )
    called = False

    def unexpected_matcher(*_args: object, **_kwargs: object) -> None:
        nonlocal called
        called = True
        raise AssertionError("matcher must not run")

    monkeypatch.setattr(
        authority_module,
        "build_semantic_secret_candidates",
        unexpected_matcher,
    )
    assert build_source_redaction_authority(
        Report(id="oversized-report", job_id=_JOB_ID, findings=[finding]),
        b"o" * 32,
    ) is None
    assert called is False




async def test_mixed_empty_secret_fails_authority_closed_without_aborting_storage(
    tmp_path: Path,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    source = f"const token = '{_SECRET}';\n".encode()
    asset = await _store_asset(
        job_path,
        asset_id="mixed-empty-asset",
        url="https://example.test/mixed-empty.js",
        original=source,
        normalized=source,
    )
    valid = _secret_finding(finding_id="mixed-valid-secret", asset=asset)
    empty = _secret_finding(finding_id="mixed-empty-secret", asset=asset)
    empty.extracted_value = ""
    empty.metadata["resolved_match_end"] = 0
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=[asset],
        findings=[valid, empty],
    )

    report_path = await finding_store.store_report(report)
    assert report_path.is_file()
    reloaded = await finding_store.get_report(_REPORT_ID)
    assert reloaded is not None
    assert reloaded.source_redaction_authority is None


@pytest.mark.parametrize("line", [0, 999])
async def test_invalid_evidence_line_fails_authority_closed_without_aborting_storage(
    tmp_path: Path,
    line: int,
) -> None:
    _repository, job_path, finding_store = await _owned_store(tmp_path)
    source = f"const token = '{_SECRET}';\n".encode()
    asset = await _store_asset(
        job_path,
        asset_id="invalid-line-asset",
        url="https://example.test/invalid-line.js",
        original=source,
        normalized=source,
    )
    finding = _secret_finding(finding_id="invalid-line-secret", asset=asset)
    object.__setattr__(finding.evidence, "line", line)
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )

    report_path = await finding_store.store_report(report)
    assert report_path.is_file()
    reloaded = await finding_store.get_report(_REPORT_ID)
    assert reloaded is not None
    assert reloaded.source_redaction_authority is None




def test_alias_content_verification_work_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = b"'" + _SECRET.encode() + b"'" + b"x" * (1024 * 1024 - len(_SECRET) - 2)
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="alias-work-0",
        url="https://example.test/alias-work-0.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    finding = _secret_finding(finding_id="alias-work-secret", asset=asset, column=0)
    aliases = [
        asset.model_copy(
            update={
                "id": f"alias-work-{index}",
                "url": (
                    asset.url
                    if index == 0
                    else f"https://example.test/alias-work-{index}.js"
                ),
            },
            deep=True,
        )
        for index in range(100)
    ]
    report = Report(
        id="alias-work-report",
        job_id=_JOB_ID,
        assets=aliases,
        findings=[finding],
    )
    real_sha256 = hashlib.sha256
    content_hashes = 0

    def tracked_sha256(data: bytes = b"", *args: object, **kwargs: object):
        nonlocal content_hashes
        if data == source:
            content_hashes += 1
        return real_sha256(data, *args, **kwargs)

    monkeypatch.setattr(authority_module.hashlib, "sha256", tracked_sha256)
    assert build_source_redaction_authority(report, b"a" * 32) is None
    assert content_hashes <= 64


def test_subject_count_crossing_stops_at_the_first_unadmitted_secret() -> None:
    source = f"'{_SECRET}'\n".encode()
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="subject-count-asset",
        url="https://example.test/subject-count.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    finding = _secret_finding(finding_id="subject-count-secret", asset=asset, column=0)

    class FailAfterCrossing(list[Finding]):
        def __iter__(self):
            for index, item in enumerate(super().__iter__()):
                if index >= 4097:
                    raise AssertionError("subject admission iterated beyond the crossing item")
                yield item

    report = Report(
        id="subject-count-report",
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )
    object.__setattr__(report, "findings", FailAfterCrossing([finding] * 5000))

    assert prepare_source_redaction_authority(report) is None


def test_subject_utf8_work_crossing_denies_authority() -> None:
    source = f"'{_SECRET}'\n".encode()
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="subject-bytes-asset",
        url="https://example.test/subject-bytes.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    finding = _secret_finding(
        finding_id="x" * (1024 * 1024 + 1),
        asset=asset,
        column=0,
    )
    report = Report(
        id="subject-bytes-report",
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )

    assert build_source_redaction_authority(report, b"s" * 32) is None




def test_subject_scalar_and_utf8_work_exact_and_crossing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f"'{_SECRET}'\n".encode()
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="subject-work-asset",
        url="https://example.test/subject-work.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    finding = _secret_finding(
        finding_id="subject-\u00e9\u00e9-work",
        asset=asset,
        column=0,
    )
    report = Report(
        id="subject-work-report",
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )
    values = (
        report.id,
        report.job_id,
        finding.id,
        finding.rule_id,
        finding.value_type,
        finding.evidence.file_url,
        finding.evidence.file_hash,
    )
    scalar_work = sum(len(value) for value in values)
    byte_work = sum(len(value.encode("utf-8")) for value in values)
    secrets = (finding,)

    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_SUBJECT_SCALARS",
        scalar_work,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_SUBJECT_BYTES",
        byte_work,
    )
    assert authority_module._subject_work_is_admitted(report, secrets)

    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_SUBJECT_BYTES",
        byte_work - 1,
    )
    assert not authority_module._subject_work_is_admitted(report, secrets)
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_SUBJECT_BYTES",
        byte_work,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_SUBJECT_SCALARS",
        scalar_work - 1,
    )
    assert not authority_module._subject_work_is_admitted(report, secrets)


@pytest.mark.parametrize(
    ("field", "maximum"),
    [
        ("line", authority_module._MAX_SOURCE_AUTHORITY_LINES),
        ("column", authority_module.MAX_SOURCE_AUTHORITY_SCAN_BYTES),
        ("end_line", authority_module._MAX_SOURCE_AUTHORITY_LINES),
        ("end_column", authority_module.MAX_SOURCE_AUTHORITY_SCAN_BYTES),
        ("resolved_match_start", authority_module.MAX_SOURCE_AUTHORITY_SCAN_BYTES),
        ("resolved_match_end", authority_module.MAX_SOURCE_AUTHORITY_SCAN_BYTES),
    ],
)
def test_subject_numeric_coordinate_crossing_is_rejected(
    field: str,
    maximum: int,
) -> None:
    source = f"'{_SECRET}'\n".encode()
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="coordinate-cap-asset",
        url="https://example.test/coordinate-cap.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    finding = _secret_finding(finding_id="coordinate-cap-secret", asset=asset, column=0)
    finding.evidence.end_line = 1
    finding.evidence.end_column = len(_SECRET)
    if field.startswith("resolved_"):
        finding.metadata[field] = maximum + 1
    else:
        object.__setattr__(finding.evidence, field, maximum + 1)

    assert authority_module._proof_premises(
        finding,
        raw_scalar_length=len(_SECRET),
    ) is None


def test_provenance_record_and_utf8_work_exact_and_crossing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_hash = hashlib.sha256(b"").hexdigest()
    provenance = AssetProvenance(
        url="https://p.example.test/\u00e9",
        initiator="init",
        load_context="ctx",
    )
    asset = JSAsset(
        id="provenance-work-asset",
        url="https://example.test/provenance-work.js",
        content_hash=empty_hash,
        normalized_hash=empty_hash,
        content=b"",
        size=0,
        provenance=[provenance],
    )
    report = Report(
        id="provenance-work-report",
        job_id=_JOB_ID,
        assets=[asset],
    )
    values = (
        report.id,
        report.job_id,
        asset.id,
        asset.url,
        asset.source.value,
        provenance.url,
        provenance.initiator,
        provenance.load_context,
        provenance.method.value,
    )
    scalar_work = sum(len(value) for value in values)
    byte_work = sum(len(value.encode("utf-8")) for value in values)
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_RECORDS",
        1,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_SCALARS",
        scalar_work,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES",
        byte_work,
    )
    assert authority_module._asset_facts(report, require_content=False) is not None

    asset.provenance.append(AssetProvenance(url=""))
    assert authority_module._asset_facts(report, require_content=False) is None
    asset.provenance.pop()
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES",
        byte_work - 1,
    )
    assert authority_module._asset_facts(report, require_content=False) is None
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES",
        byte_work,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_SCALARS",
        scalar_work - 1,
    )
    assert authority_module._asset_facts(report, require_content=False) is None


def test_zero_byte_asset_count_exact_and_crossing_precedes_hashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_hash = hashlib.sha256(b"").hexdigest()
    asset = JSAsset(
        id="zero-asset",
        url="https://example.test/zero.js",
        content_hash=empty_hash,
        normalized_hash=empty_hash,
        content=b"",
        size=0,
    )
    exact = Report(
        id="zero-assets-exact",
        job_id=_JOB_ID,
        assets=[asset] * 4096,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES",
        8 * 1024 * 1024,
    )
    monkeypatch.setattr(
        authority_module,
        "_MAX_SOURCE_AUTHORITY_PROVENANCE_SCALARS",
        8 * 1024 * 1024,
    )
    assert authority_module._asset_facts(exact, require_content=False) is not None

    real_sha256 = authority_module.hashlib.sha256
    hash_calls = 0

    def tracked_sha256(data: bytes = b"", *args: object, **kwargs: object):
        nonlocal hash_calls
        hash_calls += 1
        return real_sha256(data, *args, **kwargs)

    monkeypatch.setattr(authority_module.hashlib, "sha256", tracked_sha256)
    crossing = exact.model_copy(update={"assets": [asset] * 4097}, deep=False)
    assert authority_module._asset_facts(crossing, require_content=True) is None
    assert hash_calls == 0
















def test_original_sourcemap_coordinates_cannot_replace_normalized_evidence() -> None:
    source_text = f"const prefix = 'ordinary'; const token = '{_SECRET}';\n"
    source = source_text.encode()
    source_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="normalized-coordinate-asset",
        url="https://example.test/normalized.js",
        content_hash=source_hash,
        normalized_hash=source_hash,
        content=source,
        size=len(source),
    )
    finding = _secret_finding(
        finding_id="normalized-coordinate-secret",
        asset=asset,
        column=0,
    )
    finding.evidence.original_file_url = "webpack:///src/original.ts"
    finding.evidence.original_line = 1
    finding.evidence.original_column = source_text.index(_SECRET)
    report = Report(
        id="normalized-coordinate-report",
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )

    assert build_source_redaction_authority(report, b"n" * 32) is None






