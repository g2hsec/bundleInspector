from __future__ import annotations

import asyncio
import errno
import hashlib
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

import bundleInspector.storage.atomic as atomic_module
import bundleInspector.storage.finding_store as finding_store_module
from bundleInspector.reporter.redaction import REDACTED, SecretPatternBudgetExceeded
from bundleInspector.storage.artifact_store import (
    ArtifactKeyUnavailableError,
    ArtifactStore,
)
from bundleInspector.storage.atomic import (
    atomic_read_bytes,
    atomic_update_bytes,
    atomic_write_bytes,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSReference,
    LoadMethod,
    PipelineCheckpoint,
    Report,
    Severity,
)


@pytest.mark.asyncio
async def test_artifact_cache_never_persists_raw_canary(tmp_path) -> None:
    canary = b"CACHE_SECRET_CANARY_0123456789"
    store = ArtifactStore(tmp_path)
    content_hash, _ = await store.store_js(canary, "https://example.com/a.js")
    ast_hash = await store.store_ast({"value": canary.decode()}, content_hash)
    sm_hash = await store.store_sourcemap(canary, content_hash)

    assert await store.get_js(content_hash) == canary
    assert (await store.get_ast(content_hash, ast_hash))["value"] == canary.decode()
    assert await store.get_sourcemap(content_hash, sm_hash) == canary
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert canary not in path.read_bytes(), path


def _checkpoint(*secrets: str) -> PipelineCheckpoint:
    return PipelineCheckpoint(
        job_id="job-1",
        seed_urls=["https://example.com"],
        stage="analyze",
        findings=[
            Finding(
                rule_id="secret",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Secret",
                evidence=Evidence(file_url="a.js", file_hash="h", line=index + 1),
                extracted_value=secret,
            )
            for index, secret in enumerate(secrets)
        ],
    )


@pytest.mark.asyncio
async def test_checkpoint_is_sealed_and_restores_distinct_secret_semantics(tmp_path) -> None:
    secrets = ("CHECKPOINT_SECRET_ALPHA_012345", "CHECKPOINT_SECRET_BRAVO_987654")
    store = FindingStore(tmp_path)
    await store.store_checkpoint(_checkpoint(*secrets))
    restored = await store.get_checkpoint()
    assert restored is not None
    assert [item.extracted_value for item in restored.findings] == list(secrets)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            payload = path.read_bytes()
            assert all(secret.encode() not in payload for secret in secrets)


@pytest.mark.asyncio
async def test_finding_store_never_persists_semantic_request_body_canary(tmp_path) -> None:
    canary = "BI_CANARY_BODY_SECRET_7f9a2d91"
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Login endpoint",
        evidence=Evidence(
            file_url="app.js",
            file_hash="h",
            line=1,
            snippet=f'fetch("/api/login",{{body:"password={canary}"}});',
        ),
        extracted_value="/api/login",
        value_type="api_endpoint",
        metadata={
            "request_contract": {
                "method": "POST",
                "url": "/api/login",
                "body": {
                    "kind": "urlencoded",
                    "shape": {"password": "string"},
                    "raw_preview": None,
                },
            }
        },
    )
    report = Report(findings=[finding])
    store = FindingStore(tmp_path)

    await store.store_finding(finding)
    report_path = await store.store_report(report)
    restored_finding = await store.get_finding(finding.id)
    restored_report = await store.get_report(report.id)

    assert canary not in report_path.read_text(encoding="utf-8")
    assert all(
        canary.encode() not in path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    )
    assert restored_finding is not None
    assert restored_report is not None
    assert canary not in restored_finding.model_dump_json()
    assert canary not in restored_report.model_dump_json()


@pytest.mark.asyncio
async def test_finding_store_redacts_values_containing_an_existing_mask_at_rest(
    tmp_path,
) -> None:
    secret = "AT_REST_MASK_SOURCE_SECRET_0123456789"
    prefix_canary = "AT_REST_RAW_PREFIX_7f9a_"
    suffix_canary = "_AT_REST_RAW_SUFFIX_7f9a"
    secret_finding = Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(file_url="app.js", file_hash="h", line=1),
        extracted_value=secret,
    )
    stored_mask = secret_finding.mask_value(4)
    endpoint_finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Login endpoint",
        evidence=Evidence(
            file_url="app.js",
            file_hash="h",
            line=2,
            snippet=(
                f'fetch("/api/login",{{body:"token='
                f'{prefix_canary}{stored_mask}{suffix_canary}"}});'
            ),
        ),
        extracted_value="/api/login",
        value_type="api_endpoint",
    )
    report = Report(findings=[secret_finding, endpoint_finding])
    store = FindingStore(tmp_path)

    report_path = await store.store_report(report)
    restored = await store.get_report(report.id)

    assert restored is not None
    restored_payload = restored.model_dump_json()
    persisted_payload = report_path.read_bytes()
    for canary in (secret, prefix_canary, suffix_canary):
        assert canary not in restored_payload
        assert canary.encode() not in persisted_payload
        assert all(
            canary.encode() not in path.read_bytes()
            for path in tmp_path.rglob("*")
            if path.is_file()
        )
    assert restored.findings[0].extracted_value == stored_mask
    assert 'token=***redacted***' in restored.findings[1].evidence.snippet


@pytest.mark.asyncio
async def test_finding_store_closes_semantic_uri_transforms_before_raw_authority_is_lost(
    tmp_path: Path,
) -> None:
    case_secret = "casecanaryxqz"
    unicode_secret = "p\u00e4ss"
    encoded_context_label = f"x{unicode_secret}y".encode("idna").decode("ascii")

    def secret_finding(index: int, raw: str) -> Finding:
        return Finding(
            id=f"semantic-secret-{index}",
            rule_id="secret-detector",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Secret",
            evidence=Evidence(file_url="app.js", file_hash="hash", line=index + 1),
            extracted_value=raw,
        )

    endpoint = Finding(
        id="semantic-transform-endpoint",
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title=(
            f"https://{case_secret.upper()}.example/a "
            f"https://{encoded_context_label}.example/b"
        ),
        evidence=Evidence(file_url="app.js", file_hash="hash", line=3),
        extracted_value="/api/items",
    )
    report = Report(
        id="semantic-transform-report",
        job_id="semantic-transform-job",
        findings=[
            secret_finding(0, case_secret),
            secret_finding(1, unicode_secret),
            endpoint,
        ],
    )
    store = FindingStore(tmp_path)

    report_path = await store.store_report(report)
    first_bytes = report_path.read_bytes()
    restored = await store.get_report(report.id)
    assert restored is not None
    await store.store_report(restored)
    second_bytes = report_path.read_bytes()

    serialized = restored.model_dump_json().casefold()
    for reversible in (
        case_secret,
        case_secret.upper(),
        unicode_secret,
        encoded_context_label,
    ):
        assert reversible.casefold() not in serialized
        assert reversible.casefold().encode("utf-8") not in first_bytes.lower()
    assert first_bytes == second_bytes


@pytest.mark.asyncio
@pytest.mark.parametrize("store_kind", ("finding", "report"))
async def test_sensitive_persistence_budget_overflow_fails_before_any_file_write(
    tmp_path: Path,
    store_kind: str,
) -> None:
    raw = "persistence-byte-budget"
    finding = Finding(
        id="persistence-budget-secret",
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(file_url="app.js", file_hash="hash", line=1),
        extracted_value=raw,
        masked_value="*" * (16 * 1_024 - len(raw.encode("utf-8")) + 1),
    )
    store = FindingStore(tmp_path)

    with pytest.raises(SecretPatternBudgetExceeded, match="byte budget"):
        if store_kind == "finding":
            await store.store_finding(finding)
        else:
            await store.store_report(Report(
                id="persistence-budget-report",
                job_id="persistence-budget-job",
                findings=[finding],
            ))

    assert not any(path.is_file() for path in tmp_path.rglob("*"))


@pytest.mark.asyncio
async def test_many_valid_unique_masks_fall_back_to_one_canonical_storage_marker(
    tmp_path: Path,
) -> None:
    findings = [
        Finding(
            id=f"many-mask-secret-{index}",
            rule_id="secret-detector",
            category=Category.SECRET,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title="Secret",
            evidence=Evidence(
                file_url="app.js",
                file_hash="hash",
                line=index + 1,
            ),
            extracted_value=f"sk_test_{index:024d}",
            masked_value=f"sk_t{'*' * 24}{index:04d}",
        )
        for index in range(275)
    ]
    report = Report(
        id="many-mask-report",
        job_id="many-mask-job",
        findings=findings,
    )
    report.compute_summary()
    store = FindingStore(tmp_path)

    path = await store.store_report(report)
    first_payload = path.read_bytes()
    restored = await store.get_report(report.id)
    assert restored is not None
    await store.store_report(restored)

    assert path.read_bytes() == first_payload
    assert len(restored.findings) == len(findings)
    assert all(
        finding.extracted_value == REDACTED
        and finding.masked_value == REDACTED
        for finding in restored.findings
    )
    for finding in findings:
        assert finding.extracted_value.encode("utf-8") not in first_payload
        assert finding.masked_value.encode("utf-8") not in first_payload


@pytest.mark.asyncio
async def test_sealed_checkpoint_restores_browser_captured_body_without_plaintext(tmp_path) -> None:
    captured = b"AUTHENTICATED_BROWSER_BODY_CANARY"
    checkpoint = PipelineCheckpoint(
        job_id="job-browser-body",
        seed_urls=["https://example.com"],
        stage="crawl",
        js_refs=[
            JSReference(
                url="https://example.com/private.js",
                method=LoadMethod.NETWORK_CAPTURE,
                captured_content=captured,
                captured_status_code=200,
            )
        ],
    )
    store = FindingStore(tmp_path)
    await store.store_checkpoint(checkpoint)
    restored = await store.get_checkpoint()

    assert restored is not None
    assert restored.js_refs[0].captured_content == captured
    assert all(captured not in path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())


@pytest.mark.asyncio
async def test_plaintext_checkpoint_is_rejected_untouched_without_key_creation(
    tmp_path,
) -> None:
    store = FindingStore(tmp_path)
    checkpoint = _checkpoint("LEGACY_CHECKPOINT_SECRET_012345")
    checkpoint_path = tmp_path / "checkpoint.json"
    plaintext = checkpoint.model_dump_json().encode("utf-8")
    checkpoint_path.write_bytes(plaintext)

    restored = await store.get_checkpoint()

    assert restored is None
    assert checkpoint_path.read_bytes() == plaintext
    assert not (tmp_path / ".checkpoint-key").exists()


@pytest.mark.asyncio
async def test_concurrent_plaintext_checkpoint_reads_all_reject_without_sealing(
    tmp_path,
    monkeypatch,
) -> None:
    checkpoint = _checkpoint("CONCURRENT_LEGACY_CHECKPOINT_SECRET_012345")
    checkpoint_path = tmp_path / "checkpoint.json"
    plaintext = checkpoint.model_dump_json().encode("utf-8")
    checkpoint_path.write_bytes(plaintext)
    seal_calls = 0
    seal_calls_lock = threading.Lock()
    original_seal = FindingStore._seal_checkpoint_with_cipher

    def slow_seal(self: FindingStore, payload: bytes, cipher) -> bytes:
        nonlocal seal_calls
        with seal_calls_lock:
            seal_calls += 1
        time.sleep(0.05)
        return original_seal(self, payload, cipher)

    monkeypatch.setattr(FindingStore, "_seal_checkpoint_with_cipher", slow_seal)
    stores = [FindingStore(tmp_path) for _ in range(8)]
    restored = await asyncio.gather(*[store.get_checkpoint() for store in stores])

    assert seal_calls == 0
    assert restored == [None] * len(stores)
    assert checkpoint_path.read_bytes() == plaintext
    assert not (tmp_path / ".checkpoint-key").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("sealed_prefix", [False, True])
async def test_oversized_checkpoint_fails_closed_before_key_or_parse(
    tmp_path,
    monkeypatch,
    sealed_prefix: bool,
) -> None:
    monkeypatch.setattr(finding_store_module, "_MAX_CHECKPOINT_BYTES", 64)
    checkpoint_path = tmp_path / "checkpoint.json"
    oversized = (b"BICP1" if sealed_prefix else b"{") + (b"x" * 64)
    checkpoint_path.write_bytes(oversized)

    store = FindingStore(tmp_path)
    assert await store.get_checkpoint() is None
    assert checkpoint_path.read_bytes() == oversized
    assert not (tmp_path / ".checkpoint-key").exists()


@pytest.mark.asyncio
async def test_magic_checkpoint_without_key_is_rejected_untouched_without_key_creation(
    tmp_path,
) -> None:
    checkpoint_path = tmp_path / "checkpoint.json"
    magic_shaped = b"BICP1" + os.urandom(12 + 16)
    checkpoint_path.write_bytes(magic_shaped)

    store = FindingStore(tmp_path)
    assert await store.get_checkpoint() is None
    assert checkpoint_path.read_bytes() == magic_shaped
    assert not (tmp_path / ".checkpoint-key").exists()


@pytest.mark.asyncio
async def test_existing_checkpoint_key_read_is_bounded_and_files_are_untouched(
    tmp_path,
    monkeypatch,
) -> None:
    store = FindingStore(tmp_path)
    await store.store_checkpoint(_checkpoint("BOUNDED_KEY_READ_SECRET_012345"))
    checkpoint_path = tmp_path / "checkpoint.json"
    key_path = tmp_path / ".checkpoint-key"
    checkpoint_bytes = checkpoint_path.read_bytes()
    oversized_key = b"k" * 1_000_000
    key_path.write_bytes(oversized_key)
    bounded_reads: list[tuple[str, int]] = []
    original_read = finding_store_module.atomic_read_bytes_bounded

    def record_bounded_read(path: Path, *, max_bytes: int) -> bytes:
        bounded_reads.append((path.name, max_bytes))
        return original_read(path, max_bytes=max_bytes)

    monkeypatch.setattr(
        finding_store_module,
        "atomic_read_bytes_bounded",
        record_bounded_read,
    )

    with pytest.raises(ValueError, match="invalid checkpoint encryption key"):
        await store.get_checkpoint()

    assert bounded_reads == [
        ("checkpoint.json", finding_store_module._MAX_CHECKPOINT_BYTES),
        (".checkpoint-key", finding_store_module._CHECKPOINT_KEY_BYTES),
    ]
    assert checkpoint_path.read_bytes() == checkpoint_bytes
    assert key_path.read_bytes() == oversized_key


@pytest.mark.asyncio
async def test_checkpoint_store_refuses_oversized_plaintext_before_encryption(
    tmp_path,
    monkeypatch,
) -> None:
    checkpoint = _checkpoint("WRITE_LIMIT_CHECKPOINT_SECRET_012345")
    serialized_size = len(checkpoint.model_dump_json(indent=2).encode("utf-8"))
    monkeypatch.setattr(
        finding_store_module,
        "_MAX_CHECKPOINT_BYTES",
        serialized_size,
    )

    with pytest.raises(finding_store_module.CheckpointSizeLimitError):
        await FindingStore(tmp_path).store_checkpoint(checkpoint)

    assert not (tmp_path / "checkpoint.json").exists()
    assert not (tmp_path / ".checkpoint-key").exists()


@pytest.mark.asyncio
async def test_checkpoint_ciphertext_and_wrong_key_fail_closed(tmp_path) -> None:
    store = FindingStore(tmp_path)
    await store.store_checkpoint(_checkpoint("TAMPER_CHECKPOINT_SECRET_012345"))
    checkpoint_path = tmp_path / "checkpoint.json"
    tampered = bytearray(checkpoint_path.read_bytes())
    tampered[-1] ^= 1
    checkpoint_path.write_bytes(tampered)
    with pytest.raises(InvalidTag):
        await store.get_checkpoint()

    await store.store_checkpoint(_checkpoint("WRONG_KEY_CHECKPOINT_SECRET_012345"))
    (tmp_path / ".checkpoint-key").write_bytes(os.urandom(32))
    with pytest.raises(InvalidTag):
        await store.get_checkpoint()


@pytest.mark.asyncio
async def test_artifact_legacy_migration_tamper_and_concurrent_key_creation(
    tmp_path,
    monkeypatch,
) -> None:
    legacy = b"LEGACY_ARTIFACT_SECRET_012345"
    content_hash = hashlib.sha256(legacy).hexdigest()
    legacy_path = tmp_path / "js" / f"{content_hash}.js"
    legacy_path.parent.mkdir(parents=True)
    legacy_path.write_bytes(legacy)

    seal_calls = 0
    seal_calls_lock = threading.Lock()
    original_seal = ArtifactStore._seal

    def slow_seal(self: ArtifactStore, path: Path, payload: bytes) -> bytes:
        nonlocal seal_calls
        if path == legacy_path and payload == legacy:
            with seal_calls_lock:
                seal_calls += 1
            # Give every competing initializer time to reach the same entry.
            time.sleep(0.05)
        return original_seal(self, path, payload)

    monkeypatch.setattr(ArtifactStore, "_seal", slow_seal)
    stores = await asyncio.gather(
        *[asyncio.to_thread(ArtifactStore, tmp_path) for _ in range(8)]
    )
    assert seal_calls == 1
    assert len((tmp_path / ".artifact-key").read_bytes()) == 32
    assert await stores[0].get_js(content_hash) == legacy
    assert legacy not in legacy_path.read_bytes()

    tampered = bytearray(legacy_path.read_bytes())
    tampered[-1] ^= 1
    legacy_path.write_bytes(tampered)
    with pytest.raises(InvalidTag):
        await stores[-1].get_js(content_hash)


@pytest.mark.asyncio
async def test_atomic_update_queues_more_than_ten_contenders(tmp_path) -> None:
    target = tmp_path / "counter.bin"
    atomic_write_bytes(target, b"0")

    def increment(current: bytes) -> bytes:
        time.sleep(0.002)
        return str(int(current) + 1).encode("ascii")

    await asyncio.gather(
        *[
            asyncio.to_thread(atomic_update_bytes, target, increment)
            for _ in range(32)
        ]
    )
    assert atomic_read_bytes(target) == b"32"


def test_atomic_update_serializes_independent_processes(tmp_path) -> None:
    target = tmp_path / "process-counter.bin"
    start = tmp_path / "process-start"
    atomic_write_bytes(target, b"0")
    worker = """
import sys
import time
from pathlib import Path
from bundleInspector.storage.atomic import atomic_update_bytes

target, start, ready = map(Path, sys.argv[1:])
ready.write_bytes(b"")
deadline = time.monotonic() + 15
while not start.exists():
    if time.monotonic() >= deadline:
        raise TimeoutError("process start barrier timed out")
    time.sleep(0.005)

def increment(current: bytes) -> bytes:
    time.sleep(0.03)
    return str(int(current) + 1).encode("ascii")

atomic_update_bytes(target, increment)
"""
    processes: list[subprocess.Popen[str]] = []
    try:
        for index in range(8):
            ready = tmp_path / f"ready-{index}"
            processes.append(
                subprocess.Popen(
                    [sys.executable, "-c", worker, str(target), str(start), str(ready)],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            )
        deadline = time.monotonic() + 15
        while not all((tmp_path / f"ready-{index}").exists() for index in range(8)):
            if time.monotonic() >= deadline:
                raise TimeoutError("workers did not reach the process barrier")
            time.sleep(0.01)
        start.write_bytes(b"")
        for process in processes:
            remaining = max(0.1, deadline - time.monotonic())
            stdout, stderr = process.communicate(timeout=remaining)
            assert process.returncode == 0, (stdout, stderr)
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    assert atomic_read_bytes(target) == b"8"


@pytest.mark.skipif(os.name == "nt", reason="directory fsync is a POSIX durability gate")
def test_atomic_replace_fsyncs_parent_directory(tmp_path, monkeypatch) -> None:
    synced_directories: list[tuple[int, int]] = []
    original_fsync = os.fsync

    def track_fsync(file_descriptor: int) -> None:
        metadata = os.fstat(file_descriptor)
        if stat.S_ISDIR(metadata.st_mode):
            synced_directories.append((metadata.st_dev, metadata.st_ino))
        original_fsync(file_descriptor)

    monkeypatch.setattr(os, "fsync", track_fsync)
    atomic_write_bytes(tmp_path / "durable.bin", b"durable")
    root_stat = tmp_path.stat()

    assert (root_stat.st_dev, root_stat.st_ino) in synced_directories


@pytest.mark.asyncio
async def test_atomic_reader_blocks_replacement_until_handle_closes(
    tmp_path,
    monkeypatch,
) -> None:
    target = tmp_path / "read-replace.bin"
    atomic_write_bytes(target, b"before")
    reader_open = threading.Event()
    release_reader = threading.Event()
    original_read_bytes = atomic_module._read_existing_regular_bytes

    def blocking_read(path: Path) -> bytes:
        if path != target:
            return original_read_bytes(path)
        with atomic_module._open_existing_regular_handle(path) as handle:
            reader_open.set()
            assert release_reader.wait(timeout=5)
            payload = handle.read()
            atomic_module._verify_regular_identity(path, handle.fileno())
            return payload

    monkeypatch.setattr(atomic_module, "_read_existing_regular_bytes", blocking_read)
    read_task = asyncio.create_task(asyncio.to_thread(atomic_read_bytes, target))
    assert await asyncio.to_thread(reader_open.wait, 5)
    write_task = asyncio.create_task(asyncio.to_thread(atomic_write_bytes, target, b"after"))
    await asyncio.sleep(0.05)
    assert not write_task.done()
    release_reader.set()

    assert await read_task == b"before"
    await write_task
    assert atomic_read_bytes(target) == b"after"


@pytest.mark.asyncio
async def test_sealed_artifact_and_checkpoint_reads_use_read_only_sidecars(
    tmp_path,
    monkeypatch,
) -> None:
    artifact_root = tmp_path / "artifacts"
    artifact_store = ArtifactStore(artifact_root)
    content = b"read-only-sealed-artifact"
    content_hash, _ = await artifact_store.store_js(content, "https://example.com/a.js")
    checkpoint_root = tmp_path / "checkpoint"
    checkpoint_store = FindingStore(checkpoint_root)
    checkpoint = _checkpoint("READ_ONLY_CHECKPOINT_SECRET_012345")
    await checkpoint_store.store_checkpoint(checkpoint)

    js_path = artifact_root / "js" / f"{content_hash}.js"
    guarded_locks = {
        atomic_module._lock_path(artifact_root / ".artifact-key"),
        atomic_module._lock_path(js_path),
        atomic_module._lock_path(checkpoint_root / ".checkpoint-key"),
        atomic_module._lock_path(checkpoint_root / "checkpoint.json"),
    }
    original_open = atomic_module._open_lock_handle

    def reject_writable(path: Path, *, writable: bool, create: bool):
        if path in guarded_locks and writable:
            raise PermissionError(errno.EACCES, "read-only sidecar", str(path))
        return original_open(path, writable=writable, create=create)

    monkeypatch.setattr(atomic_module, "_open_lock_handle", reject_writable)
    read_only_artifacts = ArtifactStore(artifact_root)
    read_only_checkpoints = FindingStore(checkpoint_root)

    assert await read_only_artifacts.get_js(content_hash) == content
    assert await read_only_checkpoints.get_checkpoint() == checkpoint


@pytest.mark.asyncio
async def test_concurrent_store_js_has_one_creator_and_refresh_survives_cleanup(
    tmp_path,
    monkeypatch,
) -> None:
    stores = await asyncio.gather(
        *[asyncio.to_thread(ArtifactStore, tmp_path) for _ in range(16)]
    )
    content = b"linearizable-content-addressed-entry"
    results = await asyncio.gather(
        *[store.store_js(content, "https://example.com/a.js") for store in stores]
    )
    assert sum(int(is_new) for _, is_new in results) == 1

    content_hash = results[0][0]
    payload_path = tmp_path / "js" / f"{content_hash}.js"
    os.utime(payload_path, (1, 1))
    refresh_holds_lock = threading.Event()
    release_refresh = threading.Event()
    original_create_or_refresh = ArtifactStore._store_js_sync

    def blocking_create_or_refresh(
        store,
        path,
        payload,
        validate_existing,
        *,
        cancellation_requested=None,
    ):
        def blocking_validate(current: bytes) -> None:
            validate_existing(current)
            refresh_holds_lock.set()
            assert release_refresh.wait(timeout=5)

        return original_create_or_refresh(
            store,
            path,
            payload,
            blocking_validate,
            cancellation_requested=cancellation_requested,
        )

    monkeypatch.setattr(
        ArtifactStore,
        "_store_js_sync",
        blocking_create_or_refresh,
    )
    refresh_task = asyncio.create_task(
        stores[0].store_js(content, "https://example.com/a.js")
    )
    assert await asyncio.to_thread(refresh_holds_lock.wait, 5)
    cleanup_task = asyncio.create_task(stores[1].cleanup(max_age_days=0))
    await asyncio.sleep(0.05)
    assert not cleanup_task.done()
    release_refresh.set()

    assert await refresh_task == (content_hash, False)
    assert await cleanup_task == 0
    assert await stores[-1].get_js(content_hash) == content


@pytest.mark.asyncio
async def test_magic_prefixed_legacy_js_is_identified_by_content_hash(tmp_path) -> None:
    legacy = b"BIC1; console.log('legacy payload longer than a sealed header');"
    content_hash = hashlib.sha256(legacy).hexdigest()
    legacy_path = tmp_path / "js" / f"{content_hash}.js"
    legacy_path.parent.mkdir(parents=True)
    legacy_path.write_bytes(legacy)

    store = ArtifactStore(tmp_path)

    assert legacy_path.read_bytes().startswith(b"BIC1")
    assert legacy_path.read_bytes() != legacy
    assert await store.get_js(content_hash) == legacy


@pytest.mark.parametrize(
    ("directory", "filename", "payload"),
    (
        ("js", f"{'0' * 64}.js", b"wrong JS payload"),
        ("ast", f"{'a' * 64}_{'0' * 16}.json", b'{"type":"Program"}'),
        ("sourcemap", f"{'a' * 64}_{'0' * 16}.map", b'{"version":3}'),
    ),
)
def test_legacy_artifact_hash_mismatches_fail_closed(
    tmp_path,
    directory: str,
    filename: str,
    payload: bytes,
) -> None:
    legacy_path = tmp_path / directory / filename
    legacy_path.parent.mkdir(parents=True)
    legacy_path.write_bytes(payload)

    with pytest.raises(ArtifactKeyUnavailableError):
        ArtifactStore(tmp_path)
    assert legacy_path.read_bytes() == payload
    assert not (tmp_path / ".artifact-key").exists()


@pytest.mark.asyncio
async def test_cleanup_preserves_lock_files_during_concurrent_write(tmp_path) -> None:
    store = ArtifactStore(tmp_path)
    content = b"cleanup-lock-contract"
    content_hash, _ = await store.store_js(content, "https://example.com/a.js")
    payload_path = tmp_path / "js" / f"{content_hash}.js"
    lock_path = atomic_module._lock_path(tmp_path / ".artifact-key")
    old = 1
    os.utime(payload_path, (old, old))
    os.utime(lock_path, (old, old))

    await asyncio.gather(
        store.cleanup(max_age_days=0),
        store.store_js(content, "https://example.com/a.js"),
    )
    assert lock_path.exists()
    await store.store_js(content, "https://example.com/a.js")
    assert await store.get_js(content_hash) == content
