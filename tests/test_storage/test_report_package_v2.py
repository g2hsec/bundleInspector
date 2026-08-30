from __future__ import annotations

import hashlib
import json

import pytest

import bundleInspector.reporter.dashboard_package as dashboard_package_module
import bundleInspector.storage.finding_store as finding_store_module
import bundleInspector.storage.report_package as package_module
from bundleInspector.storage.finding_store import (
    FindingStore,
    ReportCommitHead,
    ReportCommitHeadV2,
    ReportHeadIntegrityError,
    encode_report_commit_head,
    latest_report_head_path,
    load_existing_report_head_key,
    read_authenticated_report_head,
    report_commit_head_path,
    report_head_key_path,
)
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Report
from bundleInspector.storage.report_package import (
    REPORT_PACKAGE_INDEX_NAME,
    REPORT_PACKAGE_MANIFEST_NAME,
    REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX,
    ReportPackageIntegrityError,
    ReportPackageLimitError,
    canonical_json_bytes,
    open_authenticated_report_package_v2,
    prepare_report_package_v2,
    report_chunk_path,
    report_package_chunks_path,
    report_package_root,
)

_NONCE = "a" * 64


class _ForcedV2CommitFailure(RuntimeError):
    pass


def _report_payload(*, finding_count: int = 0) -> bytes:
    report = Report(id="package-report", job_id="package-job")
    payload = report.model_dump(mode="json")
    payload["findings"] = [
        {
            "id": f"finding-{index}",
            "evidence": {"nested": {"ordinal": index, "secret": "***redacted***"}},
        }
        for index in range(finding_count)
    ]
    payload["summary"]["total_findings"] = finding_count
    return json.dumps(payload, indent=2, ensure_ascii=True).encode("utf-8")


def _persist_prepared(tmp_path, prepared):
    job_path = tmp_path / "package-job"
    package_root = report_package_root(job_path, _NONCE)
    chunks_path = report_package_chunks_path(package_root)
    chunks_path.mkdir(parents=True)
    (package_root / REPORT_PACKAGE_MANIFEST_NAME).write_bytes(prepared.manifest_payload)
    for chunk in prepared.chunks:
        report_chunk_path(package_root, chunk.descriptor).write_bytes(chunk.payload)
    return job_path, package_root


def _open(job_path, prepared):
    manifest = prepared.manifest
    return open_authenticated_report_package_v2(
        job_path,
        expected_job_id=manifest.job_id,
        expected_report_id=manifest.report_id,
        generation_sequence=manifest.generation_sequence,
        commit_nonce=manifest.commit_nonce,
        manifest_byte_length=len(prepared.manifest_payload),
        manifest_sha256=hashlib.sha256(prepared.manifest_payload).hexdigest(),
        logical_byte_length=manifest.logical_byte_length,
        logical_sha256=manifest.logical_sha256,
        chunk_count=len(manifest.chunks),
        total_chunk_bytes=manifest.total_chunk_bytes,
    )


def test_prepared_package_is_closed_ordered_and_lossless_for_nested_evidence(
    tmp_path,
) -> None:
    prepared = prepare_report_package_v2(
        _report_payload(finding_count=3),
        job_id="package-job",
        report_id="package-report",
        generation_sequence=7,
        commit_nonce=_NONCE,
        index_html=b"<!doctype html>",
    )
    job_path, package_root = _persist_prepared(tmp_path, prepared)
    (report_package_chunks_path(package_root) / "unlisted.json").write_bytes(b"not-authority")

    authenticated = _open(job_path, prepared)
    kinds = [descriptor.kind for descriptor in authenticated.iter_descriptors()]
    reconstructed = json.loads(authenticated.reconstruct_payload())

    assert kinds == sorted(kinds, key=package_module._REPORT_CHUNK_KIND_ORDER.index)
    assert prepared.index_html == b"<!doctype html>"
    assert reconstructed["findings"][2]["evidence"]["nested"]["ordinal"] == 2
    assert authenticated.manifest.logical_sha256 == hashlib.sha256(
        canonical_json_bytes(reconstructed)
    ).hexdigest()


def test_manifest_and_chunk_tamper_fail_closed_without_fallback(tmp_path) -> None:
    prepared = prepare_report_package_v2(
        _report_payload(finding_count=1),
        job_id="package-job",
        report_id="package-report",
        generation_sequence=1,
        commit_nonce=_NONCE,
    )
    job_path, package_root = _persist_prepared(tmp_path, prepared)
    manifest_path = package_root / REPORT_PACKAGE_MANIFEST_NAME
    manifest_bytes = bytearray(manifest_path.read_bytes())
    manifest_bytes[-2] ^= 1
    manifest_path.write_bytes(manifest_bytes)

    with pytest.raises(ReportPackageIntegrityError):
        _open(job_path, prepared)

    manifest_path.write_bytes(prepared.manifest_payload)
    authenticated = _open(job_path, prepared)
    descriptor = next(authenticated.iter_descriptors("findings"))
    chunk_path = report_chunk_path(package_root, descriptor)
    chunk_bytes = bytearray(chunk_path.read_bytes())
    chunk_bytes[-2] ^= 1
    chunk_path.write_bytes(chunk_bytes)
    with pytest.raises(ReportPackageIntegrityError):
        authenticated.read_page(descriptor)


def test_manifest_rejects_noncanonical_duplicate_and_unknown_fields() -> None:
    prepared = prepare_report_package_v2(
        _report_payload(),
        job_id="package-job",
        report_id="package-report",
        generation_sequence=1,
        commit_nonce=_NONCE,
    )
    duplicate = prepared.manifest_payload.replace(
        b'{"chunks":',
        b'{"unknown":0,"unknown":1,"chunks":',
        1,
    )
    with pytest.raises(ReportPackageIntegrityError):
        package_module.decode_report_manifest_v2(duplicate)


def test_package_chunk_count_is_stopped_incrementally(monkeypatch) -> None:
    monkeypatch.setattr(package_module, "MAX_REPORT_PACKAGE_CHUNKS", 1)
    monkeypatch.setattr(package_module, "TARGET_REPORT_CHUNK_BYTES", 512)
    with pytest.raises(ReportPackageLimitError, match="chunk-count"):
        prepare_report_package_v2(
            _report_payload(finding_count=20),
            job_id="package-job",
            report_id="package-report",
            generation_sequence=1,
            commit_nonce=_NONCE,
        )

    monkeypatch.setattr(package_module, "MAX_REPORT_PACKAGE_CHUNKS", 4096)
    monkeypatch.setattr(package_module, "TARGET_REPORT_CHUNK_BYTES", 4 * 1024 * 1024)
    prepared = prepare_report_package_v2(
        _report_payload(finding_count=package_module.MAX_REPORT_CHUNK_RECORDS + 1),
        job_id="package-job",
        report_id="package-report",
        generation_sequence=1,
        commit_nonce=_NONCE,
    )
    finding_chunks = [chunk for chunk in prepared.chunks if chunk.descriptor.kind == "findings"]
    assert [chunk.descriptor.record_count for chunk in finding_chunks] == [8192, 1]


@pytest.mark.asyncio
async def test_forced_v2_commit_restarts_and_exposes_bounded_repository_reader(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setattr(
        finding_store_module,
        "REPORT_PACKAGE_MIGRATION_THRESHOLD_BYTES",
        1,
    )
    cache_path = tmp_path / "cache"
    repository = JobRepository(cache_path)
    repository.register_owner("package-job", "local")
    store = FindingStore(cache_path / "package-job")
    report = Report(
        id="package-report",
        job_id="package-job",
        seed_urls=["https://example.test/"],
    )

    committed_path = await store.store_report(report)
    head = read_authenticated_report_head(
        store.base_path,
        report.id,
        expected_job_id=report.job_id,
    )
    bounded = await repository.get_report_package_snapshot(report.job_id, "local", report.id)
    reconstructed = await repository.get_report_snapshot(report.job_id, "local", report.id)
    restarted = await FindingStore(store.base_path).get_report(report.id)

    assert committed_path.name == REPORT_PACKAGE_MANIFEST_NAME
    assert (committed_path.parent / REPORT_PACKAGE_INDEX_NAME).is_file()
    assert not tuple(
        (store.base_path / "reports").glob(f"{REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX}*")
    )
    assert isinstance(head, ReportCommitHeadV2)
    assert bounded is not None and reconstructed is not None and restarted is not None
    package, generation = bounded
    assert package.manifest.generation_sequence == head.sequence
    assert package.read_page(next(package.iter_descriptors("metadata"))).kind == "metadata"
    assert reconstructed[0].seed_urls == report.seed_urls
    assert reconstructed[1] == generation
    assert restarted.seed_urls == report.seed_urls

    descriptor = next(package.iter_descriptors("metadata"))
    chunk_path = report_chunk_path(report_package_root(store.base_path, head.commit_nonce), descriptor)
    tampered = bytearray(chunk_path.read_bytes())
    tampered[-2] ^= 1
    chunk_path.write_bytes(tampered)
    with pytest.raises((ReportHeadIntegrityError, ReportPackageIntegrityError)):
        await JobRepository(cache_path).get_report_snapshot(report.job_id, "local", report.id)


@pytest.mark.asyncio
async def test_failed_v2_preparation_preserves_previous_v1_generation(
    monkeypatch,
    tmp_path,
) -> None:
    cache_path = tmp_path / "cache"
    repository = JobRepository(cache_path)
    repository.register_owner("preserved-job", "local")
    store = FindingStore(cache_path / "preserved-job")
    baseline = Report(
        id="preserved-report",
        job_id="preserved-job",
        seed_urls=["https://before.example.test/"],
    )
    stable_path = await store.store_report(baseline)
    stable_bytes = stable_path.read_bytes()
    v1_head = read_authenticated_report_head(
        store.base_path,
        baseline.id,
        expected_job_id=baseline.job_id,
    )
    assert type(v1_head) is ReportCommitHead
    v1_key = load_existing_report_head_key(store.base_path)
    assert v1_key is not None
    assert report_commit_head_path(store.base_path, baseline.id).read_bytes() == (
        encode_report_commit_head(v1_head, key=v1_key)
    )
    generation = await repository.get_report_generation(
        baseline.job_id,
        "local",
        baseline.id,
    )
    assert generation is not None
    assert await repository.get_report_package_snapshot(
        baseline.job_id,
        "local",
        baseline.id,
    ) is None

    monkeypatch.setattr(
        finding_store_module,
        "REPORT_PACKAGE_MIGRATION_THRESHOLD_BYTES",
        1,
    )

    def fail_preparation(*_args, **_kwargs):
        raise ReportPackageLimitError("forced package preparation failure")

    monkeypatch.setattr(finding_store_module, "prepare_report_package_v2", fail_preparation)
    replacement = baseline.model_copy(
        update={"seed_urls": ["https://after.example.test/"]},
        deep=True,
    )
    with pytest.raises(ReportPackageLimitError, match="forced package"):
        await store.store_report(replacement)

    assert stable_path.read_bytes() == stable_bytes
    assert await repository.get_report_generation(
        baseline.job_id,
        "local",
        baseline.id,
    ) == generation
    restored = await repository.get_report_snapshot(baseline.job_id, "local", baseline.id)
    assert restored is not None
    assert restored[0].seed_urls == baseline.seed_urls


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure_seam",
    ("render", "chunk-write", "index-write", "manifest-write", "final-rename"),
    ids=("render", "chunk-write", "index-write", "manifest-write", "final-rename"),
)
async def test_failed_v2_commit_cleans_stage_and_preserves_previous_v2_authority(
    monkeypatch,
    tmp_path,
    failure_seam,
) -> None:
    monkeypatch.setattr(
        finding_store_module,
        "REPORT_PACKAGE_MIGRATION_THRESHOLD_BYTES",
        1,
    )
    store = FindingStore(tmp_path / "cache" / "stage-cleanup-job")
    baseline = Report(
        id="stage-cleanup-report",
        job_id="stage-cleanup-job",
        seed_urls=["https://before.example.test/"],
    )
    await store.store_report(baseline)
    baseline_head = read_authenticated_report_head(
        store.base_path,
        baseline.id,
        expected_job_id=baseline.job_id,
    )
    assert isinstance(baseline_head, ReportCommitHeadV2)
    baseline_package_root = report_package_root(
        store.base_path,
        baseline_head.commit_nonce,
    )
    authority_paths = (
        report_head_key_path(store.base_path),
        report_commit_head_path(store.base_path, baseline.id),
        latest_report_head_path(store.base_path),
    )
    baseline_authority = {path: path.read_bytes() for path in authority_paths}
    baseline_package = {
        path.relative_to(baseline_package_root): path.read_bytes()
        for path in baseline_package_root.rglob("*")
        if path.is_file()
    }

    original_write = finding_store_module._write_verified_locked
    original_replace = finding_store_module.os.replace

    def fail_render(*_args, **_kwargs):
        raise _ForcedV2CommitFailure("forced V2 render failure")

    def fail_selected_write(transaction, path, payload, *, max_bytes):
        target = path.name
        in_stage = any(
            parent.name.startswith(REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX)
            for parent in path.parents
        )
        should_fail = in_stage and (
            (failure_seam == "chunk-write" and path.parent.name == "chunks")
            or (failure_seam == "index-write" and target == REPORT_PACKAGE_INDEX_NAME)
            or (failure_seam == "manifest-write" and target == REPORT_PACKAGE_MANIFEST_NAME)
        )
        if should_fail:
            raise _ForcedV2CommitFailure(f"forced V2 {failure_seam} failure")
        return original_write(
            transaction,
            path,
            payload,
            max_bytes=max_bytes,
        )

    def fail_final_rename(source, destination):
        if (
            failure_seam == "final-rename"
            and source.name.startswith(REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX)
        ):
            raise _ForcedV2CommitFailure("forced V2 final-rename failure")
        return original_replace(source, destination)

    if failure_seam == "render":
        monkeypatch.setattr(
            dashboard_package_module,
            "render_dashboard_package_shell_v2",
            fail_render,
        )
    elif failure_seam == "final-rename":
        monkeypatch.setattr(finding_store_module.os, "replace", fail_final_rename)
    else:
        monkeypatch.setattr(
            finding_store_module,
            "_write_verified_locked",
            fail_selected_write,
        )

    replacement = baseline.model_copy(
        update={"seed_urls": ["https://after.example.test/"]},
        deep=True,
    )
    with pytest.raises(_ForcedV2CommitFailure, match=failure_seam):
        await store.store_report(replacement)

    assert {path: path.read_bytes() for path in authority_paths} == baseline_authority
    assert {
        path.relative_to(baseline_package_root): path.read_bytes()
        for path in baseline_package_root.rglob("*")
        if path.is_file()
    } == baseline_package
    assert [
        path
        for path in (store.base_path / "reports").iterdir()
        if package_module.is_report_package_directory(path)
    ] == [baseline_package_root]
    restored = await FindingStore(store.base_path).get_report(baseline.id)
    assert restored is not None
    assert restored.seed_urls == baseline.seed_urls
    assert not tuple(
        (store.base_path / "reports").glob(f"{REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX}*")
    )


@pytest.mark.asyncio
async def test_post_rename_v2_authority_failure_preserves_complete_final_package(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setattr(
        finding_store_module,
        "REPORT_PACKAGE_MIGRATION_THRESHOLD_BYTES",
        1,
    )
    store = FindingStore(tmp_path / "cache" / "post-rename-job")
    baseline = Report(
        id="post-rename-report",
        job_id="post-rename-job",
        seed_urls=["https://before.example.test/"],
    )
    await store.store_report(baseline)
    reports_path = store.base_path / "reports"
    baseline_roots = frozenset(
        path for path in reports_path.iterdir() if package_module.is_report_package_directory(path)
    )
    authority_paths = (
        report_head_key_path(store.base_path),
        report_commit_head_path(store.base_path, baseline.id),
        latest_report_head_path(store.base_path),
    )
    baseline_authority = {path: path.read_bytes() for path in authority_paths}
    original_write = finding_store_module._write_verified_locked

    def fail_active_authority_write(transaction, path, payload, *, max_bytes):
        if path == report_head_key_path(store.base_path):
            raise _ForcedV2CommitFailure("forced post-rename authority failure")
        return original_write(
            transaction,
            path,
            payload,
            max_bytes=max_bytes,
        )

    monkeypatch.setattr(
        finding_store_module,
        "_write_verified_locked",
        fail_active_authority_write,
    )
    replacement = baseline.model_copy(
        update={"seed_urls": ["https://after.example.test/"]},
        deep=True,
    )
    with pytest.raises(_ForcedV2CommitFailure, match="post-rename"):
        await store.store_report(replacement)

    assert {path: path.read_bytes() for path in authority_paths} == baseline_authority
    assert not tuple(reports_path.glob(f"{REPORT_PACKAGE_STAGE_DIRECTORY_PREFIX}*"))
    final_roots = frozenset(
        path for path in reports_path.iterdir() if package_module.is_report_package_directory(path)
    )
    published_roots = final_roots - baseline_roots
    assert len(published_roots) == 1
    published_root = next(iter(published_roots))
    assert (published_root / REPORT_PACKAGE_INDEX_NAME).is_file()
    manifest = package_module.decode_report_manifest_v2(
        (published_root / REPORT_PACKAGE_MANIFEST_NAME).read_bytes()
    )
    assert manifest.commit_nonce == published_root.name.removeprefix(".report-package-")
    assert all(report_chunk_path(published_root, descriptor).is_file() for descriptor in manifest.chunks)
    restored = await FindingStore(store.base_path).get_report(baseline.id)
    assert restored is not None
    assert restored.seed_urls == baseline.seed_urls
