"""Terminal publication reads existing sources without creating cache state."""

from __future__ import annotations

import errno
import hashlib

import pytest

from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.artifact_store import ArtifactStore, ExistingArtifactReader
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.models import JSAsset, Report
from bundleInspector.storage.report_source_reader import (
    ReportSourceReader,
    existing_report_source_reader,
)
from bundleInspector.storage.source_reference import SourceReference
from tests.test_storage.test_source_redaction_authority_v2_recipes import (
    _escaped_report,
    _legacy_report,
)


async def _existing(report, tmp_path):
    artifact_path = tmp_path / "job" / "artifacts"
    store = ArtifactStore(artifact_path)
    references = []
    for asset in report.assets:
        await store.store_js(asset.content, asset.url)
        references.append(SourceReference.from_asset(asset))
        asset.content = b""
        asset.sourcemap_content = None
    existing = ExistingArtifactReader(artifact_path, storage_root=tmp_path)
    return existing, references


def _files(path):
    return {
        item.relative_to(path): item.read_bytes()
        for item in path.rglob("*") if item.is_file()
    }


def _assert_raw_free(error):
    assert error.value.errno == errno.EIO
    assert str(error.value) == "[Errno 5] existing_report_source_unavailable"
    assert error.value.filename is None
    assert error.value.__cause__ is None


@pytest.mark.parametrize("fixture", [_legacy_report, _escaped_report])
async def test_existing_sources_preserve_sanitization_without_mutation(tmp_path, fixture):
    report = fixture()[2]
    expected = authority.prepare_sanitized_source_redaction_authority(report)
    assert expected[1] is None
    existing, references = await _existing(report, tmp_path)
    before = _files(tmp_path)

    reader = existing_report_source_reader(report, existing, source_references=references)

    assert type(reader) is ReportSourceReader
    assert reader._cache is None
    assert reader.matches_report(report)
    assert authority.prepare_sanitized_source_redaction_authority(
        report, source_reader=reader,
    ) == expected
    assert reader._cache is None
    assert all(asset.content == b"" for asset in report.assets)
    assert _files(tmp_path) == before


async def test_ordered_aliases_keep_original_and_normalized_identities(tmp_path, monkeypatch):
    report = _legacy_report()[2]
    first = report.assets[0]
    first.content_hash = hashlib.sha256(b"original source").hexdigest()
    alias = first.model_copy(deep=True, update={"id": "alias", "url": "file:///alias.js"})
    second_body = b"const second = 2;"
    second = JSAsset(
        id="second", url="file:///second.js", content=second_body, size=len(second_body),
        content_hash=hashlib.sha256(second_body).hexdigest(),
    )
    report.assets = [first, alias, second]
    existing, references = await _existing(report, tmp_path)
    read = existing._read_js_exact_sync
    calls = []

    def observe(path, *, expected_size):
        calls.append((path.stem, expected_size))
        return read(path, expected_size=expected_size)

    monkeypatch.setattr(existing, "_read_js_exact_sync", observe)
    reader = existing_report_source_reader(report, existing, source_references=references)
    assert calls == [(first.normalized_hash, first.size), (second.content_hash, second.size)]
    assert reader._cache is None
    assert reader.matches_report(report)
    assert report.assets[0].content_hash != report.assets[0].normalized_hash

    def observe_revalidation(path, *, expected_size):
        assert reader._cache is None
        return observe(path, expected_size=expected_size)

    monkeypatch.setattr(existing, "_read_js_exact_sync", observe_revalidation)
    reader.validate_sources()
    assert len(calls) == 4
    assert reader._cache is None


@pytest.mark.parametrize("fault", ["count", "order", "asset_id", "hash", "size", "inline", "map", "type", "invalid"])
async def test_strict_binding_rejects_before_reading(tmp_path, monkeypatch, fault):
    report = _legacy_report()[2]
    report.assets.append(report.assets[0].model_copy(deep=True, update={"id": "alias"}))
    existing, references = await _existing(report, tmp_path)

    def forbidden(*_args, **_kwargs):
        pytest.fail("invalid terminal source binding must not read source bodies")

    monkeypatch.setattr(existing, "_read_js_exact_sync", forbidden)
    if fault == "count":
        references.pop()
    elif fault == "order":
        references.reverse()
    elif fault == "asset_id":
        report.assets[0].id = "other"
    elif fault == "hash":
        report.assets[0].content_hash = "0" * 64
    elif fault == "size":
        report.assets[0].size += 1
    elif fault == "inline":
        report.assets[0].content = b"PRIVATE"
    elif fault == "map":
        report.assets[0].sourcemap_content = "PRIVATE"
    elif fault == "type":
        references[0] = object()
    else:
        object.__setattr__(references[0], "content_hash", "../PRIVATE")
    with pytest.raises(UnsafePathError) as error:
        existing_report_source_reader(report, existing, source_references=references)
    _assert_raw_free(error)


@pytest.mark.parametrize("fault", ["missing", "tampered", "plaintext", "size", "hash", "unsafe"])
async def test_existing_source_failures_are_fatal_and_raw_free(tmp_path, monkeypatch, fault):
    report = _legacy_report()[2]
    existing, references = await _existing(report, tmp_path)
    source_path = existing._js_path / f"{references[0].source_hash}.js"
    if fault == "missing":
        source_path.unlink()
    elif fault == "tampered":
        sealed = source_path.read_bytes()
        source_path.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    elif fault == "plaintext":
        source_path.write_bytes(b"PRIVATE")
    elif fault == "size":
        report.assets[0].size += 1
        references[0] = SourceReference(
            references[0].asset_id, references[0].content_hash,
            references[0].normalized_hash, references[0].size + 1,
        )
    elif fault == "hash":
        monkeypatch.setattr(
            existing, "_read_js_exact_sync",
            lambda *_args, **_kwargs: b"x" * report.assets[0].size,
        )
    else:
        def unsafe(*_args, **_kwargs):
            raise UnsafePathError(errno.EIO, "PRIVATE", "PRIVATE")
        monkeypatch.setattr(existing, "_read_js_exact_sync", unsafe)
    before = _files(tmp_path)
    with pytest.raises(UnsafePathError) as error:
        existing_report_source_reader(report, existing, source_references=references)
    _assert_raw_free(error)
    assert _files(tmp_path) == before


async def test_precommit_validation_drops_cached_body_and_reloads_source(tmp_path):
    report = _legacy_report()[2]
    existing, references = await _existing(report, tmp_path)
    reader = existing_report_source_reader(report, existing, source_references=references)
    assert reader.content_for_asset(0)
    assert reader._cache is not None
    (existing._js_path / f"{references[0].source_hash}.js").unlink()

    with pytest.raises(UnsafePathError) as error:
        reader.validate_sources()

    _assert_raw_free(error)
    assert reader._cache is None
    assert reader.read_failure_count == 1


@pytest.mark.parametrize("fault", ["source", "report_id", "map"])
async def test_sanitizer_cannot_swallow_strict_source_failures(tmp_path, fault):
    report = _legacy_report()[2]
    existing, references = await _existing(report, tmp_path)
    reader = existing_report_source_reader(report, existing, source_references=references)
    if fault == "source":
        (existing._js_path / f"{references[0].source_hash}.js").unlink()
    elif fault == "report_id":
        report.id += "-changed"
    else:
        report.assets[0].sourcemap_content = "PRIVATE"
    with pytest.raises(UnsafePathError) as error:
        reader.matches_report(report)
        reader.content_for_asset(0)
    _assert_raw_free(error)
    assert reader._cache is None


async def test_adapter_requires_native_reader_and_accepts_empty_report(tmp_path):
    report = Report(id="empty", job_id="job")
    existing, references = await _existing(report, tmp_path)
    reader = existing_report_source_reader(report, existing, source_references=references)
    assert reader.matches_report(report)
    assert len(reader) == 0
    assert reader._cache is None

    class CustomReader(ExistingArtifactReader):
        pass

    custom = object.__new__(CustomReader)
    with pytest.raises(TypeError, match="native existing"):
        existing_report_source_reader(report, custom, source_references=[])


@pytest.mark.parametrize("boundary", ["factory", "cached", "empty", "read"])
async def test_key_replacement_invalidates_existing_sources(tmp_path, monkeypatch, boundary):
    report = Report(id="empty", job_id="job") if boundary == "empty" else _legacy_report()[2]
    existing, references = await _existing(report, tmp_path)
    reader = None
    if boundary != "factory":
        reader = existing_report_source_reader(report, existing, source_references=references)
    if boundary == "cached":
        assert reader.content_for_asset(0)
        assert reader._cache is not None
    if boundary == "read":
        read = existing._read_js_exact_sync

        def replace_key(path, *, expected_size):
            content = read(path, expected_size=expected_size)
            existing._key_path.write_bytes(b"R" * 32)
            return content

        monkeypatch.setattr(existing, "_read_js_exact_sync", replace_key)
    else:
        existing._key_path.write_bytes(b"R" * 32)

    with pytest.raises(UnsafePathError) as error:
        if boundary == "factory":
            existing_report_source_reader(report, existing, source_references=references)
        elif boundary == "empty":
            reader.validate_sources()
        else:
            reader.content_for_asset(0)
    _assert_raw_free(error)
    if reader is not None:
        assert reader._cache is None
