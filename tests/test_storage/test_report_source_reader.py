"""Deferred report bodies preserve authority without an aggregate body cache."""

from __future__ import annotations

import hashlib

import pytest
from cryptography.exceptions import InvalidTag

from bundleInspector.reporter.redaction import snapshot_report_for_storage
from bundleInspector.storage import source_redaction_authority as authority
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import JSAsset, Report
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from tests.test_storage.test_source_redaction_authority_v2_recipes import (
    _escaped_report,
    _legacy_report,
    _multiplicity_report,
    _template_report,
)
from tests.test_storage.test_transformed_source_interval_authority import _interval_report


def _report(kind: str) -> Report:
    if kind == "v1":
        return _legacy_report()[2]
    if kind == "v2":
        return _escaped_report()[2]
    if kind == "multiplicity":
        return _multiplicity_report()[2]
    if kind == "template":
        return _template_report()[2]
    return _interval_report(include_secret=kind == "mixed")[2]


async def _defer(report, store):
    references = []
    for asset in report.assets:
        await store.store_js(asset.content, asset.url)
        references.append(SourceReference.from_asset(asset))
        asset.content = b""
    return ReportSourceReader(report, store, source_references=references)


@pytest.mark.parametrize("kind", ["v1", "v2", "multiplicity", "template", "interval", "mixed"])
async def test_deferred_authority_matches_raw_and_never_rehydrates_report(tmp_path, kind):
    report = _report(kind)
    expected_report, expected = authority.prepare_sanitized_source_redaction_authority(report)
    assert expected is None
    source_bytes = [asset.content for asset in report.assets]
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    private_snapshot = snapshot_report_for_storage(report)

    sanitized, actual = authority.prepare_sanitized_source_redaction_authority(
        private_snapshot, source_reader=reader, recordwise_redaction=True,
    )

    assert actual == expected
    assert sanitized == expected_report
    assert reader._cache is None
    assert all(asset.content == b"" for asset in report.assets + private_snapshot.assets)
    assert "source_reader" not in sanitized.model_dump()
    for body in source_bytes:
        assert body not in sanitized.model_dump_json().encode()
    signed = authority.sign_prepared_source_redaction_authority(actual, b"D" * 32)
    sanitized.source_redaction_authority = signed
    assert sanitized.source_redaction_authority is None
    recovered = await authority.recover_source_redaction_context(
        sanitized, b"D" * 32, store.get_js_exact,
    )
    assert recovered is not None


async def test_projected_local_aliases_bind_independently_to_one_source(tmp_path):
    report = _report("v1")
    asset = report.assets[0]
    store = ArtifactStore(tmp_path)
    await store.store_js(asset.content, asset.url)
    reference = SourceReference.from_asset(asset)
    alias = asset.model_copy(deep=True, update={"id": "projected", "url": "file:///copy.js"})
    report.assets.append(alias)
    expected = authority.prepare_sanitized_source_redaction_authority(report)[1]
    for current in report.assets:
        current.content = b""
    reader = ReportSourceReader(report, store, source_references=[reference])
    assert authority.prepare_sanitized_source_redaction_authority(
        report, source_reader=reader,
    )[1] == expected
    assert expected is None


async def test_reader_uses_normalized_digest_without_replacing_original_identity(tmp_path):
    report = _report("v1")
    original_digest = hashlib.sha256(b"original minified input").hexdigest()
    report.assets[0].content_hash = original_digest
    report.findings[0].evidence.file_hash = original_digest
    expected = authority.prepare_sanitized_source_redaction_authority(report)[1]
    assert expected is None
    reader = await _defer(report, ArtifactStore(tmp_path))
    assert authority.prepare_sanitized_source_redaction_authority(
        report, source_reader=reader,
    )[1] == expected
    assert report.assets[0].content_hash == original_digest


async def test_reader_caches_one_stored_body_and_discards_it_before_next_read(tmp_path, monkeypatch):
    assets = []
    bodies = [b"first source", b"second source", b"third source"]
    for index, body in enumerate(bodies):
        assets.append(JSAsset(
            id=str(index), url=f"file:///{index}.js", content=body, size=len(body),
            content_hash=hashlib.sha256(body).hexdigest(),
        ))
    report = Report(id="report", job_id="job", assets=assets)
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    read = store.get_js_exact_sync
    calls = []

    def observe(digest, size):
        assert reader._cache is None
        calls.append(digest)
        return read(digest, size)

    monkeypatch.setattr(store, "get_js_exact_sync", observe)
    assert set(reader) == {asset.content_hash for asset in assets}
    assert all(asset.content_hash in reader for asset in assets)
    assert calls == []
    for asset, body in zip(assets, bodies, strict=True):
        assert reader[asset.content_hash] == body
        assert reader[asset.content_hash] == body
        assert reader._cache == (asset.content_hash, body)
    assert calls == [asset.content_hash for asset in assets]
    assert reader[assets[0].content_hash] == bodies[0]
    assert len(calls) == 4
    reader.clear_cache()
    assert reader._cache is None


@pytest.mark.parametrize("mutation", ["id", "job", "asset_id", "url", "size", "headers", "inline"])
async def test_reader_rejects_changed_report_binding_before_storage_read(tmp_path, monkeypatch, mutation):
    report = _report("v1")
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    if mutation == "id":
        report.id += "-changed"
    elif mutation == "job":
        report.job_id += "-changed"
    elif mutation == "asset_id":
        report.assets[0].id += "-changed"
    elif mutation == "url":
        report.assets[0].url += "-changed"
    elif mutation == "size":
        report.assets[0].size += 1
    elif mutation == "headers":
        report.assets[0].headers["x-changed"] = "true"
    else:
        report.assets[0].content = b"unexpected inline"

    def forbidden(*_args):
        pytest.fail("a mismatched report must not read stored sources")

    monkeypatch.setattr(store, "get_js_exact_sync", forbidden)
    assert not reader.matches_report(report)
    from bundleInspector.reporter.source_session import (
        register_report_sources,
        report_source_session,
    )
    with report_source_session():
        assert not register_report_sources(report, reader)


@pytest.mark.parametrize("body", [b"", b"wrong bytes"])
async def test_malformed_inline_body_never_falls_back_to_existing_artifact(tmp_path, monkeypatch, body):
    report = _report("v1")
    store = ArtifactStore(tmp_path)
    asset = report.assets[0]
    await store.store_js(asset.content, asset.url)
    reference = SourceReference.from_asset(asset)
    asset.content = body
    # An empty body without an eviction reference is also malformed inline data.
    references = [reference] if body else []
    reader = ReportSourceReader(report, store, source_references=references)

    def forbidden(*_args):
        pytest.fail("malformed inline bytes cannot be replaced by stored bytes")

    monkeypatch.setattr(store, "get_js_exact_sync", forbidden)
    with pytest.raises(SourceUnavailable):
        reader.content_for_asset(0)


@pytest.mark.parametrize("fault", ["missing", "read", "wrong_size", "wrong_hash", "wrong_type"])
@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_unavailable_stored_source_denies_authority(tmp_path, monkeypatch, fault, kind):
    report = _report(kind)
    store = ArtifactStore(tmp_path)
    body = report.assets[0].content
    reader = await _defer(report, store)

    def fail(*_args):
        if fault == "read":
            raise OSError("unreadable")
        if fault == "missing":
            return None
        if fault == "wrong_size":
            return body + b"x"
        if fault == "wrong_hash":
            return b"x" * len(body)
        return bytearray(body)

    monkeypatch.setattr(store, "get_js_exact_sync", fail)
    with pytest.raises(SourceUnavailable):
        reader.content_for_asset(0)
    assert reader._cache is None


@pytest.mark.parametrize("error_type", [AtomicCommitError, UnsafePathError, MemoryError])
async def test_fatal_storage_errors_propagate_and_clear_cache(tmp_path, monkeypatch, error_type):
    report = _report("v2")
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)

    def fail(*_args):
        if error_type is AtomicCommitError:
            raise AtomicCommitError(tmp_path / "source", operation="replace", cause=OSError("fatal"))
        raise error_type("fatal")

    monkeypatch.setattr(store, "get_js_exact_sync", fail)
    with pytest.raises(error_type):
        reader.content_for_asset(0)
    assert reader._cache is None


async def test_duplicate_verification_budget_is_not_replaced_by_unique_body_budget(tmp_path, monkeypatch):
    report = _report("v1")
    report.assets.append(report.assets[0].model_copy(deep=True, update={"id": "alias"}))
    size = report.assets[0].size
    monkeypatch.setattr(authority, "MAX_SOURCE_AUTHORITY_SCAN_BYTES", size * 2 - 1)
    assert authority.prepare_sanitized_source_redaction_authority(report)[1] is None
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    assert authority.prepare_sanitized_source_redaction_authority(
        report, source_reader=reader,
    )[1] is None
    assert reader._cache is None


async def test_source_loss_after_initial_verification_still_denies_authority(tmp_path, monkeypatch):
    report = _report("v1")
    body = b"const other = 2;"
    report.assets.append(JSAsset(
        id="other", url="file:///other.js", content=body, size=len(body),
        content_hash=hashlib.sha256(body).hexdigest(),
    ))
    report.assets.sort(key=lambda asset: asset.normalized_hash or asset.content_hash)
    store = ArtifactStore(tmp_path)
    reader = await _defer(report, store)
    read = store.get_js_exact_sync
    calls = []

    def lose_on_reload(digest, size):
        calls.append(digest)
        return None if len(calls) == 3 else read(digest, size)

    monkeypatch.setattr(store, "get_js_exact_sync", lose_on_reload)
    reader.content_for_asset(0)
    reader.content_for_asset(1)
    with pytest.raises(SourceUnavailable):
        reader.content_for_asset(0)
    assert len(calls) == 3
    assert reader._cache is None


async def test_sync_exact_read_has_same_authenticated_size_hash_and_generation_checks(tmp_path):
    store = ArtifactStore(tmp_path)
    body = b"const example = 1;"
    digest, _ = await store.store_js(body, "file:///example.js")
    assert store.get_js_exact_sync(digest, len(body)) == await store.get_js_exact(digest, len(body))
    assert store.get_js_exact_sync("../escape", len(body)) is None
    assert store.get_js_exact_sync(digest, True) is None
    assert store.get_js_exact_sync("0" * 64, len(body)) is None
    with pytest.raises(ValueError):
        store.get_js_exact_sync(digest, len(body) + 1)
    path = tmp_path / "js" / f"{digest}.js"
    sealed = path.read_bytes()
    path.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    with pytest.raises(InvalidTag):
        store.get_js_exact_sync(digest, len(body))


def test_external_reader_callbacks_are_not_invoked():
    class Trap:
        def matches_report(self, _report):
            pytest.fail("untrusted reader callbacks are not authority")

        def clear_cache(self):
            pytest.fail("untrusted cleanup callbacks are not authority")

    assert authority.prepare_sanitized_source_redaction_authority(
        _report("v1"), source_reader=Trap(),
    )[1] is None


def test_invalid_explicit_reference_is_rejected(tmp_path):
    store = ArtifactStore(tmp_path)
    with pytest.raises(SourceUnavailable):
        ReportSourceReader(_report("v1"), store, source_references=[object()])
