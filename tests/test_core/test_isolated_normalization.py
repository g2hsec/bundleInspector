"""Focused normalization parity and accepted-result boundaries; no network."""

import asyncio
import hashlib
from dataclasses import replace

import pytest

from bundleInspector.config import Config
from bundleInspector.core import isolated_normalization as normalization
from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
from bundleInspector.core.text_decode import decode_js_bytes
from bundleInspector.normalizer.beautify import Beautifier, NormalizationLevel
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import JSAsset
from bundleInspector.storage.source_reference import SourceReference
from bundleInspector.storage.worker_transport import WorkerResourceError


def _asset(body=b'const first=1;fetch("/keep");', *, index=0, hint=None):
    return JSAsset(
        id=f"normalization-{index}", url=f"https://example.test/{index}.js",
        content=body, content_hash=hashlib.sha256(body).hexdigest(), size=len(body),
        language_hint=hint,
    )


@pytest.mark.parametrize(
    ("mode", "beautify", "limit", "hint", "body"),
    [
        ("remote", True, 1000, None, b'const first=1;fetch("/keep");'),
        ("remote", False, 1000, None, b'const label="caf\xe9";\nfetch("/keep");'),
        ("remote", True, 1, None, b'fetch("/keep");'),
        ("local", False, 1000, None, b'const label="caf\xe9";'),
        ("local", True, 1000, "tsx", b'const view=<A url="/keep" />;'),
    ],
)
def test_worker_preserves_mode_specific_normalization_and_coordinates(
    mode, beautify, limit, hint, body,
):
    asset = _asset(body, hint=hint)
    before = asset.model_dump()
    normalization.initialize_normalization_worker(beautify, limit, None)
    result = normalization.normalize_asset_task(normalization._request(0, asset, None, mode))
    assert result.failure_code is None
    if not beautify and mode == "local":
        assert result.content == body
        assert result.normalized_hash is None
        assert result.line_mapper is None
    else:
        identity = not beautify or len(body) > limit or hint == "tsx"
        expected = Beautifier().beautify(
            decode_js_bytes(body), level=NormalizationLevel.NONE if identity else None,
        )
        assert result.content == expected.content.encode("utf-8")
        assert result.normalized_hash == hashlib.sha256(result.content).hexdigest()
        assert result.line_mapper.to_dict() == expected.line_mapper.to_dict()
        for line in range(1, result.content.count(b"\n") + 2):
            assert result.line_mapper.get_original(line, 3) == expected.line_mapper.get_original(line, 3)
    assert asset.model_dump() == before


async def test_native_pool_hydrates_references_without_returning_or_mutating_parent_bodies(tmp_path):
    store = ArtifactStore(tmp_path / "artifacts")
    assets = [_asset(index=i) for i in range(2)]
    references = {}
    for asset in assets:
        await store.store_js(asset.content, asset.url)
        references[asset.id] = SourceReference.from_asset(asset)
        asset.content = b""
    before = [asset.model_dump() for asset in assets]
    received = []

    async def accept(outcome):
        assert outcome.error is None
        result = outcome.value
        assert result.content and result.line_mapper.mappings
        received.append((result.index, result.normalized_hash))
        return False

    config = Config(
        cache_dir=tmp_path, performance={"execution": "isolated", "workers": 1},
    )
    returned = await normalization.run_isolated_normalization(
        assets, config=config, artifact_path=store.base_path,
        source_references=references, mode="remote", on_result=accept,
    )
    assert returned is None
    assert [item[0] for item in received] == [0, 1]
    assert [asset.model_dump() for asset in assets] == before
    assert list((tmp_path / ".worker-transport").iterdir()) == []


@pytest.mark.parametrize("mismatch", ["asset_id", "live_body"])
async def test_stored_source_mismatch_has_no_normalized_body_or_raw_asset_mutation(tmp_path, mismatch):
    store = ArtifactStore(tmp_path / "artifacts")
    asset = _asset()
    await store.store_js(asset.content, asset.url)
    reference = SourceReference.from_asset(asset)
    if mismatch == "asset_id":
        reference = replace(reference, asset_id="unrelated")
        asset.content = b""
    before = asset.model_dump()
    normalization.initialize_normalization_worker(True, 1000, store.base_path)
    result = await asyncio.to_thread(
        normalization.normalize_asset_task, normalization._request(0, asset, reference, "remote"),
    )
    assert result.failure_code == "asset_source_unavailable"
    assert result.content is None and result.line_mapper is None
    assert asset.model_dump() == before


async def test_parent_rejects_changed_result_bytes_before_callback(tmp_path, monkeypatch):
    asset = _asset()
    accepted = []

    async def fake_slots(task, requests, **kwargs):
        kwargs["initializer"](*kwargs["initargs"])
        result = task(next(iter(requests)))
        result.content += b"changed"
        await kwargs["on_result"](SlotOutcome(0, value=result))

    async def accept(outcome):
        accepted.append(outcome)

    monkeypatch.setattr(normalization, "run_configured_asset_slots", fake_slots)
    with pytest.raises(WorkerFailure, match="normalization_result_content_invalid"):
        await normalization.run_isolated_normalization(
            [asset], config=Config(cache_dir=tmp_path), artifact_path=None,
            source_references={}, mode="remote", on_result=accept,
        )
    assert accepted == []
    assert asset.content == b'const first=1;fetch("/keep");'


@pytest.mark.parametrize("error", [TimeoutError("private"), WorkerResourceError("asset_os_memory_limit")])
async def test_executor_failure_is_forwarded_without_input_changes(tmp_path, monkeypatch, error):
    asset = _asset()
    before = asset.model_dump()
    seen = []

    async def fake_slots(_task, requests, **kwargs):
        request = next(iter(requests))
        assert request.content == asset.content
        assert request.asset.content == b""
        assert kwargs["retain_values"] is False
        await kwargs["on_result"](SlotOutcome(0, error=error))

    async def accept(outcome):
        seen.append(outcome.error)
        return False

    monkeypatch.setattr(normalization, "run_configured_asset_slots", fake_slots)
    await normalization.run_isolated_normalization(
        [asset], config=Config(cache_dir=tmp_path), artifact_path=None,
        source_references={}, mode="remote", on_result=accept,
    )
    assert seen == [error]
    assert asset.model_dump() == before


def test_normalized_output_limit_keeps_its_resource_code(monkeypatch):
    asset = _asset()
    normalization.initialize_normalization_worker(True, 1000, None)
    monkeypatch.setattr(normalization, "_MAX_SOURCE_BYTES", len(asset.content))
    with pytest.raises(WorkerResourceError) as raised:
        normalization.normalize_asset_task(normalization._request(0, asset, None, "remote"))
    assert raised.value.code == "asset_normalization_output_limit"
