"""Remote manifest discovery and asset-provenance regression tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest

import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config, CrawlerConfig, ParserConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.models import JSAsset, JSReference, LoadMethod

_SEED_URL = "https://example.test/index.html"
_MANIFEST_URL = "https://example.test/asset-manifest.json"
_DUPLICATE_URL = "https://example.test/assets/duplicate.js"
_MANIFEST_ONLY_URL = "https://example.test/assets/manifest-only.js"


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


def _config(tmp_path, job_id: str) -> Config:
    return Config(
        cache_dir=tmp_path,
        job_id=job_id,
        crawler=CrawlerConfig(
            max_js_files=10,
            max_depth=0,
            max_retries=0,
            rate_limit=0,
            use_headless=False,
        ),
        parser=ParserConfig(beautify=False, resolve_sourcemaps=False),
    )


class _Collector:
    def __init__(self, refs: list[JSReference]) -> None:
        self._refs = refs
        self.retryable_failures: list[dict[str, Any]] = []
        self.terminal_failures: list[dict[str, Any]] = []
        self.cap_events: list[dict[str, Any]] = []

    async def __aenter__(self) -> _Collector:
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    async def collect(
        self,
        _url: str,
        _scope: object,
    ) -> AsyncIterator[JSReference]:
        for ref in self._refs:
            yield ref.model_copy(deep=True)


def _provenance(asset: JSAsset) -> tuple[tuple[str, str, str, str], ...]:
    return tuple(
        (entry.url, entry.initiator, entry.load_context, entry.method.value)
        for entry in asset.provenance
    )


def _asset_projection(
    assets: list[JSAsset],
) -> tuple[
    tuple[
        str,
        str,
        bytes,
        str,
        str,
        str,
        tuple[tuple[str, str, str, str], ...],
    ],
    ...,
]:
    return tuple(
        (
            asset.url,
            asset.content_hash,
            asset.content,
            asset.initiator,
            asset.load_context,
            asset.load_method.value,
            _provenance(asset),
        )
        for asset in assets
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("reverse_manifest_order", [False, True])
@pytest.mark.parametrize("resume_after_static", [False, True])
async def test_manifest_discovery_preserves_order_invariant_paths_and_top_level_method(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    reverse_manifest_order: bool,
    resume_after_static: bool,
) -> None:
    static_ref = JSReference(
        url=_DUPLICATE_URL,
        initiator=_SEED_URL,
        load_context=_SEED_URL,
        method=LoadMethod.SCRIPT_TAG,
        captured_content=b'export const duplicate = "/api/duplicate";',
    )
    manifest_duplicate = JSReference(
        url=_DUPLICATE_URL,
        initiator=_MANIFEST_URL,
        load_context=_MANIFEST_URL,
        method=LoadMethod.MANIFEST,
        captured_content=static_ref.captured_content,
    )
    manifest_only = JSReference(
        url=_MANIFEST_ONLY_URL,
        initiator=_MANIFEST_URL,
        load_context=_MANIFEST_URL,
        method=LoadMethod.MANIFEST,
        captured_content=b'export const manifestOnly = "/api/manifest-only";',
    )
    manifest_refs = [manifest_duplicate, manifest_only]
    if reverse_manifest_order:
        manifest_refs.reverse()

    monkeypatch.setattr(
        orchestrator_module,
        "StaticCollector",
        lambda *_args, **_kwargs: _Collector([static_ref]),
    )
    monkeypatch.setattr(
        orchestrator_module,
        "ManifestCollector",
        lambda *_args, **_kwargs: _Collector(manifest_refs),
    )
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, ""),
    )

    orchestrator = Orchestrator(
        _config(
            tmp_path,
            f"manifest-order-{int(reverse_manifest_order)}-{int(resume_after_static)}",
        )
    )
    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)
    existing_refs = [static_ref.model_copy(deep=True)] if resume_after_static else None
    completed_phases = {_SEED_URL: {"static"}} if resume_after_static else None

    refs = await orchestrator._stage_crawl(
        [_SEED_URL],
        existing_refs=existing_refs,
        completed_seed_phases=completed_phases,
    )
    assets = await orchestrator._stage_download(refs)
    first_projection = _asset_projection(assets)
    completed_ref_keys = set(
        orchestrator._download_stage_state["download_complete_ref_keys"]
    )
    assets = await orchestrator._stage_download(
        refs,
        assets,
        completed_ref_keys,
    )

    by_url = {asset.url: asset for asset in assets}
    assert set(by_url) == {_DUPLICATE_URL, _MANIFEST_ONLY_URL}
    assert by_url[_MANIFEST_ONLY_URL].load_method is LoadMethod.MANIFEST
    assert _provenance(by_url[_MANIFEST_ONLY_URL]) == (
        (
            _MANIFEST_ONLY_URL,
            _MANIFEST_URL,
            _MANIFEST_URL,
            LoadMethod.MANIFEST.value,
        ),
    )
    assert _provenance(by_url[_DUPLICATE_URL]) == (
        (
            _DUPLICATE_URL,
            _MANIFEST_URL,
            _MANIFEST_URL,
            LoadMethod.MANIFEST.value,
        ),
        (
            _DUPLICATE_URL,
            _SEED_URL,
            _SEED_URL,
            LoadMethod.SCRIPT_TAG.value,
        ),
    )
    assert by_url[_DUPLICATE_URL].load_method is LoadMethod.MANIFEST
    assert _asset_projection(assets) == first_projection
    assert orchestrator._completeness_issues == []


@pytest.mark.asyncio
@pytest.mark.parametrize("reverse_discovery_order", [False, True])
async def test_duplicate_content_merge_is_reentrant_and_preserves_full_provenance(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    reverse_discovery_order: bool,
) -> None:
    source = b'export const stable = "/api/stable";'
    manifest_ref = JSReference(
        url="https://example.test/assets/a-manifest.js",
        initiator=_MANIFEST_URL,
        load_context=_MANIFEST_URL,
        method=LoadMethod.MANIFEST,
        captured_content=source,
    )
    static_ref = JSReference(
        url="https://example.test/assets/z-static.js",
        initiator=_SEED_URL,
        load_context=_SEED_URL,
        method=LoadMethod.SCRIPT_TAG,
        captured_content=source,
    )
    refs = [manifest_ref, static_ref]
    if reverse_discovery_order:
        refs.reverse()

    orchestrator = Orchestrator(
        _config(tmp_path, f"content-merge-{int(reverse_discovery_order)}")
    )
    orchestrator._seed_urls = [_SEED_URL]
    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)

    assets = await orchestrator._stage_download(refs)
    first_projection = _asset_projection(assets)
    completed_ref_keys = set(
        orchestrator._download_stage_state["download_complete_ref_keys"]
    )
    assets = await orchestrator._stage_download(
        refs,
        assets,
        completed_ref_keys,
    )

    assert len(assets) == 1
    asset = assets[0]
    assert asset.url == manifest_ref.url
    assert asset.content == source
    assert asset.load_method is LoadMethod.MANIFEST
    assert _provenance(asset) == (
        (
            manifest_ref.url,
            _MANIFEST_URL,
            _MANIFEST_URL,
            LoadMethod.MANIFEST.value,
        ),
        (
            static_ref.url,
            _SEED_URL,
            _SEED_URL,
            LoadMethod.SCRIPT_TAG.value,
        ),
    )
    assert _asset_projection(assets) == first_projection
    assert orchestrator._completeness_issues == []
