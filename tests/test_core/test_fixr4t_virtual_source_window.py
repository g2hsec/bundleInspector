"""FIX-R4T R4-04: an analysis work window covers the virtual sources its work item analyzes.

FIX-T sized a script's window on the script alone while the same item analyzed the original sources
of its map, so a 60-byte bundle whose map holds 1.5 MB of originals got the 30 s base and lost most
original-source findings. FIX-R4T counted the bounded original-source bytes in that window. Since
FIX-R4T2 (option 3) each original source is a work item of its own whose window counts that source,
and the script's window counts only the sources left to it (none here); every execution path.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_analysis
from bundleInspector.core import local_asset_execution as local_module
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core.asset_analyzer import (
    _MAX_VIRTUAL_SOURCE_BYTES,
    VirtualSourceOutcome,
    virtual_source_work_bytes,
)
from bundleInspector.core.asset_executor import SlotOutcome
from bundleInspector.core.orchestrator import Orchestrator, _asset_work_timeout
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapSection
from bundleInspector.storage.sourcemap_reference import ParsedSourceMapReference, SourceMapReference
from tests.test_core.test_wpg_sourcemap_discovery import ORIGIN, _asset, _config, _Network

_KB = 1024
_MIB = 1024 * 1024
_VS_SOURCES = 1_500_000  # R4's /vs/ shape: a 60-byte bundle whose map holds 1.5 MB of originals


def _info(*contents: str | None, supplemental: dict[str, str] | None = None,
          sections: list[SourceMapSection] | None = None) -> SourceMapInfo:
    return SourceMapInfo(
        url=None, content=None, is_inline=False,
        sources=[f"webpack://app/src/m{index}.js" for index in range(len(contents))],
        sources_content=list(contents), mappings="AAAA",
        sections=sections or [], supplemental_sources=dict(supplemental or {}),
    )


def _vs_map() -> SourceMapInfo:
    return _info(*(f"// module {index}\n" + "x" * (_VS_SOURCES // 5 - 20) for index in range(5)))


def test_parsed_maps_count_their_nonblank_original_sources_in_utf8_bytes() -> None:
    nested = _info("n" * 300, supplemental={"extra.js": "s" * 200})
    info = _info(
        "a" * 1000, "", "   \n\t", None, "é" * 100,
        supplemental={"other.js": "b" * 50},
        sections=[SourceMapSection(0, 0, nested)],
    )

    assert virtual_source_work_bytes(None) == 0
    assert virtual_source_work_bytes(_info()) == 0
    # 1000 + 200 (two-byte UTF-8) + 50 + nested 300 + 200; blank and missing sources are skipped.
    assert virtual_source_work_bytes(info) == 1750
    assert virtual_source_work_bytes(_vs_map()) == sum(len(content or "") for content in _vs_map().sources_content)


def test_counting_stops_at_the_virtual_source_limit() -> None:
    chunk = "y" * (4 * _MIB)
    info = _info(*([chunk] * 8))

    assert virtual_source_work_bytes(info) == _MAX_VIRTUAL_SOURCE_BYTES


def test_artifact_held_maps_count_the_artifact_size_bounded_by_the_limit() -> None:
    snapshot = SourceMapSnapshotReference("asset", "a" * 64, "b" * 64, 3 * _MIB)
    huge = SourceMapSnapshotReference("asset", "a" * 64, "b" * 64, 64 * _MIB)
    parsed = ParsedSourceMapReference(SourceMapReference("asset", "a" * 64, "c" * 64, 700 * _KB), None, False)

    assert virtual_source_work_bytes(snapshot) == 3 * _MIB
    assert virtual_source_work_bytes(huge) == _MAX_VIRTUAL_SOURCE_BYTES
    assert virtual_source_work_bytes(parsed) == 700 * _KB
    assert virtual_source_work_bytes(object()) == 0


def test_the_vs_shape_gets_the_window_of_the_work_it_performs() -> None:
    config = Config()
    bundle = b"fetch('/api/vs-asset');\n//# sourceMappingURL=app.js.map\n"

    assert _asset_work_timeout(config, bundle) == pytest.approx(150.0 + 600.0 * len(bundle) / _MIB)
    # 150 + 600 s/MiB x 1.43 MiB is capped by FIX-T's 4 x base rule.
    assert _asset_work_timeout(config, bundle, _vs_map()) == 600.0
    small = _info("z" * (256 * _KB))
    assert _asset_work_timeout(config, bundle, small) == pytest.approx(150.0 + 600.0 * (len(bundle) + 256 * _KB) / _MIB)
    # Parsing passes no map: unchanged.
    assert _asset_work_timeout(config, b"x" * 643_042) == pytest.approx(150.0 + 600.0 * 643_042 / _MIB)


async def test_legacy_analysis_gives_each_original_source_its_own_window(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "r4t-legacy-window"))
    with_map = _asset("/vs/app.js", body="fetch('/api/vs-asset');")
    without_map = _asset("/plain.js", body="fetch('/api/plain');")
    owner._sourcemaps[with_map.content_hash] = _vs_map()
    source_windows: list[float] = []
    windows: dict[str, float] = {}

    async def _batches(task: Any, payloads: list[Any], **kwargs: Any) -> list[Any]:
        if task is asset_analysis.analyze_virtual_source_task:
            source_windows.extend(kwargs["timeout_for"](payload) for payload in payloads)
        else:
            for payload in payloads:
                windows[payload[1].url] = kwargs["timeout_for"](payload)
        results: list[Any] = [TimeoutError() for _ in payloads]
        if kwargs.get("on_batch") is not None:
            await kwargs["on_batch"](payloads, results)
        return results

    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", _batches)
    await owner._stage_analyze([with_map, without_map])

    # Each of the five 0.29 MB originals: its own window. The script: its own bytes only.
    assert source_windows == [
        pytest.approx(150.0 + 600.0 * len(content.encode()) / _MIB)
        for content in _vs_map().sources_content
        if content is not None
    ]
    assert windows == {
        with_map.url: pytest.approx(150.0 + 600.0 * with_map.size / _MIB),
        without_map.url: pytest.approx(150.0 + 600.0 * without_map.size / _MIB),
    }


class _Captured(Exception):
    pass


async def test_isolated_analysis_work_bytes_include_the_map_snapshot(tmp_path, monkeypatch) -> None:
    sources = "\n".join(f"fetch('/api/original/{index}');" for index in range(4000))
    map_url = f"{ORIGIN}/vs/app.js.map"
    _Network(monkeypatch, {map_url: httpx.Response(200, json={
        "version": 3, "file": "app.js", "sources": ["webpack://app/src/a.js"],
        "sourcesContent": [sources], "names": [], "mappings": "AAAA",
    })})
    asset = _asset("/vs/app.js", body="fetch('/api/vs-asset');\n//# sourceMappingURL=app.js.map\n")
    owner = Orchestrator(_config(tmp_path, "r4t-isolated-window", isolated=True))
    assert await owner._persist_asset(asset)
    await owner._stage_normalize([asset])
    reference = owner._sourcemaps[asset.content_hash]
    assert type(reference) is SourceMapSnapshotReference
    captured: list[list[int | None]] = []

    async def _slots(task: Any, requests: Any, **kwargs: Any) -> list[Any]:
        requests = list(requests)
        captured.append([kwargs["work_bytes"](request) for request in requests])
        if task is orchestrator_module.analyze_remote_virtual_source:
            for index, _request in enumerate(requests):
                await kwargs["on_result"](SlotOutcome(index, VirtualSourceOutcome("completed")))
            return []
        raise _Captured

    monkeypatch.setattr(orchestrator_module, "run_configured_asset_slots", _slots)
    with pytest.raises(_Captured):
        await owner._stage_analyze([asset])

    # The source: its own item sized on its text; the script: its own bytes only.
    assert captured == [[len(sources.encode())], [asset.size]]
    assert reference.size > len(sources)


async def test_local_analysis_gives_each_original_source_its_own_work_bytes(tmp_path, monkeypatch) -> None:
    captured: list[list[int | None]] = []

    async def _slots(task: Any, payloads: Any, **kwargs: Any) -> list[Any]:
        payloads = list(payloads)
        captured.append([kwargs["work_bytes"](payload) for payload in payloads])
        if task is local_module.analyze_local_virtual_source:
            for index, _payload in enumerate(payloads):
                await kwargs["on_result"](SlotOutcome(index, VirtualSourceOutcome("completed")))
            return []
        raise _Captured

    async def _success(*_args: Any, **_kwargs: Any) -> bool:
        return True

    asset = _asset("/local.js", body="fetch('/api/local');")
    info = _info("q" * (300 * _KB))
    monkeypatch.setattr(local_module, "run_configured_asset_slots", _slots)
    with pytest.raises(_Captured):
        await local_module.run_local_isolated_analysis(
            [asset], config=Config(cache_dir=tmp_path / "cache"), artifact_path=None,
            line_mappers={}, sourcemaps={asset.id: info}, checkpoint=None,
            store_asset=_success, publish_checkpoint=_success,
            add_issue=lambda **_kwargs: None, promote_events=lambda _events: None,
            record_asset=lambda *_args: None, retry_barriers=set(), update=lambda *_args: None,
            checkpoint_enabled=False,
        )

    # The source: its own item sized on its text; the script: its own bytes only.
    assert captured == [[300 * _KB], [asset.size]]
