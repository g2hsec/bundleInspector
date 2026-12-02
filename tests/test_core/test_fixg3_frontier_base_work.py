"""FIX-G3 (G3b): the dependency frontier bounds an asset's resolution bases by resolution work, not by count.

An asset collected at many URLs is resolved against every one of them (each base can name other scripts) unless
that work - bases times what one base costs - exceeds the budget FIX-G's R2-02 bound allowed: eight bases of a runtime
at the chunk-filename bound. A body with nothing to resolve (the operational pipeline fixture serves one
`export default null;` stub at every import target) is never cut, an ordinary module is resolved against all its
URLs, and a hostile runtime stays at eight bases.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.orchestrator import Orchestrator, _FrontierAssetFacts
from bundleInspector.parser.bundle_runtime import (
    EMPTY_FACTS,
    MAX_CHUNK_FILENAMES,
    BundleRuntimeFacts,
    ChunkUrlRule,
)
from bundleInspector.storage.models import AssetProvenance, JSAsset, JSReference
from tests.test_core.test_wpg_dependency_frontier import ORIGIN, PAGE, _asset, _config, _noop, _Site

BOUND = orchestrator_module._FRONTIER_MAX_RESOLUTION_BASES
BUDGET = orchestrator_module._FRONTIER_RESOLUTION_WORK_BUDGET


def _issues(owner: Orchestrator) -> list[Any]:
    return [issue for issue in owner._completeness_issues if "served at more URLs" in issue.message]


async def _owner_with(tmp_path, name: str, *, imports: tuple[str, ...], runtime: BundleRuntimeFacts,
                      served_at: list[str], monkeypatch) -> tuple[Orchestrator, _Site, JSAsset]:
    owner = Orchestrator(_config(tmp_path, name, isolated=True, max_js_files=200))
    owner._seed_urls = [PAGE]
    site = _Site(owner, {})
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    monkeypatch.setattr(owner, "_store_checkpoint", _noop)
    asset = _asset("/m/v00/app.js", b"/* app */")
    asset.provenance = [AssetProvenance(url=url, load_context=PAGE) for url in served_at]
    owner._parse_summaries[asset.content_hash] = parsing.RemoteParseSummary(
        0, asset.content_hash, asset.content_hash, success=True, has_ast=True,
        imports=imports, runtime_facts=runtime,
    )
    return owner, site, asset


async def test_a_module_served_from_many_directories_is_resolved_against_every_one(tmp_path, monkeypatch) -> None:
    # One module body published under 24 versioned directories; each copy imports its sibling.
    served_at = [f"{ORIGIN}/m/v{index:02d}/app.js" for index in range(24)]
    owner, site, asset = await _owner_with(
        tmp_path, "directories", imports=("./dep.js",), runtime=EMPTY_FACTS,
        served_at=served_at, monkeypatch=monkeypatch,
    )

    await owner._expand_dependency_frontier([JSReference(url=url) for url in served_at], [asset])

    # The count bound (8) requested only the first eight siblings and reported 16 bases as lost.
    assert sorted(site.calls) == sorted(f"{ORIGIN}/m/v{index:02d}/dep.js" for index in range(24))
    assert _issues(owner) == []


async def test_a_body_with_nothing_to_resolve_needs_no_base(tmp_path, monkeypatch) -> None:
    served_at = [f"{ORIGIN}/support/{index:02d}/stub.js" for index in range(25)]
    owner, site, asset = await _owner_with(
        tmp_path, "stub", imports=(), runtime=EMPTY_FACTS, served_at=served_at, monkeypatch=monkeypatch,
    )

    await owner._expand_dependency_frontier([JSReference(url=url) for url in served_at], [asset])

    assert site.calls == [] and _issues(owner) == []


def _facts(*, imports: int = 0, rule_ids: int = 0, unknown_ids: bool = False) -> _FrontierAssetFacts:
    rules = (
        ChunkUrlRule(
            expression=("cat", (("lit", "c/"), ("id",), ("lit", ".js"))),
            chunk_ids=tuple(str(index) for index in range(rule_ids)),
            owner="r",
            accepts_unknown_ids=unknown_ids,
        ),
    ) if rule_ids or unknown_ids else ()
    return _FrontierAssetFacts(
        imports=tuple(f"./m{index}.js" for index in range(imports)),
        runtime=BundleRuntimeFacts(chunk_rules=rules) if rules else EMPTY_FACTS,
        error=None,
    )


@pytest.mark.parametrize(
    ("facts", "pooled", "kept"),
    [
        (_facts(), 0, 30),  # nothing to resolve: every base, free
        (_facts(imports=3), 0, 30),  # an ordinary module: 3 units per base
        (_facts(rule_ids=500), 0, 30),  # a webpack runtime with 500 chunks
        (_facts(rule_ids=MAX_CHUNK_FILENAMES // 2), 0, 16),  # half the per-base bound: twice the bases
        (_facts(rule_ids=MAX_CHUNK_FILENAMES), 0, BOUND),  # at the bound: FIX-G's eight bases
        (_facts(unknown_ids=True), MAX_CHUNK_FILENAMES * 3, BOUND),  # pooled ids never cost more than the bound
        (_facts(imports=10**6), 0, BOUND),  # however much one base costs, eight are always resolved
    ],
    ids=["nothing", "module", "runtime-500", "runtime-half", "runtime-bound", "pooled", "huge-module"],
)
def test_bases_are_bounded_by_work_with_a_floor_of_eight(tmp_path, facts, pooled: int, kept: int) -> None:
    owner = Orchestrator(_config(tmp_path, "work", isolated=False))
    asset = _asset("/r/v00/rt.js", b"/* rt */")
    asset.provenance = [AssetProvenance(url=f"{ORIGIN}/r/v{index:02d}/rt.js", load_context=PAGE) for index in range(30)]
    chunk_ids = tuple(str(index) for index in range(pooled))

    bases = owner._frontier_resolution_bases(asset, facts, chunk_ids)

    every = sorted({asset.url, *(entry.url for entry in asset.provenance)})
    assert bases == every[:kept]
    # Work stays within the budget unless the floor of eight bases applies.
    assert len(bases) == BOUND or len(bases) * owner._frontier_base_work(facts, chunk_ids) <= BUDGET
    if kept < len(every):
        (issue,) = _issues(owner)
        assert (issue.code, issue.affected_count, issue.details) == (
            "dependency_frontier_truncated", len(every) - kept, {"limit": kept, "truncated": True},
        )
        # Reported once per asset and run.
        owner._frontier_resolution_bases(asset, facts, chunk_ids)
        assert len(_issues(owner)) == 1 and _issues(owner)[0].affected_count == len(every) - kept
    else:
        assert _issues(owner) == []


def test_an_unchanged_asset_is_not_counted_again(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "memo", isolated=False))
    asset = _asset("/r/v00/rt.js", b"/* rt */")
    asset.provenance = [AssetProvenance(url=f"{ORIGIN}/r/v{index:02d}/rt.js", load_context=PAGE) for index in range(12)]
    facts = _facts(unknown_ids=True)
    counted: list[int] = []
    original = Orchestrator._frontier_base_work

    def counting(facts_arg: _FrontierAssetFacts, chunk_ids: tuple[str, ...]) -> int:
        counted.append(len(chunk_ids))
        return original(facts_arg, chunk_ids)

    monkeypatch.setattr(Orchestrator, "_frontier_base_work", staticmethod(counting))
    few = ("1", "2")
    for _round in range(3):
        assert len(owner._frontier_resolution_bases(asset, facts, few)) == 12
    # Chunk ids pooled in a later round add work: counted once more, and now at the bound.
    many = tuple(str(index) for index in range(MAX_CHUNK_FILENAMES))
    assert len(owner._frontier_resolution_bases(asset, facts, many)) == BOUND
    assert len(owner._frontier_resolution_bases(asset, facts, many)) == BOUND
    assert counted == [2, MAX_CHUNK_FILENAMES]
