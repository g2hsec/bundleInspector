"""FIX-G3: a job resumed after an interruption inside a dependency-frontier round covers exactly the assets and the
findings of an uninterrupted run.

The frontier downloads, normalizes and parses each round's new scripts with the ordinary stages, and those stages
checkpoint while they run. Every such checkpoint must describe the whole job - every asset, the cumulative
normalize / parse completion and a stage the round's assets really reached - so that `--resume` continues the same
fixed point; a checkpoint written by the pre-fix code that names less must be repaired, never silently trusted.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import JSAsset, JSReference, PipelineCheckpoint, Report
from tests.test_core.test_wpg_sourcemap_discovery import _Network

ORIGIN = "https://example.test"
SEED = f"{ORIGIN}/"
STATIC = f"{ORIGIN}/static/js"
JS_HEADERS = {"content-type": "application/javascript"}
MAP_URL = f"{STATIC}/b1.js.map"


def _site() -> dict[str, bytes]:
    """m0 -> a0..a2 -> b0..b2 -> c0..c2: the root call plus three frontier rounds, one finding per script.

    Scripts are minified (normalization changes them) and b1 declares a source map whose original source holds a
    finding of its own - both are lost when a resumed job skips normalizing a script.
    """
    site = {
        f"{STATIC}/m0.js": (
            b'var m=1;import("./a0.js");import("./a1.js");import("./a2.js");fetch("/api/g3/m0");var n=2;'
        ),
    }
    for index in range(3):
        site[f"{STATIC}/a{index}.js"] = (
            f'var a=1;import("./b{index}.js");fetch("/api/g3/a{index}");var b=2;'
        ).encode()
        site[f"{STATIC}/b{index}.js"] = (
            f'var c=1;import("./c{index}.js");fetch("/api/g3/b{index}");var d=2;'
            + ("\n//# sourceMappingURL=b1.js.map" if index == 1 else "")
        ).encode()
        site[f"{STATIC}/c{index}.js"] = f'var e=1;fetch("/api/g3/c{index}");var f=2;'.encode()
    return site


def _source_map() -> str:
    return json.dumps({
        "version": 3,
        "file": "b1.js",
        "sources": ["webpack://app/./src/b1.ts"],
        "sourcesContent": ['export const load = () => fetch("/api/g3/from-source-map");'],
        "names": [],
        "mappings": "AAAA",
    })


class _Interrupted(Exception):
    """Stands for a process that died at that point (nothing after it runs)."""


class _RootCollector:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.retryable_failures: list[dict[str, Any]] = []
        self.terminal_failures: list[dict[str, Any]] = []
        self.cap_events: list[dict[str, Any]] = []

    async def __aenter__(self) -> _RootCollector:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def collect(self, _url: str, _scope: Any) -> AsyncIterator[JSReference]:
        yield JSReference(url=f"{STATIC}/m0.js")


class _NoCollector(_RootCollector):
    async def collect(self, _url: str, _scope: Any) -> AsyncIterator[JSReference]:
        if False:
            yield JSReference(url=SEED)


def _install_site(monkeypatch) -> list[str]:
    site = _site()
    downloads: list[str] = []

    async def download(owner: Orchestrator, ref: JSReference) -> JSAsset:
        downloads.append(ref.url)
        content = site.get(ref.url)
        if content is None:
            request = httpx.Request("GET", ref.url)
            raise httpx.HTTPStatusError("not found", request=request, response=httpx.Response(404, request=request))
        asset = JSAsset(
            url=ref.url, content=content, size=len(content), initiator=ref.initiator,
            load_context=ref.load_context, load_method=ref.method,
            provenance=owner._provenance_entries_from_ref(ref), headers=dict(JS_HEADERS),
        )
        asset.compute_hash()
        return asset

    monkeypatch.setattr(orchestrator_module, "StaticCollector", _RootCollector)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", _NoCollector)
    monkeypatch.setattr(orchestrator_module, "is_url_safe", lambda *_args, **_kwargs: (True, "OK"))
    monkeypatch.setattr(Orchestrator, "_download_js", download)
    _Network(monkeypatch, {MAP_URL: httpx.Response(200, text=_source_map())})
    return downloads


def _config(tmp_path, job_id: str, *, isolated: bool) -> Config:
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=job_id,
        resume=True,
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"max_depth": 0, "use_headless": False, "max_retries": 0, "rate_limit": 0},
        parser={"beautify": True, "resolve_sourcemaps": True, "probe_sourcemaps": False},
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )


def _assets(report: Report) -> list[tuple[str, str, bool]]:
    return sorted((asset.url, asset.content_hash, bool(asset.has_sourcemap)) for asset in report.assets)


def _findings(report: Report) -> list[tuple[Any, ...]]:
    return sorted(
        (
            finding.rule_id, str(finding.category), finding.extracted_value, finding.evidence.file_url,
            finding.evidence.file_hash, finding.evidence.line, finding.evidence.column,
        )
        for finding in report.findings
    )


def _interrupt(monkeypatch, method: str, call: int) -> None:
    """Make the `call`-th invocation of an orchestrator stage die before it does anything."""
    original = getattr(Orchestrator, method)
    calls = {"n": 0}

    async def interrupting(self: Orchestrator, *args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == call:
            raise _Interrupted(f"{method} #{call}")
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(Orchestrator, method, interrupting)


def _interrupt_normalize_of(monkeypatch, suffix: str) -> None:
    """Die while one script is being normalized (its source is persisted only once normalized)."""
    original = Orchestrator._persist_asset

    async def interrupting(self: Orchestrator, asset: JSAsset) -> bool | None:
        if asset.url.endswith(suffix) and asset.normalized_hash:
            raise _Interrupted(f"normalize {suffix}")
        return await original(self, asset)

    monkeypatch.setattr(Orchestrator, "_persist_asset", interrupting)


async def _uninterrupted(tmp_path, monkeypatch, *, isolated: bool) -> Report:
    with monkeypatch.context() as patch:
        _install_site(patch)
        report = await Orchestrator(_config(tmp_path, f"whole-{int(isolated)}", isolated=isolated)).run([SEED])
    assert isinstance(report, Report)
    return report


# Interruption points: the N-th call of a stage (1 = the root call, 2 = round 1, 3 = round 2, 4 = round 3).
POINTS = {
    "round2-download": ("_stage_download", 3),
    "round2-normalize": ("_stage_normalize", 3),
    "round2-mid-normalize": ("normalize", "/b1.js"),
    "round2-parse": ("_stage_parse", 3),
    "round1-parse": ("_stage_parse", 2),
    "after-round2": ("_stage_download", 4),
}


@pytest.mark.parametrize("point", list(POINTS))
@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_resume_after_an_interrupted_frontier_round_equals_an_uninterrupted_run(
    tmp_path, monkeypatch, isolated: bool, point: str,
) -> None:
    whole = await _uninterrupted(tmp_path, monkeypatch, isolated=isolated)
    assert len(whole.assets) == 10
    assert ("/api/g3/from-source-map" in {finding.extracted_value for finding in whole.findings})

    job = f"resumed-{int(isolated)}-{point}"
    with monkeypatch.context() as patch:
        _install_site(patch)
        method, argument = POINTS[point]
        if method == "normalize":
            _interrupt_normalize_of(patch, str(argument))
        else:
            _interrupt(patch, method, int(argument))
        with pytest.raises(_Interrupted):
            await Orchestrator(_config(tmp_path, job, isolated=isolated)).run([SEED])
    with monkeypatch.context() as patch:
        _install_site(patch)
        resumed = await Orchestrator(_config(tmp_path, job, isolated=isolated)).run([SEED])
    assert isinstance(resumed, Report)

    assert _assets(resumed) == _assets(whole)
    assert _findings(resumed) == _findings(whole)



# ------------------------------------------------------------------- every checkpoint is job-scoped

_ORDER = ["crawl", "download", "normalize", "parse", "analyze", "correlate", "classify", "report"]


def _at_least(stage: str, target: str) -> bool:
    return stage in _ORDER and _ORDER.index(stage) >= _ORDER.index(target)


def _record_checkpoints(monkeypatch) -> list[PipelineCheckpoint]:
    recorded: list[PipelineCheckpoint] = []
    original = FindingStore.store_checkpoint

    async def recording(self: FindingStore, checkpoint: PipelineCheckpoint) -> Any:
        recorded.append(checkpoint.model_copy(deep=True))
        return await original(self, checkpoint)

    monkeypatch.setattr(FindingStore, "store_checkpoint", recording)
    return recorded


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_every_checkpoint_of_a_frontier_job_describes_the_whole_job(tmp_path, monkeypatch, isolated: bool) -> None:
    owner = Orchestrator(_config(tmp_path, f"scoped-{int(isolated)}", isolated=isolated))
    with monkeypatch.context() as patch:
        _install_site(patch)
        recorded = _record_checkpoints(patch)
        report = await owner.run([SEED])
    assert isinstance(report, Report) and len(report.assets) == 10

    listed_so_far: set[str] = set()
    in_round = 0
    for checkpoint in recorded:
        state = checkpoint.stage_state
        listed = set(checkpoint.asset_hashes)
        normalized = set(state.get("normalize_complete_hashes", []))
        parsed = set(state.get("parse_complete_hashes", []))
        assert state["job_scoped_checkpoint"] == 1
        # Assets only accumulate, and nothing completed a stage without being listed.
        assert listed >= listed_so_far
        listed_so_far = listed
        assert normalized | parsed <= listed
        # The stage is one every listed asset reached.
        if _at_least(checkpoint.stage, "normalize"):
            assert listed <= normalized
        if _at_least(checkpoint.stage, "parse"):
            assert listed <= parsed
        if _at_least(checkpoint.stage, "download"):
            completed = set(state.get("download_complete_ref_keys", []))
            assert {owner._download_ref_identity(ref) for ref in checkpoint.js_refs} <= completed
        in_round += "dependency_frontier_iterations" in state and not _at_least(checkpoint.stage, "parse")
    # Checkpoints were written inside frontier rounds (stage below parse after the first round).
    assert in_round > 0
    assert len(listed_so_far) == 10


# ------------------------------------------------- checkpoints written by the pre-fix code still resume


def _hashes(report: Report, *names: str) -> list[str]:
    by_name = {asset.url.rsplit("/", 1)[-1]: asset.content_hash for asset in report.assets}
    return [by_name[name] for name in names]


ROUND1 = ("a0.js", "a1.js", "a2.js")
ROUND2 = ("b0.js", "b1.js", "b2.js")

# What the pre-fix code had durably written at these points (see `g3/narrow_probe.py`): the stage
# always claimed "parse"; inside round 2's parse only round 2's scripts were listed.
LEGACY_SHAPES = {
    "round2-parse": ("_stage_parse", 3, ROUND2, ROUND2, ROUND1),
    "round2-normalize": ("_stage_normalize", 3, ("m0.js", *ROUND1, *ROUND2), ROUND1, ROUND1),
    "after-round2": ("_stage_download", 4, ("m0.js", *ROUND1, *ROUND2), ROUND2, ROUND2),
}


@pytest.mark.parametrize(
    ("shape", "isolated"),
    [(shape, False) for shape in LEGACY_SHAPES] + [("round2-parse", True)],
    ids=[f"{shape}-legacy" for shape in LEGACY_SHAPES] + ["round2-parse-isolated"],
)
async def test_a_checkpoint_written_by_the_previous_frontier_resumes_to_the_whole_job(
    tmp_path, monkeypatch, shape: str, isolated: bool,
) -> None:
    whole = await _uninterrupted(tmp_path, monkeypatch, isolated=isolated)
    method, call, listed, normalized, parsed = LEGACY_SHAPES[shape]
    job = f"previous-{int(isolated)}-{shape}"
    with monkeypatch.context() as patch:
        _install_site(patch)
        _interrupt(patch, method, call)
        owner = Orchestrator(_config(tmp_path, job, isolated=isolated))
        with pytest.raises(_Interrupted):
            await owner.run([SEED])
    assert owner._finding_store is not None
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint is not None
    state = {key: value for key, value in checkpoint.stage_state.items() if key != "job_scoped_checkpoint"}
    state["normalize_complete_hashes"] = sorted(_hashes(whole, *normalized))
    state["parse_complete_hashes"] = sorted(_hashes(whole, *parsed))
    await owner._finding_store.store_checkpoint(checkpoint.model_copy(
        update={"stage": "parse", "asset_hashes": _hashes(whole, *listed), "stage_state": state}, deep=True,
    ))

    with monkeypatch.context() as patch:
        _install_site(patch)
        resumed = await Orchestrator(_config(tmp_path, job, isolated=isolated)).run([SEED])
    assert isinstance(resumed, Report)
    assert _assets(resumed) == _assets(whole)
    assert _findings(resumed) == _findings(whole)


def _ref_key(owner: Orchestrator, url: str) -> str:
    return owner._download_ref_identity(JSReference(url=url))


def _checkpoint(owner: Orchestrator, *, stage: str, listed: list[str], state: dict[str, Any],
                mapped: list[str] = (), refs: list[str] = ()) -> PipelineCheckpoint:
    return PipelineCheckpoint(
        job_id=owner.job_id, seed_urls=[SEED], stage=stage, asset_hashes=listed,
        js_refs=[JSReference(url=url) for url in refs],
        line_mappers={content_hash: {} for content_hash in mapped},
        stage_state=state,
    )


def test_reconcile_lowers_an_unscoped_checkpoint_to_the_first_stage_it_cannot_vouch_for(tmp_path) -> None:
    owner = Orchestrator(_config(tmp_path, "reconcile", isolated=False))
    refs = [f"{STATIC}/m0.js", f"{STATIC}/a0.js"]
    tokens = {
        "download_complete_ref_keys_version": 1,
        "download_complete_ref_keys": sorted(_ref_key(owner, url) for url in refs),
    }
    consistent = _checkpoint(owner, stage="analyze", listed=["m", "a"], refs=refs, mapped=["m", "a"], state={
        **tokens, "normalize_complete_hashes": ["a", "m"], "parse_complete_hashes": ["a", "m"],
    })
    assert owner._reconcile_unscoped_checkpoint(consistent) is consistent

    # Names assets it does not list (the previous frontier's mid-round shape): collect again.
    dropped = consistent.model_copy(update={"stage": "parse", "asset_hashes": ["a"]}, deep=True)
    repaired = owner._reconcile_unscoped_checkpoint(dropped)
    assert repaired.stage == "crawl"
    assert "download_complete_ref_keys" not in repaired.stage_state
    assert dropped.stage_state["download_complete_ref_keys"]  # the stored checkpoint is not mutated

    # A reference of the round was never downloaded while the stage claimed more.
    undownloaded = consistent.model_copy(update={"js_refs": [*consistent.js_refs, JSReference(
        url=f"{STATIC}/b0.js")]}, deep=True)
    repaired = owner._reconcile_unscoped_checkpoint(undownloaded)
    assert repaired.stage == "crawl" and repaired.stage_state["download_complete_ref_keys"]

    # Listed assets the normalize / parse keys do not cover.
    stale_normalize = consistent.model_copy(update={"stage_state": {
        **consistent.stage_state, "normalize_complete_hashes": ["a"], "parse_complete_hashes": ["a"]}}, deep=True)
    assert owner._reconcile_unscoped_checkpoint(stale_normalize).stage == "download"
    stale_parse = consistent.model_copy(update={"stage_state": {
        **consistent.stage_state, "parse_complete_hashes": ["m"]}}, deep=True)
    assert owner._reconcile_unscoped_checkpoint(stale_parse).stage == "normalize"
    # A checkpoint below those stages has nothing to vouch for yet.
    early = stale_normalize.model_copy(update={"stage": "download"}, deep=True)
    assert owner._reconcile_unscoped_checkpoint(early) is early

    # A job-scoped checkpoint is trusted as written.
    scoped = dropped.model_copy(update={"stage_state": {**dropped.stage_state, "job_scoped_checkpoint": 1}}, deep=True)
    assert owner._reconcile_unscoped_checkpoint(scoped) is scoped
