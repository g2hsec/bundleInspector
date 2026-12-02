"""FIX-G2: the speculative ``<script>.map`` probe budget is one budget for the whole job.

The normalize stage runs for the initially collected scripts, again for every dependency-frontier round, and once
more in the process that resumes an interrupted job. A directory with ``SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT`` probe
misses and no hit is not probed again for the rest of the JOB - not merely for the rest of one normalize call - and
the decisions do not depend on how many isolated workers prepare the maps or in which order their results arrive.
"""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.remote_sourcemap_preparation import (
    SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT,
    SOURCEMAP_PROBE_LEDGER_STATE_KEY,
    UndeclaredSourceMapPolicy,
)
from bundleInspector.storage.models import JSAsset, JSReference, PipelineCheckpoint
from tests.test_core.test_wpg_dependency_frontier import _noop, _Site
from tests.test_core.test_wpg_sourcemap_discovery import JS_HEADERS, ORIGIN, _map, _Network

PAGE = f"{ORIGIN}/"
LIMIT = SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT
LEDGER = SOURCEMAP_PROBE_LEDGER_STATE_KEY
STATIC = f"{ORIGIN}/static/js/"


def _config(
    tmp_path, name: str, *, isolated: bool = False, workers: int = 1, resume: bool = False,
) -> Config:
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=name,
        resume=resume,
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"use_headless": False, "rate_limit": 0, "max_retries": 0, "max_js_files": 50},
        parser={"beautify": False, "resolve_sourcemaps": True},
        performance={"execution": "isolated" if isolated else "legacy", "workers": workers},
    )


def _script(path: str, body: str | None = None, **fields: Any) -> JSAsset:
    """A first-party script this job fetched over HTTP (the only kind of asset that is ever probed)."""
    content = (body if body is not None else f'fetch("/api{path}");').encode()
    fields.setdefault("headers", dict(JS_HEADERS))
    return JSAsset(
        id=f"fixg2-{hashlib.sha256(path.encode()).hexdigest()[:12]}",
        url=f"{ORIGIN}{path}",
        content=content,
        size=len(content),
        content_hash=hashlib.sha256(content).hexdigest(),
        **fields,
    )


class _ScriptSite(_Site):
    """The frontier's download target: every collected script is a first-party HTTP 200 response."""

    async def download(self, ref: JSReference) -> JSAsset:
        asset = await super().download(ref)
        asset.headers = dict(JS_HEADERS)
        return asset


def _map_requests(network: _Network) -> list[str]:
    return [url for url in network.calls if url.endswith(".map")]


def _issue_codes(owner: Orchestrator) -> list[str]:
    return sorted(issue.code for issue in owner._completeness_issues)


def _ledger(directories: dict[str, dict[str, list[int]]]) -> dict[str, object]:
    return {"version": 1, "directories": directories}


def _misses(assets: list[JSAsset]) -> dict[str, list[int]]:
    return {asset.content_hash: [1, 0] for asset in sorted(assets, key=lambda item: item.content_hash)}


async def _frontier_job(
    tmp_path, monkeypatch, name: str, sources: dict[str, bytes], *,
    maps: dict[str, httpx.Response] | None = None, isolated: bool = False, workers: int = 1,
) -> tuple[Orchestrator, _Network, list[JSAsset]]:
    """The pipeline's shape: normalize + parse the root script, then the dependency-frontier rounds."""
    network = _Network(monkeypatch, maps or {})
    owner = Orchestrator(_config(tmp_path, name, isolated=isolated, workers=workers))
    owner._seed_urls = [PAGE]
    site = _ScriptSite(owner, sources)
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    root = _script("/static/js/m0.js", sources[f"{ORIGIN}/static/js/m0.js"].decode())
    assert await owner._persist_asset(root)
    await owner._stage_normalize([root])
    await owner._stage_parse([root])
    _refs, assets = await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])
    return owner, network, assets


def _fan_sources() -> dict[str, bytes]:
    """m0 imports a0..a4; every a<i> imports b<i>; every b<i> imports c<i>: four normalize calls, one directory."""
    base = f"{ORIGIN}/static/js"
    sources = {f"{base}/m0.js": "".join(f'import("./a{index}.js");' for index in range(5)).encode()}
    for index in range(5):
        sources[f"{base}/a{index}.js"] = f'import("./b{index}.js");'.encode()
        sources[f"{base}/b{index}.js"] = f'import("./c{index}.js");'.encode()
        sources[f"{base}/c{index}.js"] = f"var end{index}=1;".encode()
    return sources


# --------------------------------------------------------------------------- fixed-point rounds


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_probe_budget_holds_across_dependency_frontier_rounds(tmp_path, monkeypatch, isolated: bool) -> None:
    owner, network, assets = await _frontier_job(
        tmp_path, monkeypatch, f"rounds-{int(isolated)}", _fan_sources(), isolated=isolated,
    )

    # Every script was collected (root call + three frontier rounds), so the frontier really ran four
    # normalize calls; the budget of their shared directory is spent after LIMIT misses, in round 2.
    assert len(assets) == 16
    base = f"{ORIGIN}/static/js"
    assert _map_requests(network) == [
        f"{base}/m0.js.map",
        *(f"{base}/a{index}.js.map" for index in range(5)),
        f"{base}/b0.js.map",
        f"{base}/b1.js.map",
    ]
    assert len(_map_requests(network)) == LIMIT == 8
    assert not any(asset.has_sourcemap for asset in assets)
    assert _issue_codes(owner) == []
    # Every round's checkpoint carried the job's ledger forward: the eight probed scripts, nothing else.
    probed = {url.removesuffix(".map") for url in _map_requests(network)}
    assert owner._checkpoint_snapshot is not None
    assert owner._checkpoint_snapshot.stage_state[LEDGER] == _ledger(
        {STATIC: _misses([asset for asset in assets if asset.url in probed])}
    )


async def test_a_resumed_frontier_round_continues_the_spent_budget(tmp_path, monkeypatch) -> None:
    _owner, network, _assets = await _frontier_job(tmp_path, monkeypatch, "resumed-round", _fan_sources())
    already = len(network.calls)

    resumed = Orchestrator(_config(tmp_path, "resumed-round", resume=True))
    assert await resumed._load_checkpoint([PAGE]) is not None
    late = [_script("/static/js/late.js"), _script("/static/other/late.js")]
    for asset in late:
        assert await resumed._persist_asset(asset)
    # The resumed run's first normalize call is a frontier round: it continues the spent budget of
    # /static/js/ (no probe there) while another directory still has its own.
    await resumed._stage_normalize(late)

    assert network.calls[already:] == [f"{ORIGIN}/static/other/late.js.map"]


async def test_a_hit_in_an_earlier_round_keeps_the_directory_probed(tmp_path, monkeypatch) -> None:
    base = f"{ORIGIN}/static/js"
    sources = {f"{base}/m0.js": "".join(f'import("./a{index}.js");' for index in range(10)).encode()}
    sources.update({f"{base}/a{index}.js": f"var a{index}=1;".encode() for index in range(10)})
    maps = {f"{base}/m0.js.map": httpx.Response(200, text=_map("root"))}

    owner, network, assets = await _frontier_job(tmp_path, monkeypatch, "carried-hit", sources, maps=maps)

    # The root call found a map in this directory; that keeps all ten scripts of the next round probed
    # (a per-call budget would have stopped after eight misses).
    assert _map_requests(network) == [f"{base}/m0.js.map", *(f"{base}/a{index}.js.map" for index in range(10))]
    assert [asset.url for asset in assets if asset.has_sourcemap] == [f"{base}/m0.js"]
    assert _issue_codes(owner) == []


# ------------------------------------------------------------------------ first call unchanged


def _first_call_assets() -> list[JSAsset]:
    chunks = [_script(f"/static/js/chunk-{index:02d}.js") for index in range(12)]
    return [
        _script("/lib/declared.js", headers={**JS_HEADERS, "sourcemap": "declared.js.map"}),
        *chunks[:6],
        _script("/vendor/lib.js", is_first_party=False),
        _script("/static/js/direct.js", body='fetch("/d");\n//# sourceMappingURL=direct.js.map'),
        *chunks[6:],
        _script("/other/dir/entry.js"),
    ]


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_first_normalize_call_makes_the_same_probe_decisions(tmp_path, monkeypatch, isolated: bool) -> None:
    network = _Network(monkeypatch, {
        f"{ORIGIN}/lib/declared.js.map": httpx.Response(200, text=_map("declared")),
        f"{ORIGIN}/static/js/direct.js.map": httpx.Response(404),
    })
    owner = Orchestrator(_config(tmp_path, f"first-{int(isolated)}", isolated=isolated))
    assets = _first_call_assets()
    for asset in assets:
        assert await owner._persist_asset(asset)

    await owner._stage_normalize(assets)

    # Exactly what the first (and, before FIX-G2, every) normalize call requested: the header-declared map, the
    # directive's map (a failed declared map, not a probe), eight probes of /static/js/ (the ninth chunk onwards is
    # refused), never the third-party script, and the other directory's own budget.
    expected = [
        f"{ORIGIN}/lib/declared.js.map",
        *(f"{ORIGIN}/static/js/chunk-{index:02d}.js.map" for index in range(6)),
        f"{ORIGIN}/static/js/direct.js.map",
        *(f"{ORIGIN}/static/js/chunk-{index:02d}.js.map" for index in range(6, 8)),
        f"{ORIGIN}/other/dir/entry.js.map",
    ]
    assert network.calls == expected
    assert [asset.url for asset in assets if asset.has_sourcemap] == [f"{ORIGIN}/lib/declared.js"]
    assert _issue_codes(owner) == ["sourcemap_resolution_failed"]


# ------------------------------------------------------------------------------------- resume


def _resume_scripts() -> tuple[list[JSAsset], list[JSAsset]]:
    return (
        [_script(f"/static/js/s{index}.js") for index in range(5)],
        [_script(f"/static/js/t{index}.js") for index in range(6)],
    )


async def _interrupted_job(tmp_path, monkeypatch, name: str, *, isolated: bool) -> tuple[_Network, list[str]]:
    """Run 1 normalizes five scripts of one directory (five probe misses) and checkpoints them."""
    network = _Network(monkeypatch, {})
    owner = Orchestrator(_config(tmp_path, name, isolated=isolated))
    owner._seed_urls = [PAGE]
    first, _later = _resume_scripts()
    for asset in first:
        assert await owner._persist_asset(asset)
    await owner._stage_normalize(first)
    assert _map_requests(network) == [f"{asset.url}.map" for asset in first]
    return network, sorted(owner._normalize_stage_state["normalize_complete_hashes"])


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_probe_budget_continues_in_the_resumed_process(tmp_path, monkeypatch, isolated: bool) -> None:
    name = f"resume-{int(isolated)}"
    network, durable = await _interrupted_job(tmp_path, monkeypatch, name, isolated=isolated)
    already = len(network.calls)

    resumed = Orchestrator(_config(tmp_path, name, isolated=isolated, resume=True))
    checkpoint = await resumed._load_checkpoint([PAGE])
    assert checkpoint is not None
    assert sorted(checkpoint.stage_state["normalize_complete_hashes"]) == durable
    first, later = _resume_scripts()
    for asset in later:
        assert await resumed._persist_asset(asset)
    await resumed._stage_normalize([*first, *later], set(durable))

    # The five durable misses still count: the resumed process may spend only the rest of the budget.
    assert network.calls[already:] == [f"{asset.url}.map" for asset in later[: LIMIT - len(first)]]
    assert _issue_codes(resumed) == []


async def test_redone_normalization_replaces_its_earlier_outcome(tmp_path, monkeypatch) -> None:
    network, _durable = await _interrupted_job(tmp_path, monkeypatch, "redo", isolated=False)
    already = len(network.calls)

    resumed = Orchestrator(_config(tmp_path, "redo", resume=True))
    assert await resumed._load_checkpoint([PAGE]) is not None
    first, later = _resume_scripts()
    for asset in later:
        assert await resumed._persist_asset(asset)
    # Nothing is durably normalized any more (e.g. a retryable normalize issue reset the stage): every
    # script is normalized again, and a redone script replaces - never adds to - its earlier outcome.
    await resumed._stage_normalize([*first, *later], set())

    assert network.calls[already:] == [f"{asset.url}.map" for asset in [*first, *later][:LIMIT]]


# ------------------------------------------------------- isolated preparation with several workers


def _directory_scripts(count: int, prefix: str = "k") -> list[JSAsset]:
    return [_script(f"/static/js/{prefix}{index}.js") for index in range(count)]


async def _isolated_two_workers(tmp_path, name: str, assets: list[JSAsset]) -> Orchestrator:
    owner = Orchestrator(_config(tmp_path, name, isolated=True, workers=2))
    for asset in assets:
        assert await owner._persist_asset(asset)
    await owner._stage_normalize(assets)
    return owner


async def test_a_probe_hit_still_being_parsed_is_waited_for(tmp_path, monkeypatch) -> None:
    network = _Network(monkeypatch, {f"{ORIGIN}/static/js/h.js.map": httpx.Response(200, text=_map("hit"))})
    expected = [
        f"{ORIGIN}/static/js/h.js.map",
        *(f"{asset.url}.map" for asset in _directory_scripts(10)),
    ]
    for run in range(2):
        hit = _script("/static/js/h.js")
        already = len(network.calls)
        owner = await _isolated_two_workers(tmp_path, f"late-hit-{run}", [hit, *_directory_scripts(10)])

        # The hit is parsed in a worker while the next scripts are planned; deciding them before its result
        # arrives would refuse the last ones after eight 404s. Every run decides the same.
        assert network.calls[already:] == expected
        assert hit.has_sourcemap and _issue_codes(owner) == []


async def test_map_shaped_misses_still_being_parsed_count_against_the_budget(tmp_path, monkeypatch) -> None:
    assets = _directory_scripts(12)
    shaped = httpx.Response(200, text='{"version":2,"mappings":"AAAA"}')
    network = _Network(monkeypatch, {f"{asset.url}.map": shaped for asset in assets})
    owner = await _isolated_two_workers(tmp_path, "shaped-misses", assets)

    # Each body looks like a map but does not parse: every probe is a miss known only once its worker
    # returns. Exactly LIMIT probes are sent, never one per in-flight worker more.
    assert network.calls == [f"{asset.url}.map" for asset in assets[:LIMIT]]
    assert not any(asset.has_sourcemap for asset in assets)
    assert _issue_codes(owner) == []


async def test_a_declared_map_still_being_parsed_is_waited_for(tmp_path, monkeypatch) -> None:
    declared = _script("/static/js/d.js", body='fetch("/d");\n//# sourceMappingURL=d.js.map')
    rest = _directory_scripts(10)
    network = _Network(monkeypatch, {f"{ORIGIN}/static/js/d.js.map": httpx.Response(200, text=_map("declared"))})
    owner = await _isolated_two_workers(tmp_path, "late-declared", [declared, *rest])

    # The declared map proves the directory publishes maps; its parse result arrives after later scripts were
    # reached, which must not leave the last ones unprobed.
    assert network.calls == [f"{ORIGIN}/static/js/d.js.map", *(f"{asset.url}.map" for asset in rest)]
    assert declared.has_sourcemap and _issue_codes(owner) == []


# ------------------------------------------------------------------------------ checkpoint ledger


async def test_checkpoint_ledger_is_canonical_and_holds_only_durable_scripts(tmp_path, monkeypatch) -> None:
    _Network(monkeypatch, {f"{ORIGIN}/lib/declared.js.map": httpx.Response(200, text=_map("declared"))})
    owner = Orchestrator(_config(tmp_path, "ledger"))
    owner._seed_urls = [PAGE]
    scripts = _directory_scripts(5, prefix="s")
    declared = _script("/lib/declared.js", headers={**JS_HEADERS, "sourcemap": "declared.js.map"})
    assets = [*reversed(scripts), declared]
    for asset in assets:
        assert await owner._persist_asset(asset)
    persist = owner._persist_asset

    async def refuse_one(asset: JSAsset) -> bool | None:
        return False if asset.url.endswith("/s2.js") else await persist(asset)

    monkeypatch.setattr(owner, "_persist_asset", refuse_one)
    await owner._stage_normalize(assets)

    durable = [asset for asset in scripts if not asset.url.endswith("/s2.js")]
    expected = _ledger({
        f"{ORIGIN}/lib/": {declared.content_hash: [0, 1]},
        STATIC: _misses(durable),
    })
    assert owner._normalize_stage_state[LEDGER] == expected
    assert owner._finding_store is not None
    stored = await owner._finding_store.get_checkpoint()
    assert stored is not None and stored.stage_state[LEDGER] == expected
    # Canonical order (directories, then scripts, sorted): equal inputs give equal checkpoint bytes.
    assert list(stored.stage_state[LEDGER]["directories"]) == [f"{ORIGIN}/lib/", STATIC]
    assert list(stored.stage_state[LEDGER]["directories"][STATIC]) == sorted(
        asset.content_hash for asset in durable
    )
    # The not-durable script is left out of the checkpoint, but its real request still counts in this run.
    budget = owner._sourcemap_probe_budget
    assert budget is not None
    assert budget.checkpoint_state() == _ledger({
        f"{ORIGIN}/lib/": {declared.content_hash: [0, 1]}, STATIC: _misses(scripts),
    })


@pytest.mark.parametrize(
    "parser", [{"probe_sourcemaps": False}, {"resolve_sourcemaps": False}], ids=["probe-off", "maps-off"],
)
async def test_no_ledger_is_kept_while_probing_is_disabled(tmp_path, monkeypatch, parser: dict[str, bool]) -> None:
    _Network(monkeypatch, {f"{ORIGIN}/lib/declared.js.map": httpx.Response(200, text=_map("declared"))})
    config = _config(tmp_path, "no-ledger")
    for key, value in parser.items():
        setattr(config.parser, key, value)
    owner = Orchestrator(config)
    owner._seed_urls = [PAGE]
    assets = [
        _script("/lib/declared.js", headers={**JS_HEADERS, "sourcemap": "declared.js.map"}),
        *_directory_scripts(3),
    ]
    for asset in assets:
        assert await owner._persist_asset(asset)

    await owner._stage_normalize(assets)

    # The normalize checkpoint keeps exactly its former shape.
    assert owner._normalize_stage_state == {
        "normalize_complete_hashes": sorted(asset.content_hash for asset in assets),
    }
    assert owner._finding_store is not None
    stored = await owner._finding_store.get_checkpoint()
    assert stored is not None and LEDGER not in stored.stage_state


async def test_an_unreadable_checkpoint_ledger_starts_a_fresh_budget(tmp_path, monkeypatch) -> None:
    network = _Network(monkeypatch, {})
    owner = Orchestrator(_config(tmp_path, "unreadable"))
    owner._seed_urls = [PAGE]
    owner._checkpoint_snapshot = PipelineCheckpoint(
        job_id=owner.job_id, seed_urls=[PAGE], stage="download",
        stage_state={LEDGER: {"version": 99, "directories": {STATIC: {"x": [9, 0]}}}},
    )
    assets = _directory_scripts(12)
    for asset in assets:
        assert await owner._persist_asset(asset)

    await owner._stage_normalize(assets)

    assert network.calls == [f"{asset.url}.map" for asset in assets[:LIMIT]]
    assert owner._normalize_stage_state[LEDGER] == _ledger({STATIC: _misses(assets[:LIMIT])})


# ------------------------------------------------------------------------------- policy contract


def test_ledger_round_trip_forget_and_moved_script() -> None:
    policy = UndeclaredSourceMapPolicy(Config())
    scripts = _directory_scripts(LIMIT)
    nxt = _script("/static/js/next.js")
    for asset in scripts:
        policy.record_probe(asset, False)
    assert policy.plan(nxt) is None

    restored = UndeclaredSourceMapPolicy(Config())
    assert restored.restore(policy.checkpoint_state()) is True
    assert restored.checkpoint_state() == policy.checkpoint_state()
    assert restored.plan(nxt) is None
    # Normalizing a script again first drops its old outcome: the budget frees exactly one probe.
    restored.forget(scripts[0])
    assert restored.plan(nxt) == ("probe", f"{STATIC}next.js.map")
    restored.record_probe(scripts[0], False)
    assert restored.plan(nxt) is None
    # A script is accounted under the directory of its latest URL only.
    moved = scripts[1].model_copy(update={"url": f"{ORIGIN}/moved/s.js"})
    restored.record_probe(moved, False)
    assert restored.plan(nxt) == ("probe", f"{STATIC}next.js.map")
    assert restored.checkpoint_state(excluding=[moved]) == _ledger(
        {STATIC: _misses([asset for asset in scripts if asset is not scripts[1]])}
    )
    # A declared hit unlocks the directory for the rest of the job; a forgotten one no longer does.
    declared = _script("/static/js/declared.js")
    policy.note_declared(declared)
    assert policy.plan(nxt) is not None
    policy.forget(declared)
    assert policy.plan(nxt) is None


@pytest.mark.parametrize(
    "state",
    [
        None, [], "ledger", {"version": 1}, {"directories": {}},
        {"version": 2, "directories": {}},
        {"version": True, "directories": {}},
        {"version": 1, "directories": {}, "extra": 1},
        {"version": 1, "directories": []},
        {"version": 1, "directories": {"": {"h": [1, 0]}}},
        {"version": 1, "directories": {STATIC: {}}},
        {"version": 1, "directories": {STATIC: []}},
        {"version": 1, "directories": {STATIC: {"": [1, 0]}}},
        {"version": 1, "directories": {STATIC: {"h": [1]}}},
        {"version": 1, "directories": {STATIC: {"h": (1, 0)}}},
        {"version": 1, "directories": {STATIC: {"h": [1, -1]}}},
        {"version": 1, "directories": {STATIC: {"h": [True, 0]}}},
        {"version": 1, "directories": {STATIC: {"h": [1.0, 0]}}},
        {"version": 1, "directories": {STATIC: {"h": [0, 0]}}},
        {"version": 1, "directories": {STATIC: {"h": [1, 0]}, f"{ORIGIN}/x/": {"h": [1, 0]}}},
    ],
)
def test_a_malformed_ledger_is_rejected_whole(state: object) -> None:
    policy = UndeclaredSourceMapPolicy(Config())
    policy.record_probe(_script("/static/js/known.js"), False)
    before = policy.checkpoint_state()

    assert policy.restore(state) is False
    assert policy.checkpoint_state() == before


def test_a_valid_ledger_is_accepted_but_unused_while_probing_is_disabled() -> None:
    state = _ledger({STATIC: {"h": [LIMIT, 0]}})
    disabled = UndeclaredSourceMapPolicy(Config(parser={"probe_sourcemaps": False}))
    assert disabled.restore(state) is True
    assert disabled.checkpoint_state() is None
    enabled = UndeclaredSourceMapPolicy(Config())
    assert enabled.restore(state) is True
    assert enabled.plan(_script("/static/js/a.js")) is None


def test_planning_waits_only_when_an_owed_outcome_can_change_it() -> None:
    policy = UndeclaredSourceMapPolicy(Config())
    asset = _script("/static/js/a.js")
    for script in _directory_scripts(LIMIT - 2):
        policy.record_probe(script, False)  # six misses

    assert policy.decided(asset, probes=0, declared=0)
    assert policy.decided(asset, probes=1, declared=3)  # 6 + 1 < 8: probed whatever they resolve to
    assert not policy.decided(asset, probes=2, declared=0)  # 6 + 2 == 8: a second miss would refuse it
    for script in _directory_scripts(2, prefix="m"):
        policy.record_probe(script, False)  # budget spent
    assert policy.decided(asset, probes=0, declared=0) and policy.plan(asset) is None
    assert not policy.decided(asset, probes=0, declared=1)  # a declared hit in flight could reopen it
    # Assets whose plan does not read the budget never wait.
    header = _script("/static/js/h.js", headers={**JS_HEADERS, "sourcemap": "h.js.map"})
    assert policy.decided(header, probes=5, declared=5)
    assert policy.decided(_script("/static/js/v.js", is_first_party=False), probes=5, declared=5)
    policy.note_declared(_script("/static/js/d.js"))
    assert policy.decided(asset, probes=5, declared=5)  # a hit: probed whatever is in flight
