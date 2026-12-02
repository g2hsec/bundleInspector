"""FIX-G R2-02 / S-3 / R2-05: the dependency frontier is bounded and confirms inferred bases
only with scripts.

R2-02: a runtime whose rules accept unknown chunk ids is evaluated for at most
``MAX_CHUNK_FILENAMES`` (rule, id) pairs per asset in total; every asset is resolved once per base
for the whole fixed point (newly pooled ids incrementally), assets whose inputs did not change are
skipped, the resolution bases are capped, a round keeps only the ``remaining`` smallest new URLs
and the frontier yields to the event loop between assets. S-3: chunk-id pools are built
incrementally. R2-05: an inferred chunk base is confirmed only by a script response - never by an
HTML document, an empty body or one body served for several URLs.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.orchestrator import Orchestrator, _FrontierSelection
from bundleInspector.parser.bundle_runtime import (
    EMPTY_FACTS,
    MAX_CHUNK_FILENAMES,
    BundleRuntimeFacts,
    ChunkUrlRule,
    PublicPath,
    resolve_runtime_urls,
)
from bundleInspector.storage.models import AssetProvenance, JSAsset, JSReference, LoadMethod
from tests.test_core.test_wpg_dependency_frontier import (
    CHUNK,
    ORIGIN,
    PAGE,
    _asset,
    _config,
    _expand,
    _noop,
    _Site,
    _unanchored_runtime,
)


def _open_rules(count: int, *, public_path: str | None) -> BundleRuntimeFacts:
    """``count`` rules ``r<i>.u = e => "d<i>/" + e + ".js"`` that accept every id."""
    rules = tuple(
        ChunkUrlRule(
            expression=("cat", (("lit", f"d{index}/"), ("id",), ("lit", ".js"))),
            chunk_ids=(),
            owner=f"r{index}",
            accepts_unknown_ids=True,
        )
        for index in range(count)
    )
    paths = tuple(
        PublicPath(owner=f"r{index}", kind="literal", value=public_path) for index in range(count)
    ) if public_path is not None else ()
    return BundleRuntimeFacts(
        chunk_rules=rules,
        public_paths=paths,
        ensure_chunk_ids=tuple(str(index) for index in range(20_000)),
        chunk_globals=("webpackChunkapp",),
    )


async def _isolated_owner(tmp_path, name: str, facts_by_asset: dict[str, BundleRuntimeFacts], *,
                          max_js_files: int, sources: dict[str, bytes] | None = None,
                          monkeypatch) -> tuple[Orchestrator, _Site, list[JSAsset]]:
    """Isolated execution with hand-built runtime facts (no 370 KB parse needed)."""
    owner = Orchestrator(_config(tmp_path, name, isolated=True, max_js_files=max_js_files))
    owner._seed_urls = [PAGE]
    site = _Site(owner, sources or {})
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    monkeypatch.setattr(owner, "_store_checkpoint", _noop)
    assets = []
    for path, facts in facts_by_asset.items():
        asset = _asset(path, f"/* {path} */".encode())
        owner._parse_summaries[asset.content_hash] = parsing.RemoteParseSummary(
            0, asset.content_hash, asset.content_hash, success=True, has_ast=True,
            runtime_facts=facts,
        )
        assets.append(asset)
    return owner, site, assets


def _counting_resolver(monkeypatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def counting(facts, *, script_url, **options):
        calls.append({"script_url": script_url, **options})
        return resolve_runtime_urls(facts, script_url=script_url, **options)

    monkeypatch.setattr(orchestrator_module, "resolve_runtime_urls", counting)
    return calls


# ------------------------------------------------------------------------------ R2-02 bounds


async def test_rules_times_ids_are_bounded_per_asset_not_per_rule(tmp_path, monkeypatch) -> None:
    facts = _open_rules(16, public_path="/c/")
    owner, site, assets = await _isolated_owner(
        tmp_path, "fanout", {"/static/rt.js": facts}, max_js_files=8, monkeypatch=monkeypatch,
    )
    calls = _counting_resolver(monkeypatch)

    refs, _assets = await owner._expand_dependency_frontier(
        [JSReference(url=asset.url) for asset in assets], assets,
    )

    # 16 rules x 20,000 ids would be 320,000 chunk scripts; one asset may resolve 20,000. Each
    # round that meets the global cap reports what it dropped (the capping round and the final
    # one, as before): 2 x (20,000 - 7) instead of 2 x (320,000 - 7).
    cap = next(issue for issue in owner._completeness_issues if issue.stage == "download")
    assert cap.affected_count == 2 * (MAX_CHUNK_FILENAMES - 7)
    assert cap.details == {"limit": 8, "discovered": (1 + MAX_CHUNK_FILENAMES) + (8 + MAX_CHUNK_FILENAMES - 7)}
    bound = next(issue for issue in owner._completeness_issues if issue.stage == "parse")
    assert (bound.code, bound.affected_count) == ("dependency_frontier_truncated", 1)
    assert bound.details == {"limit": MAX_CHUNK_FILENAMES, "truncated": True}
    # The cap keeps the smallest URLs; the first rule's lowest ids win.
    assert sorted(site.calls) == [
        f"{ORIGIN}/c/d0/{chunk_id}.js" for chunk_id in ("0", "1", "10", "100", "1000", "10000", "10001")
    ]
    assert len(refs) == 8
    # One complete resolution of the asset for the whole fixed point (two rounds).
    assert [call["script_url"] for call in calls] == [f"{ORIGIN}/static/rt.js"]


async def test_unchanged_assets_are_resolved_once_for_the_whole_fixed_point(tmp_path, monkeypatch) -> None:
    # The R2 /s7_B_R/ shape: one runtime without a public path (inferred groups that never get
    # confirmed) and a chain of dynamic imports that keeps the fixed point running.
    chain = {f"{ORIGIN}/static/m{index}.js": f'import("./m{index + 1}.js");'.encode() for index in range(1, 12)}
    chain[f"{ORIGIN}/static/m12.js"] = b"var end=1;"
    owner = Orchestrator(_config(tmp_path, "rounds", max_js_files=1000))
    owner._seed_urls = [PAGE]
    site = _Site(owner, chain)
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    calls = _counting_resolver(monkeypatch)
    runtime = _asset("/static/rt.js", _unanchored_runtime(40))
    first = _asset("/static/m0.js", b'import("./m1.js");')
    await owner._stage_parse([runtime, first])

    await owner._expand_dependency_frontier([JSReference(url=runtime.url), JSReference(url=first.url)], [runtime, first])

    probes = [url for url in site.calls if "/chunks/" in url]
    assert len(probes) == 3
    assert sorted(url for url in site.calls if "/chunks/" not in url) == sorted(chain)
    # 13 rounds; the runtime was resolved once and the chain modules have no runtime facts.
    assert [call["script_url"] for call in calls] == [runtime.url]


async def test_resolution_bases_are_capped_and_the_cut_is_reported(tmp_path, monkeypatch) -> None:
    # A runtime at the chunk-filename bound costs MAX_CHUNK_FILENAMES units per base: the work budget
    # admits exactly _FRONTIER_MAX_RESOLUTION_BASES of the 21 URLs it was served at.
    facts = _open_rules(1, public_path=None)
    owner, _site, assets = await _isolated_owner(
        tmp_path, "bases", {"/static/rt.js": facts}, max_js_files=100, monkeypatch=monkeypatch,
    )
    served_at = [f"{ORIGIN}/v{index:02d}/rt.js" for index in range(20)]
    assets[0].provenance = [AssetProvenance(url=url, load_context=PAGE) for url in served_at]
    calls = _counting_resolver(monkeypatch)

    await owner._expand_dependency_frontier([JSReference(url=assets[0].url)], assets)

    limit = orchestrator_module._FRONTIER_MAX_RESOLUTION_BASES
    assert orchestrator_module._FRONTIER_RESOLUTION_WORK_BUDGET // MAX_CHUNK_FILENAMES == limit
    assert len(calls) == limit
    assert [call["script_url"] for call in calls] == sorted([assets[0].url, *served_at])[:limit]
    issue = next(issue for issue in owner._completeness_issues if "served at more URLs" in issue.message)
    assert (issue.code, issue.stage, issue.affected_count) == ("dependency_frontier_truncated", "parse", 21 - limit)
    assert issue.details == {"limit": limit, "truncated": True}


@pytest.mark.parametrize(
    "facts",
    [
        # One constant chunk filename: one unit per base.
        BundleRuntimeFacts(chunk_rules=(
            ChunkUrlRule(expression=("lit", "c.js"), chunk_ids=(), owner="r", accepts_unknown_ids=True),
        )),
        # Nothing to resolve at all (the pipeline fixture's shared `export default null;` stub).
        None,
    ],
    ids=["light-runtime", "nothing-to-resolve"],
)
async def test_an_asset_with_little_to_resolve_is_resolved_against_every_url_it_was_served_at(
    tmp_path, monkeypatch, facts: BundleRuntimeFacts | None,
) -> None:
    owner, _site, assets = await _isolated_owner(
        tmp_path, "light", {"/static/rt.js": facts or EMPTY_FACTS}, max_js_files=100, monkeypatch=monkeypatch,
    )
    served_at = [f"{ORIGIN}/v{index:02d}/rt.js" for index in range(24)]
    assets[0].provenance = [AssetProvenance(url=url, load_context=PAGE) for url in served_at]
    calls = _counting_resolver(monkeypatch)

    await owner._expand_dependency_frontier([JSReference(url=assets[0].url)], assets)

    # Resolving every base costs far less than the budget: no base is dropped and nothing is reported.
    expected = sorted([assets[0].url, *served_at]) if facts is not None else []
    assert sorted(call["script_url"] for call in calls) == expected
    assert not [issue for issue in owner._completeness_issues if "served at more URLs" in issue.message]


async def test_newly_pooled_chunk_ids_are_resolved_incrementally(tmp_path, monkeypatch) -> None:
    runtime = b'var q=self.webpackChunkacme=self.webpackChunkacme||[];n.u=e=>"js/"+e+".chunk.js",n.p="/";'
    first = b'(self.webpackChunkacme=self.webpackChunkacme||[]).push([[1],{1:function(e,t,n){n.e(7).then(n.bind(n,7))}}]);'
    sources = {
        f"{ORIGIN}/js/7.chunk.js": b'(self.webpackChunkacme=self.webpackChunkacme||[]).push([[7],{7:function(e,t,n){n.e(8).then(n.bind(n,8))}}]);',
        f"{ORIGIN}/js/8.chunk.js": b'(self.webpackChunkacme=self.webpackChunkacme||[]).push([[8],{8:function(e,t,n){n.e(9).then(n.bind(n,9))}}]);',
        f"{ORIGIN}/js/9.chunk.js": CHUNK,
    }
    calls = _counting_resolver(monkeypatch)

    _owner, site, _refs, _assets = await _expand(
        tmp_path, monkeypatch, "pool",
        [_asset("/js/runtime.js", runtime), _asset("/js/main.js", first)], sources,
    )

    assert site.calls == sorted(sources)
    runtime_calls = [call for call in calls if call["script_url"].endswith("/runtime.js")]
    assert [bool(call.get("extra_ids_only")) for call in runtime_calls] == [False, True, True]
    assert [list(call["extra_chunk_ids"]) for call in runtime_calls] == [["7"], ["8"], ["9"]]


def test_round_selection_holds_only_the_remaining_smallest_urls() -> None:
    selection = _FrontierSelection(5)
    urls = [f"{ORIGIN}/c/{(index * 7919) % 10_000:05d}.js" for index in range(10_000)]
    for url in urls:
        selection.offer(url, f"{ORIGIN}/rt.js", PAGE, LoadMethod.DYNAMIC_IMPORT)
        assert len(selection._paths) <= 5
    selection.offer(f"{ORIGIN}/c/00000.js", f"{ORIGIN}/other.js", PAGE, LoadMethod.MANIFEST)

    assert len(selection.discovered) == 10_000
    refs = selection.references()
    assert [ref.url for ref in refs] == sorted(set(urls))[:5]
    assert [(item.initiator, item.method) for item in refs[0].provenance] == [
        (f"{ORIGIN}/other.js", LoadMethod.MANIFEST),
        (f"{ORIGIN}/rt.js", LoadMethod.DYNAMIC_IMPORT),
    ]
    assert refs[0].initiator == f"{ORIGIN}/other.js"
    assert _FrontierSelection(0).references() == []


async def test_frontier_yields_to_the_event_loop_between_assets(tmp_path, monkeypatch) -> None:
    facts = {
        f"/static/rt{index}.js": BundleRuntimeFacts(
            chunk_rules=(ChunkUrlRule(expression=("lit", "https://outside.test/x.js"), chunk_ids=(),
                                      owner="r", accepts_unknown_ids=True),),
        )
        for index in range(6)
    }
    owner, site, assets = await _isolated_owner(tmp_path, "yield", facts, max_js_files=100, monkeypatch=monkeypatch)
    ticks = 0
    stop = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            ticks += 1
            await asyncio.sleep(0)

    task = asyncio.create_task(heartbeat())
    await owner._expand_dependency_frontier([JSReference(url=asset.url) for asset in assets], assets)
    stop.set()
    await task

    assert site.calls == []  # only out-of-scope targets: one round, no download at all
    assert ticks >= len(assets)


async def test_memo_is_released_with_the_fixed_point(tmp_path, monkeypatch) -> None:
    owner, _site, assets = await _isolated_owner(
        tmp_path, "release", {"/static/rt.js": _open_rules(2, public_path="/c/")}, max_js_files=4,
        monkeypatch=monkeypatch,
    )
    seen: list[int] = []
    rounds = owner._expand_dependency_frontier_rounds

    async def watching(js_refs, assets):
        result = await rounds(js_refs, assets)
        seen.append(len(owner._frontier_state.resolutions))
        return result

    monkeypatch.setattr(owner, "_expand_dependency_frontier_rounds", watching)
    await owner._expand_dependency_frontier([JSReference(url=assets[0].url)], assets)

    assert seen == [1]
    assert owner._frontier_state.resolutions == {} and owner._frontier_state.pools == {}


async def test_malformed_import_specifier_is_skipped_instead_of_aborting_the_scan(tmp_path, monkeypatch) -> None:
    _owner, site, _refs, assets = await _expand(
        tmp_path, monkeypatch, "bad-import",
        [_asset("/static/main.js", b'import("http://[::1");import("https://[x]/y.js");import("./ok.js");')],
        {f"{ORIGIN}/static/ok.js": b"self.ok=1;"},
    )

    assert site.calls == [f"{ORIGIN}/static/ok.js"]
    assert len(assets) == 2


# ------------------------------------------------------------- R2-05 inferred-base confirmation


class _FallbackSite(_Site):
    """A single-page-application host: every unknown path answers 200 with one fallback body."""

    def __init__(self, owner: Orchestrator, sources: dict[str, bytes], fallback: Any) -> None:
        super().__init__(owner, sources)
        self.fallback = fallback

    async def download(self, ref: JSReference) -> JSAsset:
        if ref.url in self.sources:
            return await super().download(ref)
        self.calls.append(ref.url)
        body = self.fallback(ref.url) if callable(self.fallback) else self.fallback
        asset = JSAsset(
            url=ref.url, content=body, size=len(body), initiator=ref.initiator,
            load_context=ref.load_context, load_method=ref.method,
            provenance=self.owner._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset


INDEX_HTML = (
    b'<!doctype html><html><head><title>spa</title></head><body><div id="root"></div>'
    b'<script src="/static/js/runtime.js"></script></body></html>'
)


async def _fallback_expand(tmp_path, monkeypatch, name: str, fallback: Any, *, isolated: bool = False,
                           sources: dict[str, bytes] | None = None):
    owner = Orchestrator(_config(tmp_path / name, name, isolated=isolated, max_js_files=1000))
    owner._seed_urls = [PAGE]
    site = _FallbackSite(owner, sources or {}, fallback)
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    root = _asset("/static/js/runtime.js", _unanchored_runtime(300))
    if isolated:
        assert owner._artifact_store is not None
        await owner._artifact_store.store_js(root.content, root.url)
    await owner._stage_parse([root])
    refs, assets = await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])
    return owner, site, refs, assets


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
@pytest.mark.parametrize(
    "fallback",
    [
        INDEX_HTML,
        lambda url: f"<!DOCTYPE html>\n<html lang=en><title>{url}</title></html>".encode(),
        lambda url: f"\ufeff  <!-- {url} -->\n<HTML><body>not found</body></HTML>".encode(),
        lambda url: f'< html lang = "en" >< head >< title >{url}< /title >'.encode(),
        b'{"error":"not found"}',
        b"",
        b"   \n",
    ],
    ids=["index-html", "html-per-url", "commented-html", "beautified-html", "same-json", "empty", "blank"],
)
async def test_fallback_responses_never_confirm_an_inferred_base(tmp_path, monkeypatch, fallback, isolated) -> None:
    _owner, site, _refs, _assets = await _fallback_expand(
        tmp_path, monkeypatch, f"fallback-{int(isolated)}", fallback, isolated=isolated,
    )

    assert len(site.calls) == orchestrator_module._FRONTIER_INFERRED_BASE_PROBES == 3
    assert all(url.startswith(f"{ORIGIN}/static/js/chunks/") for url in site.calls)


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_a_probe_answered_by_a_script_still_confirms_the_base(tmp_path, monkeypatch, isolated) -> None:
    # Look-alikes of markup that are scripts: an HTML-like comment, a license banner, a body
    # that merely mentions <html> later on. The remaining chunks are then followed.
    sources = {
        f"{ORIGIN}/static/js/chunks/0.h00.js": b"<!-- legacy -->\nvar a=1;",
        f"{ORIGIN}/static/js/chunks/1.h01.js": b'/*! license */ document.write("<html>");',
    }
    _owner, site, refs, _assets = await _fallback_expand(
        tmp_path, monkeypatch, f"script-{int(isolated)}", lambda url: f"var c={len(url)};//{url}".encode(),
        isolated=isolated, sources=sources,
    )

    assert len(site.calls) == 300
    assert len(refs) == 301


def test_html_document_sniff_matches_the_sanitizer_and_tolerates_beautified_markup() -> None:
    is_script = Orchestrator._frontier_is_script_body
    for document in (
        b"<!doctype html><html>", b"\xef\xbb\xbf<!DOCTYPE HTML>", b"\n\n<html lang=en>", b"<head><title>x",
        b"<BODY>", b"<!-- a --><!-- b -->\n<html>", b'< html lang = "en" >', b"< !DOCTYPE html >",
    ):
        assert is_script(document) is False, document
    for script in (
        b"var a=1;", b"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{}]);",
        b"<!-- old browsers -->\nvar a=1;", b"<header>", b"<htmlish>", b"/* <html> */ var a;",
        b"<!-- " + b"x" * 5000,
    ):
        assert is_script(script) is True, script
    assert is_script(b"") is False and is_script(b" \r\n\t") is False


async def test_isolated_confirmation_reads_a_released_body_once(tmp_path, monkeypatch) -> None:
    config = Config(
        cache_dir=tmp_path, job_id="released",
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"use_headless": False, "rate_limit": 0, "max_js_files": 50, "max_retries": 0},
        parser={"beautify": False, "resolve_sourcemaps": False},
        performance={"execution": "isolated", "workers": 1},
    )
    owner = Orchestrator(config)
    probe = _asset("/static/js/chunks/0.h00.js", INDEX_HTML)
    assert owner._artifact_store is not None
    assert await owner._persist_asset(probe)
    assert probe.content == b""  # released to the artifact store
    loads = 0
    original = type(owner._asset_bodies.sources[probe.id]).load

    async def counting_load(self, store, asset):
        nonlocal loads
        loads += 1
        return await original(self, store, asset)

    monkeypatch.setattr(type(owner._asset_bodies.sources[probe.id]), "load", counting_load)

    assert await owner._frontier_body_confirms(probe) is False
    assert await owner._frontier_body_confirms(probe) is False
    assert loads == 1
    assert hashlib.sha256(INDEX_HTML).hexdigest() in owner._frontier_state.script_bodies
