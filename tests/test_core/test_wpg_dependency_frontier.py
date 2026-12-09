"""WP-G (COL-01/COL-02): the dependency frontier follows bundler-runtime script references."""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.parser.bundle_runtime import BundleRuntimeFacts
from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage.models import AssetProvenance, JSAsset, JSReference, LoadMethod

ORIGIN = "https://example.test"
PAGE = f"{ORIGIN}/"

RUNTIME = (
    b'(()=>{"use strict";var e={},r={};function t(o){var n=r[o];if(void 0!==n)return n.exports;'
    b"var a=r[o]={exports:{}};return e[o](a,a.exports,t),a.exports}t.m=e,"
    b't.u=e=>"static/js/"+({217:"admin",399:"billing"}[e]||e)+"."'
    b'+{217:"1111aaaa",399:"2222bbbb",592:"3333cccc"}[e]+".chunk.js",t.p="/";self.__wr=t})();'
)
MAIN = (
    b"(self.webpackChunkacme=self.webpackChunkacme||[]).push([[179],{100:function(e,t,n){"
    b'fetch("/api/v1/me");"serviceWorker"in navigator&&navigator.serviceWorker.register("/sw.js");'
    b'var w=new Worker("/static/js/worker.7a7a.js");}}]);'
)
CHUNK = b'(self.webpackChunkacme=self.webpackChunkacme||[]).push([[1],{1:function(){fetch("/api/x")}}]);'
ADMIN_CHUNK = f"{ORIGIN}/static/js/admin.1111aaaa.chunk.js"
BILLING_CHUNK = f"{ORIGIN}/static/js/billing.2222bbbb.chunk.js"
NUMBERED_CHUNK = f"{ORIGIN}/static/js/592.3333cccc.chunk.js"


def _config(tmp_path, name: str, *, isolated: bool = False, max_js_files: int = 50) -> Config:
    return Config(
        cache_dir=tmp_path,
        job_id=name,
        scope={
            "allowed_domains": ["example.test"],
            "denied_domains": ["outside.test"],
            "third_party_policy": "skip",
        },
        crawler={
            "use_headless": False,
            "rate_limit": 0,
            "max_js_files": max_js_files,
            "max_retries": 0,
        },
        parser={"beautify": False, "resolve_sourcemaps": False},
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )


def _asset(path: str, content: bytes, *, load_context: str = PAGE) -> JSAsset:
    return JSAsset(
        id=f"fixture-{hashlib.sha256(path.encode()).hexdigest()[:12]}",
        url=f"{ORIGIN}{path}",
        content=content,
        size=len(content),
        content_hash=hashlib.sha256(content).hexdigest(),
        load_context=load_context,
        initiator=load_context,
    )


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


class _Site:
    """In-memory download target; unknown URLs answer 404 like a production host."""

    def __init__(self, owner: Orchestrator, sources: dict[str, bytes]) -> None:
        self.owner = owner
        self.sources = sources
        self.calls: list[str] = []

    async def download(self, ref: JSReference) -> JSAsset:
        self.calls.append(ref.url)
        content = self.sources.get(ref.url)
        if content is None:
            request = httpx.Request("GET", ref.url)
            raise httpx.HTTPStatusError(
                "not found",
                request=request,
                response=httpx.Response(404, request=request),
            )
        asset = JSAsset(
            url=ref.url,
            content=content,
            size=len(content),
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
            provenance=self.owner._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset


async def _expand(
    tmp_path,
    monkeypatch,
    name: str,
    roots: list[JSAsset],
    sources: dict[str, bytes],
    *,
    isolated: bool = False,
    max_js_files: int = 50,
) -> tuple[Orchestrator, _Site, list[JSReference], list[JSAsset]]:
    owner = Orchestrator(_config(tmp_path, name, isolated=isolated, max_js_files=max_js_files))
    owner._seed_urls = [PAGE]
    site = _Site(owner, sources)
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    if isolated:
        assert owner._artifact_store is not None
        for root in roots:
            await owner._artifact_store.store_js(root.content, root.url)
    await owner._stage_parse(roots)
    refs, assets = await owner._expand_dependency_frontier(
        [JSReference(url=root.url) for root in roots],
        list(roots),
    )
    return owner, site, refs, assets


def _issue_codes(owner: Orchestrator) -> list[str]:
    return sorted(issue.code for issue in owner._completeness_issues)


@pytest.mark.asyncio
async def test_webpack_chunk_map_is_followed_without_any_manifest(tmp_path, monkeypatch) -> None:
    sources = {ADMIN_CHUNK: CHUNK + b"//a", BILLING_CHUNK: CHUNK + b"//b", NUMBERED_CHUNK: CHUNK}
    owner, site, refs, assets = await _expand(
        tmp_path,
        monkeypatch,
        "chunk-map",
        [_asset("/static/js/runtime.4a1b.js", RUNTIME)],
        sources,
    )

    assert sorted(site.calls) == sorted(sources)
    assert {asset.url for asset in assets} == {f"{ORIGIN}/static/js/runtime.4a1b.js", *sources}
    admin = next(ref for ref in refs if ref.url == ADMIN_CHUNK)
    assert admin.method == LoadMethod.DYNAMIC_IMPORT
    assert admin.initiator == f"{ORIGIN}/static/js/runtime.4a1b.js"
    assert admin.load_context == PAGE
    assert _issue_codes(owner) == []


@pytest.mark.asyncio
async def test_worker_service_worker_and_import_scripts_reach_a_fixed_point(
    tmp_path, monkeypatch
) -> None:
    worker = f"{ORIGIN}/static/js/worker.7a7a.js"
    sources = {
        worker: b'importScripts("dep.js","/shared/base.js");self.onmessage=function(){};',
        f"{ORIGIN}/static/js/dep.js": b'new Worker(new URL("./nested.js",import.meta.url));',
        f"{ORIGIN}/static/js/nested.js": b"self.onmessage=function(){};",
        f"{ORIGIN}/shared/base.js": b"self.base=1;",
        f"{ORIGIN}/sw.js": b'self.addEventListener("fetch",function(){});',
    }
    owner, site, refs, assets = await _expand(
        tmp_path,
        monkeypatch,
        "workers",
        [_asset("/static/js/main.3f2a.js", MAIN)],
        sources,
    )

    assert sorted(site.calls) == sorted(sources)
    assert len(site.calls) == len(set(site.calls))  # one request per script
    assert {asset.url for asset in assets} == {f"{ORIGIN}/static/js/main.3f2a.js", *sources}
    nested = next(ref for ref in refs if ref.url.endswith("/nested.js"))
    assert nested.initiator == f"{ORIGIN}/static/js/dep.js"
    assert nested.load_context == PAGE  # the page context is inherited down the chain
    assert _issue_codes(owner) == []


@pytest.mark.asyncio
async def test_isolated_execution_matches_legacy_for_runtime_references(
    tmp_path, monkeypatch
) -> None:
    worker = f"{ORIGIN}/static/js/worker.7a7a.js"
    sources = {
        ADMIN_CHUNK: CHUNK + b"//a",
        BILLING_CHUNK: CHUNK + b"//b",
        NUMBERED_CHUNK: CHUNK,
        worker: b'importScripts("dep.js");',
        f"{ORIGIN}/static/js/dep.js": b"self.dep=1;",
        f"{ORIGIN}/sw.js": b"self.sw=1;",
    }

    async def run(isolated: bool) -> tuple[list[str], list[tuple[str, str, str]], list[str]]:
        roots = [
            _asset("/static/js/runtime.4a1b.js", RUNTIME),
            _asset("/static/js/main.3f2a.js", MAIN),
        ]
        owner, site, refs, _assets = await _expand(
            tmp_path / ("isolated" if isolated else "legacy"),
            monkeypatch,
            "parity",
            roots,
            sources,
            isolated=isolated,
        )
        if isolated:
            assert not owner._parse_results  # no AST/IR work in the parent
            summary = owner._parse_summaries[roots[0].content_hash]
            assert isinstance(summary.runtime_facts, BundleRuntimeFacts)
            assert summary.runtime_facts.chunk_rules
        return (
            sorted(site.calls),
            sorted((ref.url, ref.initiator, ref.method.value) for ref in refs),
            _issue_codes(owner),
        )

    legacy = await run(False)
    isolated = await run(True)

    assert isolated == legacy
    assert legacy[0] == sorted(sources)
    assert legacy[2] == []


@pytest.mark.asyncio
async def test_isolated_restore_recomputes_runtime_facts_in_the_worker(tmp_path) -> None:
    config = _config(tmp_path, "restore", isolated=True)
    first = Orchestrator(config)
    runtime = _asset("/static/js/runtime.4a1b.js", RUNTIME)
    assert first._artifact_store is not None
    await first._artifact_store.store_js(runtime.content, runtime.url)
    await first._stage_parse([runtime])
    expected = first._parse_summaries[runtime.content_hash].runtime_facts

    second = Orchestrator(config)
    await second._restore_parse_results([runtime])

    assert expected is not None and expected.chunk_rules
    assert second._parse_summaries[runtime.content_hash].runtime_facts == expected


@pytest.mark.asyncio
async def test_isolated_summary_with_foreign_runtime_payload_is_rejected() -> None:
    asset = _asset("/a.js", b"1;")
    summary = parsing.RemoteParseSummary(0, asset.content_hash, asset.content_hash)
    summary.runtime_facts = {"references": ["https://attacker.test/x.js"]}

    with pytest.raises(parsing.WorkerFailure, match="remote_parse_result_identity_invalid"):
        parsing._validated_summary(parsing.SlotOutcome(0, value=summary), asset)


@pytest.mark.asyncio
async def test_out_of_scope_runtime_targets_are_never_requested(tmp_path, monkeypatch) -> None:
    runtime = RUNTIME.replace(b't.p="/"', b't.p="https://cdn.outside.test/app/"')
    main = (
        b'new Worker("https://third-party.test/w.js");importScripts("https://outside.test/i.js");'
        b'navigator.serviceWorker.register("/sw.js");'
    )
    sources = {f"{ORIGIN}/sw.js": b"self.sw=1;"}
    owner, site, refs, _assets = await _expand(
        tmp_path,
        monkeypatch,
        "scope",
        [_asset("/static/js/runtime.4a1b.js", runtime), _asset("/static/js/main.js", main)],
        sources,
    )

    assert site.calls == [f"{ORIGIN}/sw.js"]
    assert all(ref.url.startswith(ORIGIN) for ref in refs)
    assert _issue_codes(owner) == []


@pytest.mark.asyncio
async def test_private_loopback_and_metadata_runtime_targets_are_downloaded(
    tmp_path, monkeypatch
) -> None:
    config = _config(tmp_path, "internal-targets")
    config.scope.third_party_policy = config.scope.third_party_policy.ANALYZE
    owner = Orchestrator(config)
    owner._seed_urls = [PAGE]
    requested: list[str] = []
    internal = [
        "http://127.0.0.1:8080/w.js",
        "http://169.254.169.254/latest.js",
        "http://10.0.0.5/internal.js",
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        # A distinct body per target, so content-hash dedup keeps every downloaded asset.
        return httpx.Response(200, content=f"self.x={len(requested)};".encode())

    monkeypatch.setattr(
        orchestrator_module,
        "build_pinned_transport",
        lambda **_kwargs: httpx.MockTransport(handler),
    )
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    root = _asset(
        "/static/js/main.js",
        b'new Worker("http://127.0.0.1:8080/w.js");importScripts("http://169.254.169.254/latest.js",'
        b'"http://10.0.0.5/internal.js");',
    )
    await owner._stage_parse([root])
    refs, assets = await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])

    # In scope by policy (third-party ANALYZE): internal destinations are fetched like any other.
    assert sorted(requested) == sorted(internal)
    assert sorted(asset.url for asset in assets) == sorted([root.url, *internal])
    assert len(refs) == 4
    assert "download_policy_skip" not in _issue_codes(owner)


@pytest.mark.asyncio
async def test_global_cap_truncates_runtime_candidates_deterministically(
    tmp_path, monkeypatch
) -> None:
    sources = {ADMIN_CHUNK: CHUNK + b"//a", BILLING_CHUNK: CHUNK + b"//b", NUMBERED_CHUNK: CHUNK}
    owner, site, refs, _assets = await _expand(
        tmp_path,
        monkeypatch,
        "cap",
        [_asset("/static/js/runtime.4a1b.js", RUNTIME)],
        sources,
        max_js_files=3,
    )

    assert len(refs) == 3
    assert site.calls == sorted(sources)[:2]  # URL order decides what survives the cap
    issue = next(
        issue for issue in owner._completeness_issues if issue.code == "dependency_frontier_truncated"
    )
    # The dropped candidate is reported by every fixed-point round that meets the cap.
    assert issue.stage == "download" and issue.affected_count >= 1
    assert issue.details["limit"] == 3


def _unanchored_runtime(count: int) -> bytes:
    hashes = ",".join(f'{index}:"h{index:02d}"' for index in range(count))
    return f'r.u=e=>"chunks/"+e+"."+{{{hashes}}}[e]+".js";'.encode()


@pytest.mark.asyncio
async def test_wrong_inferred_base_costs_only_a_few_probe_requests(tmp_path, monkeypatch) -> None:
    # No public path and no directory shared with the runtime script: the base is a guess.
    owner, site, refs, _assets = await _expand(
        tmp_path,
        monkeypatch,
        "probe-miss",
        [_asset("/boot/runtime.js", _unanchored_runtime(40))],
        {},
    )

    assert len(site.calls) == orchestrator_module._FRONTIER_INFERRED_BASE_PROBES == 3
    assert all(url.startswith(f"{ORIGIN}/boot/chunks/") for url in site.calls)
    assert len(refs) == 4
    rejected = next(
        issue for issue in owner._completeness_issues if issue.code == "download_http_rejected"
    )
    assert rejected.affected_count == 3


@pytest.mark.asyncio
async def test_confirmed_inferred_base_is_then_followed_completely(tmp_path, monkeypatch) -> None:
    sources = {f"{ORIGIN}/boot/chunks/{index}.h{index:02d}.js": CHUNK + bytes([65 + index]) for index in range(12)}
    owner, site, refs, assets = await _expand(
        tmp_path,
        monkeypatch,
        "probe-hit",
        [_asset("/boot/runtime.js", _unanchored_runtime(12))],
        sources,
    )

    assert sorted(site.calls) == sorted(sources)
    # Probes first (the lowest chunk ids), the rest once one of them was collected.
    assert sorted(site.calls[:3]) == [
        f"{ORIGIN}/boot/chunks/0.h00.js",
        f"{ORIGIN}/boot/chunks/1.h01.js",
        f"{ORIGIN}/boot/chunks/2.h02.js",
    ]
    assert len(assets) == 13 and len(refs) == 13
    assert _issue_codes(owner) == []


@pytest.mark.asyncio
async def test_stated_public_path_is_followed_without_probing(tmp_path, monkeypatch) -> None:
    runtime = _unanchored_runtime(12) + b'r.p="/boot/";'
    owner, site, _refs, _assets = await _expand(
        tmp_path,
        monkeypatch,
        "stated",
        [_asset("/boot/runtime.js", runtime)],
        {},
    )

    # Every chunk is requested in the first round: the bundle states where they live.
    assert len(site.calls) == 12
    rejected = next(
        issue for issue in owner._completeness_issues if issue.code == "download_http_rejected"
    )
    assert rejected.affected_count == 12


@pytest.mark.asyncio
async def test_open_chunk_template_pools_ids_per_chunk_loading_global(tmp_path, monkeypatch) -> None:
    runtime = (
        b'var q=self.webpackChunkacme=self.webpackChunkacme||[];n.u=e=>"js/"+e+".chunk.js",n.p="/";'
    )
    same_build = (
        b"(self.webpackChunkacme=self.webpackChunkacme||[]).push([[1],{1:function(e,t,n){"
        b"n.e(7).then(n.bind(n,7));Promise.all([n.e(8),n.e(\"named\")]).then(n.bind(n,9))}}]);"
    )
    other_build = (
        b"(self.webpackChunkother=self.webpackChunkother||[]).push([[1],{1:function(e,t,n){"
        b"n.e(99).then(n.bind(n,99))}}]);"
    )
    sources = {
        f"{ORIGIN}/js/7.chunk.js": CHUNK + b"//7",
        f"{ORIGIN}/js/8.chunk.js": CHUNK + b"//8",
        f"{ORIGIN}/js/named.chunk.js": CHUNK + b"//n",
    }
    owner, site, _refs, _assets = await _expand(
        tmp_path,
        monkeypatch,
        "ensure",
        [
            _asset("/js/runtime.js", runtime),
            _asset("/js/main.js", same_build),
            _asset("/other/app.js", other_build),
        ],
        sources,
    )

    assert sorted(site.calls) == sorted(sources)  # id 99 belongs to another build
    assert _issue_codes(owner) == []


@pytest.mark.asyncio
async def test_next_build_manifest_and_vite_preload_table_are_followed(tmp_path, monkeypatch) -> None:
    manifest = (
        b'self.__BUILD_MANIFEST=function(s){return{"/":[s,"static/chunks/pages/index-1a.js",'
        b'"static/css/a.css"],"/admin":[s,"static/chunks/pages/admin-2b.js"],sortedPages:["/"]}}'
        b'("static/chunks/framework-0c.js");'
    )
    vite = (
        b"const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f="
        b'["assets/Foo-abc.js","assets/Foo-def.css"])))=>i.map(i=>d[i]);'
    )
    sources = {
        f"{ORIGIN}/_next/static/chunks/framework-0c.js": b"self.f=1;",
        f"{ORIGIN}/_next/static/chunks/pages/index-1a.js": b"self.i=1;",
        f"{ORIGIN}/_next/static/chunks/pages/admin-2b.js": b"self.a=1;",
        f"{ORIGIN}/app/assets/Foo-abc.js": b"export const foo=1;",
    }
    owner, site, refs, _assets = await _expand(
        tmp_path,
        monkeypatch,
        "next-vite",
        [
            _asset("/_next/static/BUILD/_buildManifest.js", manifest),
            _asset("/app/assets/index-xyz.js", vite),
        ],
        sources,
    )

    assert sorted(site.calls) == sorted(sources)
    methods = {ref.url: ref.method for ref in refs}
    assert methods[f"{ORIGIN}/_next/static/chunks/pages/admin-2b.js"] == LoadMethod.MANIFEST
    assert methods[f"{ORIGIN}/app/assets/Foo-abc.js"] == LoadMethod.DYNAMIC_IMPORT
    assert _issue_codes(owner) == []


@pytest.mark.asyncio
async def test_relative_reference_uses_every_page_that_loaded_the_script(
    tmp_path, monkeypatch
) -> None:
    root = _asset("/static/js/main.js", b'new Worker("w.js");', load_context=f"{ORIGIN}/app/")
    root.provenance = [
        AssetProvenance(url=root.url, load_context=f"{ORIGIN}/app/"),
        AssetProvenance(url=root.url, load_context=f"{ORIGIN}/portal/home"),
    ]
    _owner, site, _refs, _assets = await _expand(tmp_path, monkeypatch, "pages", [root], {})

    assert sorted(site.calls) == [f"{ORIGIN}/app/w.js", f"{ORIGIN}/portal/w.js"]


@pytest.mark.asyncio
async def test_structureless_ast_falls_back_to_the_source_text(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "regex-fallback"))
    owner._seed_urls = [PAGE]
    site = _Site(owner, {f"{ORIGIN}/sw.js": b"self.sw=1;"})
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    root = _asset("/static/js/broken.js", b'navigator.serviceWorker.register("/sw.js"); <<<')
    owner._parse_results[root.content_hash] = ParseResult(
        success=True,
        ast={"type": "Program", "body": [], "partial": True, "regex_fallback": True},
        errors=["Used lexical fallback - structural AST unavailable"],
        partial=True,
        parser_used="regex",
    )

    await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])

    assert site.calls == [f"{ORIGIN}/sw.js"]


@pytest.mark.asyncio
async def test_frontier_evidence_is_computed_once_per_parse_result(tmp_path, monkeypatch) -> None:
    worker = f"{ORIGIN}/static/js/worker.7a7a.js"
    sources = {
        worker: b'importScripts("dep.js");',
        f"{ORIGIN}/static/js/dep.js": b"self.dep=1;",
        f"{ORIGIN}/sw.js": b"self.sw=1;",
    }
    owner = Orchestrator(_config(tmp_path, "cache"))
    owner._seed_urls = [PAGE]
    site = _Site(owner, sources)
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    builds: list[str] = []
    original_build = owner.ir_builder.build

    def counting_build(ast, file_url, file_hash):
        builds.append(file_url)
        return original_build(ast, file_url, file_hash)

    monkeypatch.setattr(owner.ir_builder, "build", counting_build)
    root = _asset("/static/js/main.3f2a.js", MAIN)
    await owner._stage_parse([root])
    await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])

    # Three rounds (main -> worker/sw -> dep -> fixed point), one IR build per asset.
    assert sorted(builds) == sorted([root.url, *sources])


@pytest.mark.asyncio
async def test_ir_failure_is_reported_each_round_and_runtime_facts_still_apply(
    tmp_path, monkeypatch
) -> None:
    owner = Orchestrator(_config(tmp_path, "ir-failure"))
    owner._seed_urls = [PAGE]
    site = _Site(owner, {f"{ORIGIN}/sw.js": b"self.sw=1;"})
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    root = _asset("/static/js/main.js", b'import "./lost.js";navigator.serviceWorker.register("/sw.js");')
    await owner._stage_parse([root])
    original_build = owner.ir_builder.build

    def failing_build(ast, file_url, file_hash):
        if file_url == root.url:
            raise RecursionError("fixture")
        return original_build(ast, file_url, file_hash)

    monkeypatch.setattr(owner.ir_builder, "build", failing_build)
    await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])

    assert site.calls == [f"{ORIGIN}/sw.js"]
    issue = next(
        issue for issue in owner._completeness_issues if issue.code == "dependency_frontier_ir_failed"
    )
    assert issue.details == {"error": "RecursionError"}
    assert issue.affected_count == 2  # one per fixed-point round, as before


@pytest.mark.asyncio
async def test_truncated_runtime_evidence_is_a_completeness_issue(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "truncated", isolated=True))
    asset = _asset("/static/js/runtime.js", b"1;")
    owner._parse_summaries[asset.content_hash] = parsing.RemoteParseSummary(
        0,
        asset.content_hash,
        asset.content_hash,
        success=True,
        has_ast=True,
        runtime_facts=BundleRuntimeFacts(truncated=("chunk_ids",)),
    )
    monkeypatch.setattr(owner, "_store_checkpoint", _noop)

    await owner._expand_dependency_frontier([JSReference(url=asset.url)], [asset])
    await owner._expand_dependency_frontier([JSReference(url=asset.url)], [asset])

    issues = [
        issue for issue in owner._completeness_issues if issue.code == "dependency_frontier_truncated"
    ]
    assert len(issues) == 1
    assert issues[0].stage == "parse" and issues[0].affected_count == 1
    assert issues[0].details == {"limit": 20_000, "truncated": True}


@pytest.mark.asyncio
async def test_frontier_checkpoint_records_runtime_urls_and_resume_does_not_refetch(
    tmp_path, monkeypatch
) -> None:
    sources = {ADMIN_CHUNK: CHUNK + b"//a", BILLING_CHUNK: CHUNK + b"//b", NUMBERED_CHUNK: CHUNK}
    owner, site, refs, assets = await _expand(
        tmp_path,
        monkeypatch,
        "checkpoint",
        [_asset("/static/js/runtime.4a1b.js", RUNTIME)],
        sources,
    )
    assert owner._finding_store is not None
    snapshot = await owner._finding_store.get_checkpoint()

    assert snapshot.stage_state["dependency_frontier_urls"] == sorted(
        [f"{ORIGIN}/static/js/runtime.4a1b.js", *sources]
    )
    assert {ref.url for ref in snapshot.js_refs} == {ref.url for ref in refs}
    # Running the frontier again over the checkpointed references is a no-op.
    site.calls.clear()
    again_refs, again_assets = await owner._expand_dependency_frontier(list(refs), list(assets))
    assert site.calls == []
    assert len(again_refs) == len(refs) and len(again_assets) == len(assets)


async def test_frontier_evidence_cache_does_not_outlive_the_expansion(tmp_path, monkeypatch) -> None:
    # The legacy evidence cache holds the parse results (and their ASTs). The analyze stage
    # frees those when it is done, so nothing may keep them alive once the frontier is settled.
    owner = Orchestrator(_config(tmp_path, "cache-lifetime"))
    owner._seed_urls = [PAGE]
    root = _asset("/static/js/runtime.4a1b.js", RUNTIME)
    site = _Site(owner, {ADMIN_CHUNK: CHUNK, BILLING_CHUNK: CHUNK + b";", NUMBERED_CHUNK: CHUNK + b";;"})
    monkeypatch.setattr(owner, "_download_js", site.download)
    monkeypatch.setattr(owner.rate_limiter, "acquire", _noop)
    await owner._stage_parse([root])
    cached_during_rounds: list[int] = []
    rounds = owner._expand_dependency_frontier_rounds

    async def watching_rounds(js_refs, assets):
        result = await rounds(js_refs, assets)
        cached_during_rounds.append(len(owner._frontier_facts))
        return result

    monkeypatch.setattr(owner, "_expand_dependency_frontier_rounds", watching_rounds)

    _, assets = await owner._expand_dependency_frontier([JSReference(url=root.url)], [root])

    assert len(assets) == 4
    assert cached_during_rounds == [4]  # used while the fixed point was computed
    assert owner._frontier_facts == {}  # and released with it


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_unresolvable_runtime_facts_are_reported_and_never_cost_the_scan(
    tmp_path, monkeypatch, isolated: bool
) -> None:
    # Whatever goes wrong while turning runtime facts into URLs, the frontier must finish:
    # imports are still followed, the loss is reported once, and later rounds stay quiet.
    worker = f"{ORIGIN}/static/js/worker.7a7a.js"
    sources = {
        # The worker imports one script and names another through `importScripts`.
        worker: b'import "./dep.js";importScripts("extra.js");',
        f"{ORIGIN}/static/js/dep.js": b"self.dep=1;",
        f"{ORIGIN}/static/js/extra.js": b"self.extra=1;",
        f"{ORIGIN}/sw.js": b"self.sw=1;",
    }
    resolve = orchestrator_module.resolve_runtime_urls
    failures: list[str] = []

    def failing_once_per_script(facts, *, script_url, **options):
        if script_url.endswith("/worker.7a7a.js"):
            failures.append(script_url)
            raise RuntimeError("unexpected runtime shape")
        return resolve(facts, script_url=script_url, **options)

    monkeypatch.setattr(orchestrator_module, "resolve_runtime_urls", failing_once_per_script)

    owner, site, _refs, assets = await _expand(
        tmp_path,
        monkeypatch,
        f"unresolvable-{int(isolated)}",
        [_asset("/static/js/main.3f2a.js", MAIN)],
        sources,
        isolated=isolated,
    )

    assert {asset.url for asset in assets} == {
        f"{ORIGIN}/static/js/main.3f2a.js",
        worker,
        f"{ORIGIN}/sw.js",
        f"{ORIGIN}/static/js/dep.js",  # the worker's import was still followed
    }
    assert f"{ORIGIN}/static/js/extra.js" not in site.calls
    assert len(failures) == 1  # its facts are dropped after the first failure
    issues = [
        issue for issue in owner._completeness_issues if issue.code == "dependency_frontier_ir_failed"
    ]
    assert [(issue.affected_count, issue.details) for issue in issues] == [
        (1, {"error": "RuntimeError"})
    ]
