"""Offline synthetic parse/frontier fixtures using actual spawned workers."""

import hashlib

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.asset_executor import SlotOutcome, WorkerFailure
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import JSAsset, JSReference


def _config(tmp_path, name, *, workers=1, isolated=True):
    return Config(
        cache_dir=tmp_path,
        job_id=name,
        scope={"allowed_domains": ["example.test"], "denied_domains": ["outside.test"]},
        crawler={"use_headless": False, "rate_limit": 0, "max_js_files": 20, "max_retries": 0},
        parser={"beautify": False, "resolve_sourcemaps": False},
        performance={"execution": "isolated" if isolated else "legacy", "workers": workers},
    )


def _asset(index, content=None):
    content = content or f'const n{index} = {index}; import "./child-{index}.js";'.encode()
    return JSAsset(
        id=f"fixture-{index}",
        url=f"https://example.test/app-{index}.js",
        content=content,
        size=len(content),
        content_hash=hashlib.sha256(content).hexdigest(),
    )


async def _persist_sources(owner, assets):
    for asset in assets:
        await owner._artifact_store.store_js(asset.content, asset.url)


def _forbid_parent_work(monkeypatch, owner):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("AST/IR or network work escaped the isolated boundary")

    monkeypatch.setattr(owner.parser, "parse", forbidden)
    monkeypatch.setattr(owner.ir_builder, "build", forbidden)
    monkeypatch.setattr(owner._artifact_store, "get_ast", forbidden)
    monkeypatch.setattr(owner._artifact_store, "store_ast", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


@pytest.mark.asyncio
@pytest.mark.parametrize("workers", [1, 2])
async def test_native_parse_stores_ast_but_returns_only_metadata_and_imports(
    tmp_path, monkeypatch, workers
):
    owner = Orchestrator(_config(tmp_path, f"parse-{workers}", workers=workers))
    assets = [_asset(0), _asset(1, b'const n: number = 1; import "./typed.js";')]
    assets[1].language_hint = "typescript"
    await _persist_sources(owner, assets)
    _forbid_parent_work(monkeypatch, owner)
    await owner._stage_parse(assets)
    assert not owner._parse_results
    assert all(asset.parse_success and asset.ast_hash for asset in assets)
    assert owner._parse_summaries[assets[0].content_hash].imports == ("./child-0.js",)
    assert owner._parse_summaries[assets[1].content_hash].imports == ("./typed.js",)
    snapshot = await owner._finding_store.get_checkpoint()
    assert snapshot.stage_state["parse_complete_hashes"] == sorted(
        asset.content_hash for asset in assets
    )
    reader = ArtifactStore(owner._artifact_store.base_path)
    for asset in assets:
        assert await reader.get_ast(asset.content_hash, asset.ast_hash)
    assert list((tmp_path / ".worker-transport").iterdir()) == []


@pytest.mark.asyncio
async def test_restore_reads_ast_only_in_child_and_skips_completed_parse(tmp_path, monkeypatch):
    config = _config(tmp_path, "restore")
    first = Orchestrator(config)
    assets = [_asset(0), _asset(1)]
    await _persist_sources(first, assets)
    await first._stage_parse(assets)
    before = [asset.model_dump() for asset in assets]
    second = Orchestrator(config)
    _forbid_parent_work(monkeypatch, second)
    await second._restore_parse_results(assets)
    assert not second._parse_results
    assert set(second._parse_summaries) == {asset.content_hash for asset in assets}
    assert [asset.model_dump() for asset in assets] == before
    dispatched = []
    original = parsing.run_configured_asset_slots

    async def observe(task, payloads, **kwargs):
        payloads = list(payloads)
        dispatched.extend(payloads)
        return await original(task, payloads, **kwargs)

    monkeypatch.setattr(parsing, "run_configured_asset_slots", observe)
    await second._stage_parse(assets, {asset.content_hash for asset in assets})
    assert dispatched == []


@pytest.mark.asyncio
@pytest.mark.parametrize("extract_imports", [True, False])
async def test_normalized_source_and_import_configuration_survive_restore(
    tmp_path, monkeypatch, extract_imports
):
    config = _config(tmp_path, "normalized")
    config.parser.extract_imports = extract_imports
    first = Orchestrator(config)
    asset = _asset(0, b"const beforeNormalization = true;")
    original_hash = asset.content_hash
    await _persist_sources(first, [asset])
    asset.content = b'import "./normalized.js";'
    asset.normalized_hash = hashlib.sha256(asset.content).hexdigest()
    _forbid_parent_work(monkeypatch, first)
    await first._stage_parse([asset])
    expected = ("./normalized.js",) if extract_imports else ()
    summary = first._parse_summaries[original_hash]
    assert summary.content_hash == original_hash
    assert summary.source_hash == asset.normalized_hash
    assert summary.imports == expected
    second = Orchestrator(config)
    _forbid_parent_work(monkeypatch, second)
    await second._restore_parse_results([asset])
    assert second._parse_summaries[original_hash].imports == expected
    assert second._parse_summaries[original_hash].source_hash == asset.normalized_hash


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "code"),
    [
        (TimeoutError("private source"), "parse_worker_timeout"),
        (WorkerFailure("private source"), "parse_worker_failed"),
    ],
    ids=["timeout", "failure"],
)
async def test_worker_failure_is_retryable_not_complete(tmp_path, monkeypatch, error, code):
    owner = Orchestrator(_config(tmp_path, "worker-failure"))
    assets = [_asset(0)]

    async def failed(_task, payloads, **kwargs):
        request = next(iter(payloads))
        await kwargs["on_result"](SlotOutcome(request.index, error=error))
        return []

    monkeypatch.setattr(parsing, "run_configured_asset_slots", failed)
    await owner._stage_parse(assets)
    snapshot = await owner._finding_store.get_checkpoint()
    assert snapshot.stage == "normalize"
    assert snapshot.stage_state["parse_complete_hashes"] == []
    assert not assets[0].parse_success and assets[0].ast_hash is None
    assert not owner._parse_summaries
    issue = next(issue for issue in snapshot.completeness.issues if issue.code == code)
    assert issue.retryable
    assert "private source" not in snapshot.model_dump_json()
    if isinstance(error, TimeoutError):
        assert issue.details["timeout_seconds"] == owner.config.parser.analysis_worker_timeout


@pytest.mark.asyncio
async def test_child_ir_failure_preserves_frontier_completeness(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "ir-failure"))
    asset = _asset(0)
    owner._parse_summaries[asset.content_hash] = parsing.RemoteParseSummary(
        0,
        asset.content_hash,
        asset.content_hash,
        success=True,
        has_ast=True,
        frontier_error="RecursionError",
    )
    _forbid_parent_work(monkeypatch, owner)
    refs, assets = await owner._expand_dependency_frontier([JSReference(url=asset.url)], [asset])
    assert len(refs) == 1 and assets == [asset]
    issue = next(
        issue
        for issue in owner._completeness_issues
        if issue.code == "dependency_frontier_ir_failed"
    )
    assert issue.details == {"error": "RecursionError"}


@pytest.mark.asyncio
@pytest.mark.parametrize("source_available", [True, False])
async def test_missing_ast_rebuild_or_explicit_missing_source(
    tmp_path, monkeypatch, source_available
):
    config = _config(tmp_path, "missing")
    first = Orchestrator(config)
    assets = [_asset(0)]
    await _persist_sources(first, assets)
    await first._stage_parse(assets)
    asset = assets[0]
    ast_path = (
        first._artifact_store.base_path / "ast" / f"{asset.content_hash}_{asset.ast_hash}.json"
    )
    ast_path.unlink()  # Only this test's synthetic, owned AST.
    if not source_available:
        asset.content = b""
    second = Orchestrator(config)
    _forbid_parent_work(monkeypatch, second)
    await second._restore_parse_results(assets)
    assert asset.content_hash in second._resume_missing_ast_hashes
    await second._stage_parse(assets, set(second._parse_summaries))
    if source_available:
        assert asset.content_hash in second._resume_rebuilt_ast_hashes
        assert asset.content_hash in second._parse_stage_state["parse_complete_hashes"]
    else:
        assert not asset.parse_success and asset.ast_hash is None
        assert second._parse_stage_state["parse_complete_hashes"] == []
        assert "resume_parse_source_missing" in {
            issue.code for issue in second._completeness_issues
        }


@pytest.mark.asyncio
async def test_checkpoint_interruption_resumes_only_uncommitted_parse(tmp_path, monkeypatch):
    config = _config(tmp_path, "interrupted")
    first = Orchestrator(config)
    assets = [_asset(index) for index in range(3)]
    await _persist_sources(first, assets)
    original_commit = first._store_checkpoint

    async def interrupt(*args, **kwargs):
        await original_commit(*args, **kwargs)
        raise RuntimeError("fixture interruption after durable checkpoint")

    monkeypatch.setattr(first, "_store_checkpoint", interrupt)
    with pytest.raises(RuntimeError, match="fixture interruption"):
        await first._stage_parse(assets)
    snapshot = await first._finding_store.get_checkpoint()
    completed = set(snapshot.stage_state["parse_complete_hashes"])
    assert len(completed) == 1
    second = Orchestrator(config)
    await second._restore_parse_results(assets, completed)
    original_run = parsing.run_configured_asset_slots
    dispatched = []

    async def observe(task, payloads, **kwargs):
        payloads = list(payloads)
        dispatched.extend(request.content_hash for request in payloads)
        return await original_run(task, payloads, **kwargs)

    monkeypatch.setattr(parsing, "run_configured_asset_slots", observe)
    await second._stage_parse(assets, completed)
    assert set(dispatched) == {asset.content_hash for asset in assets} - completed
    assert len(dispatched) == 2
    assert set(second._parse_stage_state["parse_complete_hashes"]) == {
        asset.content_hash for asset in assets
    }


@pytest.mark.asyncio
async def test_resource_limit_is_partial_and_never_parse_complete(tmp_path):
    config = _config(tmp_path, "limited")
    config.performance.job_memory_mib = 1
    owner = Orchestrator(config)
    assets = [_asset(0)]
    await _persist_sources(owner, assets)
    await owner._stage_parse(assets)
    assert not assets[0].parse_success
    assert owner._parse_stage_state["parse_complete_hashes"] == []
    snapshot = await owner._finding_store.get_checkpoint()
    assert not snapshot.completeness.is_complete
    assert "asset_memory_admission_limit" in {issue.code for issue in snapshot.completeness.issues}


@pytest.mark.asyncio
async def test_frontier_fixed_point_scope_and_diamond_match_legacy(tmp_path, monkeypatch):
    async def run(isolated):
        owner = Orchestrator(
            _config(tmp_path, "isolated" if isolated else "legacy", isolated=isolated)
        )
        roots = [
            _asset(
                0,
                b'import "./shared.js"; import "node:fs"; import "pkg"; import "https://outside.test/ignore.js";',
            ),
            _asset(1, b'import("./shared.js");'),
        ]
        await _persist_sources(owner, roots)
        if isolated:
            _forbid_parent_work(monkeypatch, owner)
        calls = []
        sources = {
            "https://example.test/shared.js": b'import "./leaf.js";',
            "https://example.test/leaf.js": b'fetch("/fixture-endpoint");',
        }

        async def download(ref):
            calls.append(ref.url)
            content = sources[ref.url]
            asset = JSAsset(
                url=ref.url,
                content=content,
                size=len(content),
                provenance=owner._provenance_entries_from_ref(ref),
            )
            asset.compute_hash()
            return asset

        monkeypatch.setattr(owner, "_download_js", download)
        await owner._stage_parse(roots)
        refs, assets = await owner._expand_dependency_frontier(
            [JSReference(url=a.url) for a in roots], roots
        )
        shared = next(asset for asset in assets if asset.url.endswith("shared.js"))
        result = (
            calls,
            sorted(ref.url for ref in refs),
            sorted(entry.initiator for entry in shared.provenance),
            sorted(issue.code for issue in owner._completeness_issues),
        )
        if isolated:
            assert not owner._parse_results
            assert len(owner._parse_summaries) == 4
        return result

    baseline = await run(False)
    candidate = await run(True)
    assert candidate == baseline
    assert candidate[0] == ["https://example.test/shared.js", "https://example.test/leaf.js"]
    # Keep the existing source asset's ownerless provenance as well as both
    # observed import initiators; the isolated path must not invent ownership.
    assert candidate[2] == ["", "https://example.test/app-0.js", "https://example.test/app-1.js"]


@pytest.mark.asyncio
async def test_completion_order_checkpoint_does_not_misassociate_metadata(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "reordered"))
    assets = [_asset(0), _asset(1)]
    await _persist_sources(owner, assets)
    snapshots = []
    original_commit = owner._store_checkpoint

    async def capture(*args, **kwargs):
        await original_commit(*args, **kwargs)
        snapshots.append(list(kwargs["stage_state"]["parse_complete_hashes"]))

    async def reverse_results(_task, payloads, **kwargs):
        for request in reversed(list(payloads)):
            ast_hash = await owner._artifact_store.store_ast(
                {"type": "Program", "body": []}, request.content_hash
            )
            result = parsing.RemoteParseSummary(
                request.index,
                request.content_hash,
                request.source_hash,
                success=True,
                has_ast=True,
                parser_used=f"parser-{request.index}",
                ast_hash=ast_hash,
                ast_persisted=True,
                imports=(f"./{request.index}.js",),
            )
            await kwargs["on_result"](SlotOutcome(request.index, result))
        return []

    monkeypatch.setattr(owner, "_store_checkpoint", capture)
    monkeypatch.setattr(parsing, "run_configured_asset_slots", reverse_results)
    await owner._stage_parse(assets)
    assert snapshots[0] == [assets[1].content_hash]
    assert snapshots[-1] == sorted(asset.content_hash for asset in assets)
    assert [asset.parser_used for asset in assets] == ["parser-0", "parser-1"]
    assert owner._parse_summaries[assets[0].content_hash].imports == ("./0.js",)


@pytest.mark.asyncio
async def test_metadata_failure_does_not_publish_parse_completion(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "metadata-failure"))
    assets = [_asset(0)]
    await _persist_sources(owner, assets)

    async def fail_metadata(*_args):
        raise OSError("fixture metadata storage failure")

    monkeypatch.setattr(owner._artifact_store, "store_asset_meta", fail_metadata)
    await owner._stage_parse(assets)
    assert assets[0].parse_success and assets[0].ast_hash is None
    assert owner._parse_summaries[assets[0].content_hash].imports
    snapshot = await owner._finding_store.get_checkpoint()
    assert snapshot.stage_state["parse_complete_hashes"] == []
    assert "asset_persistence_failed" in {issue.code for issue in snapshot.completeness.issues}


@pytest.mark.asyncio
async def test_fatal_child_storage_receipt_aborts_without_completion(tmp_path, monkeypatch):
    owner = Orchestrator(_config(tmp_path, "fatal"))
    assets = [_asset(0)]

    async def fatal(_task, payloads, **kwargs):
        request = next(iter(payloads))
        result = parsing.RemoteParseSummary(
            request.index,
            request.content_hash,
            request.source_hash,
            fatal_storage_error=True,
        )
        await kwargs["on_result"](SlotOutcome(request.index, result))

    monkeypatch.setattr(parsing, "run_configured_asset_slots", fatal)
    with pytest.raises(WorkerFailure, match="remote_parse_storage_integrity_failed"):
        await owner._stage_parse(assets)
    assert not owner._parse_summaries
    assert await owner._finding_store.get_checkpoint() is None


def _finding_signature(report):
    return sorted(
        (
            finding.rule_id,
            finding.category.value,
            finding.extracted_value or "",
            finding.severity.value,
            finding.confidence.value,
            finding.evidence.file_url,
            finding.evidence.file_hash,
            finding.evidence.line,
        )
        for finding in report.findings
    )


async def _offline_pipeline(owner, monkeypatch, *, interrupt_before_analysis=False):
    sources = {
        "https://example.test/root.js": b'import "./module.js"; fetch("/root-endpoint");',
        "https://example.test/module.js": b'fetch("/module-endpoint");',
    }

    async def collect(_seeds, *_args):
        return [JSReference(url="https://example.test/root.js")]

    async def download(ref):
        content = sources[ref.url]
        asset = JSAsset(
            url=ref.url,
            content=content,
            size=len(content),
            provenance=owner._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset

    def no_network(*_args, **_kwargs):
        raise AssertionError("fixture must never access the network")

    monkeypatch.setattr(owner, "_stage_crawl", collect)
    monkeypatch.setattr(owner, "_download_js", download)
    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    if interrupt_before_analysis:

        async def interrupt(*_args, **_kwargs):
            raise RuntimeError("fixture pause before analysis")

        monkeypatch.setattr(owner, "_stage_analyze", interrupt)
    return await owner.run(["https://example.test/"])


@pytest.mark.asyncio
async def test_full_offline_pipeline_and_parse_checkpoint_resume_preserve_findings(
    tmp_path, monkeypatch
):
    baseline = await _offline_pipeline(
        Orchestrator(_config(tmp_path, "full-legacy", isolated=False)), monkeypatch
    )
    config = _config(tmp_path, "full-isolated")
    first = Orchestrator(config)
    _forbid_parent_work(monkeypatch, first)
    with pytest.raises(RuntimeError, match="fixture pause before analysis"):
        await _offline_pipeline(first, monkeypatch, interrupt_before_analysis=True)
    snapshot = await first._finding_store.get_checkpoint()
    assert snapshot.stage == "parse"
    # A new invocation reloads the original configuration. run() enriches the
    # first instance's allowed domains with seed wildcards in place.
    resumed_config = _config(tmp_path, "full-isolated")
    resumed_config.resume = True
    second = Orchestrator(resumed_config)
    assert second._resume_signature == snapshot.stage_state["_resume_signature"]
    _forbid_parent_work(monkeypatch, second)
    calls = []
    original_run = parsing.run_configured_asset_slots

    async def observe(task, payloads, **kwargs):
        payloads = list(payloads)
        calls.extend(request.mode for request in payloads)
        return await original_run(task, payloads, **kwargs)

    monkeypatch.setattr(parsing, "run_configured_asset_slots", observe)
    candidate = await _offline_pipeline(second, monkeypatch)
    assert calls and set(calls) == {"restore"}
    assert _finding_signature(candidate) == _finding_signature(baseline)
    assert candidate.completeness == baseline.completeness
    assert not second._parse_results and not second._parse_summaries
    assert {"/root-endpoint", "/module-endpoint"} <= {
        finding.extracted_value for finding in candidate.findings
    }
