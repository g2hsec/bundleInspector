"""Tests for orchestrator behavior."""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
import uuid
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

import bundleInspector.storage.finding_store as finding_store_module
from bundleInspector.config import Config, CrawlerConfig, ThirdPartyPolicy
from bundleInspector.core.orchestrator import BundleInspector, Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.core.resume_policy import (
    build_remote_resume_signature,
    build_stage_state_with_resume_signature,
    embed_report_resume_signature,
)
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicReadLimitError, UnsafePathError
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
    PipelineCheckpoint,
    Report,
    Severity,
)
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE

TEST_TMP_ROOT = Path(".tmp_test_artifacts")
TEST_TMP_ROOT.mkdir(parents=True, exist_ok=True)


def _make_test_dir() -> Path:
    """Create a unique workspace-local directory for orchestrator tests."""
    path = TEST_TMP_ROOT / f"{uuid.uuid4().hex}_orchestrator"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _resume_stage_state(config: Config, stage_state: dict | None = None) -> dict:
    return build_stage_state_with_resume_signature(
        stage_state,
        build_remote_resume_signature(config),
    )


class _FakeCollector:
    """Minimal async collector test double."""

    instances: list[str] = []

    def __init__(self, *args, **kwargs):
        type(self).instances.append(type(self).__name__)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        return None

    async def collect(self, url, scope):
        if False:  # pragma: no cover - keeps this an async generator
            yield None


class FakeStaticCollector(_FakeCollector):
    instances: list[str] = []


class FakeMultiPageStaticCollector(_FakeCollector):
    instances: list[str] = []


class FakeHeadlessCollector(_FakeCollector):
    instances: list[str] = []


class FakeHeadlessMultiPageCollector(_FakeCollector):
    instances: list[str] = []


class FakeManifestCollector(_FakeCollector):
    instances: list[str] = []


class IntegrationStaticCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        del scope
        yield JSReference(
            url=f"{url}/static-entry.js",
            initiator=url,
            load_context=url,
        )


class IntegrationHeadlessCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        del scope
        yield JSReference(
            url=f"{url}/dashboard.js",
            initiator=url,
            load_context=f"{url}/dashboard",
        )
        yield JSReference(
            url=f"{url}/static-entry.js",
            initiator=url,
            load_context=f"{url}/dashboard",
        )


class IntegrationManifestCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        del scope
        yield JSReference(
            url=f"{url}/manifest-chunk.js",
            initiator=f"{url}/asset-manifest.json",
            load_context=f"{url}/asset-manifest.json",
            method=LoadMethod.MANIFEST,
        )
        yield JSReference(
            url=f"{url}/static-entry.js",
            initiator=f"{url}/asset-manifest.json",
            load_context=f"{url}/asset-manifest.json",
            method=LoadMethod.MANIFEST,
        )


class PhaseStaticCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        yield JSReference(url=f"{url}/static.js")


class PhaseHeadlessMultiPageCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        yield JSReference(url=f"{url}/headless.js")


class PhaseManifestCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        yield JSReference(url=f"{url}/manifest.js")


class StreamingStaticCollector(_FakeCollector):
    instances: list[str] = []

    async def collect(self, url, scope):
        yield JSReference(url=f"{url}/a.js")
        yield JSReference(url=f"{url}/b.js")


class ResumablePhaseStaticCollector(_FakeCollector):
    instances: list[str] = []
    loaded_states: list[dict] = []

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.on_page_complete = None

    def load_resume_state(self, state):
        type(self).loaded_states.append(dict(state))

    async def collect(self, url, scope):
        if self.on_page_complete:
            await self.on_page_complete({
                "visited_urls": [url, f"{url}/next"],
                "collected_js_urls": [f"{url}/resumed.js"],
                "pending_pages": [{"url": f"{url}/later", "depth": 1}],
            })
        yield JSReference(url=f"{url}/resumed.js")


class MidPageProgressStaticCollector(_FakeCollector):
    instances: list[str] = []

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.on_page_complete = None

    async def collect(self, url, scope):
        yield JSReference(url=f"{url}/a.js")
        if self.on_page_complete:
            await self.on_page_complete({
                "visited_urls": [url],
                "collected_js_urls": [f"{url}/a.js"],
                "pending_pages": [{"url": f"{url}/next", "depth": 1}],
                "inflight_page": {"url": url, "depth": 0},
            })
        yield JSReference(url=f"{url}/b.js")


@pytest.mark.asyncio
async def test_crawl_uses_multi_page_collectors_when_depth_enabled(monkeypatch):
    """Main scan path should honor max_depth by selecting recursive collectors."""
    config = Config(crawler=CrawlerConfig(max_depth=2, use_headless=True))
    orchestrator = Orchestrator(config)

    for fake in (
        FakeStaticCollector,
        FakeMultiPageStaticCollector,
        FakeHeadlessCollector,
        FakeHeadlessMultiPageCollector,
        FakeManifestCollector,
    ):
        fake.instances.clear()

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", FakeStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.MultiPageStaticCollector", FakeMultiPageStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.HeadlessCollector", FakeHeadlessCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.HeadlessMultiPageCollector", FakeHeadlessMultiPageCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", _FakeCollector)

    await orchestrator._crawl_url("https://example.com")

    assert FakeMultiPageStaticCollector.instances
    assert FakeHeadlessMultiPageCollector.instances
    assert not FakeStaticCollector.instances
    assert not FakeHeadlessCollector.instances


@pytest.mark.asyncio
async def test_collectors_and_sourcemap_resolver_share_orchestrator_rate_limiter(
    monkeypatch,
):
    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    orchestrator = Orchestrator(config)
    collector_limiters = []
    resolver_limiters = []

    class _CapturingCollector(_FakeCollector):
        def __init__(self, *args, **kwargs):
            collector_limiters.append(kwargs["rate_limiter"])
            super().__init__(*args, **kwargs)

    class _Diagnostic:
        status = "not_found"

    class _CapturingSourceMapResolver:
        last_diagnostic = _Diagnostic()

        def __init__(self, *args, **kwargs):
            resolver_limiters.append(kwargs["rate_limiter"])

        async def setup(self):
            return None

        async def teardown(self):
            return None

        async def resolve(self, source, url):
            return None

    async def _noop(*args, **kwargs):
        return None

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _CapturingCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        _CapturingCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        _CapturingCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.SourceMapResolver",
        _CapturingSourceMapResolver,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)

    await orchestrator._crawl_url("https://example.com")
    asset = JSAsset(url="https://example.com/app.js", content=b"const value = 1;")
    asset.compute_hash()
    await orchestrator._stage_normalize([asset])

    assert len(collector_limiters) == 3
    assert all(limiter is orchestrator.rate_limiter for limiter in collector_limiters)
    assert resolver_limiters == [orchestrator.rate_limiter]


@pytest.mark.asyncio
async def test_run_integrates_headless_and_manifest_discovery_into_real_pipeline(monkeypatch):
    """A real pipeline run should process headless and manifest discoveries end-to-end with dedupe and metadata preservation."""
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.cache_dir = _make_test_dir()
    config.job_id = "integration-headless-manifest"
    config.ensure_dirs()
    orchestrator = Orchestrator(config)

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", IntegrationStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.HeadlessCollector", IntegrationHeadlessCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", IntegrationManifestCollector)

    async def _fake_download(ref: JSReference):
        content_map = {
            "https://example.com/static-entry.js": b'fetch("/api/static-users");',
            "https://example.com/dashboard.js": f'const stripeKey = "{FAKE_STRIPE_LIVE}";'.encode(),
            "https://example.com/manifest-chunk.js": b'fetch("/api/manifest-users");',
        }
        asset = JSAsset(
            url=ref.url,
            content=content_map[ref.url],
            content_hash="",
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
        )
        asset.compute_hash()
        return asset

    monkeypatch.setattr(orchestrator, "_download_js", _fake_download)

    report = await orchestrator.run(["https://example.com"])

    assert report.summary.total_js_files == 3
    assert report.summary.total_findings >= 3
    assert {finding.category for finding in report.findings} >= {Category.ENDPOINT, Category.SECRET}
    assert any(
        finding.evidence.file_url == "https://example.com/dashboard.js"
        and finding.metadata.get("load_context") == "https://example.com/dashboard"
        for finding in report.findings
    )
    assert any(
        finding.evidence.file_url == "https://example.com/manifest-chunk.js"
        and finding.metadata.get("initiator") == "https://example.com/asset-manifest.json"
        and finding.metadata.get("load_context") == "https://example.com/asset-manifest.json"
        for finding in report.findings
    )


@pytest.mark.asyncio
async def test_apply_artifact_mappings_sets_original_positions():
    """Beautify line mappings and sourcemaps should reach finding evidence."""
    orchestrator = Orchestrator(Config())
    asset = JSAsset(
        url="https://example.com/app.js",
        content=b'fetch("/api/users")',
        content_hash="asset-hash",
    )

    # The finding is detected at BEAUTIFIED line 3; the line mapper reconstructs the GENERATED
    # (minified) coordinate -- line 1 -- which the sourcemap (a single "AAAA" segment on generated
    # line 1) resolves to src/app.ts line 1. (DQ-P07: the sourcemap must be queried with the restored
    # generated coord, not the raw beautified finding coord; the previous fixture mapped normalized 1
    # -> generated 5, a line the sourcemap did not cover, and only "passed" because of that bug.)
    mapper = LineMapper()
    mapper.add_mapping(LineMapping(
        original_line=1,
        original_column=0,
        normalized_line=3,
        normalized_column=0,
    ))
    orchestrator._line_mappers[asset.content_hash] = mapper
    orchestrator._sourcemaps[asset.content_hash] = SourceMapInfo(
        url=None,
        content='{"version":3}',
        is_inline=False,
        sources=["src/app.ts"],
        sources_content=['const endpoint = "/api/users";'],
        mappings="AAAA",
    )

    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=3,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._apply_artifact_mappings(asset, [finding])

    assert finding.evidence.original_file_url == "src/app.ts"
    assert finding.evidence.original_line == 1
    assert finding.metadata["original_snippet"] == 'const endpoint = "/api/users";'


@pytest.mark.asyncio
async def test_apply_artifact_mappings_does_not_publish_identity_coordinates():
    """No-op normalization must not fabricate optional original-source coordinates."""
    orchestrator = Orchestrator(Config())
    asset = JSAsset(
        url="https://example.com/app.js",
        content=b'fetch("/api/users")',
        content_hash="identity-asset-hash",
    )
    orchestrator._line_mappers[asset.content_hash] = LineMapper.identity(
        asset.content.decode("utf-8")
    )
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._apply_artifact_mappings(asset, [finding])

    assert finding.evidence.original_file_url is None
    assert finding.evidence.original_line is None
    assert finding.evidence.original_column is None


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_dynamic_import_bindings():
    """Dynamic import namespace bindings should be surfaced into finding metadata."""
    orchestrator = Orchestrator(Config())
    source = """
    async function boot() {
      const chunkApi = await import("./chunk");
      chunkApi.loadUsers();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-dynamic",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=3,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "*",
        "local": "chunkApi",
        "kind": "namespace",
        "scope": "function:boot",
        "is_dynamic": True,
    } in finding.metadata["import_bindings"]
    assert "chunkApi.loadUsers" in finding.metadata["scoped_calls"]["function:boot"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_import_member_alias_binding():
    """Namespace-import member aliases should be surfaced as local named bindings."""
    orchestrator = Orchestrator(Config())
    source = """
    import * as api from "./chunk";
    function boot() {
      const loadUsers = api.loadUsers;
      return loadUsers();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-import-member-alias",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=4,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "loadUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "function:boot",
        "is_dynamic": False,
        "is_alias": True,
        "is_member_alias": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_named_import_identifier_alias_binding():
    """Direct aliases of named imports should be surfaced as local named bindings."""
    orchestrator = Orchestrator(Config())
    source = """
    import { loadUsers } from "./chunk";
    function boot() {
      const run = loadUsers;
      return run();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-import-alias",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=4,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "loadUsers",
        "local": "run",
        "kind": "named",
        "scope": "function:boot",
        "is_dynamic": False,
        "is_alias": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_inner_scope_alias_of_outer_import_alias():
    """Nested scopes should surface aliases of outer-scope import aliases."""
    orchestrator = Orchestrator(Config())
    source = """
    import { loadUsers } from "./chunk";
    function boot() {
      const run = loadUsers;
      function inner() {
        const call = run;
        return call();
      }
      return inner();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-nested-import-alias",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=6,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "loadUsers",
        "local": "call",
        "kind": "named",
        "scope": "function:inner",
        "is_dynamic": False,
        "is_alias": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_namespace_alias_then_destructured_binding():
    """Namespace aliases and their destructured members should be surfaced transitively."""
    orchestrator = Orchestrator(Config())
    source = """
    import * as api from "./chunk";
    function boot() {
      const client = api;
      const { loadUsers: run } = client;
      return run();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-import-destructure",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=5,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "*",
        "local": "client",
        "kind": "namespace",
        "scope": "function:boot",
        "is_dynamic": False,
        "is_alias": True,
    } in finding.metadata["import_bindings"]
    assert {
        "source": "./chunk",
        "imported": "loadUsers",
        "local": "run",
        "kind": "named",
        "scope": "function:boot",
        "is_dynamic": False,
        "is_alias": True,
        "is_destructured_alias": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_commonjs_destructured_alias_binding():
    """Destructured aliases from CommonJS default objects should surface as named bindings."""
    orchestrator = Orchestrator(Config())
    source = """
    const api = require("./chunk");
    function boot() {
      const { loadUsers } = api;
      return loadUsers();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-commonjs-destructure",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=4,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "loadUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "function:boot",
        "is_dynamic": False,
        "is_commonjs": True,
        "is_alias": True,
        "is_destructured_alias": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_dynamic_default_import_bindings():
    """Dynamic import destructuring of `default` should surface as a default binding."""
    orchestrator = Orchestrator(Config())
    source = """
    async function boot() {
      const { default: chunkApi } = await import("./chunk");
      return chunkApi();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-dynamic-default",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=3,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "default",
        "local": "chunkApi",
        "kind": "default",
        "scope": "function:boot",
        "is_dynamic": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_dynamic_then_default_bindings():
    """Dynamic import `.then()` callbacks should surface default destructuring bindings."""
    orchestrator = Orchestrator(Config())
    source = 'import("./chunk").then(({ default: chunkApi }) => chunkApi());'
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-dynamic-then-default",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./chunk",
        "imported": "default",
        "local": "chunkApi",
        "kind": "default",
        "scope": "function:arrow@1",
        "is_dynamic": True,
    } in finding.metadata["import_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_scope_parent_map():
    """Nested functions should surface lexical parent scopes for correlation visibility."""
    orchestrator = Orchestrator(Config())
    source = """
    async function boot() {
      const chunkApi = await import("./chunk");
      function inner() {
        return chunkApi.loadUsers();
      }
      return inner();
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-scope-parents",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=5,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert finding.metadata["enclosing_scope"] == "function:inner"
    assert finding.metadata["scope_parents"] == {
        "function:inner": ["function:boot"],
    }


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_export_scope_map():
    """Export scope metadata should preserve aliased and default-export entry scopes."""
    orchestrator = Orchestrator(Config())
    source = """
    function fetchUsers() {
      return getToken();
    }

    function getToken() {
      return "secret";
    }

    export { fetchUsers as loadUsers };
    export default fetchUsers;
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-exports",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=2,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert finding.metadata["export_scopes"]["loadUsers"] == ["function:fetchUsers"]
    assert finding.metadata["export_scopes"]["default"] == ["function:fetchUsers"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_default_object_member_export_scopes():
    """Default-exported object members should surface practical callable member scopes."""
    orchestrator = Orchestrator(Config())
    source = """
    function fetchUsers() {
      return getToken();
    }

    function getToken() {
      return "secret";
    }

    const api = { loadUsers: fetchUsers };
    export default api;
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-default-object-exports",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=2,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert finding.metadata["export_scopes"]["loadUsers"] == ["function:fetchUsers"]
    assert "default" in finding.metadata["export_scopes"]
    assert finding.metadata["default_object_exports"] == ["loadUsers"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_named_object_export_members():
    """Named object exports should surface callable member metadata under exported aliases."""
    orchestrator = Orchestrator(Config())
    source = """
    function fetchUsers() {
      return getToken();
    }

    function getToken() {
      return "secret";
    }

    const client = { loadUsers: fetchUsers };
    export { client as sdk };
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-named-object-exports",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=2,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert finding.metadata["export_scopes"]["loadUsers"] == ["function:fetchUsers"]
    assert finding.metadata["named_object_exports"] == {"sdk": ["loadUsers"]}


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_class_export_member_metadata():
    """Class exports should surface callable member scopes and enclosing method scopes."""
    orchestrator = Orchestrator(Config())
    source = """
    export default class Client {
      loadUsers() {
        return "/api/users";
      }
    }
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-class-exports",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=3,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert finding.metadata["export_scopes"]["loadUsers"] == ["function:loadUsers"]
    assert finding.metadata["default_object_exports"] == ["loadUsers"]
    assert finding.metadata["enclosing_scope"] == "function:loadUsers"


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_reexport_bindings():
    """Export-from specifiers should surface as practical re-export bindings."""
    orchestrator = Orchestrator(Config())
    source = 'export { fetchUsers as loadUsers, default as defaultClient } from "./api";'
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-reexport",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="debug-detector",
        category=Category.DEBUG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Debug",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="debug",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./api",
        "imported": "fetchUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
    } in finding.metadata["re_export_bindings"]
    assert {
        "source": "./api",
        "imported": "default",
        "local": "defaultClient",
        "kind": "default",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
    } in finding.metadata["re_export_bindings"]
    assert "./api" in finding.metadata["imports"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_export_all_reexport_binding():
    """Export-all declarations should surface as practical wildcard re-export bindings."""
    orchestrator = Orchestrator(Config())
    source = 'export * from "./api";'
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-reexport-all",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="debug-detector",
        category=Category.DEBUG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Debug",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="debug",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./api",
        "imported": "*",
        "local": "*",
        "kind": "namespace",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_reexport_all": True,
    } in finding.metadata["re_export_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_commonjs_bindings_and_exports():
    """CommonJS require/module.exports metadata should be surfaced for correlation."""
    orchestrator = Orchestrator(Config())
    source = """
    function fetchUsers() {}
    const api = require("./api");
    module.exports = fetchUsers;
    exports.loadUsers = fetchUsers;
    api();
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-commonjs",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=5,
            column=0,
        ),
        extracted_value="/api/users",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert "./api" in finding.metadata["imports"]
    assert {
        "source": "./api",
        "imported": "default",
        "local": "api",
        "kind": "default",
        "scope": "global",
        "is_dynamic": False,
        "is_commonjs": True,
    } in finding.metadata["import_bindings"]
    assert "default" in finding.metadata["exports"]
    assert "loadUsers" in finding.metadata["exports"]
    assert finding.metadata["export_scopes"]["default"] == ["function:fetchUsers"]
    assert finding.metadata["export_scopes"]["loadUsers"] == ["function:fetchUsers"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_commonjs_reexport_bindings():
    """CommonJS barrel assignments should surface as re-export forwarding metadata."""
    orchestrator = Orchestrator(Config())
    source = """
    module.exports = require("./api");
    exports.loadUsers = require("./api").loadUsers;
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-commonjs-reexport",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="debug-detector",
        category=Category.DEBUG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Debug",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="debug",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./api",
        "imported": "default",
        "local": "default",
        "kind": "default",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_commonjs_reexport": True,
    } in finding.metadata["re_export_bindings"]
    assert {
        "source": "./api",
        "imported": "loadUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_commonjs_reexport": True,
    } in finding.metadata["re_export_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_commonjs_object_barrel_reexports():
    """Object-style CommonJS barrel assignments should surface as forwarding metadata."""
    orchestrator = Orchestrator(Config())
    source = 'module.exports = { loadUsers: require("./api").loadUsers };'
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-commonjs-object-reexport",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="debug-detector",
        category=Category.DEBUG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Debug",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="debug",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./api",
        "imported": "loadUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_commonjs_reexport": True,
    } in finding.metadata["re_export_bindings"]


@pytest.mark.asyncio
async def test_annotate_finding_metadata_includes_identifier_backed_commonjs_reexports():
    """Identifier-backed require aliases should surface as CommonJS re-export metadata."""
    orchestrator = Orchestrator(Config())
    source = """
    const api = require("./api");
    const pingUsers = require("./api").pingUsers;
    module.exports = api;
    module.exports.loadUsers = api.loadUsers;
    module.exports = { ping: pingUsers };
    """
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="asset-hash-commonjs-identifier-reexport",
    )
    ir = orchestrator.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
    finding = Finding(
        rule_id="debug-detector",
        category=Category.DEBUG,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Debug",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="debug",
    )

    orchestrator._annotate_finding_metadata(asset, ir, [finding])

    assert {
        "source": "./api",
        "imported": "default",
        "local": "default",
        "kind": "default",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_commonjs_reexport": True,
    } in finding.metadata["re_export_bindings"]
    assert {
        "source": "./api",
        "imported": "loadUsers",
        "local": "loadUsers",
        "kind": "named",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_commonjs_reexport": True,
    } in finding.metadata["re_export_bindings"]
    assert {
        "source": "./api",
        "imported": "pingUsers",
        "local": "ping",
        "kind": "named",
        "scope": "global",
        "is_dynamic": False,
        "is_reexport": True,
        "is_commonjs_reexport": True,
    } in finding.metadata["re_export_bindings"]


@pytest.mark.asyncio
async def test_run_resumes_from_analyze_checkpoint(monkeypatch):
    """Resume should skip earlier stages when an analyze checkpoint exists."""
    cache_dir = _make_test_dir()
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = "resume-analyze"
    config.resume = True
    config.ensure_dirs()

    artifact_store = ArtifactStore(cache_dir / config.job_id / "artifacts")
    finding_store = FindingStore(cache_dir / config.job_id)

    asset = JSAsset(
        url="https://example.com/app.js",
        content=b'fetch("/api/users")',
        content_hash="",
        parse_success=True,
    )
    asset.compute_hash()
    await artifact_store.store_js(asset.content, asset.url)
    await artifact_store.store_asset_meta(asset)

    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="/api/users",
        metadata={"is_first_party": True},
    )
    await finding_store.store_checkpoint(
        PipelineCheckpoint(
            job_id=config.job_id,
            seed_urls=["https://example.com"],
            stage="analyze",
            asset_hashes=[asset.content_hash],
            findings=[finding],
            stage_state=_resume_stage_state(config),
        )
    )

    orchestrator = Orchestrator(config)

    for method_name in (
        "_stage_crawl",
        "_stage_download",
        "_stage_normalize",
        "_stage_parse",
        "_stage_analyze",
    ):
        async def _unexpected(*args, _method_name=method_name, **kwargs):  # pragma: no cover - assertion path
            raise AssertionError(f"{_method_name} should not run during resume")

        monkeypatch.setattr(orchestrator, method_name, _unexpected)

    report = await orchestrator.run(["https://example.com"])

    assert report.job_id == config.job_id
    assert report.summary.total_findings == 1
    assert report.findings[0].extracted_value == "/api/users"


@pytest.mark.asyncio
async def test_run_resumes_partial_parse_checkpoint_without_reparsing(monkeypatch):
    """Resume should skip assets already parsed inside an unfinished parse stage."""
    cache_dir = _make_test_dir()
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = "resume-partial-parse"
    config.resume = True
    config.ensure_dirs()

    artifact_store = ArtifactStore(cache_dir / config.job_id / "artifacts")
    finding_store = FindingStore(cache_dir / config.job_id)

    source = 'fetch("/api/users");'
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="",
        parse_success=True,
        parser_used=parse_result.parser_used,
    )
    asset.compute_hash()
    asset.ast_hash = await artifact_store.store_ast(parse_result.ast, asset.content_hash)
    await artifact_store.store_js(asset.content, asset.url)
    await artifact_store.store_asset_meta(asset)

    await finding_store.store_checkpoint(
        PipelineCheckpoint(
            job_id=config.job_id,
            seed_urls=["https://example.com"],
            stage="normalize",
            asset_hashes=[asset.content_hash],
            stage_state=_resume_stage_state(
                config,
                {"parse_complete_hashes": [asset.content_hash]},
            ),
        )
    )

    orchestrator = Orchestrator(config)

    for method_name in ("_stage_crawl", "_stage_download", "_stage_normalize"):
        async def _unexpected(*args, _method_name=method_name, **kwargs):  # pragma: no cover - assertion path
            raise AssertionError(f"{_method_name} should not run during resume")
        monkeypatch.setattr(orchestrator, method_name, _unexpected)

    monkeypatch.setattr(
        orchestrator.parser,
        "parse",
        lambda content: (_ for _ in ()).throw(AssertionError("parser.parse should not run")),
    )

    report = await orchestrator.run(["https://example.com"])

    assert report.job_id == config.job_id
    assert report.summary.total_js_files == 1
    assert report.assets[0].parser_used == parse_result.parser_used
    assert any(f.category == Category.ENDPOINT for f in report.findings)


@pytest.mark.asyncio
async def test_stage_parse_persists_ast_with_resume_compatible_hash():
    """Stage parse should persist ASTs under the same hash scheme used by the artifact store."""
    cache_dir = _make_test_dir()
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = "ast-hash-compat"
    config.ensure_dirs()

    orchestrator = Orchestrator(config)
    asset = JSAsset(
        url="https://example.com/app.js",
        content=b'fetch("/api/users");',
        content_hash="",
    )
    asset.compute_hash()

    await orchestrator._stage_parse([asset])

    assert asset.ast_hash
    assert asset.parser_used
    assert orchestrator._artifact_store is not None
    stored_ast = await orchestrator._artifact_store.get_ast(asset.content_hash, asset.ast_hash)
    assert stored_ast is not None
    stored_asset = await orchestrator._artifact_store.get_asset_meta(asset.content_hash)
    assert stored_asset is not None
    assert stored_asset.parser_used == asset.parser_used

    restored = Orchestrator(config)
    restored_asset = stored_asset

    await restored._restore_parse_results([restored_asset])

    assert restored_asset.parser_used == asset.parser_used
    assert restored_asset.content_hash in restored._parse_results
    assert restored._parse_results[restored_asset.content_hash].ast == stored_ast


@pytest.mark.asyncio
async def test_stage_parse_forwards_asset_language_hint(monkeypatch):
    config = Config()
    config.cache_dir = _make_test_dir()
    config.job_id = "parse-language-hint"
    config.ensure_dirs()
    orchestrator = Orchestrator(config)
    original_parse = orchestrator.parser.parse
    calls: list[str | None] = []

    def _recording_parse(source, *, language_hint=None):
        calls.append(language_hint)
        return original_parse(source, language_hint=language_hint)

    monkeypatch.setattr(orchestrator.parser, "parse", _recording_parse)
    asset = JSAsset(
        url="file:///Component.tsx",
        content=b'const Component = () => <div data-api="/api/tsx" />;',
        content_hash="",
        language_hint="tsx",
    )
    asset.compute_hash()

    await orchestrator._stage_parse([asset])

    assert calls == ["tsx"]
    assert asset.parse_success is True
    assert asset.parser_used == orchestrator._parse_results[asset.content_hash].parser_used


@pytest.mark.asyncio
async def test_run_resumes_partial_analyze_checkpoint_without_reanalyzing(monkeypatch):
    """Resume should reuse findings already produced inside an unfinished analyze stage."""
    cache_dir = _make_test_dir()
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = "resume-partial-analyze"
    config.resume = True
    config.ensure_dirs()

    artifact_store = ArtifactStore(cache_dir / config.job_id / "artifacts")
    finding_store = FindingStore(cache_dir / config.job_id)

    source = 'fetch("/api/users");'
    parse_result = parse_js(source)
    assert parse_result.success and parse_result.ast is not None

    asset = JSAsset(
        url="https://example.com/app.js",
        content=source.encode("utf-8"),
        content_hash="",
        parse_success=True,
    )
    asset.compute_hash()
    asset.ast_hash = await artifact_store.store_ast(parse_result.ast, asset.content_hash)
    await artifact_store.store_js(asset.content, asset.url)
    await artifact_store.store_asset_meta(asset)

    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=0,
        ),
        extracted_value="/api/users",
    )

    await finding_store.store_checkpoint(
        PipelineCheckpoint(
            job_id=config.job_id,
            seed_urls=["https://example.com"],
            stage="parse",
            asset_hashes=[asset.content_hash],
            findings=[finding],
            stage_state=_resume_stage_state(
                config,
                {"analyze_complete_hashes": [asset.content_hash]},
            ),
        )
    )

    orchestrator = Orchestrator(config)

    for method_name in ("_stage_crawl", "_stage_download", "_stage_normalize"):
        async def _unexpected(*args, _method_name=method_name, **kwargs):  # pragma: no cover - assertion path
            raise AssertionError(f"{_method_name} should not run during resume")
        monkeypatch.setattr(orchestrator, method_name, _unexpected)

    monkeypatch.setattr(
        orchestrator.rule_engine,
        "analyze",
        lambda ir, context: (_ for _ in ()).throw(AssertionError("rule_engine.analyze should not run")),
    )

    report = await orchestrator.run(["https://example.com"])

    assert report.job_id == config.job_id
    assert report.summary.total_findings == 1
    assert report.findings[0].extracted_value == "/api/users"


@pytest.mark.asyncio
async def test_bundleinspector_scan_does_not_reuse_report_when_profile_changes(monkeypatch):
    """Stored reports should not be resumed across analysis-affecting config changes."""
    cache_dir = _make_test_dir()

    conservative = Config()
    conservative.cache_dir = cache_dir
    conservative.job_id = "profile-mismatch-report"
    conservative.resume = True
    conservative.crawler.use_headless = False
    conservative.crawler.max_depth = 1
    conservative.ensure_dirs()

    finding_store = FindingStore(cache_dir / conservative.job_id)
    stale_report = Report(
        job_id=conservative.job_id,
        seed_urls=["https://example.com"],
        config=embed_report_resume_signature(
            conservative.to_dict(),
            build_remote_resume_signature(conservative),
        ),
    )
    await finding_store.store_report(stale_report)

    deep = Config()
    deep.cache_dir = cache_dir
    deep.job_id = conservative.job_id
    deep.resume = True
    deep.crawler.use_headless = True
    deep.crawler.explore_routes = True
    deep.crawler.max_depth = 3
    deep.ensure_dirs()

    fresh_report = Report(job_id=deep.job_id, seed_urls=["https://example.com"])

    async def _fake_run(self, seed_urls):
        assert seed_urls == ["https://example.com"]
        return fresh_report

    monkeypatch.setattr(Orchestrator, "run", _fake_run)

    report = await BundleInspector(deep).scan(["https://example.com"])

    assert report is fresh_report
    assert report.id != stale_report.id


@pytest.mark.asyncio
async def test_owned_remote_resume_repairs_legacy_markers_once_and_repersist_same_id(
    tmp_path,
    monkeypatch,
):
    cache_dir = tmp_path / "cache"
    job_id = "owned-remote-resume-repair"
    urls = ["https://example.com"]
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = job_id
    config.resume = True
    repository = JobRepository(cache_dir)
    repository.register_owner(job_id, "local")
    report_config = embed_report_resume_signature(
        {},
        build_remote_resume_signature(config),
    )
    report_config["runtime_observation"] = {"revision": "invalid"}
    report_config["report_finalization"] = {
        "state": "canonical",
        "revision": "invalid",
    }
    report = Report(
        job_id=job_id,
        seed_urls=urls,
        config=report_config,
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=Evidence(
                    file_url="https://example.com/app.js",
                    file_hash="a" * 64,
                    line=1,
                ),
                extracted_value="/api/resume",
            )
        ],
    )
    job_root = cache_dir / job_id
    await FindingStore(job_root).store_report(report)
    inspector = BundleInspector(config)

    resumed = await inspector._try_resume_report(urls)

    assert resumed is not None
    assert resumed.id == report.id
    assert runtime_observation_marker(resumed) == {
        "revision": "runtime-observation-marker-v2",
        "state": "partial",
        "observed_request_count": 0,
        "reason_code": "legacy_resume_runtime_observation_unknown",
    }
    assert is_canonical_report(resumed)
    assert resumed.summary.total_findings == 1
    assert [path.stem for path in (job_root / "reports").glob("*.json")] == [report.id]
    persisted = await repository.get_report(job_id, "local", report.id)
    assert persisted is not None
    assert persisted.id == report.id
    assert runtime_observation_marker(persisted) == runtime_observation_marker(resumed)
    assert is_canonical_report(persisted)
    assert persisted.summary.total_findings == 1

    writes = 0
    original_store_report = FindingStore.store_report

    async def _track_store(self, candidate):
        nonlocal writes
        writes += 1
        return await original_store_report(self, candidate)

    monkeypatch.setattr(FindingStore, "store_report", _track_store)
    current = await inspector._try_resume_report(urls)

    assert current is not None
    assert current.id == report.id
    assert writes == 0


@pytest.mark.asyncio
async def test_remote_resume_does_not_repair_invalid_signature_or_ownerless_legacy(tmp_path):
    cache_dir = tmp_path / "cache"
    urls = ["https://example.com"]

    invalid_config = Config()
    invalid_config.cache_dir = cache_dir
    invalid_config.job_id = "invalid-remote-resume-signature"
    invalid_config.resume = True
    JobRepository(cache_dir).register_owner(invalid_config.job_id, "local")
    invalid_report = Report(
        job_id=invalid_config.job_id,
        seed_urls=urls,
        config=embed_report_resume_signature({}, "not-the-current-signature"),
    )
    invalid_store = FindingStore(cache_dir / invalid_config.job_id)
    await invalid_store.store_report(invalid_report)
    invalid_path = (
        cache_dir / invalid_config.job_id / "reports" / f"{invalid_report.id}.json"
    )
    invalid_before = invalid_path.read_bytes()

    invalid_result = await BundleInspector(invalid_config)._try_resume_report(urls)

    assert invalid_result is None
    assert invalid_path.read_bytes() == invalid_before

    ownerless_config = Config()
    ownerless_config.cache_dir = cache_dir
    ownerless_config.job_id = "ownerless-remote-resume"
    ownerless_config.resume = True
    ownerless_report = Report(
        job_id=ownerless_config.job_id,
        seed_urls=urls,
        config=embed_report_resume_signature(
            {},
            build_remote_resume_signature(ownerless_config),
        ),
    )
    ownerless_store = FindingStore(cache_dir / ownerless_config.job_id)
    await ownerless_store.store_report(ownerless_report)
    ownerless_path = (
        cache_dir / ownerless_config.job_id / "reports" / f"{ownerless_report.id}.json"
    )
    ownerless_before = ownerless_path.read_bytes()

    ownerless_result = await BundleInspector(ownerless_config)._try_resume_report(urls)

    assert ownerless_result is not None
    assert ownerless_result.id == ownerless_report.id
    assert runtime_observation_marker(ownerless_result) == {
        "revision": "runtime-observation-marker-v2",
        "state": "not_collected",
        "observed_request_count": 0,
        "reason_code": "collector_evidence_unavailable",
    }
    assert not is_canonical_report(ownerless_result)
    assert ownerless_path.read_bytes() == ownerless_before
    assert not (cache_dir / ownerless_config.job_id / ".owner").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("resume", [False, True])
async def test_bundleinspector_rejects_foreign_job_before_storage_access(resume):
    cache_dir = _make_test_dir()
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = "foreign-python-job"
    config.resume = resume
    repository = JobRepository(cache_dir)
    repository.register_owner(config.job_id, "alice")

    if resume:
        report = Report(
            job_id=config.job_id,
            seed_urls=["https://example.com"],
            config=embed_report_resume_signature(
                config.to_dict(),
                build_remote_resume_signature(config),
            ),
        )
        await FindingStore(cache_dir / config.job_id).store_report(report)

    with pytest.raises(JobAccessError):
        await BundleInspector(config).scan(["https://example.com"])

    job_root = cache_dir / config.job_id
    assert (job_root / ".owner").read_text(encoding="utf-8") == "alice"
    assert not (job_root / "artifacts").exists()


def test_orchestrator_rejects_unsafe_owned_storage_before_pipeline_access(tmp_path):
    config = Config()
    config.cache_dir = tmp_path / "cache"
    config.job_id = "unsafe-python-job"
    repository = JobRepository(config.cache_dir)
    repository.register_owner(config.job_id, "local")
    artifacts_path = config.cache_dir / config.job_id / "artifacts"
    artifacts_path.write_text("not a directory", encoding="utf-8")

    with pytest.raises(ValueError, match="directory"):
        Orchestrator(config)

    assert artifacts_path.read_text(encoding="utf-8") == "not a directory"
    assert not (config.cache_dir / config.job_id / "findings").exists()


def test_orchestrator_propagates_a_hardlinked_owner_as_unsafe_storage(tmp_path: Path) -> None:
    config = Config()
    config.cache_dir = tmp_path / "cache"
    config.job_id = "hardlinked-owner"
    job_root = config.cache_dir / config.job_id
    job_root.mkdir(parents=True)
    outside_owner = tmp_path / "outside-owner"
    outside_owner.write_text("local", encoding="utf-8")
    try:
        os.link(outside_owner, job_root / ".owner")
    except OSError as exc:
        pytest.skip(f"hard links are unavailable: {exc}")

    with pytest.raises(UnsafePathError, match="link count is not one"):
        Orchestrator(config)

    assert outside_owner.read_text(encoding="utf-8") == "local"
    assert not (job_root / "artifacts").exists()


def test_orchestrator_propagates_finding_store_containment_violations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = Config()
    config.cache_dir = tmp_path / "cache"
    config.job_id = "escaped-finding-store"
    outside_findings = tmp_path / "outside" / "findings"
    original_ensure = finding_store_module.ensure_safe_directory

    def escape_findings(path: Path) -> Path:
        if path.name == "findings":
            outside_findings.mkdir(parents=True, exist_ok=True)
            return outside_findings.resolve()
        return original_ensure(path)

    monkeypatch.setattr(finding_store_module, "ensure_safe_directory", escape_findings)

    with pytest.raises(UnsafePathError, match="escaped"):
        Orchestrator(config)


@pytest.mark.asyncio
async def test_bundleinspector_resume_propagates_an_unsafe_cache_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    cache_link = tmp_path / "cache-link"
    try:
        cache_link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symbolic links are unavailable: {exc}")
    config = Config()
    config.cache_dir = cache_link
    config.job_id = "unsafe-resume"
    config.resume = True

    with pytest.raises(UnsafePathError, match="symbolic link or junction"):
        await BundleInspector(config).scan(["https://example.com"])


@pytest.mark.asyncio
async def test_load_checkpoint_rejects_checkpoint_from_different_profile():
    """Stored checkpoints should not resume across analysis-affecting config changes."""
    cache_dir = _make_test_dir()

    conservative = Config()
    conservative.cache_dir = cache_dir
    conservative.job_id = "profile-mismatch-checkpoint"
    conservative.resume = True
    conservative.crawler.use_headless = False
    conservative.crawler.max_depth = 1
    conservative.ensure_dirs()

    finding_store = FindingStore(cache_dir / conservative.job_id)
    await finding_store.store_checkpoint(
        PipelineCheckpoint(
            job_id=conservative.job_id,
            seed_urls=["https://example.com"],
            stage="analyze",
            stage_state=_resume_stage_state(conservative),
        )
    )

    deep = Config()
    deep.cache_dir = cache_dir
    deep.job_id = conservative.job_id
    deep.resume = True
    deep.crawler.use_headless = True
    deep.crawler.explore_routes = True
    deep.crawler.max_depth = 3
    deep.ensure_dirs()

    checkpoint = await Orchestrator(deep)._load_checkpoint(["https://example.com"])

    assert checkpoint is None


@pytest.mark.asyncio
async def test_load_checkpoint_rehydrates_completeness_without_duplicate_growth():
    cache_dir = _make_test_dir()
    config = Config()
    config.cache_dir = cache_dir
    config.job_id = "resume-completeness"
    config.resume = True
    config.ensure_dirs()
    issue = CompletenessIssue(
        code="prior_truncation",
        stage="crawl",
        message="Prior crawl was truncated",
        affected_count=3,
        details={"limit": 10},
    )
    store = FindingStore(cache_dir / config.job_id)
    await store.store_checkpoint(PipelineCheckpoint(
        job_id=config.job_id,
        seed_urls=["https://example.com"],
        stage="crawl",
        stage_state=_resume_stage_state(config),
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[issue],
        ),
    ))
    orchestrator = Orchestrator(config)

    assert await orchestrator._load_checkpoint(["https://example.com"]) is not None
    assert await orchestrator._load_checkpoint(["https://example.com"]) is not None
    assert orchestrator._completeness_issues == [issue]


@pytest.mark.asyncio
async def test_dependency_frontier_resolves_relative_import_for_every_content_provenance(
    monkeypatch,
):
    config = Config()
    config.scope.allowed_domains = ["example.com"]
    config.scope.third_party_policy = ThirdPartyPolicy.SKIP
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com/a/app.js"]
    asset = JSAsset(
        url="https://example.com/a/app.js",
        content=b'import "./chunk.js";',
        provenance=[
            AssetProvenance(url="https://example.com/a/app.js"),
            AssetProvenance(url="https://example.com/b/app.js"),
        ],
    )
    asset.compute_hash()
    orchestrator._parse_results[asset.content_hash] = parse_js('import "./chunk.js";')
    seen: list[str] = []

    async def download(refs, assets, _completed):
        seen.extend(ref.url for ref in refs if ref.url.endswith("chunk.js"))
        return assets

    async def noop(*_args, **_kwargs):
        return None

    monkeypatch.setattr(orchestrator, "_stage_download", download)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", noop)
    refs = [JSReference(url=asset.url)]
    await orchestrator._expand_dependency_frontier(refs, [asset])

    assert sorted(set(seen)) == [
        "https://example.com/a/chunk.js",
        "https://example.com/b/chunk.js",
    ]


@pytest.mark.asyncio
async def test_download_scope_rejection_precedes_dns_validation(monkeypatch):
    config = Config()
    config.scope.allowed_domains = ["example.com"]
    config.scope.third_party_policy = ThirdPartyPolicy.SKIP
    orchestrator = Orchestrator(config)
    orchestrator._download_client = object()
    validated: list[str] = []

    def validate(url: str, *_args) -> tuple[bool, str]:
        validated.append(url)
        return True, "OK"

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", validate)
    result = await orchestrator._download_js(JSReference(
        url="https://leaked-value.attacker.test/app.js"
    ))

    assert result is None
    assert validated == []


def test_asset_provenance_merge_preserves_redirect_final_url_as_canonical_base():
    orchestrator = Orchestrator(Config())
    existing = JSAsset(
        url="https://cdn.example.net/a/app.js",
        provenance=[AssetProvenance(url="https://app.example.com/a/app.js")],
    )
    incoming = JSAsset(
        url="https://cdn.example.net/b/app.js",
        provenance=[AssetProvenance(url="https://app.example.com/b/app.js")],
    )

    orchestrator._merge_asset_provenance(existing, incoming)

    assert existing.url == "https://cdn.example.net/a/app.js"
    assert {item.url for item in existing.provenance} == {
        "https://app.example.com/a/app.js",
        "https://app.example.com/b/app.js",
        "https://cdn.example.net/a/app.js",
        "https://cdn.example.net/b/app.js",
    }


@pytest.mark.asyncio
async def test_stage_crawl_skips_completed_seed_urls(monkeypatch):
    """Partial crawl resume should skip seed URLs already completed."""
    orchestrator = Orchestrator(Config())
    orchestrator._seed_urls = ["https://done.example", "https://todo.example"]

    seen: list[str] = []

    async def _fake_crawl(
        url,
        completed_phases=None,
        phase_states=None,
        on_phase_complete=None,
        on_ref_discovered=None,
        on_page_complete=None,
        known_refs=None,
        checkpoint_schedule=None,
        defer_coalescing=False,
    ):
        del (
            completed_phases,
            phase_states,
            on_phase_complete,
            on_ref_discovered,
            on_page_complete,
            known_refs,
            checkpoint_schedule,
            defer_coalescing,
        )
        seen.append(url)
        return [JSReference(url=f"{url}/static/app.js")]

    monkeypatch.setattr(orchestrator, "_crawl_url", _fake_crawl)
    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        assert stage == ""
        assert stage_state["crawl_complete_seeds"] == ["https://done.example", "https://todo.example"]
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    existing_refs = [JSReference(url="https://done.example/static/app.js")]
    refs = await orchestrator._stage_crawl(
        ["https://done.example", "https://todo.example"],
        existing_refs=existing_refs,
        completed_seeds={"https://done.example"},
    )

    assert seen == ["https://todo.example"]
    assert sorted(ref.url for ref in refs) == [
        "https://done.example/static/app.js",
        "https://todo.example/static/app.js",
    ]


@pytest.mark.asyncio
async def test_stage_crawl_skips_completed_seed_collector_phases(monkeypatch):
    """Partial crawl resume should skip collector phases already completed inside a seed."""
    config = Config(crawler=CrawlerConfig(max_depth=2, use_headless=True))
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    for fake in (PhaseStaticCollector, PhaseHeadlessMultiPageCollector, PhaseManifestCollector):
        fake.instances.clear()

    checkpoint_states: list[dict] = []

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.MultiPageStaticCollector", PhaseStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.HeadlessMultiPageCollector", PhaseHeadlessMultiPageCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", PhaseManifestCollector)

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        del stage, seed_urls, js_refs, assets, findings
        checkpoint_states.append(stage_state or {})

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    refs = await orchestrator._stage_crawl(
        ["https://example.com"],
        existing_refs=[JSReference(url="https://example.com/static.js")],
        completed_seed_phases={"https://example.com": {"static"}},
    )

    assert not PhaseStaticCollector.instances
    assert PhaseHeadlessMultiPageCollector.instances
    assert PhaseManifestCollector.instances
    assert sorted(ref.url for ref in refs) == [
        "https://example.com/headless.js",
        "https://example.com/manifest.js",
        "https://example.com/static.js",
    ]
    assert any(
        state.get("crawl_complete_seed_phases", {}).get("https://example.com")
        for state in checkpoint_states
    )


@pytest.mark.asyncio
async def test_stage_crawl_replays_completed_headless_phase_for_legacy_bodyless_ref(
    monkeypatch,
):
    seed_url = "https://example.com"
    dynamic_url = f"{seed_url}/authenticated-route.js"
    authenticated_body = b'const token = "captured-with-browser-session";'

    class _AuthenticatedReplayHeadlessCollector(_FakeCollector):
        instances: list[str] = []

        async def collect(self, url, scope):
            del scope
            yield JSReference(
                url=dynamic_url,
                initiator=url,
                load_context=f"{url}/dashboard",
                method=LoadMethod.NETWORK_CAPTURE,
                captured_content=authenticated_body,
            )

    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    orchestrator = Orchestrator(config)
    _AuthenticatedReplayHeadlessCollector.instances.clear()
    PhaseStaticCollector.instances.clear()
    PhaseManifestCollector.instances.clear()
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        PhaseStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        _AuthenticatedReplayHeadlessCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        PhaseManifestCollector,
    )

    refs = await orchestrator._stage_crawl(
        [seed_url],
        existing_refs=[
            JSReference(
                url=dynamic_url,
                initiator=seed_url,
                load_context=f"{seed_url}/dashboard",
                method=LoadMethod.NETWORK_CAPTURE,
            )
        ],
        completed_seed_phases={
            seed_url: {"static", "headless", "manifest"}
        },
    )

    assert _AuthenticatedReplayHeadlessCollector.instances
    assert PhaseStaticCollector.instances == []
    assert PhaseManifestCollector.instances == []
    assert len(refs) == 1
    assert refs[0].url == dynamic_url
    assert refs[0].method == LoadMethod.NETWORK_CAPTURE
    assert refs[0].captured_content is None
    assert refs[0].body_ref is not None
    assert orchestrator._artifact_store is not None
    assert (
        await orchestrator._artifact_store.get_js_exact(
            refs[0].body_ref.sha256,
            refs[0].body_ref.plaintext_size,
        )
        == authenticated_body
    )


@pytest.mark.asyncio
async def test_load_checkpoint_downgrades_completed_legacy_bodyless_headless_work():
    seed_url = "https://example.com"
    bodyless_url = f"{seed_url}/authenticated-route.js"
    static_url = f"{seed_url}/static.js"
    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    config.resume = True
    config.job_id = "legacy-bodyless-headless"
    checkpoint = PipelineCheckpoint(
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.ANALYZE.value,
        js_refs=[
            JSReference(
                url=static_url,
                initiator=seed_url,
                load_context=seed_url,
                method=LoadMethod.SCRIPT_TAG,
            ),
            JSReference(
                url=bodyless_url,
                initiator=seed_url,
                load_context=f"{seed_url}/dashboard",
                method=LoadMethod.NETWORK_CAPTURE,
            ),
        ],
        asset_hashes=["a" * 64],
        line_mappers={"a" * 64: {"original_length": 1, "normalized_length": 1}},
        sourcemaps={"a" * 64: {"source_map_url": "app.js.map"}},
        stage_state=_resume_stage_state(
            config,
            {
                "crawl_complete_seeds": [seed_url],
                "crawl_complete_seed_phases": {},
                "crawl_seed_phase_states": {
                    seed_url: {
                        "headless": {
                            "reference_resume_version": 1,
                            "refs_complete": True,
                        }
                    }
                },
                "download_complete_urls": [bodyless_url, static_url],
                "download_complete_ref_keys_version": 1,
                "download_complete_ref_keys": ["v1:" + "b" * 64],
                "normalize_complete_hashes": ["a" * 64],
                "parse_complete_hashes": ["a" * 64],
                "analyze_complete_hashes": ["a" * 64],
            },
        ),
    )

    class _CheckpointStore:
        async def get_checkpoint(self):
            return checkpoint

    orchestrator = Orchestrator(config)
    orchestrator._finding_store = _CheckpointStore()

    restored = await orchestrator._load_checkpoint([seed_url])

    assert restored is not None
    assert restored.stage == ""
    assert [ref.url for ref in restored.js_refs] == [static_url]
    assert restored.asset_hashes == []
    assert restored.line_mappers == {}
    assert restored.sourcemaps == {}
    assert restored.findings == []
    assert restored.stage_state["crawl_complete_seeds"] == []
    assert restored.stage_state["crawl_complete_seed_phases"] == {
        seed_url: ["manifest", "static"]
    }
    assert "crawl_seed_phase_states" not in restored.stage_state
    for stale_key in (
        "download_complete_urls",
        "download_complete_ref_keys_version",
        "download_complete_ref_keys",
        "normalize_complete_hashes",
        "parse_complete_hashes",
        "analyze_complete_hashes",
    ):
        assert stale_key not in restored.stage_state


@pytest.mark.asyncio
async def test_checkpoint_write_spools_raw_reference_bodies_and_uses_schema_v2(
    tmp_path,
):
    seed_url = "https://example.com"
    captured = b"const captured = true;"
    inline = "const inline = true;"

    class _CapturingStore:
        checkpoints: list[PipelineCheckpoint] = []

        async def store_checkpoint(self, checkpoint):
            self.checkpoints.append(checkpoint)

    orchestrator = Orchestrator(Config())
    orchestrator._artifact_store = ArtifactStore(tmp_path / "artifacts")
    finding_store = _CapturingStore()
    orchestrator._finding_store = finding_store
    await orchestrator._store_checkpoint(
        PipelineStage.CRAWL,
        [seed_url],
        js_refs=[
            JSReference(
                url=f"{seed_url}/captured.js",
                method=LoadMethod.NETWORK_CAPTURE,
                captured_content=captured,
            ),
            JSReference(
                url=f"{seed_url}/?__bi_inline=0",
                method=LoadMethod.INLINE,
                inline_content=inline,
            ),
        ],
    )

    assert len(finding_store.checkpoints) == 1
    checkpoint = finding_store.checkpoints[0]
    assert checkpoint.schema_version == 2
    assert all(ref.body_ref is not None for ref in checkpoint.js_refs)
    assert all(ref.captured_content is None for ref in checkpoint.js_refs)
    assert all(ref.inline_content is None for ref in checkpoint.js_refs)
    restored_bodies = {
        ref.body_ref.kind: await orchestrator._artifact_store.get_js_exact(
            ref.body_ref.sha256,
            ref.body_ref.plaintext_size,
        )
        for ref in checkpoint.js_refs
        if ref.body_ref is not None
    }
    assert restored_bodies == {
        "captured_bytes": captured,
        "inline_utf8": inline.encode("utf-8"),
    }


@pytest.mark.asyncio
async def test_legacy_v1_raw_checkpoint_is_spooled_before_next_write(tmp_path):
    seed_url = "https://example.com"
    captured = b"const legacy = true;"
    config = Config(crawler=CrawlerConfig(use_headless=True))
    config.resume = True
    config.job_id = "legacy-raw-body-migration"
    legacy = PipelineCheckpoint(
        schema_version=1,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.CRAWL.value,
        js_refs=[
            JSReference(
                url=f"{seed_url}/captured.js",
                method=LoadMethod.NETWORK_CAPTURE,
                captured_content=captured,
            )
        ],
        stage_state=_resume_stage_state(
            config,
            {"crawl_complete_seeds": [seed_url]},
        ),
    )

    class _MigratingStore:
        stored: list[PipelineCheckpoint] = []

        async def get_checkpoint(self):
            return legacy

        async def store_checkpoint(self, checkpoint):
            self.stored.append(checkpoint)

    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = ArtifactStore(tmp_path / "artifacts")
    finding_store = _MigratingStore()
    orchestrator._finding_store = finding_store

    restored = await orchestrator._load_checkpoint([seed_url])
    await orchestrator._store_checkpoint(
        restored.stage if restored is not None else "",
        [seed_url],
    )

    assert restored is not None
    assert restored.schema_version == 2
    assert restored.js_refs[0].captured_content is None
    assert restored.js_refs[0].body_ref is not None
    assert len(finding_store.stored) == 1
    assert finding_store.stored[0].schema_version == 2
    assert (
        await orchestrator._artifact_store.get_js_exact(
            restored.js_refs[0].body_ref.sha256,
            restored.js_refs[0].body_ref.plaintext_size,
        )
        == captured
    )


@pytest.mark.asyncio
async def test_download_consumes_body_descriptors_without_network_fallback(
    tmp_path,
    monkeypatch,
):
    captured = b"const captured = true;"
    inline = b"const inline = true;"
    store = ArtifactStore(tmp_path / "artifacts")
    captured_hash, _ = await store.store_js(
        captured,
        "https://example.com/captured.js",
    )
    inline_hash, _ = await store.store_js(
        inline,
        "https://example.com/?__bi_inline=0",
    )
    refs = [
        JSReference(
            url="https://example.com/captured.js",
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=captured_hash,
                plaintext_size=len(captured),
            ),
        ),
        JSReference(
            url="https://example.com/?__bi_inline=0",
            method=LoadMethod.INLINE,
            body_ref=JSReferenceBodyRef(
                kind="inline_utf8",
                sha256=inline_hash,
                plaintext_size=len(inline),
            ),
        ),
    ]
    config = Config(crawler=CrawlerConfig(max_retries=0))
    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = store
    network_calls = 0

    async def _unexpected_network(ref):
        nonlocal network_calls
        network_calls += 1
        raise AssertionError(f"descriptor must not refetch {ref.url}")

    monkeypatch.setattr(orchestrator, "_download_js", _unexpected_network)

    assets = await orchestrator._stage_download(refs)

    assert network_calls == 0
    assert {asset.content for asset in assets} == {captured, inline}


@pytest.mark.asyncio
async def test_missing_body_descriptor_is_retryable_without_network_fallback(
    tmp_path,
    monkeypatch,
):
    body = b"missing"
    ref = JSReference(
        url="https://example.com/auth-only.js",
        method=LoadMethod.NETWORK_CAPTURE,
        body_ref=JSReferenceBodyRef(
            kind="captured_bytes",
            sha256=hashlib.sha256(body).hexdigest(),
            plaintext_size=len(body),
        ),
    )
    config = Config(crawler=CrawlerConfig(max_retries=0))
    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = ArtifactStore(tmp_path / "artifacts")
    network_calls = 0

    async def _unexpected_network(candidate):
        nonlocal network_calls
        network_calls += 1
        raise AssertionError(f"missing descriptor must not refetch {candidate.url}")

    monkeypatch.setattr(orchestrator, "_download_js", _unexpected_network)

    refs = [ref]
    assets = await orchestrator._stage_download(refs)

    assert assets == []
    assert refs == []
    assert network_calls == 0
    assert any(
        issue.code == "reference_body_unavailable" and issue.retryable
        for issue in orchestrator._completeness_issues
    )
    assert PipelineStage.CRAWL.value in orchestrator._retry_barriers


@pytest.mark.asyncio
async def test_concurrent_missing_shared_sha_publishes_one_physical_invalidation(
    monkeypatch,
):
    seed_url = "https://example.com"
    body = b"const sharedMissingBody = true;"
    shared_hash = hashlib.sha256(body).hexdigest()
    refs = [
        JSReference(
            url=f"{seed_url}/captured.js",
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=shared_hash,
                plaintext_size=len(body),
            ),
        ),
        JSReference(
            url=f"{seed_url}/?__bi_inline=0",
            method=LoadMethod.INLINE,
            body_ref=JSReferenceBodyRef(
                kind="inline_utf8",
                sha256=shared_hash,
                plaintext_size=len(body),
            ),
        ),
    ]

    class _ConcurrentMissingStore:
        entered = 0
        both_entered = asyncio.Event()

        async def get_js_exact(self, content_hash, expected_size):
            assert (content_hash, expected_size) == (
                shared_hash,
                len(body),
            )
            self.entered += 1
            if self.entered == 2:
                self.both_entered.set()
            await self.both_entered.wait()
            return None

    class _CheckpointStore:
        stored: list[PipelineCheckpoint] = []

        async def store_checkpoint(self, checkpoint):
            self.stored.append(checkpoint)

    orchestrator = Orchestrator(
        Config(
            crawler=CrawlerConfig(
                max_concurrent=2,
                max_retries=0,
                use_headless=True,
            )
        )
    )
    orchestrator._seed_urls = [seed_url]
    orchestrator._artifact_store = _ConcurrentMissingStore()
    checkpoint_store = _CheckpointStore()
    orchestrator._finding_store = checkpoint_store

    async def _noop(*args, **kwargs):
        del args, kwargs

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)

    assets = await orchestrator._stage_download(refs)

    assert assets == []
    assert refs == []
    assert len(checkpoint_store.stored) == 1
    assert checkpoint_store.stored[0].js_refs == []
    issues = [
        issue
        for issue in orchestrator._completeness_issues
        if issue.code == "reference_body_unavailable"
    ]
    assert len(issues) == 1
    assert issues[0].affected_count == 2
    assert issues[0].details["owner_phases"] == ["headless", "static"]


@pytest.mark.asyncio
async def test_download_integrity_failure_durably_invalidates_before_exact_rethrow(
    monkeypatch,
):
    seed_url = "https://example.com"
    body = b"const protected = true;"
    integrity_failure = InvalidTag("tampered after checkpoint load")
    ref = JSReference(
        url=f"{seed_url}/protected.js",
        method=LoadMethod.NETWORK_CAPTURE,
        body_ref=JSReferenceBodyRef(
            kind="captured_bytes",
            sha256=hashlib.sha256(body).hexdigest(),
            plaintext_size=len(body),
        ),
    )

    class _IntegrityStore:
        async def get_js_exact(self, content_hash, expected_size):
            del content_hash, expected_size
            raise integrity_failure

    class _CheckpointStore:
        stored: list[PipelineCheckpoint] = []

        async def store_checkpoint(self, checkpoint):
            self.stored.append(checkpoint)

    config = Config(
        crawler=CrawlerConfig(
            use_headless=True,
            max_depth=0,
            max_retries=0,
        )
    )
    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = _IntegrityStore()
    checkpoint_store = _CheckpointStore()
    orchestrator._finding_store = checkpoint_store
    orchestrator._seed_urls = [seed_url]
    orchestrator._checkpoint_snapshot = PipelineCheckpoint(
        schema_version=2,
        job_id=orchestrator.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.CRAWL.value,
        js_refs=[ref],
        stage_state=_resume_stage_state(
            config,
            {"crawl_complete_seeds": [seed_url]},
        ),
    )
    network_calls = 0

    async def _unexpected_network(candidate):
        nonlocal network_calls
        network_calls += 1
        raise AssertionError(f"integrity failure must not refetch {candidate.url}")

    monkeypatch.setattr(orchestrator, "_download_js", _unexpected_network)
    refs = [ref]

    with pytest.raises(InvalidTag) as raised:
        await orchestrator._stage_download(refs)

    assert raised.value is integrity_failure
    assert refs == []
    assert network_calls == 0
    assert len(checkpoint_store.stored) == 1
    assert checkpoint_store.stored[0].js_refs == []
    assert checkpoint_store.stored[0].stage == ""
    assert PipelineStage.CRAWL.value in orchestrator._retry_barriers


def test_body_descriptor_hashes_define_content_variants():
    orchestrator = Orchestrator(Config())
    url = "https://example.com/app.js"
    refs = [
        JSReference(
            url=url,
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=hashlib.sha256(body).hexdigest(),
                plaintext_size=len(body),
            ),
        )
        for body in (b"const variant = 'a';", b"const variant = 'b';")
    ]

    coalesced = orchestrator._coalesce_js_refs(refs)

    assert len(coalesced) == 2
    assert {
        orchestrator._download_ref_identity(ref)
        for ref in coalesced
    } == {
        orchestrator._download_ref_identity(ref)
        for ref in refs
    }


@pytest.mark.asyncio
async def test_download_descriptor_task_admission_and_reads_are_bounded(
    monkeypatch,
):
    max_concurrent = 3
    bodies = [
        f"const bounded{index} = true;".encode()
        for index in range(18)
    ]
    refs = [
        JSReference(
            url=f"https://example.com/bounded-{index}.js",
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=hashlib.sha256(body).hexdigest(),
                plaintext_size=len(body),
            ),
        )
        for index, body in enumerate(bodies)
    ]

    class _DelayedExactStore:
        active_reads = 0
        peak_active_reads = 0

        async def get_js_exact(self, content_hash, expected_size):
            self.active_reads += 1
            self.peak_active_reads = max(
                self.peak_active_reads,
                self.active_reads,
            )
            try:
                await asyncio.sleep(0.01)
                body = next(
                    item
                    for item in bodies
                    if hashlib.sha256(item).hexdigest() == content_hash
                )
                assert len(body) == expected_size
                return body
            finally:
                self.active_reads -= 1

    config = Config(
        crawler=CrawlerConfig(
            max_concurrent=max_concurrent,
            max_retries=0,
        )
    )
    orchestrator = Orchestrator(config)
    exact_store = _DelayedExactStore()
    orchestrator._artifact_store = exact_store
    orchestrator._seed_urls = ["https://example.com"]

    async def _no_persist(asset):
        del asset

    async def _no_checkpoint(*args, **kwargs):
        del args, kwargs

    monkeypatch.setattr(orchestrator, "_persist_asset", _no_persist)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _no_checkpoint)

    original_create_task = asyncio.create_task
    live_tasks = 0
    peak_live_tasks = 0

    def _tracked_create_task(coro):
        nonlocal live_tasks, peak_live_tasks
        task = original_create_task(coro)
        live_tasks += 1
        peak_live_tasks = max(peak_live_tasks, live_tasks)

        def _done(_task):
            nonlocal live_tasks
            live_tasks -= 1

        task.add_done_callback(_done)
        return task

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.asyncio.create_task",
        _tracked_create_task,
    )

    assets = await orchestrator._stage_download(refs)

    assert len(assets) == len(refs)
    assert peak_live_tasks <= max_concurrent
    assert exact_store.peak_active_reads <= max_concurrent


@pytest.mark.asyncio
async def test_descriptor_only_checkpoint_bounds_thousand_logical_ten_mib_bodies():
    logical_size = 10 * 1024 * 1024
    refs = [
        JSReference(
            url=f"https://example.com/logical-{index}.js",
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=hashlib.sha256(f"logical-{index}".encode()).hexdigest(),
                plaintext_size=logical_size,
            ),
        )
        for index in range(1000)
    ]

    class _CapturingStore:
        checkpoint: PipelineCheckpoint | None = None

        async def store_checkpoint(self, checkpoint):
            self.checkpoint = checkpoint

    orchestrator = Orchestrator(Config())
    finding_store = _CapturingStore()
    orchestrator._finding_store = finding_store

    await orchestrator._store_checkpoint(
        PipelineStage.CRAWL,
        ["https://example.com"],
        js_refs=refs,
    )

    checkpoint = finding_store.checkpoint
    assert checkpoint is not None
    payload = checkpoint.model_dump_json().encode("utf-8")
    assert len(payload) < 64 * 1024 * 1024
    assert len(payload) < 2 * 1024 * 1024
    assert checkpoint.schema_version == 2
    assert all(ref.body_ref is not None for ref in checkpoint.js_refs)
    assert all(ref.captured_content is None for ref in checkpoint.js_refs)
    assert all(ref.inline_content is None for ref in checkpoint.js_refs)
    assert "bG9naWNhbC0" not in payload.decode("utf-8")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "integrity_failure",
    [
        InvalidTag("tampered AES-GCM envelope"),
        ValueError("JS cache content hash mismatch"),
        AtomicReadLimitError(Path("body.js"), max_bytes=31),
    ],
    ids=["aes-gcm", "content-hash", "plaintext-size"],
)
async def test_checkpoint_descriptor_integrity_failure_invalidates_before_exact_rethrow(
    integrity_failure,
):
    seed_url = "https://example.com"
    body = b"const protected = true;"
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.resume = True
    config.job_id = (
        f"body-integrity-{type(integrity_failure).__name__.lower()}"
    )
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.ANALYZE.value,
        js_refs=[
            JSReference(
                url=f"{seed_url}/protected.js",
                method=LoadMethod.NETWORK_CAPTURE,
                body_ref=JSReferenceBodyRef(
                    kind="captured_bytes",
                    sha256=hashlib.sha256(body).hexdigest(),
                    plaintext_size=len(body),
                ),
            )
        ],
        asset_hashes=["a" * 64],
        stage_state=_resume_stage_state(
            config,
            {
                "crawl_complete_seeds": [seed_url],
                "download_complete_urls": [f"{seed_url}/protected.js"],
                "normalize_complete_hashes": ["a" * 64],
                "parse_complete_hashes": ["a" * 64],
                "analyze_complete_hashes": ["a" * 64],
            },
        ),
    )

    class _IntegrityStore:
        async def get_js_exact(self, content_hash, expected_size):
            del content_hash, expected_size
            raise integrity_failure

    class _CheckpointStore:
        stored: list[PipelineCheckpoint] = []

        async def get_checkpoint(self):
            return checkpoint

        async def store_checkpoint(self, invalidated):
            self.stored.append(invalidated)

    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = _IntegrityStore()
    checkpoint_store = _CheckpointStore()
    orchestrator._finding_store = checkpoint_store

    with pytest.raises(type(integrity_failure)) as raised:
        await orchestrator._load_checkpoint([seed_url])

    assert raised.value is integrity_failure
    assert len(checkpoint_store.stored) == 1
    invalidated = checkpoint_store.stored[0]
    assert invalidated.stage == ""
    assert invalidated.js_refs == []
    assert invalidated.asset_hashes == []
    assert invalidated.stage_state["crawl_complete_seed_phases"] == {
        seed_url: ["manifest", "static"]
    }
    assert "download_complete_urls" not in invalidated.stage_state
    assert any(
        issue.code == "reference_body_integrity_failure"
        and issue.retryable
        for issue in invalidated.completeness.issues
    )
    assert PipelineStage.CRAWL.value in orchestrator._retry_barriers


@pytest.mark.asyncio
async def test_integrity_invalidation_writer_failure_never_masks_primary():
    seed_url = "https://example.com"
    body = b"const protected = true;"
    integrity_failure = ValueError("JS cache content hash mismatch")
    writer_failure = RuntimeError("checkpoint writer unavailable")
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.resume = True
    config.job_id = "body-integrity-writer-failure"
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.DOWNLOAD.value,
        js_refs=[
            JSReference(
                url=f"{seed_url}/protected.js",
                method=LoadMethod.NETWORK_CAPTURE,
                body_ref=JSReferenceBodyRef(
                    kind="captured_bytes",
                    sha256=hashlib.sha256(body).hexdigest(),
                    plaintext_size=len(body),
                ),
            )
        ],
        stage_state=_resume_stage_state(
            config,
            {"crawl_complete_seeds": [seed_url]},
        ),
    )

    class _IntegrityStore:
        async def get_js_exact(self, content_hash, expected_size):
            del content_hash, expected_size
            raise integrity_failure

    class _FailingCheckpointStore:
        writes = 0

        async def get_checkpoint(self):
            return checkpoint

        async def store_checkpoint(self, invalidated):
            del invalidated
            self.writes += 1
            raise writer_failure

    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = _IntegrityStore()
    checkpoint_store = _FailingCheckpointStore()
    orchestrator._finding_store = checkpoint_store

    with pytest.raises(ValueError) as raised:
        await orchestrator._load_checkpoint([seed_url])

    assert raised.value is integrity_failure
    assert checkpoint_store.writes == 1
    assert orchestrator._checkpoint_snapshot is not None
    assert orchestrator._checkpoint_snapshot.js_refs == []


@pytest.mark.asyncio
async def test_checkpoint_validates_each_unique_body_descriptor_once():
    seed_url = "https://example.com"
    body = b"const sharedDescriptor = true;"
    descriptor = JSReferenceBodyRef(
        kind="captured_bytes",
        sha256=hashlib.sha256(body).hexdigest(),
        plaintext_size=len(body),
    )
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.resume = True
    config.job_id = "unique-body-validation"
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.CRAWL.value,
        js_refs=[
            JSReference(
                url=f"{seed_url}/shared-{index}.js",
                method=LoadMethod.NETWORK_CAPTURE,
                body_ref=descriptor,
            )
            for index in range(3)
        ],
        stage_state=_resume_stage_state(config),
    )

    class _CountingArtifactStore:
        calls: list[tuple[str, int]] = []

        async def get_js_exact(self, content_hash, expected_size):
            self.calls.append((content_hash, expected_size))
            return body

    class _CheckpointStore:
        async def get_checkpoint(self):
            return checkpoint

    orchestrator = Orchestrator(config)
    artifact_store = _CountingArtifactStore()
    orchestrator._artifact_store = artifact_store
    orchestrator._finding_store = _CheckpointStore()

    restored = await orchestrator._load_checkpoint([seed_url])

    assert restored is not None
    assert artifact_store.calls == [
        (descriptor.sha256, descriptor.plaintext_size)
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "integrity_failure",
    [
        InvalidTag("shared physical artifact tamper"),
        ValueError("JS cache content hash mismatch"),
    ],
    ids=["aes-gcm", "content-hash"],
)
async def test_checkpoint_integrity_failure_fans_out_to_every_ref_sharing_sha(
    integrity_failure,
):
    seed_url = "https://example.com"
    body = b"const sharedPhysicalArtifact = true;"
    shared_hash = hashlib.sha256(body).hexdigest()
    refs = [
        JSReference(
            url=f"{seed_url}/captured.js",
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=shared_hash,
                plaintext_size=len(body),
            ),
        ),
        JSReference(
            url=f"{seed_url}/?__bi_inline=0",
            method=LoadMethod.INLINE,
            body_ref=JSReferenceBodyRef(
                kind="inline_utf8",
                sha256=shared_hash,
                plaintext_size=len(body),
            ),
        ),
    ]
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.resume = True
    config.job_id = (
        f"shared-sha-{type(integrity_failure).__name__.lower()}"
    )
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.ANALYZE.value,
        js_refs=refs,
        asset_hashes=["a" * 64],
        stage_state=_resume_stage_state(
            config,
            {"crawl_complete_seeds": [seed_url]},
        ),
    )

    class _IntegrityStore:
        async def get_js_exact(self, content_hash, expected_size):
            del content_hash, expected_size
            raise integrity_failure

    class _CheckpointStore:
        stored: list[PipelineCheckpoint] = []

        async def get_checkpoint(self):
            return checkpoint

        async def store_checkpoint(self, invalidated):
            self.stored.append(invalidated)

    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = _IntegrityStore()
    checkpoint_store = _CheckpointStore()
    orchestrator._finding_store = checkpoint_store

    with pytest.raises(type(integrity_failure)) as raised:
        await orchestrator._load_checkpoint([seed_url])

    assert raised.value is integrity_failure
    assert len(checkpoint_store.stored) == 1
    invalidated = checkpoint_store.stored[0]
    assert invalidated.js_refs == []
    assert invalidated.stage == ""
    assert invalidated.stage_state["crawl_complete_seed_phases"] == {
        seed_url: ["manifest"]
    }
    issue = next(
        issue
        for issue in invalidated.completeness.issues
        if issue.code == "reference_body_integrity_failure"
    )
    assert issue.affected_count == 2
    assert issue.details["owner_phases"] == ["headless", "static"]


@pytest.mark.asyncio
async def test_descriptor_size_mismatch_invalidates_only_exact_size_claim():
    seed_url = "https://example.com"
    body = b"const validPhysicalArtifact = true;"
    shared_hash = hashlib.sha256(body).hexdigest()
    valid_ref = JSReference(
        url=f"{seed_url}/?__bi_inline=0",
        method=LoadMethod.INLINE,
        body_ref=JSReferenceBodyRef(
            kind="inline_utf8",
            sha256=shared_hash,
            plaintext_size=len(body),
        ),
    )
    invalid_ref = JSReference(
        url=f"{seed_url}/captured.js",
        method=LoadMethod.NETWORK_CAPTURE,
        body_ref=JSReferenceBodyRef(
            kind="captured_bytes",
            sha256=shared_hash,
            plaintext_size=len(body) + 1,
        ),
    )
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.resume = True
    config.job_id = "descriptor-size-local"
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.ANALYZE.value,
        js_refs=[valid_ref, invalid_ref],
        stage_state=_resume_stage_state(
            config,
            {"crawl_complete_seeds": [seed_url]},
        ),
    )
    size_failure = ValueError("JS cache plaintext size mismatch")

    class _MixedSizeStore:
        async def get_js_exact(self, content_hash, expected_size):
            assert content_hash == shared_hash
            if expected_size != len(body):
                raise size_failure
            return body

    class _CheckpointStore:
        stored: list[PipelineCheckpoint] = []

        async def get_checkpoint(self):
            return checkpoint

        async def store_checkpoint(self, invalidated):
            self.stored.append(invalidated)

    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = _MixedSizeStore()
    checkpoint_store = _CheckpointStore()
    orchestrator._finding_store = checkpoint_store

    with pytest.raises(ValueError) as raised:
        await orchestrator._load_checkpoint([seed_url])

    assert raised.value is size_failure
    invalidated = checkpoint_store.stored[0]
    assert invalidated.js_refs == [valid_ref]
    assert invalidated.stage_state["crawl_complete_seed_phases"] == {
        seed_url: ["manifest", "static"]
    }


@pytest.mark.asyncio
async def test_missing_descriptor_durably_reopens_headless_and_recovers_without_http(
    tmp_path,
    monkeypatch,
):
    seed_url = "https://example.com"
    dynamic_url = f"{seed_url}/authenticated.js"
    body = b"const authenticatedSessionOnly = true;"
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.cache_dir = tmp_path / "cache"
    config.job_id = "missing-body-owner-restart"
    config.resume = True
    config.ensure_dirs()
    descriptor = JSReferenceBodyRef(
        kind="captured_bytes",
        sha256=hashlib.sha256(body).hexdigest(),
        plaintext_size=len(body),
    )
    first = Orchestrator(config)
    assert first._finding_store is not None
    await first._finding_store.store_checkpoint(
        PipelineCheckpoint(
            schema_version=2,
            job_id=config.job_id,
            seed_urls=[seed_url],
            stage=PipelineStage.ANALYZE.value,
            js_refs=[
                JSReference(
                    url=dynamic_url,
                    method=LoadMethod.NETWORK_CAPTURE,
                    body_ref=descriptor,
                )
            ],
            asset_hashes=["a" * 64],
            stage_state=_resume_stage_state(
                config,
                {
                    "crawl_complete_seeds": [seed_url],
                    "download_complete_urls": [dynamic_url],
                    "normalize_complete_hashes": ["a" * 64],
                    "parse_complete_hashes": ["a" * 64],
                    "analyze_complete_hashes": ["a" * 64],
                },
            ),
        )
    )

    restored = await first._load_checkpoint([seed_url])

    assert restored is not None
    assert restored.stage == ""
    assert restored.js_refs == []
    assert restored.stage_state["crawl_complete_seed_phases"] == {
        seed_url: ["manifest", "static"]
    }
    durable = await first._finding_store.get_checkpoint()
    assert durable is not None
    assert durable.js_refs == []

    class _RecoveredHeadlessCollector(_FakeCollector):
        instances: list[str] = []

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._body_sink = kwargs["body_sink"]

        async def collect(self, url, scope):
            del scope
            yield JSReference(
                url=dynamic_url,
                initiator=url,
                load_context=f"{url}/dashboard",
                method=LoadMethod.NETWORK_CAPTURE,
                captured_content=body,
            )

    second_config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    second_config.cache_dir = config.cache_dir
    second_config.job_id = config.job_id
    second_config.resume = True
    second = Orchestrator(second_config)
    resumed = await second._load_checkpoint([seed_url])
    assert resumed is not None
    state = resumed.stage_state
    _RecoveredHeadlessCollector.instances.clear()
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        _RecoveredHeadlessCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        PhaseStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        PhaseManifestCollector,
    )
    second._seed_urls = [seed_url]
    refs = await second._stage_crawl(
        [seed_url],
        resumed.js_refs,
        set(state.get("crawl_complete_seeds", [])),
        {
            url: set(phases)
            for url, phases in state.get(
                "crawl_complete_seed_phases",
                {},
            ).items()
        },
        second._parse_crawl_phase_states(
            state.get("crawl_seed_phase_states", {})
        ),
    )
    network_calls = 0

    async def _unexpected_network(ref):
        nonlocal network_calls
        network_calls += 1
        raise AssertionError(f"recovered captured body must not refetch {ref.url}")

    monkeypatch.setattr(second, "_download_js", _unexpected_network)
    assets = await second._stage_download(refs)

    assert _RecoveredHeadlessCollector.instances
    assert len(refs) == 1
    assert refs[0].body_ref is not None
    assert refs[0].body_ref.kind == "captured_bytes"
    assert [asset.content for asset in assets] == [body]
    assert network_calls == 0
    assert PipelineStage.CRAWL.value not in second._retry_barriers


@pytest.mark.asyncio
async def test_missing_inline_descriptor_reopens_only_static_owner(
    tmp_path,
    monkeypatch,
):
    seed_url = "https://example.com"
    inline_url = f"{seed_url}/?__bi_inline=0"
    body = "const inlineRecovery = true;"
    config = Config(crawler=CrawlerConfig(use_headless=True, max_depth=0))
    config.resume = True
    config.job_id = "missing-inline-owner"
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=config.job_id,
        seed_urls=[seed_url],
        stage=PipelineStage.ANALYZE.value,
        js_refs=[
            JSReference(
                url=inline_url,
                method=LoadMethod.INLINE,
                body_ref=JSReferenceBodyRef(
                    kind="inline_utf8",
                    sha256=hashlib.sha256(body.encode()).hexdigest(),
                    plaintext_size=len(body.encode()),
                ),
            )
        ],
        stage_state=_resume_stage_state(
            config,
            {"crawl_complete_seeds": [seed_url]},
        ),
    )

    class _CheckpointStore:
        latest = checkpoint

        async def get_checkpoint(self):
            return self.latest

        async def store_checkpoint(self, value):
            self.latest = value

    class _RecoveredStaticCollector(_FakeCollector):
        instances: list[str] = []

        async def collect(self, url, scope):
            del scope
            yield JSReference(
                url=inline_url,
                initiator=url,
                load_context=url,
                method=LoadMethod.INLINE,
                inline_content=body,
            )

    orchestrator = Orchestrator(config)
    orchestrator._artifact_store = ArtifactStore(tmp_path / "artifacts")
    checkpoint_store = _CheckpointStore()
    orchestrator._finding_store = checkpoint_store
    restored = await orchestrator._load_checkpoint([seed_url])

    assert restored is not None
    assert restored.stage == ""
    assert restored.stage_state["crawl_complete_seed_phases"] == {
        seed_url: ["headless", "manifest"]
    }
    _RecoveredStaticCollector.instances.clear()
    PhaseHeadlessMultiPageCollector.instances.clear()
    PhaseManifestCollector.instances.clear()
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _RecoveredStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        PhaseHeadlessMultiPageCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        PhaseManifestCollector,
    )
    state = restored.stage_state
    refs = await orchestrator._stage_crawl(
        [seed_url],
        restored.js_refs,
        set(state.get("crawl_complete_seeds", [])),
        {
            url: set(phases)
            for url, phases in state.get(
                "crawl_complete_seed_phases",
                {},
            ).items()
        },
        orchestrator._parse_crawl_phase_states(
            state.get("crawl_seed_phase_states", {})
        ),
    )

    assert _RecoveredStaticCollector.instances
    assert PhaseHeadlessMultiPageCollector.instances == []
    assert PhaseManifestCollector.instances == []
    assert len(refs) == 1
    assert refs[0].body_ref is not None
    assert refs[0].body_ref.kind == "inline_utf8"


@pytest.mark.asyncio
async def test_stage_crawl_checkpoints_partially_discovered_refs_inside_phase(monkeypatch):
    """Crawl resume checkpoints should retain refs discovered before a collector phase finishes."""
    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    checkpoint_payloads: list[tuple[list[str], dict]] = []

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", StreamingStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", FakeManifestCollector)

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        del stage, seed_urls, assets, findings
        checkpoint_payloads.append((
            sorted(ref.url for ref in (js_refs or [])),
            dict(stage_state or {}),
        ))

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    refs = await orchestrator._stage_crawl(["https://example.com"])

    assert sorted(ref.url for ref in refs) == [
        "https://example.com/a.js",
        "https://example.com/b.js",
    ]
    assert any(
        urls == ["https://example.com/a.js"]
        and state.get("crawl_in_progress_seed") == "https://example.com"
        and state.get("crawl_in_progress_phase") == "static"
        and state.get("crawl_in_progress_ref_count") == 1
        for urls, state in checkpoint_payloads
    )


@pytest.mark.asyncio
async def test_stage_crawl_persists_page_level_phase_state_and_restores_it(monkeypatch):
    """Partial crawl resume should restore and persist multipage collector page state."""
    config = Config(crawler=CrawlerConfig(max_depth=2, use_headless=False))
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    checkpoint_states: list[dict] = []
    ResumablePhaseStaticCollector.loaded_states.clear()

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.MultiPageStaticCollector", ResumablePhaseStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", FakeManifestCollector)

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        del stage, seed_urls, js_refs, assets, findings
        checkpoint_states.append(dict(stage_state or {}))

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    refs = await orchestrator._stage_crawl(
        ["https://example.com"],
        partial_seed_phase_states={
            "https://example.com": {
                "static": {
                    "visited_urls": ["https://example.com"],
                    "pending_pages": [{"url": "https://example.com/next", "depth": 1}],
                }
            }
        },
    )

    assert [ref.url for ref in refs] == ["https://example.com/resumed.js"]
    assert ResumablePhaseStaticCollector.loaded_states == [{
        "visited_urls": ["https://example.com"],
        "pending_pages": [{"url": "https://example.com/next", "depth": 1}],
    }]
    assert any(
        state.get("crawl_seed_phase_states", {})
        .get("https://example.com", {})
        .get("static", {})
        .get("pending_pages")
        == [{"url": "https://example.com/later", "depth": 1}]
        for state in checkpoint_states
    )


@pytest.mark.asyncio
async def test_stage_crawl_checkpoints_partial_refs_with_mid_page_progress_state(monkeypatch):
    """Mid-page progress callbacks should checkpoint discovered refs together with updated page state."""
    config = Config(crawler=CrawlerConfig(max_depth=2, use_headless=False))
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    checkpoint_payloads: list[tuple[list[str], dict]] = []

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.MultiPageStaticCollector", MidPageProgressStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", FakeManifestCollector)

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        del stage, seed_urls, assets, findings
        checkpoint_payloads.append((
            sorted(ref.url for ref in (js_refs or [])),
            dict(stage_state or {}),
        ))

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    refs = await orchestrator._stage_crawl(["https://example.com"])

    assert sorted(ref.url for ref in refs) == [
        "https://example.com/a.js",
        "https://example.com/b.js",
    ]
    assert any(
        urls == ["https://example.com/a.js"]
        and state.get("crawl_seed_phase_states", {})
        .get("https://example.com", {})
        .get("static", {})
        .get("collected_js_urls")
        == ["https://example.com/a.js"]
        and state.get("crawl_seed_phase_states", {})
        .get("https://example.com", {})
        .get("static", {})
        .get("pending_pages")
        == [{"url": "https://example.com/next", "depth": 1}]
        and state.get("crawl_seed_phase_states", {})
        .get("https://example.com", {})
        .get("static", {})
        .get("inflight_page")
        == {"url": "https://example.com", "depth": 0}
        for urls, state in checkpoint_payloads
    )


async def _run_crawl_checkpoint_work_probe(
    monkeypatch,
    references: list[JSReference],
) -> tuple[list[tuple], dict[str, int]]:
    class _BulkStaticCollector(_FakeCollector):
        async def collect(self, url, scope):
            del url, scope
            for reference in references[: len(references) // 2]:
                yield reference.model_copy(deep=True)

    class _BulkManifestCollector(_FakeCollector):
        async def collect(self, url, scope):
            del url, scope
            for reference in references[len(references) // 2 :]:
                yield reference.model_copy(deep=True)

    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    orchestrator = Orchestrator(config)
    seed_url = "https://example.com"
    callback_count = 0
    checkpoint_writes = 0
    serialized_item_work = 0
    merge_item_work = 0

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _BulkStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        _BulkManifestCollector,
    )

    original_coalesce = orchestrator._coalesce_js_refs

    def _counted_coalesce(refs):
        nonlocal merge_item_work
        merge_item_work += sum(1 + len(ref.provenance) for ref in refs)
        return original_coalesce(refs)

    original_crawl = orchestrator._crawl_url

    async def _counted_crawl(*args, **kwargs):
        original_callback = kwargs["on_ref_discovered"]

        async def _counted_callback(*callback_args, **callback_kwargs):
            nonlocal callback_count
            callback_count += 1
            await original_callback(*callback_args, **callback_kwargs)

        kwargs["on_ref_discovered"] = _counted_callback
        return await original_crawl(*args, **kwargs)

    async def _counted_checkpoint(
        stage,
        seed_urls,
        js_refs=None,
        assets=None,
        findings=None,
        stage_state=None,
    ):
        nonlocal checkpoint_writes, serialized_item_work
        del stage, seed_urls, assets, findings, stage_state
        checkpoint_writes += 1
        serialized_item_work += sum(
            1 + len(ref.provenance) for ref in (js_refs or [])
        )

    monkeypatch.setattr(orchestrator, "_coalesce_js_refs", _counted_coalesce)
    monkeypatch.setattr(orchestrator, "_crawl_url", _counted_crawl)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _counted_checkpoint)

    refs = await orchestrator._stage_crawl([seed_url])
    projection = [
        (
            ref.url,
            ref.initiator,
            ref.load_context,
            ref.method.value,
            tuple(
                (
                    item.url,
                    item.initiator,
                    item.load_context,
                    item.method.value,
                )
                for item in ref.provenance
            ),
        )
        for ref in refs
    ]
    return projection, {
        "callbacks": callback_count,
        "checkpoint_writes": checkpoint_writes,
        "serialized_item_work": serialized_item_work,
        "merge_item_work": merge_item_work,
    }


@pytest.mark.asyncio
async def test_crawl_checkpoint_work_is_bounded_for_128_distinct_urls(monkeypatch):
    count = 128
    references = [
        JSReference(
            url=f"https://example.com/assets/chunk-{index:03d}.js",
            initiator=f"https://example.com/page-{index:03d}",
            load_context=f"https://example.com/page-{index:03d}",
        )
        for index in range(count)
    ]

    forward, forward_work = await _run_crawl_checkpoint_work_probe(
        monkeypatch,
        references,
    )
    reverse, reverse_work = await _run_crawl_checkpoint_work_probe(
        monkeypatch,
        list(reversed(references)),
    )

    assert forward == reverse
    assert len(forward) == count
    assert forward_work == reverse_work
    assert forward_work["callbacks"] <= 9
    assert forward_work["checkpoint_writes"] <= 12
    assert forward_work["serialized_item_work"] <= count * 10
    assert forward_work["merge_item_work"] <= count * 20


@pytest.mark.asyncio
async def test_crawl_checkpoint_work_is_bounded_for_128_same_url_provenance_paths(
    monkeypatch,
):
    count = 128
    shared_url = "https://example.com/assets/shared.js"
    references = [
        JSReference(
            url=shared_url,
            initiator=f"https://example.com/frame-{index:03d}",
            load_context=f"https://example.com/context-{index:03d}",
            method=LoadMethod.NETWORK_CAPTURE,
        )
        for index in range(count)
    ]

    forward, forward_work = await _run_crawl_checkpoint_work_probe(
        monkeypatch,
        references,
    )
    reverse, reverse_work = await _run_crawl_checkpoint_work_probe(
        monkeypatch,
        list(reversed(references)),
    )

    assert forward == reverse
    assert len(forward) == 1
    assert len(forward[0][4]) == count
    assert forward_work == reverse_work
    assert forward_work["callbacks"] <= 9
    assert forward_work["checkpoint_writes"] <= 12
    assert forward_work["serialized_item_work"] <= count * 8
    assert forward_work["merge_item_work"] <= count * 20


@pytest.mark.asyncio
@pytest.mark.parametrize("same_url_provenance", [False, True])
async def test_crawl_geometric_checkpoint_replays_suffix_after_hard_process_death(
    monkeypatch,
    tmp_path,
    same_url_provenance,
):
    class _SimulatedHardProcessDeath(BaseException):
        pass

    class _ReplayStaticCollector(_FakeCollector):
        first_run = True

        async def collect(self, url, scope):
            del scope
            for index in range(8):
                yield JSReference(
                    url=(
                        f"{url}/shared.js"
                        if same_url_provenance
                        else f"{url}/asset-{index}.js"
                    ),
                    initiator=f"{url}/frame-{index}",
                    load_context=f"{url}/context-{index}",
                    method=LoadMethod.NETWORK_CAPTURE,
                )
                if type(self).first_run and index == 4:
                    type(self).first_run = False
                    raise _SimulatedHardProcessDeath

    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    config.cache_dir = tmp_path
    config.job_id = "crawl-geometric-replay"
    config.resume = True
    seed_url = "https://example.com"
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _ReplayStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    first = Orchestrator(config)
    with pytest.raises(_SimulatedHardProcessDeath):
        await first._stage_crawl([seed_url])

    assert first._finding_store is not None
    crashed_checkpoint = await first._finding_store.get_checkpoint()
    assert crashed_checkpoint is not None
    assert len(crashed_checkpoint.js_refs) == (1 if same_url_provenance else 4)
    assert sum(
        len(ref.provenance) for ref in crashed_checkpoint.js_refs
    ) == 4
    assert crashed_checkpoint.stage_state["crawl_in_progress_seed"] == seed_url
    assert crashed_checkpoint.stage_state["crawl_in_progress_phase"] == "static"
    assert crashed_checkpoint.stage_state["crawl_in_progress_ref_count"] == (
        1 if same_url_provenance else 4
    )

    resumed = Orchestrator(config)
    checkpoint = await resumed._load_checkpoint([seed_url])
    assert checkpoint is not None
    recovered = await resumed._stage_crawl(
        [seed_url],
        existing_refs=list(checkpoint.js_refs),
        completed_seeds=set(checkpoint.stage_state.get("crawl_complete_seeds", [])),
        completed_seed_phases={
            url: set(phases)
            for url, phases in checkpoint.stage_state.get(
                "crawl_complete_seed_phases",
                {},
            ).items()
        },
        partial_seed_phase_states=resumed._parse_crawl_phase_states(
            checkpoint.stage_state.get("crawl_seed_phase_states", {}),
        ),
    )

    if same_url_provenance:
        assert len(recovered) == 1
        assert recovered[0].url == f"{seed_url}/shared.js"
        assert [
            (
                item.initiator,
                item.load_context,
                item.method,
            )
            for item in recovered[0].provenance
        ] == [
            (
                f"{seed_url}/frame-{index}",
                f"{seed_url}/context-{index}",
                LoadMethod.NETWORK_CAPTURE,
            )
            for index in range(8)
        ]
    else:
        assert [ref.url for ref in recovered] == [
            f"{seed_url}/asset-{index}.js" for index in range(8)
        ]
    assert resumed._finding_store is not None
    recovered_checkpoint = await resumed._finding_store.get_checkpoint()
    assert recovered_checkpoint is not None
    assert recovered_checkpoint.stage_state["crawl_complete_seeds"] == [seed_url]
    assert "crawl_in_progress_seed" not in recovered_checkpoint.stage_state


@pytest.mark.asyncio
async def test_crawl_checkpoint_callback_failure_is_not_retried_or_masked(
    monkeypatch,
):
    class _SingleRefStaticCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            yield JSReference(url=f"{url}/app.js")

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    failure = RuntimeError("checkpoint callback failed")
    calls = 0

    async def _failing_callback(phase_name, refs, completed):
        nonlocal calls
        del phase_name, refs, completed
        calls += 1
        raise failure

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _SingleRefStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    with pytest.raises(RuntimeError) as raised:
        await orchestrator._crawl_url(
            "https://example.com",
            on_ref_discovered=_failing_callback,
        )

    assert raised.value is failure
    assert calls == 1


@pytest.mark.asyncio
async def test_headless_checkpoint_callback_failure_is_not_swallowed(
    monkeypatch,
):
    class _SingleRefHeadlessCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            yield JSReference(url=f"{url}/headless.js")

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    )
    failure = RuntimeError("headless checkpoint callback failed")
    calls = 0

    async def _failing_callback(phase_name, refs, completed):
        nonlocal calls
        del refs, completed
        if phase_name != "headless":
            return
        calls += 1
        raise failure

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        FakeStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        _SingleRefHeadlessCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    with pytest.raises(RuntimeError) as raised:
        await orchestrator._crawl_url(
            "https://example.com",
            on_ref_discovered=_failing_callback,
        )

    assert raised.value is failure
    assert calls == 1
    assert not any(
        issue.code == "headless_crawl_failed"
        for issue in orchestrator._completeness_issues
    )


@pytest.mark.asyncio
async def test_handled_headless_failure_flushes_typed_issue_before_next_phase(
    monkeypatch,
):
    class _HardProcessDeath(BaseException):
        pass

    class _FailingHeadlessCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            for index in range(3):
                yield JSReference(url=f"{url}/headless-{index}.js")
            raise RuntimeError("headless collector failed")

    class _HardDeathManifestCollector(_FakeCollector):
        async def collect(self, url, scope):
            async for ref in super().collect(url, scope):
                yield ref
            raise _HardProcessDeath

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    )
    snapshots: list[tuple[str, int, bool]] = []

    async def _ref_callback(phase_name, refs, completed):
        del completed
        snapshots.append(
            (
                phase_name,
                len(refs),
                any(
                    issue.code == "headless_crawl_failed"
                    for issue in orchestrator._completeness_issues
                ),
            )
        )

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        FakeStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        _FailingHeadlessCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        _HardDeathManifestCollector,
    )

    with pytest.raises(_HardProcessDeath):
        await orchestrator._crawl_url(
            "https://example.com",
            on_ref_discovered=_ref_callback,
        )

    assert snapshots[-1] == ("headless", 3, True)


@pytest.mark.asyncio
async def test_crawl_page_checkpoint_failure_does_not_trigger_ref_flush(
    monkeypatch,
):
    class _PageFailureStaticCollector(_FakeCollector):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.on_page_complete = None

        async def collect(self, url, scope):
            del scope
            for index in range(3):
                yield JSReference(url=f"{url}/asset-{index}.js")
            assert self.on_page_complete is not None
            await self.on_page_complete({"visited_urls": [url]})

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=2, use_headless=False))
    )
    failure = RuntimeError("page checkpoint failed")
    ref_snapshots: list[int] = []
    page_calls = 0

    async def _ref_callback(phase_name, refs, completed):
        del phase_name, completed
        ref_snapshots.append(len(refs))

    async def _page_callback(
        phase_name,
        refs,
        completed,
        collector_state,
    ):
        nonlocal page_calls
        del phase_name, refs, completed, collector_state
        page_calls += 1
        raise failure

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.MultiPageStaticCollector",
        _PageFailureStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    with pytest.raises(RuntimeError) as raised:
        await orchestrator._crawl_url(
            "https://example.com",
            on_ref_discovered=_ref_callback,
            on_page_complete=_page_callback,
        )

    assert raised.value is failure
    assert page_calls == 1
    assert ref_snapshots == [1, 2]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("accepted_count", "expected_snapshots"),
    [
        (3, [1, 2, 3]),
        (4, [1, 2, 4]),
    ],
)
async def test_crawl_handled_exception_flushes_only_unpublished_suffix(
    monkeypatch,
    accepted_count,
    expected_snapshots,
):
    class _FailingStaticCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            for index in range(accepted_count):
                yield JSReference(url=f"{url}/asset-{index}.js")
            raise RuntimeError("collector failed")

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    snapshots: list[int] = []

    async def _ref_callback(phase_name, refs, completed):
        del phase_name, completed
        snapshots.append(len(refs))

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _FailingStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    # FIX-RX2: the static phase is contained like headless - the collector's exception ends only
    # its phase (a terminal `static_crawl_failed` issue) after the unpublished suffix is flushed.
    refs = await orchestrator._crawl_url(
        "https://example.com",
        on_ref_discovered=_ref_callback,
    )

    assert snapshots == expected_snapshots
    assert len(refs) == accepted_count
    failed = [
        issue
        for issue in orchestrator._completeness_issues
        if issue.code == "static_crawl_failed"
    ]
    assert [(issue.retryable, issue.details) for issue in failed] == [
        (False, {"phase": "static", "error_type": "RuntimeError"})
    ]


@pytest.mark.asyncio
async def test_crawl_retryable_failure_flushes_unpublished_suffix(monkeypatch):
    class _RetryableStaticCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            for index in range(3):
                yield JSReference(url=f"{url}/asset-{index}.js")
            self.retryable_failures = [
                {
                    "url": url,
                    "reason": "HTTP 503",
                    "status": 503,
                    "phase": "static",
                }
            ]

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    snapshots: list[int] = []

    async def _ref_callback(phase_name, refs, completed):
        del completed
        if phase_name == "static":
            snapshots.append(len(refs))

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _RetryableStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    refs = await orchestrator._crawl_url(
        "https://example.com",
        on_ref_discovered=_ref_callback,
    )

    assert len(refs) == 3
    assert snapshots == [1, 2, 3]
    assert orchestrator._incomplete_crawl_phases == {
        "https://example.com": {"static"}
    }


@pytest.mark.asyncio
async def test_crawl_unsafe_seed_returns_empty_and_records_completeness_issue(
    monkeypatch,
):
    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (
            False,
            "blocked test address",
        ),
    )

    refs = await orchestrator._crawl_url("https://blocked.example")

    assert refs == []
    assert [
        (issue.code, issue.stage, issue.affected_count)
        for issue in orchestrator._completeness_issues
    ] == [("crawl_url_blocked", "crawl", 1)]


@pytest.mark.asyncio
async def test_crawl_accepts_declared_async_iterator_without_aclose(monkeypatch):
    class _NoCloseAsyncIterator:
        def __init__(self, refs):
            self._refs = iter(refs)

        def __aiter__(self):
            return self

        async def __anext__(self):
            try:
                return next(self._refs)
            except StopIteration:
                raise StopAsyncIteration from None

    class _NoCloseStaticCollector(_FakeCollector):
        def collect(self, url, scope):
            del scope
            return _NoCloseAsyncIterator(
                [JSReference(url=f"{url}/custom-iterator.js")]
            )

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _NoCloseStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    refs = await orchestrator._crawl_url("https://example.com")

    assert [ref.url for ref in refs] == [
        "https://example.com/custom-iterator.js"
    ]


@pytest.mark.asyncio
async def test_stage_download_skips_completed_urls(monkeypatch):
    """Partial download resume should skip URLs already completed."""
    orchestrator = Orchestrator(Config())
    orchestrator._seed_urls = ["https://example.com"]

    existing_asset = JSAsset(
        url="https://example.com/static/a.js",
        content=b'console.log("a")',
        content_hash="",
    )
    existing_asset.compute_hash()

    download_calls: list[str] = []

    async def _fake_download(ref):
        download_calls.append(ref.url)
        asset = JSAsset(url=ref.url, content=b'console.log("b")', content_hash="")
        asset.compute_hash()
        return asset

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        assert stage == PipelineStage.DOWNLOAD
        assert stage_state["download_complete_ref_keys_version"] == 1
        assert orchestrator._download_ref_identity(refs[1]) in set(
            stage_state["download_complete_ref_keys"]
        )
        assert "download_complete_urls" not in stage_state

    monkeypatch.setattr(orchestrator, "_download_js", _fake_download)
    async def _fake_persist_asset(asset):
        return None
    monkeypatch.setattr(orchestrator, "_persist_asset", _fake_persist_asset)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    refs = [
        JSReference(url="https://example.com/static/a.js"),
        JSReference(url="https://example.com/static/b.js"),
    ]
    assets = await orchestrator._stage_download(
        refs,
        existing_assets=[existing_asset],
        completed_urls={"https://example.com/static/a.js"},
    )

    assert download_calls == ["https://example.com/static/b.js"]
    assert sorted(asset.url for asset in assets) == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]


@pytest.mark.asyncio
async def test_stage_download_does_not_mark_transient_failures_complete(monkeypatch):
    """A transient (5xx/network) download failure must NOT be marked complete, so --resume retries
    it instead of permanently dropping the asset and its findings. Success and permanent skips
    (SSRF/too-large -> None) ARE marked complete."""
    import httpx
    orchestrator = Orchestrator(Config(crawler=CrawlerConfig(max_retries=2, retry_delay=0)))
    orchestrator._seed_urls = ["https://example.com"]

    async def _fake_download(ref):
        if "transient" in ref.url:
            req = httpx.Request("GET", ref.url)
            raise httpx.HTTPStatusError("503", request=req, response=httpx.Response(503, request=req))
        if "permanent" in ref.url:
            return None  # e.g. SSRF-blocked / file-too-large
        asset = JSAsset(url=ref.url, content=b"x", content_hash="")
        asset.compute_hash()
        return asset

    seen_state: dict = {}

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        seen_state.update(stage_state or {})

    async def _noop(*a, **k):
        return None

    monkeypatch.setattr(orchestrator, "_download_js", _fake_download)
    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)
    acquired: list[str] = []

    async def _acquire(url: str) -> None:
        acquired.append(url)

    monkeypatch.setattr(orchestrator.rate_limiter, "acquire", _acquire)

    refs = [
        JSReference(url="https://example.com/ok.js"),
        JSReference(url="https://example.com/transient.js"),
        JSReference(url="https://example.com/permanent.js"),
    ]
    await orchestrator._stage_download(refs, existing_assets=[], completed_urls=set())

    assert seen_state["download_complete_ref_keys_version"] == 1
    completed = set(seen_state["download_complete_ref_keys"])
    refs_by_url = {ref.url: ref for ref in refs}
    assert (
        orchestrator._download_ref_identity(
            refs_by_url["https://example.com/ok.js"]
        )
        in completed
    )
    assert (
        orchestrator._download_ref_identity(
            refs_by_url["https://example.com/permanent.js"]
        )
        in completed
    )
    assert (
        orchestrator._download_ref_identity(
            refs_by_url["https://example.com/transient.js"]
        )
        not in completed
    )
    assert "download_complete_urls" not in seen_state
    assert acquired.count("https://example.com/transient.js") == 3


@pytest.mark.asyncio
async def test_stage_normalize_skips_completed_assets(monkeypatch):
    """Partial normalize resume should skip assets already normalized."""
    config = Config()
    config.parser.resolve_sourcemaps = False
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    first = JSAsset(url="https://example.com/a.js", content=b'const a=1;', content_hash="")
    first.compute_hash()
    second = JSAsset(url="https://example.com/b.js", content=b'const b=1;', content_hash="")
    second.compute_hash()
    first_hash = first.content_hash

    beautify_calls: list[str] = []
    original_beautify = orchestrator.beautifier.beautify

    def _tracked_beautify(content):
        beautify_calls.append(content)
        return original_beautify(content)

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        assert stage == PipelineStage.NORMALIZE
        assert second.content_hash in stage_state["normalize_complete_hashes"]

    monkeypatch.setattr(orchestrator.beautifier, "beautify", _tracked_beautify)
    async def _fake_persist_asset(asset):
        return None
    monkeypatch.setattr(orchestrator, "_persist_asset", _fake_persist_asset)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    await orchestrator._stage_normalize([first, second], processed_hashes={first_hash})

    assert beautify_calls == ['const b=1;']


@pytest.mark.asyncio
async def test_stage_normalize_preserves_original_content_hash_and_tracks_normalized_hash(monkeypatch):
    """Normalize should keep the raw asset hash stable while recording beautified bytes separately."""
    config = Config()
    config.parser.resolve_sourcemaps = False
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    source = b'const  value=1;\nfetch("/api/users");'
    asset = JSAsset(url="https://example.com/a.js", content=source, content_hash="")
    asset.compute_hash()
    original_hash = asset.content_hash

    async def _fake_persist_asset(asset):
        return None

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        return None

    monkeypatch.setattr(orchestrator, "_persist_asset", _fake_persist_asset)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    await orchestrator._stage_normalize([asset])

    assert asset.content_hash == original_hash
    assert asset.normalized_hash == hashlib.sha256(asset.content).hexdigest()
    assert asset.normalized_hash != original_hash
    assert original_hash in orchestrator._line_mappers


@pytest.mark.asyncio
async def test_stage_normalize_emits_asset_and_sourcemap_detail_updates(monkeypatch):
    """Normalize should publish current asset and sourcemap status as stage detail updates."""
    config = Config()
    config.parser.resolve_sourcemaps = True
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    asset = JSAsset(url="https://example.com/static/app.js", content=b'const value=1;', content_hash="")
    asset.compute_hash()
    details: list[str] = []
    orchestrator.progress.on_stage_detail = lambda stage, detail: details.append(detail)

    async def _fake_persist_asset(asset):
        return None

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        return None

    async def _fake_setup(self):
        return None

    async def _fake_teardown(self):
        return None

    async def _fake_resolve(self, content, url):
        return None

    monkeypatch.setattr(orchestrator, "_persist_asset", _fake_persist_asset)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)
    monkeypatch.setattr("bundleInspector.core.orchestrator.SourceMapResolver.setup", _fake_setup)
    monkeypatch.setattr("bundleInspector.core.orchestrator.SourceMapResolver.teardown", _fake_teardown)
    monkeypatch.setattr("bundleInspector.core.orchestrator.SourceMapResolver.resolve", _fake_resolve)

    await orchestrator._stage_normalize([asset])

    assert any("example.com/static/app.js" in detail and "beautify" in detail for detail in details)
    assert any("sourcemap check" in detail for detail in details)
    assert any("no sourcemap" in detail for detail in details)


@pytest.mark.asyncio
async def test_stage_normalize_emits_heartbeat_for_slow_beautify(monkeypatch):
    """Long-running normalize work should emit heartbeat detail updates instead of looking stuck."""
    config = Config()
    config.parser.resolve_sourcemaps = False
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]
    orchestrator._normalize_heartbeat_seconds = 0.1

    asset = JSAsset(url="https://example.com/static/slow.js", content=b'const value=1;', content_hash="")
    asset.compute_hash()
    details: list[str] = []
    orchestrator.progress.on_stage_detail = lambda stage, detail: details.append(detail)

    original_beautify = orchestrator.beautifier.beautify

    def _slow_beautify(content):
        time.sleep(0.25)
        return original_beautify(content)

    async def _fake_persist_asset(asset):
        return None

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        return None

    monkeypatch.setattr(orchestrator.beautifier, "beautify", _slow_beautify)
    monkeypatch.setattr(orchestrator, "_persist_asset", _fake_persist_asset)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    await orchestrator._stage_normalize([asset])

    assert any("elapsed" in detail for detail in details)


@pytest.mark.asyncio
async def test_stage_normalize_skips_beautify_for_large_assets(monkeypatch):
    """Oversized assets should skip beautify and keep identity normalization."""
    config = Config()
    config.parser.resolve_sourcemaps = False
    config.parser.beautify_max_bytes = 8
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    source = b'const value = 1;\nfetch("/api/users");'
    asset = JSAsset(url="https://example.com/static/large.js", content=source, content_hash="")
    asset.compute_hash()
    details: list[str] = []
    orchestrator.progress.on_stage_detail = lambda stage, detail: details.append(detail)

    async def _fake_persist_asset(asset):
        return None

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        return None

    monkeypatch.setattr(orchestrator, "_persist_asset", _fake_persist_asset)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    await orchestrator._stage_normalize([asset])

    assert asset.content == source
    assert asset.normalized_hash == asset.content_hash
    assert any("beautify skipped (size limit)" in detail for detail in details)


@pytest.mark.asyncio
async def test_stage_parse_persists_regex_literal_ast_without_pattern_objects(monkeypatch):
    """Parse stage should persist regex literal ASTs without JSON serialization errors."""
    config = Config()
    config.cache_dir = _make_test_dir() / "cache"
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]

    asset = JSAsset(
        url="https://example.com/static/regex.js",
        content=b"const re = /abc/i;",
        content_hash="",
    )
    asset.compute_hash()

    async def _fake_checkpoint(stage, seed_urls, js_refs=None, assets=None, findings=None, stage_state=None):
        return None

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _fake_checkpoint)

    await orchestrator._stage_parse([asset])

    assert asset.parse_success is True
    assert asset.ast_hash
    stored_ast = await orchestrator._artifact_store.get_ast(asset.content_hash, asset.ast_hash)
    assert stored_ast is not None
    literal = stored_ast["body"][0]["declarations"][0]["init"]
    assert literal["regex"] == {"pattern": "abc", "flags": "i"}
    assert literal["value"] is None


@pytest.mark.asyncio
async def test_stage_download_propagates_cancelled_error(monkeypatch):
    """Download stage should not swallow task cancellation signals."""
    config = Config()
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]
    refs = [JSReference(url="https://example.com/app.js")]

    async def _cancel(_ref):
        raise asyncio.CancelledError()

    monkeypatch.setattr(orchestrator, "_download_js", _cancel)

    with pytest.raises(asyncio.CancelledError):
        await orchestrator._stage_download(refs)



# ---------------------------------------------------------------- DQ-C06: transient phase outcome

class TransientFailStaticCollector(_FakeCollector):
    """Static collector that swallows a transient 503 (yields nothing) and records it, like the
    real collectors now do."""
    instances: list[str] = []

    async def collect(self, url, scope):
        self.retryable_failures = [
            {"url": url, "reason": "HTTP 503", "status": 503, "phase": "static"}
        ]
        async for ref in super().collect(url, scope):
            yield ref


@pytest.mark.asyncio
async def test_crawl_does_not_mark_transient_phase_complete(monkeypatch):
    """DQ-C06: a transient (503) failure in a crawl phase must NOT be checkpointed as complete
    (so --resume re-runs it) and the lost coverage must be surfaced in report warnings."""
    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    orchestrator = Orchestrator(config)
    TransientFailStaticCollector.instances.clear()

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe",
                        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", TransientFailStaticCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", _FakeCollector)

    completed_phases: list[str] = []

    async def on_phase_complete(phase, refs, completed):
        completed_phases.append(phase)

    await orchestrator._crawl_url("https://example.com", on_phase_complete=on_phase_complete)

    # the transient static phase is NOT marked complete -> resume re-runs it
    assert "static" not in completed_phases
    # a phase that finished cleanly still completes
    assert "manifest" in completed_phases
    # lost coverage is surfaced (not a silent 0)
    assert any("static" in w and "503" in w for w in orchestrator._crawl_warnings)
    # the failed phase is tracked so _stage_crawl keeps the seed PARTIAL (resume re-runs only it)
    assert "static" in orchestrator._incomplete_crawl_phases.get("https://example.com", set())


@pytest.mark.asyncio
async def test_crawl_marks_empty_but_ok_phase_complete(monkeypatch):
    """Guard against over-correction: a collector that legitimately yields 0 refs WITHOUT a
    transient failure must still checkpoint the phase as complete."""
    config = Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    orchestrator = Orchestrator(config)

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe",
                        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", _FakeCollector)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", _FakeCollector)

    completed_phases: list[str] = []

    async def on_phase_complete(phase, refs, completed):
        completed_phases.append(phase)

    await orchestrator._crawl_url("https://example.com", on_phase_complete=on_phase_complete)

    assert "static" in completed_phases
    assert not orchestrator._crawl_warnings


def _structured_work(value) -> int:
    if isinstance(value, dict):
        return 1 + sum(_structured_work(key) + _structured_work(item) for key, item in value.items())
    if isinstance(value, (list, tuple, set)):
        return 1 + sum(_structured_work(item) for item in value)
    return 1


async def _run_many_seed_crawl_work_probe(
    monkeypatch,
    *,
    seed_count: int,
    same_url: bool,
) -> tuple[list[JSReference], dict[str, int]]:
    class _OneRefPerSeedCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            yield JSReference(
                url=(
                    "https://cdn.example.test/shared.js"
                    if same_url
                    else f"{url}/app.js"
                ),
                initiator=url,
                load_context=f"{url}/page",
                method=LoadMethod.NETWORK_CAPTURE,
            )

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    seed_urls = [
        f"https://seed-{index:03d}.example.test"
        for index in range(seed_count)
    ]
    work = {
        "checkpoint_writes": 0,
        "serialized": 0,
        "coalesced": 0,
    }
    original_coalesce = orchestrator._coalesce_js_refs

    def _counted_coalesce(refs):
        work["coalesced"] += sum(1 + len(ref.provenance) for ref in refs)
        return original_coalesce(refs)

    async def _counted_checkpoint(
        stage,
        seeds,
        js_refs=None,
        assets=None,
        findings=None,
        stage_state=None,
    ):
        del stage, seeds, assets, findings
        work["checkpoint_writes"] += 1
        work["serialized"] += _structured_work(stage_state or {})
        work["serialized"] += sum(
            1 + len(ref.provenance) for ref in (js_refs or [])
        )

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _OneRefPerSeedCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )
    monkeypatch.setattr(orchestrator, "_coalesce_js_refs", _counted_coalesce)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _counted_checkpoint)

    refs = await orchestrator._stage_crawl(seed_urls)
    return refs, work


@pytest.mark.asyncio
@pytest.mark.parametrize("same_url", [False, True])
async def test_crawl_checkpoint_work_is_bounded_across_100_seeds(
    monkeypatch,
    same_url,
):
    refs, work = await _run_many_seed_crawl_work_probe(
        monkeypatch,
        seed_count=100,
        same_url=same_url,
    )

    assert len(refs) == (1 if same_url else 100)
    assert sum(len(ref.provenance) for ref in refs) == 100
    assert work["checkpoint_writes"] <= 12
    assert work["serialized"] <= 100 * 30
    assert work["coalesced"] <= 100 * 40


@pytest.mark.asyncio
async def test_crawl_checkpoint_work_is_bounded_for_fine_grained_page_progress(
    monkeypatch,
):
    count = 128

    class _FineProgressCollector(_FakeCollector):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.on_page_complete = None

        async def collect(self, url, scope):
            del scope
            visited: list[str] = []
            for index in range(count):
                page_url = f"{url}/page-{index:03d}"
                visited.append(page_url)
                yield JSReference(url=f"{url}/asset-{index:03d}.js")
                assert self.on_page_complete is not None
                await self.on_page_complete(
                    {
                        "visited_urls": list(visited),
                        "pending_pages": [
                            {"url": f"{url}/page-{index + 1:03d}", "depth": 1}
                        ],
                    }
                )

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=2, use_headless=False))
    )
    work = {"checkpoint_writes": 0, "serialized": 0, "merged": 0}
    original_merge = orchestrator._merge_runtime_checkpoint_evidence

    def _counted_merge(state):
        work["merged"] += _structured_work(state)
        return original_merge(state)

    async def _counted_checkpoint(
        stage,
        seeds,
        js_refs=None,
        assets=None,
        findings=None,
        stage_state=None,
    ):
        del stage, seeds, assets, findings
        work["checkpoint_writes"] += 1
        work["serialized"] += _structured_work(stage_state or {})
        work["serialized"] += sum(
            1 + len(ref.provenance) for ref in (js_refs or [])
        )

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.MultiPageStaticCollector",
        _FineProgressCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )
    monkeypatch.setattr(
        orchestrator,
        "_merge_runtime_checkpoint_evidence",
        _counted_merge,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _counted_checkpoint)

    refs = await orchestrator._stage_crawl(["https://example.test"])

    assert len(refs) == count
    assert work["checkpoint_writes"] <= 12
    assert work["serialized"] <= count * 40
    assert work["merged"] <= count * 20


@pytest.mark.asyncio
async def test_resource_alias_keeps_captured_body_and_all_provenance(monkeypatch):
    javascript = f'const stripeSecret = "{FAKE_STRIPE_LIVE}";'.encode()

    class _AliasStaticCollector(_FakeCollector):
        async def collect(self, url, scope):
            del url, scope
            yield JSReference(
                url="https://EXAMPLE.test:443/app.js#static",
                initiator="https://example.test/",
                load_context="https://example.test/static",
            )

    class _AliasManifestCollector(_FakeCollector):
        async def collect(self, url, scope):
            del url, scope
            yield JSReference(
                url="https://example.test/app.js#manifest",
                initiator="https://example.test/asset-manifest.json",
                load_context="https://example.test/asset-manifest.json",
                method=LoadMethod.MANIFEST,
                captured_content=javascript,
            )

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _AliasStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        _AliasManifestCollector,
    )

    refs = await orchestrator._crawl_url("https://example.test")

    assert len(refs) == 1
    assert refs[0].captured_content is None
    assert refs[0].body_ref is not None
    assert orchestrator._artifact_store is not None
    assert (
        await orchestrator._artifact_store.get_js_exact(
            refs[0].body_ref.sha256,
            refs[0].body_ref.plaintext_size,
        )
        == javascript
    )
    assert {item.url for item in refs[0].provenance} == {
        "https://EXAMPLE.test:443/app.js#static",
        "https://example.test/app.js#manifest",
    }
    asset = await orchestrator._build_spooled_asset(refs[0])
    assert asset.content == javascript
    parsed = parse_js(asset.content.decode("utf-8"))
    assert parsed.success
    ir = build_ir(parsed.ast, asset.url, asset.content_hash)
    context = AnalysisContext(
        file_url=asset.url,
        file_hash=asset.content_hash,
        source_content=asset.content.decode("utf-8"),
    )
    engine = RuleEngine()
    engine.register_defaults()
    assert any(
        finding.extracted_value == FAKE_STRIPE_LIVE
        for finding in engine.analyze(ir, context)
    )


@pytest.mark.asyncio
async def test_historical_cache_collision_does_not_merge_trailing_slash_resources(
    monkeypatch,
):
    class _TrailingSlashCollector(_FakeCollector):
        async def collect(self, url, scope):
            del url, scope
            yield JSReference(
                url="https://example.test/a.js",
                captured_content=b"const left = 1;",
            )
            yield JSReference(
                url="https://example.test/a.js/",
                captured_content=b"const right = 2;",
            )

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _TrailingSlashCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    refs = await orchestrator._crawl_url("https://example.test")

    assert orchestrator._artifact_store is not None
    restored = [
        (
            ref.url,
            (
                await orchestrator._artifact_store.get_js_exact(
                    ref.body_ref.sha256,
                    ref.body_ref.plaintext_size,
                )
                if ref.body_ref is not None
                else None
            ),
        )
        for ref in refs
    ]
    assert restored == [
        ("https://example.test/a.js", b"const left = 1;"),
        ("https://example.test/a.js/", b"const right = 2;"),
    ]


@pytest.mark.asyncio
async def test_historical_cache_collision_keeps_cross_seed_trailing_slash_resources(
    monkeypatch,
):
    class _CrossSeedCollector(_FakeCollector):
        async def collect(self, url, scope):
            del scope
            suffix = "/" if url.endswith("two.test") else ""
            yield JSReference(
                url=f"https://cdn.example.test/a.js{suffix}",
                captured_content=f"const seed = {url!r};".encode(),
                initiator=url,
            )

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        _CrossSeedCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    refs = await orchestrator._stage_crawl(
        ["https://one.test", "https://two.test"]
    )

    assert [ref.url for ref in refs] == [
        "https://cdn.example.test/a.js",
        "https://cdn.example.test/a.js/",
    ]


@pytest.mark.asyncio
async def test_completed_crawl_checkpoint_clears_persisted_nested_frontier(tmp_path):
    config = Config(crawler=CrawlerConfig(max_depth=2, use_headless=False))
    config.cache_dir = tmp_path
    config.job_id = "stale-crawl-frontier"
    config.resume = True
    seed = "https://example.test"
    orchestrator = Orchestrator(config)

    await orchestrator._store_checkpoint(
        "",
        [seed],
        stage_state={
            "crawl_complete_seeds": [],
            "crawl_complete_seed_phases": {},
            "crawl_seed_phase_states": {
                seed: {
                    "static": {
                        "pending_pages": [{"url": f"{seed}/next", "depth": 1}]
                    }
                }
            },
            "crawl_in_progress_seed": seed,
            "crawl_in_progress_phase": "static",
            "crawl_in_progress_ref_count": 1,
            "download_complete_urls": ["https://unrelated.test/app.js"],
        },
    )
    await orchestrator._store_checkpoint(
        "",
        [seed],
        stage_state={
            "crawl_complete_seeds": [seed],
            "crawl_complete_seed_phases": {},
        },
    )

    reloaded = Orchestrator(config)
    checkpoint = await reloaded._load_checkpoint([seed])

    assert checkpoint is not None
    assert checkpoint.stage_state["crawl_complete_seeds"] == [seed]
    assert "crawl_seed_phase_states" not in checkpoint.stage_state
    assert "crawl_in_progress_seed" not in checkpoint.stage_state
    assert checkpoint.stage_state["download_complete_urls"] == [
        "https://unrelated.test/app.js"
    ]
    assert not reloaded._checkpoint_has_pending_crawl_frontier(
        checkpoint.stage_state
    )


def test_pending_crawl_frontier_ignores_completed_seeds_and_phases():
    orchestrator = Orchestrator(Config())
    seed = "https://example.test"
    stale_state = {
        "crawl_complete_seeds": [seed],
        "crawl_complete_seed_phases": {},
        "crawl_seed_phase_states": {
            seed: {
                "static": {
                    "pending_pages": [{"url": f"{seed}/next", "depth": 1}]
                }
            }
        },
    }
    stale_phase = {
        "crawl_complete_seeds": [],
        "crawl_complete_seed_phases": {seed: ["static"]},
        "crawl_seed_phase_states": {
            seed: {
                "static": {
                    "pending_pages": [{"url": f"{seed}/next", "depth": 1}]
                }
            }
        },
    }

    assert not orchestrator._checkpoint_has_pending_crawl_frontier(stale_state)
    assert not orchestrator._checkpoint_has_pending_crawl_frontier(stale_phase)


@pytest.mark.asyncio
async def test_headless_phase_checkpoint_failure_survives_iterator_cleanup(
    monkeypatch,
):
    callback_failure = RuntimeError("ref checkpoint failed")
    cleanup_failure = RuntimeError("iterator cleanup failed")
    teardown_failure = RuntimeError("collector teardown failed")
    callback_calls = 0

    class _CleanupFailingIterator:
        def __init__(self):
            self._yielded = False

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._yielded:
                self._yielded = True
                return JSReference(url="https://example.test/headless.js")
            await asyncio.Future()
            raise AssertionError("unreachable")

        async def aclose(self):
            raise cleanup_failure

    class _CleanupFailingHeadless(_FakeCollector):
        async def __aexit__(self, exc_type, exc_val, exc_tb):
            del exc_type, exc_val, exc_tb
            raise teardown_failure

        def collect(self, url, scope):
            del url, scope
            return _CleanupFailingIterator()

    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        FakeStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        _CleanupFailingHeadless,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    async def _ref_callback(phase, refs, completed):
        nonlocal callback_calls
        del refs, completed
        if phase == "headless":
            callback_calls += 1
            raise callback_failure

    with pytest.raises(RuntimeError) as raised:
        await orchestrator._crawl_url(
            "https://example.test",
            on_ref_discovered=_ref_callback,
        )

    assert raised.value is callback_failure
    assert callback_calls == 1
    assert not any(
        issue.code == "headless_crawl_failed"
        for issue in orchestrator._completeness_issues
    )


@pytest.mark.asyncio
async def test_headless_phase_checkpoint_failure_is_not_swallowed(monkeypatch):
    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=True))
    )
    failure = RuntimeError("phase checkpoint failed")
    calls = 0

    async def _phase_callback(phase, refs, completed):
        nonlocal calls
        del refs, completed
        if phase == "headless":
            calls += 1
            raise failure

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.StaticCollector",
        FakeStaticCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.HeadlessCollector",
        FakeHeadlessCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    with pytest.raises(RuntimeError) as raised:
        await orchestrator._crawl_url(
            "https://example.test",
            on_phase_complete=_phase_callback,
        )

    assert raised.value is failure
    assert calls == 1
    assert not any(
        issue.code == "headless_crawl_failed"
        for issue in orchestrator._completeness_issues
    )


@pytest.mark.asyncio
async def test_multipage_hard_death_replays_from_authenticated_geometric_frontier(
    monkeypatch,
    tmp_path,
):
    class _HardProcessDeath(BaseException):
        pass

    class _ResumableFineProgressCollector(_FakeCollector):
        first_run = True
        loaded_states: list[dict] = []

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.on_page_complete = None
            self.next_index = 0

        def load_resume_state(self, state):
            type(self).loaded_states.append(dict(state))
            self.next_index = int(state.get("next_index", 0))

        def export_resume_state(self):
            return {"next_index": self.next_index}

        async def collect(self, url, scope):
            del scope
            for index in range(self.next_index, 8):
                yield JSReference(
                    url=f"{url}/asset-{index}.js",
                    initiator=f"{url}/page-{index}",
                )
                self.next_index = index + 1
                assert self.on_page_complete is not None
                await self.on_page_complete(
                    {
                        "next_index": self.next_index,
                        "pending_pages": [
                            {"url": f"{url}/page-{self.next_index}", "depth": 1}
                        ],
                    }
                )
                if type(self).first_run and index == 4:
                    type(self).first_run = False
                    raise _HardProcessDeath

    config = Config(crawler=CrawlerConfig(max_depth=2, use_headless=False))
    config.cache_dir = tmp_path
    config.job_id = "multipage-geometric-replay"
    config.resume = True
    seed = "https://example.test"
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.MultiPageStaticCollector",
        _ResumableFineProgressCollector,
    )
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.ManifestCollector",
        FakeManifestCollector,
    )

    first = Orchestrator(config)
    with pytest.raises(_HardProcessDeath):
        await first._stage_crawl([seed])

    assert first._finding_store is not None
    crashed = await first._finding_store.get_checkpoint()
    assert crashed is not None
    assert [ref.url for ref in crashed.js_refs] == [
        f"{seed}/asset-{index}.js" for index in range(4)
    ]
    static_state = (
        crashed.stage_state["crawl_seed_phase_states"][seed]["static"]
    )
    assert static_state["next_index"] == 4

    resumed = Orchestrator(config)
    checkpoint = await resumed._load_checkpoint([seed])
    assert checkpoint is not None
    refs = await resumed._stage_crawl(
        [seed],
        existing_refs=list(checkpoint.js_refs),
        completed_seeds=set(
            checkpoint.stage_state.get("crawl_complete_seeds", [])
        ),
        completed_seed_phases={
            url: set(phases)
            for url, phases in checkpoint.stage_state.get(
                "crawl_complete_seed_phases",
                {},
            ).items()
        },
        partial_seed_phase_states=resumed._parse_crawl_phase_states(
            checkpoint.stage_state.get("crawl_seed_phase_states", {})
        ),
    )

    assert [ref.url for ref in refs] == [
        f"{seed}/asset-{index}.js" for index in range(8)
    ]
    assert _ResumableFineProgressCollector.loaded_states[-1]["next_index"] == 4


def _ref_variant_projection(refs: list[JSReference]) -> list[tuple]:
    return [
        (
            ref.url,
            ref.captured_content,
            ref.inline_content,
            tuple(
                (
                    item.url,
                    item.initiator,
                    item.load_context,
                    item.method.value,
                )
                for item in ref.provenance
            ),
        )
        for ref in refs
    ]


@pytest.mark.parametrize("reverse_order", [False, True])
def test_same_resource_distinct_captured_bodies_remain_analysis_variants(
    reverse_order,
):
    shared_url = "https://example.test/app.js"
    benign = JSReference(
        url=shared_url,
        initiator="https://example.test/route-a",
        load_context="https://example.test/route-a",
        method=LoadMethod.NETWORK_CAPTURE,
        captured_content=b'const endpoint = "/api/a";',
    )
    secret = JSReference(
        url=shared_url,
        initiator="https://example.test/route-z",
        load_context="https://example.test/route-z",
        method=LoadMethod.NETWORK_CAPTURE,
        captured_content=f'const key = "{FAKE_STRIPE_LIVE}";'.encode(),
    )
    identical_secret = secret.model_copy(
        update={
            "initiator": "https://example.test/route-y",
            "load_context": "https://example.test/route-y",
        },
        deep=True,
    )
    bodyless = JSReference(
        url="https://EXAMPLE.test:443/app.js#static",
        initiator="https://example.test/",
        load_context="https://example.test/",
    )
    refs = [benign, secret, identical_secret, bodyless]
    if reverse_order:
        refs.reverse()

    orchestrator = Orchestrator(Config())
    coalesced = orchestrator._coalesce_js_refs(refs)

    assert len(coalesced) == 3
    assert {ref.captured_content for ref in coalesced} == {
        None,
        benign.captured_content,
        secret.captured_content,
    }
    secret_variant = next(
        ref for ref in coalesced if ref.captured_content == secret.captured_content
    )
    assert {item.load_context for item in secret_variant.provenance} == {
        "https://example.test/route-y",
        "https://example.test/route-z",
    }
    canonical = Orchestrator(Config())._coalesce_js_refs(
        [benign, secret, identical_secret, bodyless]
    )
    assert _ref_variant_projection(coalesced) == _ref_variant_projection(canonical)


def test_single_captured_variant_absorbs_bodyless_resource_aliases():
    captured = JSReference(
        url="https://example.test/app.js",
        initiator="https://example.test/runtime",
        captured_content=b"const captured = true;",
        method=LoadMethod.NETWORK_CAPTURE,
    )
    bodyless = JSReference(
        url="https://EXAMPLE.test:443/app.js#static",
        initiator="https://example.test/static",
    )
    orchestrator = Orchestrator(Config())

    refs = orchestrator._coalesce_js_refs([bodyless, captured])

    assert len(refs) == 1
    assert refs[0].captured_content == captured.captured_content
    assert {item.url for item in refs[0].provenance} == {
        bodyless.url,
        captured.url,
    }


@pytest.mark.asyncio
async def test_restored_same_url_variants_keep_exact_provenance(
    monkeypatch,
    tmp_path,
):
    shared_url = "https://example.test/app.js"
    bodies = [b"const routeA = true;", b"const routeB = true;"]
    contexts = [
        "https://example.test/route-a",
        "https://example.test/route-b",
    ]
    refs = [
        JSReference(
            url=shared_url,
            initiator=context,
            load_context=context,
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=body,
        )
        for body, context in zip(bodies, contexts, strict=True)
    ]
    assets = []
    for body, context in zip(bodies, contexts, strict=True):
        asset = JSAsset(
            url=shared_url,
            content=body,
            initiator=context,
            load_context=context,
            load_method=LoadMethod.NETWORK_CAPTURE,
            provenance=[
                AssetProvenance(
                    url=shared_url,
                    initiator=context,
                    load_context=context,
                    method=LoadMethod.NETWORK_CAPTURE,
                )
            ],
        )
        asset.compute_hash()
        assets.append(asset)
    orchestrator = Orchestrator(
        Config(
            cache_dir=tmp_path,
            job_id="restored-variant-provenance",
            crawler=CrawlerConfig(
                max_depth=0,
                use_headless=False,
                max_js_files=10,
            ),
        )
    )
    orchestrator._seed_urls = ["https://example.test"]

    async def _noop(*args, **kwargs):
        del args, kwargs

    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)
    completed_ref_keys = {
        orchestrator._download_ref_identity(ref)
        for ref in refs
    }

    restored = await orchestrator._stage_download(
        refs,
        assets,
        completed_ref_keys,
    )

    assert len(restored) == 2
    provenance_by_hash = {
        asset.content_hash: {
            item.load_context
            for item in asset.provenance
        }
        for asset in restored
    }
    assert provenance_by_hash == {
        hashlib.sha256(body).hexdigest(): {context}
        for body, context in zip(bodies, contexts, strict=True)
    }


@pytest.mark.asyncio
async def test_legacy_url_completion_replays_ambiguous_same_url_variants(
    monkeypatch,
    tmp_path,
):
    shared_url = "https://example.test/app.js"
    bodies = [b"const first = true;", b"const second = true;"]
    refs = [
        JSReference(
            url=shared_url,
            initiator=f"https://example.test/route-{index}",
            load_context=f"https://example.test/route-{index}",
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=body,
        )
        for index, body in enumerate(bodies)
    ]
    existing = JSAsset(
        url=shared_url,
        content=bodies[0],
        initiator=refs[0].initiator,
        load_context=refs[0].load_context,
        load_method=LoadMethod.NETWORK_CAPTURE,
        provenance=[
            AssetProvenance(
                url=shared_url,
                initiator=refs[0].initiator,
                load_context=refs[0].load_context,
                method=LoadMethod.NETWORK_CAPTURE,
            )
        ],
    )
    existing.compute_hash()
    orchestrator = Orchestrator(
        Config(
            cache_dir=tmp_path,
            job_id="legacy-ambiguous-variant",
            crawler=CrawlerConfig(
                max_depth=0,
                use_headless=False,
                max_js_files=10,
            ),
        )
    )
    orchestrator._seed_urls = ["https://example.test"]

    async def _noop(*args, **kwargs):
        del args, kwargs

    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)

    restored = await orchestrator._stage_download(
        refs,
        [existing],
        {shared_url},
    )

    assert {asset.content for asset in restored} == set(bodies)


@pytest.mark.asyncio
async def test_download_preserves_same_url_body_variants_and_resume_work_keys(
    monkeypatch,
    tmp_path,
):
    shared_url = "https://example.test/app.js"
    sources = [
        b'const endpoint = "/api/a";',
        f'const key = "{FAKE_STRIPE_LIVE}";'.encode(),
    ]
    refs = [
        JSReference(
            url=shared_url,
            initiator=f"https://example.test/route-{index}",
            load_context=f"https://example.test/route-{index}",
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=source,
        )
        for index, source in enumerate(sources)
    ]
    config = Config(
        cache_dir=tmp_path,
        job_id="same-url-content-variants",
        crawler=CrawlerConfig(
            max_depth=0,
            use_headless=False,
            max_js_files=10,
        ),
    )
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.test"]

    async def _noop(*args, **kwargs):
        del args, kwargs

    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)

    assets = await orchestrator._stage_download(refs)

    assert {asset.content for asset in assets} == set(sources)
    findings = []
    for asset in assets:
        parsed = parse_js(asset.content.decode("utf-8"))
        assert parsed.success
        ir = build_ir(parsed.ast, asset.url, asset.content_hash)
        context = AnalysisContext(
            file_url=asset.url,
            file_hash=asset.content_hash,
            source_content=asset.content.decode("utf-8"),
        )
        engine = RuleEngine()
        engine.register_defaults()
        findings.extend(engine.analyze(ir, context))
    assert any(
        finding.extracted_value == FAKE_STRIPE_LIVE
        and finding.evidence.file_hash
        == next(
            asset.content_hash
            for asset in assets
            if asset.content == sources[1]
        )
        for finding in findings
    )
    state = orchestrator._download_stage_state
    assert state["download_complete_ref_keys_version"] == 1
    assert len(state["download_complete_ref_keys"]) == 2
    assert "download_complete_urls" not in state

    resumed = await orchestrator._stage_download(
        refs,
        assets,
        set(state["download_complete_ref_keys"]),
    )
    assert [
        (asset.url, asset.content_hash, asset.content)
        for asset in resumed
    ] == [
        (asset.url, asset.content_hash, asset.content)
        for asset in assets
    ]


@pytest.mark.asyncio
async def test_max_js_files_retains_captured_variants_before_bodyless_alias(
    monkeypatch,
    tmp_path,
):
    shared_url = "https://example.test/app.js"
    bodyless = JSReference(url=shared_url, initiator="static")
    captured = [
        JSReference(
            url=shared_url,
            initiator=f"route-{index}",
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=f"const variant = {index};".encode(),
        )
        for index in range(2)
    ]
    orchestrator = Orchestrator(
        Config(
            cache_dir=tmp_path,
            job_id="variant-budget-order",
            crawler=CrawlerConfig(
                max_depth=0,
                use_headless=False,
                max_js_files=2,
            ),
        )
    )
    orchestrator._seed_urls = ["https://example.test"]

    async def _noop(*args, **kwargs):
        del args, kwargs

    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)

    assets = await orchestrator._stage_download([bodyless, *captured])

    assert {asset.content for asset in assets} == {
        ref.captured_content for ref in captured
    }
    issue = next(
        issue
        for issue in orchestrator._completeness_issues
        if issue.code == "max_js_files_reached"
    )
    assert issue.affected_count == 1


@pytest.mark.asyncio
async def test_download_hard_death_resumes_remaining_same_url_body_variant(
    monkeypatch,
    tmp_path,
):
    class _HardProcessDeath(BaseException):
        pass

    shared_url = "https://example.test/app.js"
    sources = [
        b'const endpoint = "/api/a";',
        f'const key = "{FAKE_STRIPE_LIVE}";'.encode(),
    ]
    refs = [
        JSReference(
            url=shared_url,
            initiator=f"https://example.test/route-{index}",
            load_context=f"https://example.test/route-{index}",
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=source,
        )
        for index, source in enumerate(sources)
    ]
    config = Config(
        cache_dir=tmp_path,
        job_id="same-url-variant-download-replay",
        resume=True,
        crawler=CrawlerConfig(
            max_depth=0,
            use_headless=False,
            max_js_files=10,
        ),
    )
    first = Orchestrator(config)
    first._seed_urls = ["https://example.test"]
    original_store = first._store_checkpoint
    persisted_once = False

    async def _crash_after_first_variant(*args, **kwargs):
        nonlocal persisted_once
        await original_store(*args, **kwargs)
        assets = kwargs.get("assets") or []
        if len(assets) == 1 and not persisted_once:
            persisted_once = True
            raise _HardProcessDeath

    monkeypatch.setattr(first, "_store_checkpoint", _crash_after_first_variant)

    with pytest.raises(_HardProcessDeath):
        await first._stage_download([ref.model_copy(deep=True) for ref in refs])

    assert first._finding_store is not None
    crashed = await first._finding_store.get_checkpoint()
    assert crashed is not None
    assert len(crashed.asset_hashes) == 1
    assert crashed.stage_state["download_complete_ref_keys_version"] == 1
    assert len(crashed.stage_state["download_complete_ref_keys"]) == 1

    resumed = Orchestrator(config)
    resumed._seed_urls = ["https://example.test"]
    checkpoint = await resumed._load_checkpoint(resumed._seed_urls)
    assert checkpoint is not None
    existing_assets = await resumed._restore_assets(checkpoint.asset_hashes)
    assets = await resumed._stage_download(
        [ref.model_copy(deep=True) for ref in refs],
        existing_assets,
        set(checkpoint.stage_state["download_complete_ref_keys"]),
    )

    assert {asset.content for asset in assets} == set(sources)
    secret_asset = next(asset for asset in assets if asset.content == sources[1])
    parsed = parse_js(secret_asset.content.decode("utf-8"))
    assert parsed.success
    ir = build_ir(parsed.ast, secret_asset.url, secret_asset.content_hash)
    context = AnalysisContext(
        file_url=secret_asset.url,
        file_hash=secret_asset.content_hash,
        source_content=secret_asset.content.decode("utf-8"),
    )
    engine = RuleEngine()
    engine.register_defaults()
    assert any(
        finding.extracted_value == FAKE_STRIPE_LIVE
        and finding.evidence.file_hash == secret_asset.content_hash
        for finding in engine.analyze(ir, context)
    )
