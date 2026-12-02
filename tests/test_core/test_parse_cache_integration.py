"""Offline checks for protected ParseResult reuse in real worker entry points."""

import asyncio
import hashlib

import pytest

from bundleInspector.config import Config
from bundleInspector.core import asset_analysis
from bundleInspector.core import local_asset_execution as local
from bundleInspector.core import parse_cache_runtime as runtime
from bundleInspector.core import remote_asset_lifetime as remote
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.core.parse_cache_runtime import (
    CachedWorkerParser,
    bind_parser_asset,
    worker_parser,
)
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser import js_parser, tree_sitter_backend
from bundleInspector.parser.js_parser import JSParser, ParseResult
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import JSAsset


def _config(tmp_path, *, enabled=True, execution="isolated"):
    return Config(cache_dir=tmp_path, performance={
        "execution": execution, "parse_cache_enabled": enabled,
    })


def _asset(content=b'fetch("/api/generated");'):
    return JSAsset(
        id="cache-asset", url="https://example.test/bundle.js", content=content,
        content_hash=hashlib.sha256(content).hexdigest(), size=len(content),
    )


def _signature(findings):
    return [finding.model_dump(exclude={"id", "created_at"}) for finding in findings]


def _observe_cache(monkeypatch):
    from bundleInspector.storage.parse_cache import ProtectedParseCache

    observed = []
    original = ProtectedParseCache.get

    def read(self, identity):
        result = original(self, identity)
        observed.append((identity, result is not None))
        return result

    monkeypatch.setattr(ProtectedParseCache, "get", read)
    return observed


def test_remote_parse_seeds_analysis_and_virtual_source_reuse(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = _config(tmp_path)
    path = tmp_path / "artifacts"
    observed = _observe_cache(monkeypatch)
    source_map = SourceMapInfo(
        url=None, content=None, is_inline=True, sources=["original.js"],
        sources_content=['fetch("/api/original");'], mappings="",
    )

    asset_analysis.init_worker(_config(tmp_path, enabled=False))
    expected = asset_analysis.analyze_asset_task_with_telemetry(
        (0, _asset(), None, source_map, config),
    )
    parsing.initialize_remote_parse_worker(config, path)
    summary = parsing.parse_remote_asset_task(parsing._request(0, _asset()))
    assert summary.success and summary.ast_persisted
    assert [hit for _, hit in observed] == [False]

    remote.initialize_remote_analysis_worker(config, path)
    cold = remote.analyze_remote_referenced_asset(remote.RemoteAnalysisRequest(
        (0, _asset(), None, source_map, config), None,
    ))
    warm = remote.analyze_remote_referenced_asset(remote.RemoteAnalysisRequest(
        (0, _asset(), None, source_map, config), None,
    ))
    assert [hit for _, hit in observed] == [False, True, False, True, True]
    assert cold[:5] == warm[:5] == expected[:5]
    assert _signature(cold[5]) == _signature(warm[5]) == _signature(expected[5])
    assert cold[6:] == warm[6:] == expected[6:]
    assert asset_analysis._ANALYZER.ir_builder._current_ir is None


def test_local_worker_reuses_parse_with_same_diagnostics_and_findings(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = _config(tmp_path)
    observed = _observe_cache(monkeypatch)
    outcomes = []
    for _ in range(2):
        local.initialize_local_asset_worker(config, tmp_path / "artifacts")
        asset = _asset()
        asset.parse_errors = ["normalization diagnostic", "normalization diagnostic"]
        outcomes.append(local.analyze_local_asset_task((0, asset, None, None)))
    cold, warm = outcomes
    assert [hit for _, hit in observed] == [False, True]
    assert cold.analyzed and warm.analyzed and cold.ast_persisted and warm.ast_persisted
    assert cold.parse_errors == warm.parse_errors == [
        "normalization diagnostic", "normalization diagnostic",
    ]
    assert cold.parser_used == warm.parser_used and cold.ast_hash == warm.ast_hash
    assert _signature(cold.findings) == _signature(warm.findings)


def test_source_language_options_and_budget_changes_miss(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = _config(tmp_path)
    parser = worker_parser(config, ArtifactStore(tmp_path / "artifacts"))
    assert type(parser) is CachedWorkerParser
    observed = _observe_cache(monkeypatch)
    asset = _asset()

    def parse(candidate, hint=None):
        with bind_parser_asset(parser, candidate):
            return parser.parse(candidate.content.decode(), language_hint=hint)

    parse(asset)
    parse(asset)
    parse(asset, "javascript")
    config.parser.tolerant = False
    parse(asset)
    monkeypatch.setattr(JSParser, "MAX_STRING_LENGTH", JSParser.MAX_STRING_LENGTH - 1)
    parse(asset)
    parse(asset.model_copy(update={"content_hash": "f" * 64, "normalized_hash": asset.content_hash}))
    parse(_asset(b'fetch("/api/changed");'))
    assert [hit for _, hit in observed] == [False, True, False, False, False, False, False]


def test_label_unicode_dependency_change_misses_existing_cache(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = _config(tmp_path)
    store = ArtifactStore(tmp_path / "artifacts")
    asset = _asset(b"outer: while (running) { break outer; }")
    reads = _observe_cache(monkeypatch)
    version = runtime.importlib.metadata.version

    def parse():
        parser = worker_parser(config, store)
        with bind_parser_asset(parser, asset):
            return parser.parse(asset.content.decode(), language_hint="javascript")

    cold = parse()
    assert cold.completeness == "complete" and parse() == cold
    monkeypatch.setattr(
        runtime.importlib.metadata, "version",
        lambda pkg: "test-version" if pkg == "regex" else version(pkg),
    )
    assert parse() == cold
    assert [hit for _, hit in reads] == [False, True, False]


def test_noninteger_parser_budget_never_reuses_a_different_limit(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    parser = worker_parser(_config(tmp_path), ArtifactStore(tmp_path / "artifacts"))
    asset = _asset(b'const value: string = "privateMarker"; fetch(value);')
    source = asset.content.decode()
    reads = _observe_cache(monkeypatch)
    results = []

    for limit in (500_000.0, 1.0):
        monkeypatch.setattr(tree_sitter_backend, "MAX_CONVERTED_NODES", limit)
        expected = JSParser().parse(source, language_hint="typescript")
        with bind_parser_asset(parser, asset):
            parsed = parser.parse(source, language_hint="typescript")
        assert parsed == expected
        results.append(parsed)

    assert not results[0].partial and results[1].partial
    assert not reads
    assert list((tmp_path / "artifacts" / "ast").glob("*.pcache")) == []


@pytest.mark.parametrize("phase,error", [
    ("get", OSError("cache unavailable")),
    ("put", ValueError("cache validation failed")),
    ("get", MemoryError()),
    ("put", asyncio.CancelledError()),
])
def test_cache_failure_uses_native_parse_or_propagates_resource_stop(
    tmp_path, monkeypatch, phase, error,
):
    from bundleInspector.storage.parse_cache import ProtectedParseCache

    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = _config(tmp_path)
    parser = worker_parser(config, ArtifactStore(tmp_path / "artifacts"))
    assert type(parser) is CachedWorkerParser

    def fail(*_args):
        raise error

    monkeypatch.setattr(ProtectedParseCache, phase, fail)
    asset = _asset()
    with bind_parser_asset(parser, asset):
        if isinstance(error, (MemoryError, asyncio.CancelledError)):
            with pytest.raises(type(error)) as caught:
                parser.parse(asset.content.decode())
            assert caught.value is error
        else:
            result = parser.parse(asset.content.decode())
            expected = JSParser().parse(asset.content.decode())
            assert result == expected


def test_unknown_parser_and_legacy_modes_never_consume_cache(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    artifacts = ArtifactStore(tmp_path / "artifacts")
    for config in (_config(tmp_path, enabled=False), _config(tmp_path, execution="legacy")):
        assert type(worker_parser(config, artifacts)) is JSParser

    sentinel = ParseResult(False, None, ["custom parser"], False, "fixture", "failed")

    class CustomParser(JSParser):
        def parse(self, *_args, **_kwargs):
            return sentinel

    calls = []

    class ForbiddenCache:
        def get(self, *_args):
            calls.append(True)
            raise AssertionError("unknown parser must bypass reuse")

        put = get

    parser = CachedWorkerParser(CustomParser(), _config(tmp_path), ForbiddenCache())
    asset = _asset()
    with bind_parser_asset(parser, asset):
        assert parser.parse(asset.content.decode()) is sentinel
    assert calls == []


def test_transient_fallback_and_patched_backend_cannot_reuse(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    asset = _asset()
    fallback = JSParser().parse(asset.content.decode())
    assert fallback.parser_used == "esprima"
    reads, writes = [], []

    class PreviousFallbackCache:
        def get(self, identity):
            reads.append(identity)
            return fallback

        def put(self, *_args):
            writes.append(True)

    # Model a previous transient native failure under an available native engine.
    monkeypatch.setattr(runtime, "_native_identity", lambda: {"enabled": True, "available": True})
    parser = CachedWorkerParser(JSParser(), _config(tmp_path), PreviousFallbackCache())
    with bind_parser_asset(parser, asset):
        result = parser.parse(asset.content.decode())
    assert result == fallback and result is not fallback
    assert len(reads) == 1 and writes == []

    original = js_parser.esprima.parseScript
    calls = []

    def patched(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(js_parser.esprima, "parseScript", patched)
    reads.clear()
    with bind_parser_asset(parser, asset):
        assert parser.parse(asset.content.decode()).success
    assert reads == [] and writes == [] and calls == [True]
