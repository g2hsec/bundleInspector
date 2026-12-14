"""Pre-rule IR reuse preserves native AST identity, context and failure behavior."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from contextlib import contextmanager
from dataclasses import replace

import pytest

from bundleInspector.config import Config
from bundleInspector.core import ir_cache_runtime as runtime
from bundleInspector.core import performance_metrics as metrics
from bundleInspector.core.parse_cache_runtime import (
    bind_parser_source,
    ir_cache_access,
    worker_parser,
)
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.ir_cache import IR_CACHE_BACKEND
from bundleInspector.storage.parse_cache import ProtectedParseCache

SOURCE = (
    'const token = "p\\u0072ivateMarker"; '
    'function send(v) { if (v.role) { fetch("/api/a", {body: token}); } return v; } '
    'export {send};'
)


@pytest.fixture(autouse=True)
def deterministic_parser(monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)


def _inputs(tmp_path, source=SOURCE, *, enabled=True, parse_enabled=False):
    body = source.encode()
    digest = hashlib.sha256(body).hexdigest()
    config = Config(performance={
        "execution": "isolated", "ir_cache_enabled": enabled, "parse_cache_enabled": parse_enabled,
    })
    parser = worker_parser(config, ArtifactStore(tmp_path / "artifacts"))
    with bind_parser_source(parser, digest, digest, body):
        parsed = parser.parse(source)
        access = ir_cache_access(parser, parsed, source, None)
    assert parsed.success and parsed.ast
    return parsed, access, digest


@contextmanager
def _native_builds():
    calls = []
    previous = sys.getprofile()

    def observe(frame, event, _argument):
        if event == "call" and frame.f_code is IRBuilder.build.__code__:
            calls.append(True)

    sys.setprofile(observe)
    try:
        yield calls
    finally:
        sys.setprofile(previous)


def _cache_reads(monkeypatch):
    reads = []
    native = ProtectedParseCache.get

    def get(cache, identity):
        result = native(cache, identity)
        reads.append((identity, result is not None))
        return result

    monkeypatch.setattr(ProtectedParseCache, "get", get)
    return reads


def test_cold_and_warm_ir_rebind_url_hash_and_native_builder_state(tmp_path):
    parsed, access, digest = _inputs(tmp_path)
    first_builder = IRBuilder()
    collector = metrics.PerformanceCollector(mode="diagnostic")
    with metrics.activate_collector(collector), _native_builds() as builds:
        cold = runtime.build_cached_ir(first_builder, parsed, "first.js", digest, cache_access=access)
        # A new native parse object graph stands in for a restarted worker.
        warm_parsed, warm_access, _ = _inputs(tmp_path)
        warm_builder = IRBuilder()
        warm = runtime.build_cached_ir(
            warm_builder, warm_parsed, "second.js", "f" * 64, cache_access=warm_access,
        )
    expected_builder = IRBuilder()
    expected = expected_builder.build(warm_parsed.ast, "second.js", "f" * 64)
    assert len(builds) == 1
    assert warm == expected
    assert warm is not cold and warm.string_literals[0] is not cold.string_literals[0]
    assert warm_builder._current_ir is warm
    assert {key: value for key, value in vars(warm_builder).items() if key != "_current_ir"} == {
        key: value for key, value in vars(expected_builder).items() if key != "_current_ir"
    }
    assert any(literal.source_file_hash == "f" * 64 for literal in warm.string_literals)
    assert all(literal.source_file_hash in {None, digest} for literal in cold.string_literals)
    receipt = collector.finish()
    assert receipt["counter_observations"] == [{
        "scope": "protected_cache.inventory", "family": "cache", "values": {"entries": 0},
    }, {
        "scope": "protected_ir_cache.cache", "family": "cache",
        "values": {"hits": 1, "misses": 1, "bypasses": 0, "reuses": 1, "evictions": 0},
    }]
    assert "privateMarker" not in json.dumps(receipt)
    assert "_public_static_analysis_cache" not in vars(warm)


def test_argument_nodes_refer_to_current_ast_and_alias_shape_changes_key(tmp_path, monkeypatch):
    reads = _cache_reads(monkeypatch)
    parsed, access, digest = _inputs(tmp_path, 'fetch({key: "privateMarker"});')
    argument = parsed.ast["body"][0]["expression"]["arguments"][0]
    parsed.ast["shared_argument"] = argument
    first = runtime.build_cached_ir(IRBuilder(), parsed, "first.js", digest, cache_access=access)
    warm_parsed, warm_access, _ = _inputs(tmp_path, 'fetch({key: "privateMarker"});')
    current_argument = warm_parsed.ast["body"][0]["expression"]["arguments"][0]
    warm_parsed.ast["shared_argument"] = current_argument
    restored = runtime.build_cached_ir(
        IRBuilder(), warm_parsed, "second.js", digest, cache_access=warm_access,
    )
    assert [hit for _, hit in reads] == [False, True]
    assert restored.function_calls[0].arguments[0] is current_argument
    assert restored.raw_ast["shared_argument"] is current_argument
    assert first.function_calls[0].arguments[0] is argument
    assert current_argument is not argument
    # Equal values with a different alias graph must not reuse the old facts.
    warm_parsed.ast["shared_argument"] = dict(current_argument)
    changed = runtime.build_cached_ir(
        IRBuilder(), warm_parsed, "second.js", digest, cache_access=warm_access,
    )
    assert [hit for _, hit in reads] == [False, True, False]
    assert changed == IRBuilder().build(warm_parsed.ast, "second.js", digest)


@pytest.mark.parametrize("change", ["parser_identity", "order", "options", "budget", "revision"])
def test_every_ir_producer_dimension_changes_the_cache_key(tmp_path, monkeypatch, change):
    reads = _cache_reads(monkeypatch)
    parsed, access, digest = _inputs(tmp_path)
    runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    builder = IRBuilder()
    if change == "parser_identity":
        access = (access[0], replace(access[1], language="typescript"))
    elif change == "order":
        key = next(iter(parsed.ast))
        parsed.ast[key] = parsed.ast.pop(key)
    elif change == "options":
        builder = IRBuilder(extract_calls=False)
    elif change == "budget":
        monkeypatch.setattr(IRBuilder, "MAX_OCCURRENCES_PER_IDENTIFIER", 99)
    else:
        monkeypatch.setattr(runtime, "_implementation_revision", lambda: "d" * 64)
    result = runtime.build_cached_ir(builder, parsed, "same.js", digest, cache_access=access)
    assert [hit for _, hit in reads] == [False, False]
    assert reads[0][0] != reads[1][0]
    reference = IRBuilder(extract_calls=False) if change == "options" else IRBuilder()
    assert result == reference.build(parsed.ast, "same.js", digest)


def test_partial_ir_never_writes_or_hides_larger_budget_work(tmp_path, monkeypatch):
    parsed, access, digest = _inputs(tmp_path)
    with monkeypatch.context() as limited:
        # F02 §6.2: the unique-name cap is gone; the visit-depth cap is the IR's partial cause.
        limited.setattr(IRBuilder, "MAX_VISIT_DEPTH", 2)
        first = runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
        second = runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    assert first == second and first.partial and first.errors
    assert list((tmp_path / "artifacts" / "ast").glob("*.pcache")) == []
    complete = runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    assert not complete.partial and not complete.errors
    assert len(list((tmp_path / "artifacts" / "ast").glob("*.pcache"))) == 1


# F02 §6.2: MAX_UNIQUE_IDENTIFIERS no longer exists; the remaining IR budgets are covered.
@pytest.mark.parametrize("budget", ["MAX_OCCURRENCES_PER_IDENTIFIER", "MAX_VISIT_DEPTH"])
@pytest.mark.parametrize("values", [(3.0, 1.0), (True, False)])
def test_noninteger_ir_budgets_use_native_build_without_cache_reads(tmp_path, monkeypatch, budget, values):
    parsed, access, digest = _inputs(tmp_path, "value; value; value;")
    reads = _cache_reads(monkeypatch)
    results = []
    for value in values:
        monkeypatch.setattr(IRBuilder, budget, value)
        with _native_builds() as builds:
            result = runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
        assert len(builds) == 1
        assert result == IRBuilder().build(parsed.ast, "same.js", digest)
        results.append(result)
    assert not reads
    if budget == "MAX_OCCURRENCES_PER_IDENTIFIER" and type(values[0]) is float:
        assert [len(result.identifiers["value"]) for result in results] == [3, 1]


@pytest.mark.parametrize("phase,error", [
    ("get", OSError("read failed")), ("put", ValueError("write rejected")),
    ("get", MemoryError()), ("put", asyncio.CancelledError()),
])
def test_cache_errors_fall_back_and_resource_stops_propagate(tmp_path, monkeypatch, phase, error):
    parsed, access, digest = _inputs(tmp_path)

    def fail(*_args):
        raise error

    monkeypatch.setattr(access[0], phase, fail)
    if isinstance(error, (MemoryError, asyncio.CancelledError)):
        with pytest.raises(type(error)) as caught:
            runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
        assert caught.value is error
    else:
        result = runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
        assert result == IRBuilder().build(parsed.ast, "same.js", digest)


def test_custom_and_patched_builder_never_read_facts(tmp_path, monkeypatch):
    parsed, access, digest = _inputs(tmp_path)
    reads = _cache_reads(monkeypatch)

    class CustomBuilder(IRBuilder):
        def build(self, *_args):
            return "custom result"

    assert runtime.build_cached_ir(CustomBuilder(), parsed, "u", digest, cache_access=access) == "custom result"
    original = IRBuilder.build
    calls = []

    def custom(self, *args):
        calls.append(True)
        return original(self, *args)

    monkeypatch.setattr(IRBuilder, "build", custom)
    result = runtime.build_cached_ir(IRBuilder(), parsed, "u", digest, cache_access=access)
    assert calls == [True] and not reads and not result.partial


def test_ir_only_does_not_touch_parse_entries_and_disabled_mode_is_native(tmp_path, monkeypatch):
    reads = _cache_reads(monkeypatch)
    for _ in range(2):
        parsed, access, digest = _inputs(tmp_path)
        runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    assert [identity.parser_backend for identity, _ in reads] == [IR_CACHE_BACKEND] * 2
    assert [hit for _, hit in reads] == [False, True]
    parsed, access, digest = _inputs(tmp_path, enabled=False)
    assert access is None
    with _native_builds() as builds:
        runtime.build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    assert len(builds) == 1 and len(reads) == 2
