"""IR facts use existing authenticated quotas and reject malformed cache data."""

import json

import pytest

from bundleInspector.core.ir_cache_runtime import build_cached_ir
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.parse_cache import ProtectedParseCache, _bounded_json, _encode_graph
from tests.test_core.test_ir_cache_runtime import _cache_reads, _inputs


def test_ir_facts_stay_encrypted_and_cannot_cross_artifact_keys(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    reads = _cache_reads(monkeypatch)
    parsed, access, digest = _inputs(tmp_path)
    build_cached_ir(IRBuilder(), parsed, "private-owner.js", digest, cache_access=access)
    identity = reads[0][0]
    path = access[0]._path(identity)
    sealed = path.read_bytes()
    assert b"privateMarker" not in sealed and b"private-owner.js" not in sealed
    payload = access[0].get(identity)
    assert "private-owner.js" not in str(payload.ast)
    assert "source_file_hash" not in str(payload.ast)
    assert "raw_ast" not in payload.ast["facts"]
    other = ProtectedParseCache(ArtifactStore(tmp_path / "other-job"))
    other_path = other._path(identity)
    other_path.write_bytes(sealed)
    assert other.get(identity) is None
    assert other_path.read_bytes() == sealed


@pytest.mark.parametrize("fault", ["tampered", "ast_reference", "source_binding", "extra_field", "schema"])
def test_invalid_cached_ir_falls_back_without_repairing_or_trusting_it(tmp_path, monkeypatch, fault):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    reads = _cache_reads(monkeypatch)
    parsed, access, digest = _inputs(tmp_path)
    build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    cache, identity = access[0], reads[0][0]
    path = cache._path(identity)
    sealed = path.read_bytes()
    if fault == "tampered":
        damaged = sealed[:-1] + bytes([sealed[-1] ^ 1])
    else:
        payload = cache.get(identity)
        if fault == "ast_reference":
            payload.ast["facts"]["function_calls"][0]["arguments"] = [("ast", 0)]
        elif fault == "source_binding":
            payload.ast["facts"]["string_literals"][0]["bind_source_hash"] = False
        elif fault == "extra_field":
            payload.ast["facts"]["authority_valid"] = True
        else:
            payload.ast["schema"] = True
        document = json.loads(cache.store._open(path, sealed))
        document["nodes"] = _encode_graph(
            payload, max_nodes=cache.max_nodes, max_bytes=cache.max_entry_bytes,
        )
        damaged = cache.store._seal(path, _bounded_json(document, cache.max_entry_bytes))
    path.write_bytes(damaged)
    actual = build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    assert actual == IRBuilder().build(parsed.ast, "same.js", digest)
    assert path.read_bytes() == damaged
    assert "authority_valid" not in vars(actual)


def test_parse_and_ir_share_one_quota_and_only_regenerable_entries_are_evicted(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    reads = _cache_reads(monkeypatch)
    parsed, access, digest = _inputs(tmp_path)
    cache, parse_identity = access
    cache.max_entries = 1
    assert cache.put(parse_identity, parsed)
    parse_path = cache._path(parse_identity)
    preserved = tmp_path / "artifacts" / "ast" / "existing-ast.json"
    preserved.write_bytes(b"existing recovery artifact")
    build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    ir_path = cache._path(reads[0][0])
    assert not parse_path.exists() and ir_path.exists()
    assert cache.put(parse_identity, parsed)
    assert parse_path.exists() and not ir_path.exists()
    assert preserved.read_bytes() == b"existing recovery artifact"
    assert len(list(preserved.parent.glob("*.pcache"))) == 1


@pytest.mark.parametrize("limit", ["max_nodes", "max_entry_bytes"])
def test_existing_graph_and_entry_limits_bypass_without_losing_native_ir(tmp_path, monkeypatch, limit):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    parsed, access, digest = _inputs(tmp_path)
    setattr(access[0], limit, 10)
    actual = build_cached_ir(IRBuilder(), parsed, "same.js", digest, cache_access=access)
    assert actual == IRBuilder().build(parsed.ast, "same.js", digest)
    assert list((tmp_path / "artifacts" / "ast").glob("*.pcache")) == []
