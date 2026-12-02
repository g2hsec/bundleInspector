import hashlib
from dataclasses import FrozenInstanceError, replace

import pytest

from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage.artifact_store import ArtifactKeyUnavailableError, ArtifactStore
from bundleInspector.storage.parse_cache import ParseCacheIdentity, ProtectedParseCache


def identity(**changes):
    digest = hashlib.sha256(b"const privateMarker = 1;").hexdigest()
    return ParseCacheIdentity(**{
        "raw_source_sha256": digest, "normalized_source_sha256": digest,
        "parsed_source_sha256": digest, "language": "javascript",
        "parser_backend": "parser", "parser_version": "v1", "parser_options": {"tolerant": True},
        "normalization_revision": "n1", "coordinate_revision": "c1",
        "engine_fingerprint": "b" * 64, "budgets": {"nodes": 100_000}, **changes,
    })


def result():
    shared = {"z": "privateMarker", "a": 1, "loc": (1, 2)}
    errors = ["diagnostic"]
    return ParseResult(
        success=True, ast={"z": shared, "a": [shared], "errors": errors}, errors=errors,
        partial=True, parser_used="tree_sitter", completeness="partial",
        capability_gaps=("gap",), truncation_reasons=("budget",),
    )


def test_roundtrip_preserves_order_aliases_and_all_parse_result_fields(tmp_path):
    store = ArtifactStore(tmp_path)
    cache = ProtectedParseCache(store)
    original = result()
    assert cache.get(identity()) is None
    assert cache.put(identity(), original)
    restored = cache.get(identity())
    assert restored == original
    assert list(restored.ast) == ["z", "a", "errors"]
    assert list(restored.ast["z"]) == ["z", "a", "loc"]
    assert restored.ast["z"] is restored.ast["a"][0]
    assert restored.errors is restored.ast["errors"]
    assert type(restored.ast["z"]["loc"]) is tuple
    assert restored is not original and restored.ast is not original.ast
    restored.ast["z"]["a"] = 999
    assert cache.get(identity()).ast["z"]["a"] == 1
    entry = cache._path(identity())
    assert b"privateMarker" not in entry.read_bytes()
    assert b"diagnostic" not in entry.read_bytes()
    assert {p.name for p in tmp_path.iterdir() if p.is_dir()} == {"ast", "js", "meta", "sourcemap"}


@pytest.mark.parametrize("change", [
    {"raw_source_sha256": "a" * 64}, {"normalized_source_sha256": "a" * 64},
    {"parsed_source_sha256": "a" * 64}, {"language": "typescript"},
    {"parser_backend": "other"}, {"parser_version": "v2"},
    {"parser_options": {"tolerant": False}}, {"normalization_revision": "n2"},
    {"coordinate_revision": "c2"}, {"engine_fingerprint": "a" * 64},
    {"budgets": {"nodes": 10}},
])
def test_each_identity_dimension_invalidates_reuse(tmp_path, change):
    cache = ProtectedParseCache(ArtifactStore(tmp_path))
    assert cache.put(identity(), result())
    assert cache.get(identity(**change)) is None


def test_identity_copies_and_freezes_options_and_budgets():
    options = {"tolerant": True}
    budgets = {"nodes": 1}
    bound = identity(parser_options=options, budgets=budgets)
    original_digest = bound.digest
    options["tolerant"] = False
    budgets["nodes"] = 9
    assert bound.digest == original_digest
    with pytest.raises(TypeError):
        bound.parser_options["tolerant"] = False
    with pytest.raises(FrozenInstanceError):
        bound.language = "typescript"


@pytest.mark.parametrize("fault", ["plaintext", "tampered", "renamed", "wrong_identity"])
def test_invalid_entries_miss_and_remain_untouched(tmp_path, fault):
    store = ArtifactStore(tmp_path)
    cache = ProtectedParseCache(store)
    bound = identity()
    assert cache.put(bound, result())
    path = cache._path(bound)
    payload = path.read_bytes()
    if fault == "plaintext":
        damaged = b'{"ast": {"privateMarker": 1}}'
    elif fault == "tampered":
        damaged = payload[:-1] + bytes((payload[-1] ^ 1,))
    elif fault == "renamed":
        bound = replace(bound, language="typescript")
        path = cache._path(bound)
        damaged = payload
    else:
        altered = replace(bound, language="typescript")
        other = cache._path(altered)
        # A valid envelope cannot substitute a different payload identity even under the right AAD.
        damaged = store._seal(other, store._open(path, payload))
        bound, path = altered, other
    path.write_bytes(damaged)
    assert cache.get(bound) is None
    assert not cache.put(bound, result())
    assert path.read_bytes() == damaged


@pytest.mark.parametrize("limit", [{"max_entry_bytes": 100}, {"max_nodes": 5}, {"max_depth": 2}])
def test_oversized_graphs_bypass_without_mutation(tmp_path, limit):
    cache = ProtectedParseCache(ArtifactStore(tmp_path), **limit)
    assert not cache.put(identity(), result())
    assert list((tmp_path / "ast").glob("*.pcache")) == []


@pytest.mark.parametrize("unsupported", [object(), float("nan"), float("inf")])
def test_unsupported_values_bypass_without_changing_native_result(tmp_path, unsupported):
    cache = ProtectedParseCache(ArtifactStore(tmp_path))
    original = result()
    original.ast["unsupported"] = unsupported
    assert not cache.put(identity(), original)
    assert original.ast["unsupported"] is unsupported


def test_cyclic_graph_bypasses_and_deep_shared_graph_checks_longest_path(tmp_path):
    cache = ProtectedParseCache(ArtifactStore(tmp_path), max_depth=5)
    original = result()
    original.ast["cycle"] = original.ast
    assert not cache.put(identity(), original)
    leaf = {}
    original.ast = {"short": leaf, "long": [[[[leaf]]]]}
    assert not cache.put(identity(), original)


def test_missing_or_replaced_key_never_reuses_or_regenerates_parse_cache(tmp_path):
    store = ArtifactStore(tmp_path)
    cache = ProtectedParseCache(store)
    assert cache.put(identity(), result())
    key = tmp_path / ".artifact-key"
    original_key = key.read_bytes()
    key.write_bytes(b"x" * 32)
    assert cache.get(identity()) is None
    assert not cache.put(identity(language="typescript"), result())
    key.write_bytes(original_key)
    key.unlink()
    with pytest.raises(ArtifactKeyUnavailableError):
        ArtifactStore(tmp_path)
    assert not key.exists()


def test_quota_evicts_only_oldest_authenticated_cache_entries(tmp_path):
    store = ArtifactStore(tmp_path)
    cache = ProtectedParseCache(store, max_entries=1)
    old_identity = identity()
    new_identity = identity(language="typescript")
    protected = [store._ast_path / "unrelated.json", store._js_path / "unrelated.js",
                 store._sourcemap_path / "unrelated.map"]
    for path in protected:
        path.write_bytes(b"preserve")
    assert cache.put(old_identity, result())
    assert cache.put(new_identity, result())
    assert cache.get(old_identity) is None
    assert cache.get(new_identity) == result()
    assert all(path.read_bytes() == b"preserve" for path in protected)


def test_quota_preserves_active_build_lease_until_owner_releases_it(tmp_path):
    cache = ProtectedParseCache(ArtifactStore(tmp_path), max_entries=1)
    current = identity()
    following = next(
        identity(language=str(index)) for index in range(256)
        if cache._build_lease_path(identity(language=str(index))) != cache._build_lease_path(current)
    )

    with cache.build_lease(current):
        assert cache.put(current, result())
        assert not cache.put(following, result())
        assert cache.get(current) == result()
        assert cache.get(following) is None

    assert cache.put(following, result())
    assert cache.get(current) is None
    assert cache.get(following) == result()


def test_quota_can_evict_unleased_entries_while_preserving_an_active_shard(tmp_path):
    cache = ProtectedParseCache(ArtifactStore(tmp_path), max_entries=2)
    current = identity()
    other = next(
        identity(language=str(index)) for index in range(256)
        if cache._build_lease_path(identity(language=str(index))) != cache._build_lease_path(current)
    )
    following = identity(language="incoming")
    with cache.build_lease(current):
        assert cache.put(current, result())
        assert cache.put(other, result())
        assert cache.put(following, result())
        assert cache.get(current) == result()
        assert cache.get(other) is None
        assert cache.get(following) == result()


def test_invalid_quota_candidate_is_retained_and_admission_rejected(tmp_path):
    store = ArtifactStore(tmp_path)
    cache = ProtectedParseCache(store, max_entries=1)
    invalid = store._ast_path / f'parse-v1-{"a" * 64}.pcache'
    invalid.write_bytes(b"untrusted")
    assert not cache.put(identity(), result())
    assert invalid.read_bytes() == b"untrusted"
    assert not cache._path(identity()).exists()


def test_atomic_publication_failure_is_a_bypass(tmp_path, monkeypatch):
    from bundleInspector.storage.atomic import AtomicFileTransaction

    cache = ProtectedParseCache(ArtifactStore(tmp_path))

    def fail(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(AtomicFileTransaction, "write_bytes", fail)
    assert not cache.put(identity(), result())
    assert cache.get(identity()) is None


def test_directory_enumeration_is_bounded_for_reads_and_writes(tmp_path, monkeypatch):
    from bundleInspector.storage import parse_cache

    cache = ProtectedParseCache(ArtifactStore(tmp_path))
    assert cache.put(identity(), result())
    monkeypatch.setattr(parse_cache, "_MAX_DIRECTORY_ENTRIES", 1)
    (tmp_path / "ast" / "unrelated.json").write_bytes(b"preserve")
    assert cache.get(identity()) is None
    assert not cache.put(identity(language="typescript"), result())
    assert cache._path(identity()).exists()
