"""Bounded field-name serialization reuse preserves the complete digest contract."""

from __future__ import annotations

import pytest

from bundleInspector.parser import js_string_codec as codec

# Captured before this optimization; source SHA256:
# e6c1718187b0ae9223d1463fd863025c43a84afe069310350396fb88a4dcc3be
GOLDENS = {
    "repeated": ("46a39162cd0e0cd7bed6bbf3b78282ddfa7188636c11041219409f5a2bda0e75", 707),
    "saturated": ("d166bf38077afaa0c333694ee420c6a69109d8264ddd78ab8c1edf5ea169335a", 719),
    "byte_boundaries": ("8603e94d4cccea40464f2fdee0e614ecf3f2d6d2d17ccf9bc16267929ae8b0d7", 102),
}


def _fixture(name):
    if name == "repeated":
        return {"body": [
            {"type": "Literal", "value": "same", "loc": {"line": i, "column": 0}}
            for i in range(64)
        ]}
    if name == "saturated":
        return {"body": [{"unique_" + str(i): i} for i in range(132)] + [
            {"type": "Literal", "value": i % 3} for i in range(64)
        ]}
    keys = ["a" * 255, "b" * 256, "c" * 257, "\u00e9" * 128, "\ud800" * 85]
    return {"body": [{key: True} for _ in range(3) for key in keys]}


@pytest.mark.parametrize("name", GOLDENS)
@pytest.mark.parametrize("limit", ["unlimited", "exact", "one_under"])
def test_field_token_reuse_preserves_golden_and_budget(name, limit):
    sha256, work = GOLDENS[name]
    cap = None if limit == "unlimited" else work - int(limit == "one_under")
    result = codec.canonical_ast_structural_digest(_fixture(name), max_work=cap)
    assert result.work == work
    assert result.sha256 == (None if limit == "one_under" else sha256)
    assert result.reason == ("work_cap" if limit == "one_under" else None)


def _record_updates(monkeypatch):
    native = codec.hashlib.sha256
    updates = []

    class RecordingHash:
        def __init__(self):
            self.digest = native()

        def update(self, data):
            updates.append(data)
            self.digest.update(data)

        def hexdigest(self):
            return self.digest.hexdigest()

    monkeypatch.setattr(codec.hashlib, "sha256", RecordingHash)
    return updates


def test_field_token_table_stops_at_128_entries(monkeypatch):
    updates = _record_updates(monkeypatch)
    tree = {"body": [{"unique_" + str(i): i} for i in range(200)]}
    assert codec.canonical_ast_structural_digest(tree).reason is None
    combined = [data for data in updates if data.startswith(b"K") and not data.endswith(b":")]
    assert len(combined) == 128


def test_token_byte_limit_uses_utf8_bytes_not_character_count(monkeypatch):
    updates = _record_updates(monkeypatch)
    # Two <=256-byte names, followed by two short-in-characters but oversized names.
    tree = {"a" * 256: 1, "\u00e9" * 128: 2, "\u00e9" * 129: 3, "\ud800" * 86: 4}
    assert codec.canonical_ast_structural_digest(tree).reason is None
    combined = [data for data in updates if data.startswith(b"K") and not data.endswith(b":")]
    assert len(combined) == 2
    assert all(len(data) <= 261 for data in combined)


def test_cached_long_key_is_charged_on_every_occurrence():
    tree = {"body": [{"z" * 128: True} for _ in range(5)]}
    exact = codec.canonical_ast_structural_digest(tree, max_work=28)
    capped = codec.canonical_ast_structural_digest(tree, max_work=27)
    assert exact.reason is None and exact.work == 28
    assert capped.reason == "work_cap" and capped.work == 28 and capped.sha256 is None


def test_equal_string_subclass_key_does_not_use_plain_string_token():
    calls = []

    class TrackedString(str):
        def encode(self, *args, **kwargs):
            calls.append("encode")
            return super().encode(*args, **kwargs)

    tree = {"rows": [{"shared": 1}, {TrackedString("shared"): 2}]}
    result = codec.canonical_ast_structural_digest(tree)
    expected = codec.canonical_ast_structural_digest({"rows": [{"shared": 1}, {"shared": 2}]})
    assert result == expected
    assert calls == ["encode", "encode"]


def test_tokens_do_not_cache_ast_contents_between_calls():
    tree = {"node": {"type": "Literal", "value": 1}}
    before = codec.canonical_ast_structural_digest(tree)
    tree["node"]["value"] = 2
    changed = codec.canonical_ast_structural_digest(tree)
    assert before.sha256 != changed.sha256
    assert before.work == changed.work
    assert codec.canonical_ast_structural_digest(tree) == changed
