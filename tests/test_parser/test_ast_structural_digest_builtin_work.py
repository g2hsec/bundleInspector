"""Exact built-in work dispatch keeps hashes, budgets and subclass behavior."""

from __future__ import annotations

import pytest

from bundleInspector.parser import js_string_codec as codec

# Captured before this optimization; source SHA256:
# 9ff435e57583ec217105471fd63adf6f148d9c00d831997ebda28f7f0c18e0d6
GOLDEN = "fc4301aff9984d2be0ebb747468cb84cceb897e08cb5ea5792f771e6b148365a"


def _fixture():
    return {
        "body": [
            {}, [], None, True, False, 0, -1, 10**128,
            0.0, -0.0, float("inf"), float("-inf"), float("nan"),
        ],
        "tail": {"a": [None, True]},
    }


@pytest.mark.parametrize("cap", [None, 24, 23, 10, 3, 2, 1, 0])
def test_builtin_work_matches_preoptimization_golden(cap):
    result = codec.canonical_ast_structural_digest(_fixture(), max_work=cap)
    if cap is None or cap >= 24:
        assert (result.sha256, result.work, result.reason) == (GOLDEN, 24, None)
    else:
        assert (result.sha256, result.work, result.reason) == (None, cap + 1, "work_cap")


def test_builtin_values_do_not_need_generic_scalar_dispatch(monkeypatch):
    def unexpected_dispatch(value):
        pytest.fail(f"generic dispatch for exact built-in {type(value).__name__}")

    monkeypatch.setattr(codec, "_ast_structural_scalar_work", unexpected_dispatch)
    assert codec.canonical_ast_structural_digest(_fixture()).sha256 == GOLDEN


@pytest.mark.parametrize("cap", [None, 4, 3])
def test_numeric_subclass_repr_order_is_preserved(cap):
    calls = []

    class TrackedFloat(float):
        def __repr__(self):
            calls.append("repr")
            return "1" * 64

    result = codec.canonical_ast_structural_digest({"n": TrackedFloat(1)}, max_work=cap)
    assert result.work == 4
    assert result.reason == ("work_cap" if cap == 3 else None)
    assert calls == (["repr"] if cap == 3 else ["repr", "repr"])


def test_container_and_scalar_subclasses_still_use_generic_work(monkeypatch):
    class DictSubclass(dict):
        pass

    class ListSubclass(list):
        pass

    class IntSubclass(int):
        pass

    class FloatSubclass(float):
        pass

    class StringSubclass(str):
        pass

    native = codec._ast_structural_scalar_work
    seen = []

    def record(value):
        seen.append(type(value))
        return native(value)

    monkeypatch.setattr(codec, "_ast_structural_scalar_work", record)
    tree = DictSubclass(x=ListSubclass([IntSubclass(1), FloatSubclass(2), StringSubclass("s")]))
    result = codec.canonical_ast_structural_digest(tree)
    expected = codec.canonical_ast_structural_digest({"x": [1, 2.0, "s"]})
    assert result == expected
    assert seen == [DictSubclass, ListSubclass, IntSubclass, FloatSubclass, StringSubclass]


def test_custom_metaclass_equality_is_not_used_for_type_dispatch():
    class NoEquality(type):
        def __eq__(cls, other):
            raise AssertionError("type dispatch must use identity, not equality")

    class Unsupported(metaclass=NoEquality):
        pass

    result = codec.canonical_ast_structural_digest({"x": Unsupported()})
    assert (result.sha256, result.work, result.reason) == (None, 3, "invalid_structure")
