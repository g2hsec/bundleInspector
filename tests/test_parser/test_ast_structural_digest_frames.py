"""Keep canonical traversal lazy without per-scalar iterator-frame churn."""

from __future__ import annotations

import cProfile
import hashlib
import pstats

import pytest

from bundleInspector.parser.js_string_codec import canonical_ast_structural_digest


def _stack_calls(profile):
    stats = pstats.Stats(profile).stats
    return {
        operation: sum(
            value[1] for key, value in stats.items()
            if key[2] == f"<method '{operation}' of 'list' objects>"
        )
        for operation in ("append", "pop")
    }


@pytest.mark.parametrize("width", [32, 512])
def test_wide_scalar_list_keeps_only_container_frames(width):
    tree = {"body": list(range(width))}
    work = width + 3
    wire = (
        f"D1{{K4:bodyL{width}["
        + "".join(f"I{i};Z{i};" for i in range(width))
        + f"]}}W{work};"
    ).encode("ascii")
    profile = cProfile.Profile()
    result = profile.runcall(canonical_ast_structural_digest, tree)
    assert (result.sha256, result.work, result.reason) == (
        hashlib.sha256(wire).hexdigest(), work, None,
    )
    # This is an operation-count contract, not a machine-dependent timing test.
    assert _stack_calls(profile) == {"append": 2, "pop": 3}


@pytest.mark.parametrize("width", [32, 256])
def test_wide_scalar_dict_keeps_one_iterator_frame(width):
    tree = {f"key_{i}": i for i in range(width)}
    work = 1 + 2 * width
    wire = (
        f"D{width}{{"
        + "".join(f"K{len(key)}:{key}Z{tree[key]};" for key in sorted(tree))
        + f"}}W{work};"
    ).encode("ascii")
    profile = cProfile.Profile()
    result = profile.runcall(canonical_ast_structural_digest, tree)
    assert (result.sha256, result.work, result.reason) == (
        hashlib.sha256(wire).hexdigest(), work, None,
    )
    assert _stack_calls(profile) == {"append": 1, "pop": 2}


def test_deep_container_traversal_remains_iterative_and_canonical():
    depth = 2500
    tree = 1
    for _ in range(depth):
        tree = {"next": tree}
    work = 2 * depth + 1
    wire = ("D1{K4:next" * depth + "Z1;" + "}" * depth + f"W{work};").encode()
    result = canonical_ast_structural_digest(tree, max_work=work)
    assert (result.sha256, result.work, result.reason) == (
        hashlib.sha256(wire).hexdigest(), work, None,
    )
    capped = canonical_ast_structural_digest(tree, max_work=work - 1)
    assert (capped.sha256, capped.work, capped.reason) == (None, work, "work_cap")


@pytest.mark.parametrize("cap", [0, 1, 2, 3, 4, 5, 6, None])
def test_next_sibling_is_not_read_before_current_subclass_finishes(cap):
    calls = []

    class Text(str):
        def encode(self, *args, **kwargs):
            calls.append("encode")
            return super().encode(*args, **kwargs)

    class Mapping(dict):
        def __getitem__(self, key):
            calls.append(key)
            return super().__getitem__(key)

    result = canonical_ast_structural_digest(Mapping(a=Text("x"), b=2), max_work=cap)
    if cap is not None and cap < 5:
        assert result.reason == "work_cap"
        assert calls == []  # Existing container preflight rejects before reads.
    else:
        expected = canonical_ast_structural_digest({"a": "x", "b": 2}, max_work=cap)
        assert result == expected
        assert calls == ["a", "encode", "encode", "b"]


def test_lazy_list_iterator_exception_keeps_original_identity():
    failure = RuntimeError("iterator failure")

    class BrokenList(list):
        def __iter__(self):
            yield 1
            raise failure

    with pytest.raises(RuntimeError) as raised:
        canonical_ast_structural_digest({"body": BrokenList([1, 2])})
    assert raised.value is failure
