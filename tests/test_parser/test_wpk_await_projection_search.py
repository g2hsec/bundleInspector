"""WP-K: the search-based ambiguous-await analysis equals the exhaustive walk.

For an error-free CST, `_await_suspects_by_search` and `_await_resolutions_by_search` must return
exactly what the full walks return (the resolutions restricted to the suspected tokens, which is
all the projection decision reads). Recovery trees keep using the walks.
"""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from bundleInspector.parser import tree_sitter_backend as backend

# `await` in every owner/role the projection distinguishes: async and ordinary owners, call
# callees, method names and decorators (enclosing owner), nested functions, class members,
# keyword forms (`for await`, `await using`) and non-code text (strings, comments, regex,
# templates, longer identifiers).
_FRAGMENTS = (
    "async function a() { await (g)(); return await (h)(1)(2); }",
    "function o() { var await = 1; return await + await; }",
    "function p() { return await x; }",
    "const k = async () => { await (load)(1); };",
    "const k2 = () => await;",
    "class M { async m() { return await (x)(); } n() { return await; } [await]() {} }",
    "class D { @dec(await) q() {} @other async r() { await (d)(); } }",
    "const obj = { async [await]() { return await (y)(); }, await() { return 1; } };",
    "const acc = { get await() { return await; }, set await(v) { await = v; } };",
    "async function outer() { function inner() { return await; } return await (inner)(); }",
    "function outer2() { const f = async () => await (z)(); return await; }",
    "async function* gen() { for await (const x of xs) { await (x)(); } }",
    "async function u() { await using r = open(); }",
    "const s = 'await (q)()'; // await (c)()\n/* await */ const re = /await/g; const t = `await ${await}`;",
    "label: { await; }",
    "await (top)();",
    "awaiting(); xawait(); await_(); $await(); a.await(); a?.await;",
    "class F { static async s() { await (st)(); } field = await; #p = () => await (pv)(); }",
    "function* g2() { yield await; } async function g3() { yield; }",
    "export default async function () { return await (e)(); }",
)
_SOURCES = (
    *_FRAGMENTS,
    *("\n".join(pair) for pair in itertools.permutations(_FRAGMENTS, 2)),
)


def _node_signature(node: Any) -> tuple[int, int, str, str]:
    return (node.start_byte, node.end_byte, node.type, str(node))


def _javascript_root(data: bytes) -> Any:
    return backend._tree_sitter.Parser(backend._get_language("javascript")).parse(data).root_node


def _alternate_root(data: bytes, ordinary_identifiers: set[int]) -> Any:
    masked = bytearray(data)
    for start in ordinary_identifiers:
        masked[start : start + 5] = b"aw_it"
    return backend._tree_sitter.Parser(backend._get_language("tsx")).parse(bytes(masked)).root_node


def test_search_based_suspects_and_resolutions_equal_the_exhaustive_walks() -> None:
    compared = with_suspects = resolved_compared = 0
    for source in _SOURCES:
        data = source.encode("utf-8")
        root = _javascript_root(data)
        if root.has_error:
            continue
        converter = backend._ESTreeConverter(source)
        walked = converter._await_suspects_by_walk(root)
        searched = converter._await_suspects_by_search(root, data)
        assert searched == walked, source
        compared += 1
        suspected, ordinary = walked
        if not suspected:
            continue
        with_suspects += 1
        alternate = _alternate_root(data, ordinary)
        if alternate.has_error:
            continue
        walk_replacements, walk_tokens = converter._await_resolutions_by_walk(alternate, suspected)
        search_replacements, search_tokens = converter._await_resolutions_by_search(
            alternate, suspected
        )
        assert set(search_replacements) == set(walk_replacements), source
        for key, node in search_replacements.items():
            assert node == walk_replacements[key], source
        relevant = set().union(*suspected.values())
        assert search_tokens == walk_tokens & relevant, source
        resolved_compared += 1
    assert compared > 300
    assert with_suspects > 100
    assert resolved_compared > 50


@pytest.mark.parametrize("source", _SOURCES[:: max(1, len(_SOURCES) // 60)])
def test_projection_state_is_identical_when_forced_onto_the_walks(
    source: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = source.encode("utf-8")
    searched = backend._ESTreeConverter(source)
    searched.prepare_await_projection(_javascript_root(data), data)

    monkeypatch.setattr(
        backend._ESTreeConverter,
        "_await_suspects_by_search",
        lambda self, root, _data: self._await_suspects_by_walk(root),
    )
    monkeypatch.setattr(
        backend._ESTreeConverter,
        "_await_resolutions_by_search",
        staticmethod(backend._ESTreeConverter._await_resolutions_by_walk),
    )
    walked = backend._ESTreeConverter(source)
    walked.prepare_await_projection(_javascript_root(data), data)

    # Each converter parsed its own alternate tree, so replacement nodes are compared by span,
    # type and subtree structure (tree-sitter node equality is per tree).
    assert {
        key: _node_signature(node) for key, node in searched._await_replacements.items()
    } == {key: _node_signature(node) for key, node in walked._await_replacements.items()}
    assert searched._unresolved_await_functions == walked._unresolved_await_functions
    assert (searched.partial, searched.errors, searched.capability_gaps) == (
        walked.partial,
        walked.errors,
        walked.capability_gaps,
    )


def test_recovery_trees_use_the_exhaustive_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    source = "async function f() { await (g)(); const x = ; }"
    data = source.encode("utf-8")
    root = _javascript_root(data)
    assert root.has_error

    def forbidden(*_args: Any) -> Any:
        raise AssertionError("an error tree must not use the byte-occurrence search")

    monkeypatch.setattr(backend._ESTreeConverter, "_await_suspects_by_search", forbidden)
    converter = backend._ESTreeConverter(source)
    converter.prepare_await_projection(root, data)
    assert converter._await_replacements or converter._unresolved_await_functions
