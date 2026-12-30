"""The bounded tree serializer writes exactly what `json.dumps` writes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.storage import ast_json
from bundleInspector.storage.ast_json import ast_json_parts, ast_json_sha256

CORPUS = Path(__file__).parents[1] / "corpus"


def _whole(ast: object) -> str:
    return json.dumps(ast, separators=(",", ":"), sort_keys=True)


@pytest.mark.parametrize("piece", [0, 40, 16_384])
def test_the_text_is_the_one_of_json_dumps(piece: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ast_json, "_PIECE_SOURCE_LENGTH", piece)
    checked = 0
    for path in sorted(CORPUS.rglob("*.js"))[::4]:
        ast = parse_js(path.read_text(encoding="utf-8")).ast
        if ast is not None:
            assert "".join(ast_json_parts(ast)) == _whole(ast), path.name
            checked += 1
    assert checked > 10


@pytest.mark.parametrize("value", [
    {}, [], None, "가\ud800\n", 1.5, float("inf"), True, {"range": [0, 10**9]}, {"range": [0, 10**9], "b": [], "a": {}},
    {"range": [0, 10**9], "z": [1, "x", None, [2.5, {"k": 1}]], "a": {"loc": {"line": 1}}},
    {"range": [5, 1], "b": 1, "a": 2}, {"range": [True, 9], "b": 1}, {"range": [0, 10**9]}, {3: 1, 4: [2]},
], ids=repr)
def test_other_values_are_written_the_same(value: Any) -> None:
    assert "".join(ast_json_parts(value)) == _whole(value)
    assert ast_json_sha256(value) == hashlib.sha256(_whole(value).encode()).hexdigest()


def test_a_large_tree_is_written_in_bounded_pieces() -> None:
    source = "(function(){" + "".join(f"var a{index}={{b:'{index}'}};" for index in range(12_000)) + "})()"
    ast = parse_js(source).ast
    parts = list(ast_json_parts(ast))
    text = "".join(parts)
    assert text == _whole(ast)
    assert len(text) > 10_000_000 and max(map(len, parts)) < 4_000_000


def test_a_cycle_is_refused_like_json_does() -> None:
    ast: dict[str, Any] = {"type": "Program", "range": [0, 10**6]}
    ast["body"] = [ast]
    with pytest.raises(ValueError, match="Circular"):
        list(ast_json_parts(ast))
    shared = {"range": [0, 10**6], "a": 1}
    assert "".join(ast_json_parts([shared, shared])) == _whole([shared, shared])


def test_a_deep_tree_above_the_pieces_needs_no_recursion() -> None:
    ast: dict[str, Any] = {"range": [0, 10**6]}
    node = ast
    for _ in range(5_000):
        node["body"] = [{"range": [0, 10**6]}]
        node = node["body"][0]
    assert sum(map(len, ast_json_parts(ast))) > 100_000
