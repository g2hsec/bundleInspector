"""FIX-T D9-P1: one export-scope index per IR gives every builder exactly its own result.

The annotation used to recompute the three scope maps in six builders and walk the AST with
CommonJS scope tracking in five builders plus the alias map. A shared `ExportScopeIndex` computes
each once. Every builder must still return the same value, leave the IR in the same state (a cap
still marks it partial with the same message), and stop at the work deadline's finish instant.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached, WorkDeadline, activate
from bundleInspector.parser import export_scopes
from bundleInspector.parser.export_scopes import ExportScopeIndex
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js

_REPO = Path(__file__).resolve().parents[2]
_HOUR = 3_600 * 1_000_000_000

# Annotation order (core.asset_analyzer._compute_file_metadata).
_BUILDERS: tuple[tuple[str, Callable[..., Any]], ...] = (
    ("commonjs_require", export_scopes.build_commonjs_require_bindings),
    ("commonjs_re_export", export_scopes.build_commonjs_re_export_bindings),
    ("re_export", export_scopes.build_re_export_bindings),
    ("commonjs_export", export_scopes.build_commonjs_export_metadata),
    ("default_object", export_scopes.build_default_object_export_members),
    ("commonjs_default_object", export_scopes.build_commonjs_default_object_export_members),
    ("named_object", export_scopes.build_named_object_export_members),
    ("commonjs_named_object", export_scopes.build_commonjs_named_object_export_members),
    ("export_scope_map", export_scopes.build_export_scope_map),
)

_SYNTHETIC = {
    "esm": (
        "export function load(id){ return fetch('/api/items/' + id); }\n"
        "const api = { get(u){ return fetch(u); }, post: (u, b) => fetch(u, {method: 'POST', body: b}) };\n"
        "export default api;\n"
        "export class Client { send(x){ return x; } static make(){ return new Client(); } }\n"
        "const helper = function named(){};\nexport { helper as aliased, api as service };\n"
        "export { remote } from './remote.js';\nexport * from './all.js';\n"
    ),
    "commonjs": (
        "const http = require('./http');\nconst { get, post: send } = require('./verbs');\n"
        "function list(){ return http.get('/api/list'); }\n"
        "const store = { save(x){ return send('/api/save', x); }, drop: () => get('/api/drop') };\n"
        "module.exports = { list, store, remote: require('./remote').impl };\n"
        "module.exports.extra = function extra(){};\nexports.other = store;\n"
        "(function(module, exports, require){ module.exports = { shadowed: 1 }; })({}, {}, null);\n"
    ),
    "commonjs_default": (
        "class Service { run(){ return 1; } stop = () => 0; }\n"
        "const make = () => new Service();\nmodule.exports = Service;\n"
        "module.exports.make = make;\n"
    ),
}


def _sources() -> list[tuple[str, str]]:
    found = list(_SYNTHETIC.items())
    for folder in ("tests/corpus/generated", "tests/corpus/manual", "tests/heldout/source/corpus/generated"):
        for path in sorted((_REPO / folder).glob("*.js"))[:40]:
            found.append((path.name, path.read_text(encoding="utf-8")))
    return found


def _ir(source: str) -> Any:
    parsed = parse_js(source)
    assert parsed.ast is not None
    return build_ir(parsed.ast, "module.js", "hash")


def _run_builders(ir: Any, index: ExportScopeIndex | None) -> list[tuple[str, Any]]:
    results = []
    for name, builder in _BUILDERS:
        value = builder(ir) if name == "re_export" else builder(ir, index=index)
        results.append((name, value))
    return results


def _state(ir: Any) -> tuple[bool, list[str]]:
    return bool(ir.partial), list(ir.errors)


@pytest.mark.parametrize(("name", "source"), _sources(), ids=[name for name, _ in _sources()])
def test_shared_index_returns_each_builders_own_result(name: str, source: str) -> None:
    separate, shared = _ir(source), _ir(source)
    expected = _run_builders(separate, None)
    actual = _run_builders(shared, ExportScopeIndex(shared))
    assert actual == expected
    assert _state(shared) == _state(separate)


@pytest.mark.parametrize("cap", [1, 2, 5, 9, 17, 40])
@pytest.mark.parametrize("name", list(_SYNTHETIC))
def test_walk_caps_mark_the_ir_partial_as_without_the_index(monkeypatch, cap: int, name: str) -> None:
    monkeypatch.setattr(export_scopes, "_MAX_EXPORT_AST_NODES", cap)
    separate, shared = _ir(_SYNTHETIC[name]), _ir(_SYNTHETIC[name])
    expected = _run_builders(separate, None)
    actual = _run_builders(shared, ExportScopeIndex(shared))
    assert actual == expected
    assert _state(shared) == _state(separate)
    if cap <= 5:  # far below every sample's node count
        assert shared.partial is True
        assert shared.errors == [f"export scope analysis incomplete (ast node cap={cap})"]


def test_recursion_limit_in_the_maps_is_raised_again_to_every_builder(monkeypatch) -> None:
    calls = {"count": 0}

    def deep(*_args: Any, **_kwargs: Any) -> Any:
        calls["count"] += 1
        raise RecursionError("too deep")

    monkeypatch.setattr(export_scopes, "_build_named_scope_map", deep)
    separate, shared = _ir(_SYNTHETIC["commonjs"]), _ir(_SYNTHETIC["commonjs"])
    expected = _run_builders(separate, None)
    separate_calls = calls["count"]
    calls["count"] = 0
    actual = _run_builders(shared, ExportScopeIndex(shared))
    assert actual == expected
    assert _state(shared) == _state(separate)
    assert "export scope analysis incomplete (metadata recursion limit)" in shared.errors
    assert separate_calls == 6 and calls["count"] == 1


def test_index_computes_the_maps_and_the_commonjs_walk_once(monkeypatch) -> None:
    counts = {"maps": 0, "walks": 0}
    compute_maps = export_scopes._compute_scope_maps
    walk = export_scopes._iter_ast_nodes_with_commonjs_scope

    def counted_maps(*args: Any, **kwargs: Any) -> Any:
        counts["maps"] += 1
        return compute_maps(*args, **kwargs)

    def counted_walk(*args: Any, **kwargs: Any) -> Any:
        counts["walks"] += 1
        return walk(*args, **kwargs)

    monkeypatch.setattr(export_scopes, "_compute_scope_maps", counted_maps)
    monkeypatch.setattr(export_scopes, "_iter_ast_nodes_with_commonjs_scope", counted_walk)
    ir = _ir(_SYNTHETIC["commonjs"])
    _run_builders(ir, ExportScopeIndex(ir))
    assert counts == {"maps": 1, "walks": 1}
    counts.update(maps=0, walks=0)
    _run_builders(_ir(_SYNTHETIC["commonjs"]), None)
    assert counts == {"maps": 6, "walks": 6}


def test_an_index_of_another_ir_is_not_used() -> None:
    first, second = _ir(_SYNTHETIC["esm"]), _ir(_SYNTHETIC["commonjs"])
    index = ExportScopeIndex(first)
    assert export_scopes.build_commonjs_export_metadata(second, index=index) == (
        export_scopes.build_commonjs_export_metadata(_ir(_SYNTHETIC["commonjs"]))
    )


def _finish_passed() -> WorkDeadline:
    now = time.monotonic_ns()
    return WorkDeadline(
        hard_ns=now + _HOUR, soft_ns=now - _HOUR, walk_ns=now - _HOUR, finish_ns=now - _HOUR, timeout_s=30.0
    )


@pytest.mark.parametrize("shared", [False, True])
def test_walks_stop_at_the_finish_instant(shared: bool) -> None:
    source = "".join(f"function f{index}(a){{ return a + {index}; }}\n" for index in range(800))
    ir = _ir(source)
    index = ExportScopeIndex(ir) if shared else None
    with activate(_finish_passed()):
        with pytest.raises(AnalysisDeadlineReached):
            export_scopes.build_export_scope_map(ir, index=index)
        with pytest.raises(AnalysisDeadlineReached):
            export_scopes.build_commonjs_require_bindings(ir, index=index)
    # Neither a cap nor a partial IR is recorded for the cut; without a deadline the builders
    # complete as before.
    assert _state(ir) == (False, [])
    assert export_scopes.build_export_scope_map(ir, index=index) == export_scopes.build_export_scope_map(_ir(source))
