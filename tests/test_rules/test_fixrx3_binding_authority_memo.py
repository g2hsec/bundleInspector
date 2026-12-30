"""FIX-RX3 item 3: the binding authority re-verifies every grant at the cost of one C pass.

``public_static_analysis`` and ``source_bound_ir_view`` re-derive, on every call (every grant to a
detector), fingerprints of the tree they are given and look their cached results up under them. On a
large AST the fingerprints are pure-Python walks (the capped fast snapshot, the full structural digest,
the IR signatures), recomputed per consumer. The authority now digests the LIVE tree once per grant
with a protocol-free C pickle stream (``_exact_state_digest``) and reuses a fingerprint only under
that exact state. These tests pin the proof obligations:

* the digest is a function of the exact state and changes with every in-place mutation (values,
  types, orders, alias topology, IR model fields), and it refuses - without running any of its code -
  every object outside the exact built-in types and the IR models;
* a grant never reuses a fingerprint across a state change, never stores a value computed while the
  state changed, and gives exactly the result the recomputation gives (memo on == memo off);
* a second grant on an unchanged tree recomputes no fingerprint.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable
from typing import Any

import pytest

import bundleInspector.rules.detectors.public_config as public_config_module
from bundleInspector.core.admission_dimensions import capture_ast_node_count
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import (
    public_static_analysis,
    source_bound_ir_view,
    static_atob_values,
)
from bundleInspector.storage.models import DecodedSourceSpan, StringLiteral
from tests.fixtures.runtime_traits import at_the_usual_recursion_limit

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED = "/api/admin-export"
_SOURCE = (
    f'const base = "/api/v1";\n'
    f'fetch(atob("{_ENCODED}"));\n'
    'fetch(base + "/users", {method: "POST"});\n'
    'const cfg = {endpoint: "/api/v1/settings", key: "public-config-value"};\n'
)
_digest = public_config_module._exact_state_digest


def _build(source: str = _SOURCE) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, "fixture.js", file_hash)
    return ir, AnalysisContext(file_url="fixture.js", file_hash=file_hash, source_content=source)


def _first(root: Any, node_type: str) -> dict[str, Any]:
    pending: list[Any] = [root]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            if current.get("type") == node_type:
                return current
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    raise AssertionError(node_type)


def _counting(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> list[int]:
    original = getattr(public_config_module, name)
    calls = [0]

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        calls[0] += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(public_config_module, name, wrapper)
    return calls


def _force_full_digest_path(monkeypatch: pytest.MonkeyPatch) -> None:
    # A tree beyond the fast fingerprint budget (as the 50k-element shapes are): the fast snapshot
    # stops at its cap, so every grant used to walk the tree twice in Python (the capped snapshot
    # and the full structural digest). The budget is a default argument, so it is lowered here.
    original = public_config_module._authenticated_reparse_fast_snapshot

    def capped(raw_ast: Any, *, max_work: int = 64, max_bytes: int = 64 * 1024 * 1024) -> Any:
        return original(raw_ast, max_work=min(max_work, 64), max_bytes=max_bytes)

    monkeypatch.setattr(public_config_module, "_authenticated_reparse_fast_snapshot", capped)


def _disable_memo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(public_config_module, "_exact_state_digest", lambda graph: None)


def _analysis_view(analysis: Any) -> tuple[Any, ...]:
    return (
        analysis.source_binding_valid,
        analysis.authority_valid,
        tuple((item.value, item.source_start, item.source_end) for item in analysis.candidates),
        tuple(
            (item.decoded_value, item.expression_range) for item in analysis.atob_candidates
        ),
        analysis.exact_public_expression_ranges,
        analysis.suppressed_literal_keys,
    )


def _events(context: AnalysisContext) -> list[Any]:
    return [dict(event) for event in context.metadata.get("analysis_incomplete", [])]


# ------------------------------------------------------------------ the exact-state digest


def test_digest_is_a_function_of_the_exact_state() -> None:
    ir, _context = _build()
    tree = ir.raw_ast

    assert _digest(tree) is not None
    assert _digest(tree) == _digest(tree)
    assert _digest(copy.deepcopy(tree)) == _digest(tree)


def _mutations() -> dict[str, Callable[[dict[str, Any]], None]]:
    def callee(tree: dict[str, Any]) -> dict[str, Any]:
        return _first(tree, "CallExpression")["callee"]

    def literal(tree: dict[str, Any]) -> dict[str, Any]:
        return _first(tree, "Literal")

    def reorder(tree: dict[str, Any]) -> None:
        node = literal(tree)
        value = node.pop("value")
        node["value"] = value

    def alias_split(tree: dict[str, Any]) -> None:
        body = tree["body"]
        body.append(body[0])
        # Same values, one shared node made two equal nodes: a topology change only.
        body[-1] = copy.deepcopy(body[0])

    return {
        "value_replaced": lambda tree: callee(tree).__setitem__("name", "forgedAtob"),
        "key_added": lambda tree: literal(tree).__setitem__("synthetic", True),
        "key_deleted": lambda tree: literal(tree).pop("raw"),
        "keys_reordered": reorder,
        "nested_coordinate": lambda tree: literal(tree)["loc"]["start"].__setitem__("column", 99),
        "list_appended": lambda tree: tree["body"].append({"type": "EmptyStatement"}),
        "list_reversed": lambda tree: tree["body"].reverse(),
        "list_item_popped": lambda tree: tree["body"].pop(),
        "range_item_set": lambda tree: literal(tree)["range"].__setitem__(0, 0),
        "int_to_bool": lambda tree: literal(tree)["loc"]["start"].__setitem__("line", True),
        "int_to_float": lambda tree: literal(tree)["loc"]["start"].__setitem__("line", 2.0),
        "list_to_tuple": lambda tree: literal(tree).__setitem__(
            "range", tuple(literal(tree)["range"])
        ),
        "alias_added": lambda tree: tree["body"].append(tree["body"][0]),
        "alias_split": alias_split,
    }


@pytest.mark.parametrize("name", sorted(_mutations()))
def test_every_in_place_mutation_changes_the_digest(name: str) -> None:
    ir, _context = _build()
    tree = ir.raw_ast
    before = _digest(tree)

    _mutations()[name](tree)

    after = _digest(tree)
    assert after is not None and after != before


def test_signed_zero_and_shared_scalars_are_part_of_the_state() -> None:
    zero = {"value": 0.0}
    negative_zero = {"value": -0.0}
    shared = "x" * 40
    shared_graph = {"a": shared, "b": shared}
    split_graph = {"a": shared, "b": "".join(["x"] * 40)}

    assert _digest(zero) != _digest(negative_zero)
    assert _digest(shared_graph) != _digest(split_graph)


class _Recorder:
    calls: list[str] = []


class _Hostile:
    def __reduce_ex__(self, protocol: int) -> Any:
        _Recorder.calls.append("reduce_ex")
        return (str, ("x",))

    def __reduce__(self) -> Any:
        _Recorder.calls.append("reduce")
        return (str, ("x",))

    def __getstate__(self) -> Any:
        _Recorder.calls.append("getstate")
        return {}

    def __eq__(self, other: object) -> bool:
        _Recorder.calls.append("eq")
        return False

    def __hash__(self) -> int:
        _Recorder.calls.append("hash")
        return 1


class _DictSubclass(dict[str, Any]):
    def items(self) -> Any:
        _Recorder.calls.append("items")
        return super().items()


class _StrSubclass(str):
    def encode(self, *args: Any, **kwargs: Any) -> bytes:
        _Recorder.calls.append("encode")
        return super().encode(*args, **kwargs)


@pytest.mark.parametrize(
    "graph",
    [
        pytest.param({"node": _Hostile()}, id="custom_object"),
        pytest.param({"node": _DictSubclass(type="Literal")}, id="dict_subclass"),
        pytest.param({"name": _StrSubclass("atob")}, id="str_subclass"),
        pytest.param({_Hostile(): 1}, id="custom_key"),
        pytest.param([1, 2, complex(1, 2)], id="complex"),
    ],
)
def test_objects_outside_the_exact_state_are_refused_without_running_their_code(
    graph: Any,
) -> None:
    _Recorder.calls = []

    assert _digest(graph) is None
    assert _Recorder.calls in ([], ["hash"])  # building the fixture dict hashed the key


def test_a_nesting_beyond_the_recursion_limit_is_refused() -> None:
    deep: Any = []
    for _ in range(20_000):
        deep = [deep]

    assert at_the_usual_recursion_limit(lambda: _digest(deep)) is None


def test_ir_model_fields_are_part_of_the_state() -> None:
    literal = StringLiteral(value="/api/a", line=1, column=0)
    span = DecodedSourceSpan(
        value_start=0, value_end=1, source_start=0, source_end=1, kind="identity", mode="string"
    )
    graph = ([literal], (span,))
    before = _digest(graph)

    literal.value = "/api/b"
    changed_field = _digest(graph)
    object.__setattr__(span, "kind", "escape")
    changed_frozen = _digest(graph)

    assert None not in (before, changed_field, changed_frozen)
    assert len({before, changed_field, changed_frozen}) == 3


def test_an_ir_model_subclass_is_refused() -> None:
    class Literal2(StringLiteral):
        pass

    assert _digest([StringLiteral(value="a")]) is not None
    assert _digest([Literal2(value="a")]) is None


# ------------------------------------------------------------------ the grant memo


def test_a_first_request_is_computed_as_before_without_a_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A fingerprint requested once per context (the sealed and fast paths reuse their own caches
    # after the first grant) costs no digest at all.
    _force_full_digest_path(monkeypatch)
    ir, context = _build()
    atob = _counting(monkeypatch, "_static_atob_cache_fingerprint")
    snapshot = _counting(monkeypatch, "_authenticated_reparse_fast_snapshot")
    digests = _counting(monkeypatch, "_exact_state_digest")

    public_static_analysis(ir, context)

    # One computation before the binding and one in its post-reparse input check (never memoized:
    # it must see a tree changed while the source was being reparsed); no digest.
    assert (atob[0], snapshot[0], digests[0]) == (2, 2, 0)


def test_from_the_third_grant_an_unchanged_tree_recomputes_no_fingerprint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force_full_digest_path(monkeypatch)
    ir, context = _build()
    first = public_static_analysis(ir, context)
    atob = _counting(monkeypatch, "_static_atob_cache_fingerprint")
    snapshot = _counting(monkeypatch, "_authenticated_reparse_fast_snapshot")
    digests = _counting(monkeypatch, "_exact_state_digest")

    second = public_static_analysis(ir, context)
    second_counts = (atob[0], snapshot[0], digests[0])
    third = public_static_analysis(ir, context)
    fourth = public_static_analysis(ir, context)

    assert first is second is third is fourth
    # Second grant: the memo engages (one digest, one computation each, one check before storing).
    assert second_counts == (1, 1, 3)
    # Every later grant: one digest of the live tree and nothing recomputed.
    assert (atob[0], snapshot[0], digests[0]) == (1, 1, 5)


def test_without_the_memo_every_grant_walks_the_tree_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The cost this package removes (and the control of the previous test).
    _force_full_digest_path(monkeypatch)
    _disable_memo(monkeypatch)
    ir, context = _build()
    public_static_analysis(ir, context)
    atob = _counting(monkeypatch, "_static_atob_cache_fingerprint")
    snapshot = _counting(monkeypatch, "_authenticated_reparse_fast_snapshot")

    for _ in range(3):
        public_static_analysis(ir, context)

    assert (atob[0], snapshot[0]) == (3, 3)


@pytest.mark.parametrize("name", sorted(_mutations()))
def test_a_mutated_tree_gets_exactly_the_unmemoized_verdict(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _force_full_digest_path(monkeypatch)
    results = []
    for memo in (True, False):
        with monkeypatch.context() as patch:
            if not memo:
                _disable_memo(patch)
            ir, context = _build()
            first = public_static_analysis(ir, context)
            values_before = dict(static_atob_values(ir, context))
            _mutations()[name](ir.raw_ast)
            second = public_static_analysis(ir, context)
            values_after = dict(static_atob_values(ir, context))
            results.append(
                (
                    _analysis_view(first),
                    values_before,
                    _analysis_view(second),
                    values_after,
                    _events(context),
                )
            )

    assert results[0] == results[1]


def test_a_stale_atob_callee_is_rejected_on_the_memo_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force_full_digest_path(monkeypatch)
    ir, context = _build()
    assert tuple(static_atob_values(ir, context).values()) == (_DECODED,)
    atob = _counting(monkeypatch, "_static_atob_cache_fingerprint")
    _first(ir.raw_ast, "CallExpression")["callee"]["name"] = "forgedAtob"

    values = static_atob_values(ir, context)

    assert dict(values) == {}
    assert atob[0] >= 1


def test_a_value_computed_while_the_tree_changed_is_not_stored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force_full_digest_path(monkeypatch)
    ir, context = _build()
    tree = ir.raw_ast
    state_before = _digest(tree)
    original = public_config_module._static_atob_cache_fingerprint
    mutated = [False]

    def mutating(raw_ast: Any) -> Any:
        if not mutated[0]:
            mutated[0] = True
            _first(raw_ast, "Literal")["synthetic"] = True
        return original(raw_ast)

    # The first grant computes without the memo; the second engages it (and mutates the tree).
    public_static_analysis(ir, context)
    monkeypatch.setattr(public_config_module, "_static_atob_cache_fingerprint", mutating)

    public_static_analysis(ir, context)

    memo = context.__dict__[public_config_module._EXACT_STATE_MEMO_ATTRIBUTE]
    assert mutated[0] is True
    assert not any(
        len(key) > 1 and key[0] == state_before and key[1] == "atob_fingerprint" for key in memo
    )


def test_memo_is_bounded_and_needs_a_context() -> None:
    ir, context = _build()
    grant = public_config_module._GrantState(ir.raw_ast, context)
    for index in range(public_config_module._EXACT_STATE_MEMO_LIMIT + 10):
        for _ in range(2):
            grant.memoized(("probe", index), lambda index=index: index)

    assert grant.memo is not None
    entries = [key for key in grant.memo if key != public_config_module._EXACT_STATE_REQUESTED_KEY]
    assert len(entries) <= public_config_module._EXACT_STATE_MEMO_LIMIT
    assert public_config_module._GrantState(ir.raw_ast, None).memo is None


def test_no_memo_while_a_node_count_capture_is_active() -> None:
    ir, context = _build()
    grant = public_config_module._GrantState(ir.raw_ast, context)
    calls = [0]

    def compute() -> int:
        calls[0] += 1
        return calls[0]

    with capture_ast_node_count():
        assert grant.memoized(("probe",), compute) == 1
        assert grant.memoized(("probe",), compute) == 2
    assert grant.memoized(("probe",), compute) == 3  # first request: computed, not stored
    assert grant.memoized(("probe",), compute) == 4  # second request: computed and stored
    assert grant.memoized(("probe",), compute) == 4  # reused for the same exact state


# ------------------------------------------------------------------ the source-bound IR view


def test_a_third_view_reuses_the_ir_signatures(monkeypatch: pytest.MonkeyPatch) -> None:
    ir, context = _build()
    first = source_bound_ir_view(ir, context)
    second = source_bound_ir_view(ir, context)
    signatures = _counting(monkeypatch, "_source_bound_ir_signatures")

    third = source_bound_ir_view(ir, context)

    assert first is second is third
    assert signatures[0] == 0


@pytest.mark.parametrize("mutation", ["literal_value", "call_rebound", "identifier_added"])
def test_a_mutated_ir_gets_exactly_the_unmemoized_view(
    monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    views = []
    for memo in (True, False):
        with monkeypatch.context() as patch:
            if not memo:
                _disable_memo(patch)
            ir, context = _build()
            source_bound_ir_view(ir, context)
            if mutation == "literal_value":
                ir.string_literals[0].value = "/api/forged"
            elif mutation == "call_rebound":
                ir.function_calls = [
                    call.model_copy(update={"full_name": "forged"}) for call in ir.function_calls
                ]
            else:
                ir.identifiers.setdefault("forged", []).append(
                    copy.copy(next(iter(ir.identifiers.values()))[0])
                )
            view = source_bound_ir_view(ir, context)
            assert view is not None
            views.append(
                (
                    [literal.value for literal in view.direct_string_literals],
                    [call.full_name for call in view.function_calls],
                    sorted(view.identifiers),
                    _events(context),
                )
            )

    assert views[0] == views[1]
