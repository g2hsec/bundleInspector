"""Identity of parsed trees at C speed: same answers as the canonical walk, and nobody else's trees."""

from __future__ import annotations

import copy
import json
from collections import OrderedDict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.rules.detectors.public_config as public_config
from bundleInspector.config import Config
from bundleInspector.parser import ast_identity
from bundleInspector.parser.ast_identity import (
    exact_tree_digest,
    parsed_tree,
    tree_structural_digest,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    ast_structural_digest,
    attach_ast_source_coordinate_metadata,
    canonical_ast_structural_digest,
)
from bundleInspector.rules.analysis_lease import active_lease, analysis_lease
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)
from tests.fixtures.runtime_traits import at_the_usual_recursion_limit

SEAL = AST_STRUCTURAL_SHA256_METADATA_KEY
CORPUS = Path(__file__).parents[1] / "corpus"
SOURCE = 'const K=atob("L2FwaS9hZG1pbg==");fetch("/api/"+K);const ROUTES={A:"/settings"};'


@pytest.fixture(autouse=True)
def _own_trees(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ast_identity, "_parsed", OrderedDict())


def _corpus_sources() -> list[tuple[str, str]]:
    files = sorted(path for path in CORPUS.rglob("*") if path.suffix in {".js", ".ts", ".tsx", ".jsx", ".mjs"})
    assert len(files) > 50
    return [(path.name, path.read_text(encoding="utf-8")) for path in files]


def test_digest_work_and_count_equal_the_canonical_walk_on_the_corpus() -> None:
    compared = 0
    for name, source in _corpus_sources():
        for hint in (None, "typescript"):
            ast = parse_js(source, language_hint=hint).ast
            if ast is None:
                continue
            canonical = canonical_ast_structural_digest(ast, max_work=None)
            fast = tree_structural_digest(ast, max_work=None, seal=SEAL)
            if fast is None:
                continue  # A tree with shared containers: the canonical walk serves it.
            assert fast != "work_cap", name
            assert fast[:2] == (canonical.sha256, canonical.work), (name, hint)
            compared += 1
    assert compared > 100


@pytest.mark.parametrize("value", [
    {}, [], [[]], {"a": {}}, {"loc": {}}, {"range": []}, {"range": [1, 2, 3]}, {"range": [True, 2]},
    {"range": [-1, 2]}, {"range": [0, 1.5]}, {"loc": {"start": {"line": 1, "column": 2}, "end": None}},
    {"loc": {"end": {"line": 1, "column": 2}, "start": {"line": -1, "column": 2}}},
    {"loc": {"start": {"line": 1, "column": 2, "x": 1}, "end": {"line": 1, "column": 2}}},
    {"loc": {"start": {"line": 1, "column": 2}, "end": {"line": 3, "column": 4}}, "range": [0, 10**30]},
    {"value": 1.5, "b": True, "c": False, "d": None, "e": -7, "f": float("inf"), "g": 10**200},
    {"text": "가" * 40, "long": "x" * 64, "edge": "x" * 63, "lone": "\ud800", "k" * 130: 1, "키": "값"},
    {"body": [1, "a", None, True, 2.5, [], {}, ["x" * 200]], "type": "T"},
], ids=repr)
def test_every_value_kind_is_encoded_like_the_canonical_walk(value: Any) -> None:
    ast = {"type": "Program", SEAL: "left out", "body": value}
    canonical = canonical_ast_structural_digest(ast, max_work=None)
    fast = ast_structural_digest(ast, max_work=None)
    assert (fast.sha256, fast.work, fast.reason) == (canonical.sha256, canonical.work, None)
    assert tree_structural_digest(ast, max_work=None, seal=SEAL) is not None or "loc" in value


def test_the_work_limit_is_exact() -> None:
    ast = parse_js(SOURCE).ast
    assert ast is not None
    work = canonical_ast_structural_digest(ast, max_work=None).work
    assert ast_structural_digest(ast, max_work=work).reason is None
    for limit in (work - 1, work // 2, 1):
        refused = ast_structural_digest(ast, max_work=limit)
        assert (refused.sha256, refused.reason) == (None, "work_cap")
        assert refused.work > limit
        assert canonical_ast_structural_digest(ast, max_work=limit).reason == "work_cap"


def test_trees_the_fast_walk_does_not_decide() -> None:
    shared = {"type": "Literal", "value": 1}
    position = {"line": 1, "column": 0}
    cyclic: dict[str, Any] = {"type": "Program"}
    cyclic["body"] = [cyclic]

    class Text(str):
        pass

    for ast in (
        {"type": "Program", "body": [shared, shared]},
        {"type": "Program", "loc": {"start": position, "end": position}},
        {"type": "Program", "body": Text("x")},
        {"type": "Program", "body": (1, 2)},
        {"type": "Program", 1: "x"},
        cyclic,
    ):
        assert tree_structural_digest(ast, max_work=None, seal=SEAL) is None
        fast, canonical = ast_structural_digest(ast, max_work=None), canonical_ast_structural_digest(ast, max_work=None)
        assert (fast.sha256, fast.reason) == (canonical.sha256, canonical.reason)


def test_a_deep_tree_needs_no_recursion() -> None:
    ast: dict[str, Any] = {"type": "Program"}
    node = ast
    for _ in range(30_000):
        node["body"] = {"type": "Block"}
        node = node["body"]
    fast = tree_structural_digest(ast, max_work=None, seal=SEAL)
    canonical = canonical_ast_structural_digest(ast, max_work=None)
    assert fast is not None and fast[:2] == (canonical.sha256, canonical.work)
    # Too deep for the pickler: never recognized.
    assert at_the_usual_recursion_limit(lambda: exact_tree_digest(ast, SEAL)) is None


def test_exact_state_tells_types_order_and_sharing_apart() -> None:
    base = {"type": "Program", "body": [1, {"a": 1}, {"a": 1}]}
    shared = {"a": 1}
    variants = [
        {"type": "Program", "body": [True, {"a": 1}, {"a": 1}]},
        {"type": "Program", "body": [1.0, {"a": 1}, {"a": 1}]},
        {"body": [1, {"a": 1}, {"a": 1}], "type": "Program"},
        {"type": "Program", "body": [1, shared, shared]},
    ]
    digests = {exact_tree_digest(tree, SEAL) for tree in (base, *variants)}
    assert len(digests) == 5 and None not in digests
    assert exact_tree_digest({**base, SEAL: "x"}, SEAL) == exact_tree_digest(base, SEAL)
    assert exact_tree_digest({"type": "Program", "body": object()}, SEAL) is None
    assert exact_tree_digest([], SEAL) is None


def _case(source: str = SOURCE, hint: Any = None, url: str = "a.js") -> tuple[IntermediateRepresentation, AnalysisContext]:
    ast = parse_js(source, language_hint=hint).ast
    assert ast is not None
    return build_ir(ast, url, "h"), AnalysisContext(file_url=url, file_hash="h", source_content=source)


@pytest.fixture
def reparses(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str | None]]:
    calls: list[str | None] = []

    def counted(source: str, *args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs.get("language_hint"))
        return parse_js(source, *args, **kwargs)

    monkeypatch.setattr(public_config, "parse_js", counted)
    yield calls


def test_an_unchanged_tree_of_this_process_is_not_parsed_again(reparses: list[str | None]) -> None:
    ir, context = _case()
    analysis = public_config.public_static_analysis(ir, context)
    assert analysis.source_binding_valid and analysis.authority_valid
    assert [item.decoded_value for item in analysis.atob_candidates] == ["/api/admin"]
    assert reparses == []


def test_the_answer_is_the_one_a_reparse_gives(
    reparses: list[str | None], monkeypatch: pytest.MonkeyPatch,
) -> None:
    own = public_config.public_static_analysis(*_case())
    monkeypatch.setattr(ast_identity, "_MAX_PARSED_TREES", 0)
    monkeypatch.setattr(ast_identity, "_parsed", OrderedDict())
    foreign = public_config.public_static_analysis(*_case())
    assert reparses
    assert repr(own) == repr(foreign)


def test_a_changed_or_resealed_tree_is_parsed_again_and_refused(reparses: list[str | None]) -> None:
    for reseal in (False, True):
        ir, context = _case()
        assert ir.raw_ast is not None
        declaration = ir.raw_ast["body"][0]["declarations"][0]
        declaration["init"]["arguments"][0]["value"] = "L2ZvcmdlZA=="
        if reseal:
            attach_ast_source_coordinate_metadata(ir.raw_ast, SOURCE, "unicode_code_point")
        assert parsed_tree(ir.raw_ast, seal=SEAL) is None
        reparses.clear()
        assert public_config.public_static_analysis(ir, context).source_binding_valid is False
        assert reparses


def test_a_tree_only_stands_for_its_own_source(reparses: list[str | None]) -> None:
    ir, _context = _case()
    other = SOURCE.replace("settings", "sessions")
    parse_js(other)
    context = AnalysisContext(file_url="a.js", file_hash="h", source_content=other)
    assert public_config.public_static_analysis(ir, context).source_binding_valid is False


def test_a_grammar_the_file_would_not_get_is_checked_by_parsing(reparses: list[str | None]) -> None:
    ast = parse_js(SOURCE, language_hint="typescript").ast
    assert ast is not None
    ast.pop("source_language")
    attach_ast_source_coordinate_metadata(ast, SOURCE, "unicode_code_point")
    ir = build_ir(ast, "a.js", "h")
    context = AnalysisContext(file_url="a.js", file_hash="h", source_content=SOURCE)
    public_config.public_static_analysis(ir, context)
    assert reparses


def test_remembered_trees_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ast_identity, "_MAX_PARSED_TREES", 3)
    trees = [parse_js(f"const a{index}={index};").ast for index in range(6)]
    assert [parsed_tree(tree, seal=SEAL) is not None for tree in trees] == [False] * 3 + [True] * 3


def test_a_semantic_digest_costs_no_more_than_the_structural_one() -> None:
    """What lets a remembered tree skip the re-parse's own work limit."""
    for name, source in _corpus_sources():
        ast = parse_js(source).ast
        if ast is None:
            continue
        structural = ast_structural_digest(ast, max_work=None)
        semantic = public_config._authenticated_ast_semantic_digest(
            ast, source=source, max_work=10**9, exclude_root_authority_markers=True,
        )
        if structural.sha256 is not None and semantic.reason is None:
            assert semantic.work <= structural.work, name


# ------------------------------------------------------------------ one verification per file


class _ForeignRule(BaseRule):
    id = "foreign"
    name = "foreign"
    description = "changes the tree"
    category = Category.ENDPOINT
    severity = Severity.INFO
    confidence = Confidence.LOW

    def match(self, ir: IntermediateRepresentation, context: AnalysisContext) -> Iterator[RuleResult]:
        assert active_lease(ir, context) is None
        return iter(())


def _engine() -> RuleEngine:
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine


def test_built_in_rules_share_one_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    for name in ("_verified_public_static_analysis", "_verified_source_bound_ir_view"):
        original = getattr(public_config, name)

        def counted(*args: Any, _name: str = name, _original: Any = original) -> Any:
            calls.append(_name)
            return _original(*args)

        monkeypatch.setattr(public_config, name, counted)
    ir, context = _case()
    leased = _engine().analyze(ir, context)
    assert sorted(calls) == ["_verified_public_static_analysis", "_verified_source_bound_ir_view"]
    assert active_lease(ir, context) is None

    calls.clear()
    engine = _engine()
    engine.register(_ForeignRule())
    ir, context = _case()
    unleased = engine.analyze(ir, context)
    assert len(calls) > 4

    def shown(findings: list[Any]) -> list[str]:
        return [json.dumps(finding.model_dump(mode="json", exclude={"id", "created_at"}), sort_keys=True) for finding in findings]

    assert shown(leased) == shown(unleased) != []


def test_a_lease_ends_with_its_block_and_covers_only_its_input() -> None:
    ir, context = _case()
    with analysis_lease(ir, context, []):
        lease = active_lease(ir, context)
        assert lease is not None
        with analysis_lease(ir, context, []):
            assert active_lease(ir, context) is lease
        assert active_lease(ir, context) is lease
        assert active_lease(ir, _case()[1]) is None
        for owner, name, value in ((context, "source_content", "x"), (ir, "raw_ast", {}), (ir, "file_hash", "x")):
            previous = getattr(owner, name)
            setattr(owner, name, value)
            assert active_lease(ir, context) is None
            setattr(owner, name, previous)
        public_config.public_static_analysis(ir, context)
        assert lease.facts
    assert active_lease(ir, context) is None and not lease.facts
    with pytest.raises(LookupError), analysis_lease(ir, context, []):
        raise LookupError
    assert active_lease(ir, context) is None


def test_rules_never_change_the_tree_or_the_ir() -> None:
    """The ground a lease stands on, for every shape in the corpus."""
    engine = _engine()
    for name, source in _corpus_sources():
        ast = parse_js(source).ast
        if ast is None:
            continue
        ir = build_ir(ast, name, "h")
        context = AnalysisContext(file_url=name, file_hash="h", source_content=source)
        before = exact_tree_digest(ast, ""), copy.deepcopy(public_config._source_bound_ir_signature_state(ir))
        engine.analyze(ir, context)
        assert before[0] is not None and exact_tree_digest(ast, "") == before[0], name
        assert public_config._source_bound_ir_signature_state(ir) == before[1], name
