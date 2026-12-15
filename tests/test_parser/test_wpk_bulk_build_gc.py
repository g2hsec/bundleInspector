"""WP-K: young-generation GC threshold loan of parser/IR bulk builds."""

from __future__ import annotations

import gc
import threading

import pytest

from bundleInspector.parser import tree_sitter_backend
from bundleInspector.parser.ir_builder import IRBuilder, build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.detectors import endpoints as endpoint_module
from tests.fixtures.runtime_traits import reported_thresholds

_SOURCE = 'async function f(a) { if (a) { await (g)(); return fetch("/api/gc"); } }'


@pytest.fixture(autouse=True)
def restore_process_gc_policy():
    original_enabled = gc.isenabled()
    original_thresholds = gc.get_threshold()
    owner = tree_sitter_backend._BulkBuildGCLoan
    assert owner.depth == 0
    try:
        yield
        assert owner.depth == 0
        assert owner.saved_thresholds is None
        assert owner.borrowed_thresholds is None
    finally:
        gc.set_threshold(*original_thresholds)
        gc.enable() if original_enabled else gc.disable()


@pytest.mark.parametrize(
    ("thresholds", "expected"),
    [
        ((700, 3, 7), (65536, 3, 7)),
        ((9000, 4, 5), (65536, 4, 5)),
        ((65535, 2, 2), (65536, 2, 2)),
        ((65536, 7, 9), (65536, 7, 9)),
        ((70000, 10, 11), (70000, 10, 11)),
    ],
)
def test_positive_threshold_is_borrowed_once_and_exactly_restored(thresholds, expected):
    expected = reported_thresholds(expected)
    gc.enable()
    gc.set_threshold(*thresholds)
    with tree_sitter_backend.bulk_build_gc():
        assert gc.isenabled()
        assert gc.get_threshold() == expected
        with tree_sitter_backend.bulk_build_gc():
            assert gc.isenabled()
            assert gc.get_threshold() == expected
        assert gc.get_threshold() == expected
    assert gc.isenabled()
    assert gc.get_threshold() == reported_thresholds(thresholds)


@pytest.mark.parametrize("disabled", [False, True])
def test_explicit_no_automatic_collection_policy_is_unchanged(disabled):
    thresholds = (123, 4, 9) if disabled else (0, 4, 9)
    gc.set_threshold(*thresholds)
    gc.disable() if disabled else gc.enable()
    with tree_sitter_backend.bulk_build_gc():
        assert gc.isenabled() is not disabled
        assert gc.get_threshold() == reported_thresholds(thresholds)
    assert gc.isenabled() is not disabled
    assert gc.get_threshold() == reported_thresholds(thresholds)


def test_unrelated_threshold_change_during_the_loan_is_preserved():
    gc.enable()
    gc.set_threshold(700, 10, 10)
    with tree_sitter_backend.bulk_build_gc():
        gc.set_threshold(1234, 5, 6)
    assert gc.get_threshold() == reported_thresholds((1234, 5, 6))


def test_exception_inside_the_loan_restores_the_caller_policy():
    gc.enable()
    gc.set_threshold(700, 10, 10)
    with pytest.raises(RuntimeError, match="boom"):
        with tree_sitter_backend.bulk_build_gc():
            assert gc.get_threshold() == reported_thresholds((65536, 10, 10))
            raise RuntimeError("boom")
    assert gc.get_threshold() == reported_thresholds((700, 10, 10))
    assert gc.isenabled()


def test_concurrent_owner_keeps_threshold_until_final_exit():
    thresholds = (700, 3, 7)
    borrowed = reported_thresholds((65536, 3, 7))
    gc.enable()
    gc.set_threshold(*thresholds)
    entered = threading.Event()
    release = threading.Event()
    errors: list[BaseException] = []

    def second_owner():
        try:
            with tree_sitter_backend.bulk_build_gc():
                assert gc.get_threshold() == borrowed
                entered.set()
                assert release.wait(5)
                assert gc.get_threshold() == borrowed
        except BaseException as exc:
            errors.append(exc)
            entered.set()

    with tree_sitter_backend.bulk_build_gc():
        worker = threading.Thread(target=second_owner)
        worker.start()
        assert entered.wait(5)
    # The first owner left; the second still holds the shared loan.
    assert gc.get_threshold() == borrowed
    release.set()
    worker.join(5)
    assert not worker.is_alive()
    assert errors == []
    assert gc.get_threshold() == reported_thresholds(thresholds)


def test_nested_inside_the_endpoint_flow_coalescer_restores_both_owners():
    gc.enable()
    gc.set_threshold(700, 10, 10)
    with endpoint_module._coalesced_flow_gc():
        assert gc.get_threshold() == reported_thresholds((5600, 10, 10))
        with tree_sitter_backend.bulk_build_gc():
            assert gc.get_threshold() == reported_thresholds((65536, 10, 10))
        assert gc.get_threshold() == reported_thresholds((5600, 10, 10))
    assert gc.get_threshold() == reported_thresholds((700, 10, 10))


@pytest.mark.parametrize("hint", [None, "javascript", "tsx"])
def test_parse_and_ir_borrow_only_while_building_and_restore_the_caller_policy(
    hint, monkeypatch: pytest.MonkeyPatch
):
    gc.enable()
    gc.set_threshold(700, 10, 10)
    conversion: list[tuple[int, int, int]] = []
    ir_visit: list[tuple[int, int, int]] = []
    convert_root = tree_sitter_backend._ESTreeConverter.convert_root
    visit = IRBuilder._visit

    def observed_convert_root(self, root):
        conversion.append(gc.get_threshold())
        return convert_root(self, root)

    def observed_visit(self, node):
        if not ir_visit:
            ir_visit.append(gc.get_threshold())
        return visit(self, node)

    monkeypatch.setattr(tree_sitter_backend._ESTreeConverter, "convert_root", observed_convert_root)
    monkeypatch.setattr(IRBuilder, "_visit", observed_visit)
    # Optional chaining keeps the unhinted parse on the structural backend as well.
    parsed = parse_js(_SOURCE + " const o = a?.b;", language_hint=hint)
    assert parsed.parser_used.startswith("tree-sitter-")
    assert conversion == [reported_thresholds((65536, 10, 10))]
    assert gc.get_threshold() == reported_thresholds((700, 10, 10))
    assert parsed.ast is not None
    build_ir(parsed.ast, "fixture.js", "fixture-hash")
    assert ir_visit == [reported_thresholds((65536, 10, 10))]
    assert gc.get_threshold() == reported_thresholds((700, 10, 10))
    assert gc.isenabled()
