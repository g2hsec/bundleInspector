"""Automatic clone-cycle collection and temporary GC-policy ownership."""

from __future__ import annotations

import gc
import threading

import pytest

from bundleInspector.rules.detectors import endpoints as endpoint_module
from tests.fixtures.runtime_traits import INCREMENTAL_GC, reported_thresholds


@pytest.fixture(autouse=True)
def restore_process_gc_policy():
    original_enabled = gc.isenabled()
    original_thresholds = gc.get_threshold()
    native_enable, native_disable, native_set = gc.enable, gc.disable, gc.set_threshold
    owner = endpoint_module._FlowGCCoalescer
    assert owner.depth == 0
    try:
        yield
        assert owner.depth == 0
        assert owner.saved_thresholds is None
        assert owner.borrowed_thresholds is None
    finally:
        native_set(*original_thresholds)
        native_enable() if original_enabled else native_disable()


@pytest.mark.parametrize(
    ("thresholds", "expected"),
    [
        ((700, 3, 7), (5600, 3, 7)),
        ((9000, 4, 5), (65536, 4, 5)),
        ((65536, 7, 9), (65536, 7, 9)),
        ((70000, 10, 11), (70000, 10, 11)),
    ],
)
def test_positive_threshold_is_borrowed_once_and_exactly_restored(thresholds, expected):
    expected = reported_thresholds(expected)
    gc.enable()
    gc.set_threshold(*thresholds)
    with endpoint_module._coalesced_flow_gc():
        assert gc.isenabled()
        assert gc.get_threshold() == expected
        with endpoint_module._coalesced_flow_gc():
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
    with endpoint_module._coalesced_flow_gc():
        assert gc.isenabled() is not disabled
        assert gc.get_threshold() == reported_thresholds(thresholds)
    assert gc.isenabled() is not disabled
    assert gc.get_threshold() == reported_thresholds(thresholds)


def test_concurrent_owner_keeps_threshold_until_final_exit():
    thresholds = (700, 3, 7)
    borrowed = reported_thresholds((5600, 3, 7))
    gc.enable()
    gc.set_threshold(*thresholds)
    entered = threading.Event()
    release = threading.Event()
    errors: list[BaseException] = []

    def second_owner():
        try:
            with endpoint_module._coalesced_flow_gc():
                assert gc.get_threshold() == borrowed
                entered.set()
                assert release.wait(5)
                assert gc.get_threshold() == borrowed
        except BaseException as error:
            errors.append(error)
            entered.set()

    thread = threading.Thread(target=second_owner)
    try:
        with endpoint_module._coalesced_flow_gc():
            thread.start()
            assert entered.wait(5)
            assert not errors
            assert endpoint_module._FlowGCCoalescer.depth == 2
        assert endpoint_module._FlowGCCoalescer.depth == 1
        assert gc.get_threshold() == borrowed
        assert gc.isenabled()
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert not errors
    assert gc.get_threshold() == reported_thresholds(thresholds)


def test_foreign_threshold_change_is_not_overwritten():
    gc.enable()
    gc.set_threshold(700, 3, 7)
    external = reported_thresholds((311, 7, 13))
    with endpoint_module._coalesced_flow_gc():
        gc.set_threshold(*external)
        with endpoint_module._coalesced_flow_gc():
            assert gc.get_threshold() == external
    assert gc.get_threshold() == external


@pytest.mark.parametrize("initially_enabled", [False, True])
def test_foreign_enabled_state_change_is_preserved(initially_enabled):
    thresholds = (700, 3, 7)
    gc.set_threshold(*thresholds)
    gc.enable() if initially_enabled else gc.disable()
    with endpoint_module._coalesced_flow_gc():
        gc.disable() if initially_enabled else gc.enable()
    assert gc.isenabled() is not initially_enabled
    assert gc.get_threshold() == reported_thresholds(thresholds)


def test_primary_exception_preserved_without_manual_collection(monkeypatch):
    gc.enable()
    thresholds = gc.get_threshold()
    original_error = RuntimeError("analysis failed")

    def unexpected_collection(*args):
        raise AssertionError("the context must not call gc.collect")

    monkeypatch.setattr(gc, "collect", unexpected_collection)
    with pytest.raises(RuntimeError) as caught:
        with endpoint_module._coalesced_flow_gc():
            raise original_error
    assert caught.value is original_error
    assert caught.value.__context__ is None
    assert gc.get_threshold() == thresholds
    assert gc.isenabled()


@pytest.mark.parametrize("apply_before_failure", [False, True])
def test_setup_failure_preserves_body_and_cleans_owner(monkeypatch, apply_before_failure):
    gc.enable()
    thresholds = (700, 3, 7)
    gc.set_threshold(*thresholds)
    native_set = gc.set_threshold
    calls = 0

    def failing_setup(*values):
        nonlocal calls
        calls += 1
        if calls == 1:
            if apply_before_failure:
                native_set(*values)
            raise RuntimeError("setup hook failed")
        native_set(*values)

    monkeypatch.setattr(gc, "set_threshold", failing_setup)
    reached_body = False
    with endpoint_module._coalesced_flow_gc():
        reached_body = True
        assert gc.isenabled()
        assert endpoint_module._FlowGCCoalescer.depth == 1
    assert reached_body
    assert gc.get_threshold() == reported_thresholds(thresholds)


def test_setup_control_flow_exception_restores_policy_and_identity(monkeypatch):
    class StopProbe(BaseException):
        pass

    gc.enable()
    thresholds = (700, 3, 7)
    gc.set_threshold(*thresholds)
    native_set = gc.set_threshold
    original_error = StopProbe()
    calls = 0

    def interrupted_setup(*values):
        nonlocal calls
        calls += 1
        native_set(*values)
        if calls == 1:
            raise original_error

    monkeypatch.setattr(gc, "set_threshold", interrupted_setup)
    with pytest.raises(StopProbe) as caught:
        with endpoint_module._coalesced_flow_gc():
            pytest.fail("interrupted setup must not enter the body")
    assert caught.value is original_error
    assert gc.get_threshold() == reported_thresholds(thresholds)
    assert gc.isenabled()


@pytest.mark.parametrize("body_fails", [False, True])
@pytest.mark.parametrize("apply_before_failure", [False, True])
def test_cleanup_failure_does_not_replace_analysis_result(
    monkeypatch, body_fails, apply_before_failure
):
    gc.enable()
    thresholds = (700, 3, 7)
    gc.set_threshold(*thresholds)
    native_set = gc.set_threshold
    original_error = RuntimeError("analysis result")
    calls = 0

    def failing_cleanup(*values):
        nonlocal calls
        calls += 1
        if calls == 2:
            if apply_before_failure:
                native_set(*values)
            raise RuntimeError("cleanup hook failed")
        native_set(*values)

    monkeypatch.setattr(gc, "set_threshold", failing_cleanup)
    try:
        with endpoint_module._coalesced_flow_gc():
            if body_fails:
                raise original_error
    except RuntimeError as caught:
        assert body_fails
        assert caught is original_error
    else:
        assert not body_fails
    assert gc.isenabled()
    # If a custom setter refuses restoration, do not claim successful rollback.
    assert gc.get_threshold() == reported_thresholds(thresholds if apply_before_failure else (5600, 3, 7))


def test_reentrant_gc_callbacks_share_consistent_setup_and_cleanup_owner(monkeypatch):
    gc.enable()
    gc.set_threshold(700, 3, 7)
    gc.collect()
    native_set = gc.set_threshold
    observations = []
    callback_errors = []
    calls = 0

    def callback(phase, info):
        owner = endpoint_module._FlowGCCoalescer
        if owner.depth == 0:
            return
        try:
            before = owner.depth
            with endpoint_module._coalesced_flow_gc():
                observations.append((phase, before, owner.depth, gc.isenabled()))
        except BaseException as error:
            callback_errors.append(error)

    def collect_inside_setter(*values):
        nonlocal calls
        calls += 1
        native_set(*values)
        gc.collect(0)

    monkeypatch.setattr(gc, "set_threshold", collect_inside_setter)
    gc.callbacks.append(callback)
    try:
        with endpoint_module._coalesced_flow_gc():
            assert gc.get_threshold() == reported_thresholds((5600, 3, 7))
        assert gc.get_threshold() == reported_thresholds((700, 3, 7))
    finally:
        gc.callbacks.remove(callback)
    assert not callback_errors
    assert calls == 2
    assert len(observations) >= 4
    assert all(before == 1 and nested == 2 and enabled for _, before, nested, enabled in observations)


def test_native_discarded_clone_cycles_are_collected_before_outer_exit():
    gc.enable()
    gc.set_threshold(100, 10, 10)
    marker = object()
    root = {"gc_policy_probe": marker}
    child = {"parent": root}
    root["capture"] = [root, child, child]
    gc.collect()
    automatic_starts = 0

    def count_automatic_start(phase, _info):
        nonlocal automatic_starts
        if phase == "start":
            automatic_starts += 1

    def tracked_roots():
        objects = gc.get_objects()
        try:
            return sum(
                type(item) is dict and item.get("gc_policy_probe") is marker for item in objects
            )
        finally:
            del objects

    try:
        with endpoint_module._coalesced_flow_gc():
            collections_before = sum(row["collections"] for row in gc.get_stats())
            gc.callbacks.append(count_automatic_start)
            try:
                for _ in range(1200):
                    cloned = endpoint_module._clone_flow_graph(root)
                    assert cloned["capture"][0] is cloned
                    assert cloned["capture"][1] is cloned["capture"][2]
                    assert cloned["capture"][1]["parent"] is cloned
                    del cloned
            finally:
                gc.callbacks.remove(count_automatic_start)
            surviving_roots = tracked_roots()
            assert gc.isenabled()
            # The loan keeps automatic collection scheduled under every collector.
            assert automatic_starts > 0
            if not INCREMENTAL_GC:
                # Generational young collections reclaim the clone cycles long before the outer
                # exit. The incremental collector of CPython 3.14.0-3.14.4 defers that by work
                # proportional to the whole heap, so there only the reachability check below holds.
                assert sum(row["collections"] for row in gc.get_stats()) > collections_before
                assert surviving_roots - 1 < 600
        assert gc.get_threshold() == reported_thresholds((100, 10, 10))
        # Nothing keeps a discarded clone reachable: a full collection leaves only the original.
        gc.collect()
        assert tracked_roots() == 1
    finally:
        del root, child
        gc.collect()
