"""Discarded non-HTTP union tails retain observations and custom comparison effects."""

from __future__ import annotations

import math
import sys
from collections import Counter

import pytest

from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module


def _binding(value, *, kind="static_object", **extra):
    return {"kind": kind, "state": {"value": value}, "was_http": False, "declared": False, **extra}


def _union(alternatives, *, truncated=True):
    return {
        "kind": "path_union",
        "state": {"alternatives": alternatives, "truncated": truncated},
        "was_http": False,
        "declared": False,
    }


def _signature(root):
    """Encode native values, container order and alias topology without recursive equality."""
    pending = []
    identities = {}

    def edge(value):
        value_type = type(value)
        if value_type in (dict, list, tuple, frozenset):
            identity = id(value)
            if identity not in identities:
                identities[identity] = len(pending)
                pending.append(value)
            return (value_type.__name__, identities[identity])
        if value_type is float:
            return ("float", value.hex())
        if value_type in (str, int, bool, bytes, type(None)):
            return (value_type.__name__, value)
        if value_type is complex:
            return ("complex", value.real.hex(), value.imag.hex())
        return (value_type.__name__,)

    root_edge = edge(root)
    rows = []
    for value in pending:
        if type(value) is dict:
            rows.append(tuple((edge(key), edge(child)) for key, child in value.items()))
        else:
            children = sorted(value) if type(value) is frozenset else value
            rows.append(tuple(edge(child) for child in children))
    return root_edge, rows


def _run(bindings, *, original=False, configure=None):
    detector = module.EndpointDetector()
    context = AnalysisContext("union-test", "hash", "")
    detector._analysis_context = context
    if configure is not None:
        configure(detector)
    if original:
        detector._flow_union_inputs_are_native = lambda *_args: False
    counts = Counter()
    equal_code = module.EndpointDetector._FLOW_UNION_NATIVE_STATES_EQUAL.__code__
    admission_code = module.EndpointDetector._flow_union_inputs_are_native.__code__
    previous = sys.getprofile()

    def profile(frame, event, _arg):
        if event == "call":
            if frame.f_code is equal_code:
                counts["equal"] += 1
            elif frame.f_code is admission_code:
                counts["admission"] += 1

    sys.setprofile(profile)
    try:
        result = detector._flow_path_union(bindings)
    finally:
        sys.setprofile(previous)
    return result, context.metadata, counts


@pytest.mark.parametrize("input_type", [list, tuple])
def test_inherited_saturation_skips_only_discarded_tail_and_preserves_http(input_type):
    retained = [_binding(index) for index in range(32)]
    member = _binding("member")
    member["state"]["evaluated_property_bindings"] = {"get": _binding(None, kind="fetch")}
    fetch = _binding(None, kind="fetch", was_http=True)
    bindings = input_type([
        _union(retained),
        _binding("custom", kind="legacy_function"),
        _binding(None, kind="unknown"),
        _binding(None, kind="atob"),
        *[_binding(100 + index) for index in range(12)],
        member,
        fetch,
        fetch,
    ])
    before = _signature(bindings)
    baseline, baseline_metadata, baseline_counts = _run(bindings, original=True)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    assert _signature(bindings) == before
    assert result["state"]["alternatives"] == [*retained[:30], fetch, member]
    assert result["state"]["alternatives"][0] is retained[0]
    assert result["state"]["truncated"] is True
    assert result["state"]["summary"] == {
        "has_http_callable": True,
        "has_custom_callable": True,
        "has_other_callable": True,
        "has_unknown": True,
        "has_noncallable": True,
        "http_member_names": ["get"],
    }
    assert counts["admission"] == 1
    assert baseline_counts["equal"] - counts["equal"] == 15 * 32
    assert len(metadata["analysis_incomplete"]) == 1


@pytest.mark.parametrize("duplicate", [False, True])
def test_first_overflow_still_compares_before_introducing_truncation(duplicate):
    bindings = [_binding(index) for index in range(32)]
    bindings.append(_binding(0 if duplicate else 32))
    baseline, baseline_metadata, baseline_counts = _run(bindings, original=True)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    assert counts == baseline_counts
    assert result["state"]["truncated"] is not duplicate
    assert bool(metadata.get("analysis_incomplete")) is not duplicate


def test_local_saturation_keeps_numeric_type_negative_zero_and_nan_order():
    numbers = [0.0, -0.0, 1, 1.0, *range(2, 29), float("nan")]
    bindings = [_binding(number, kind="static_number") for number in numbers]
    bindings.extend([
        _binding(100, kind="static_number"),
        _binding(float("nan"), kind="static_number"),
        _binding(-0.0, kind="static_number"),
        _binding(100, kind="static_number"),
        _binding("tail"),
    ])
    baseline, baseline_metadata, baseline_counts = _run(bindings, original=True)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    values = [value["state"]["value"] for value in result["state"]["alternatives"]]
    assert len(values) == 32
    assert math.copysign(1, values[0]) == 1
    assert math.copysign(1, values[1]) == -1
    assert type(values[2]) is int and type(values[3]) is float
    assert math.isnan(values[-1])
    assert counts["admission"] == 1
    assert counts["equal"] < baseline_counts["equal"]


def test_existing_constant_time_numeric_path_does_not_run_graph_admission():
    bindings = [_binding(index, kind="static_number") for index in range(64)]
    baseline, baseline_metadata, baseline_counts = _run(bindings, original=True)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    assert counts == baseline_counts == {}


def test_alias_cycles_and_nested_native_values_remain_owned_by_input():
    retained = [_binding(index) for index in range(32)]
    cyclic = {"tuple": (frozenset({"a", "b"}), [1, 2, 3])}
    cyclic["self"] = cyclic
    cyclic["alias"] = cyclic["tuple"][1]
    tail = _binding(cyclic)
    bindings = [_union(retained), tail, tail]
    before = _signature(bindings)
    assert module.EndpointDetector()._flow_union_inputs_are_native(bindings)
    baseline, baseline_metadata, _ = _run(bindings, original=True)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    assert _signature(bindings) == before
    assert counts["admission"] == 1
    assert all(left is right for left, right in zip(result["state"]["alternatives"], retained, strict=True))


@pytest.mark.parametrize("seam", ["comparator", "alternatives"])
def test_instance_comparison_and_alternative_overrides_keep_exact_calls(seam):
    outcomes = []
    for original in (True, False):
        effects = []

        def configure(detector, _effects=effects):
            if seam == "comparator":
                native = detector._flow_states_equal

                def equal(left, right, _effects=_effects):
                    _effects.append("equal")
                    return native(left, right)

                detector._flow_states_equal = equal
            else:
                native = detector._flow_path_alternatives

                def alternatives(binding, _effects=_effects):
                    _effects.append("alternatives")
                    return native(binding)

                detector._flow_path_alternatives = alternatives

        bindings = [_union([_binding(index) for index in range(32)]), _binding("tail")]
        result, metadata, counts = _run(bindings, original=original, configure=configure)
        outcomes.append((_signature(result), metadata, effects, counts["equal"]))
    assert outcomes[0] == outcomes[1]


@pytest.mark.parametrize("seam", ["comparator", "alternatives"])
def test_class_method_override_rejects_admission(monkeypatch, seam):
    detector = module.EndpointDetector()
    if seam == "comparator":
        monkeypatch.setattr(module.EndpointDetector, "_flow_states_equal", staticmethod(lambda a, b: False))
    else:
        monkeypatch.setattr(module.EndpointDetector, "_flow_path_alternatives", lambda self, b: (b,))
    assert not detector._flow_union_inputs_are_native([_binding("tail")])


@pytest.mark.parametrize("nested", ["direct", "tuple", "frozenset"])
@pytest.mark.parametrize("raises", [False, True])
def test_custom_nested_equality_preserves_mutation_and_exception(nested, raises):
    outcomes = []
    for original in (True, False):
        effects = []
        retained = [_binding(index) for index in range(32)]

        class CustomLeaf:
            def __hash__(self):
                return 1

            def __eq__(self, other, _effects=effects, _retained=retained):
                _effects.append("eq")
                _retained[0]["declared"] = True
                if raises:
                    raise LookupError("custom comparison")
                return False

        def wrap(value):
            if nested == "tuple":
                return (value,)
            if nested == "frozenset":
                return frozenset({value})
            return value

        retained[0]["state"]["value"] = wrap(1)
        bindings = [_union(retained), _binding(wrap(CustomLeaf()))]
        if raises:
            with pytest.raises(LookupError, match="custom comparison"):
                _run(bindings, original=original)
            outcomes.append((effects, retained[0]["declared"]))
        else:
            result, metadata, counts = _run(bindings, original=original)
            outcomes.append((_signature(result), metadata, effects, counts["equal"]))
    assert outcomes[0] == outcomes[1]
    assert effects


def test_generator_mutation_retains_original_iteration_and_comparisons():
    outcomes = []
    for original in (True, False):
        effects = []
        retained = [_binding(index) for index in range(32)]

        def bindings(_effects=effects, _retained=retained):
            _effects.append("union")
            yield _union(_retained)
            _effects.append("mutate")
            _retained[0]["declared"] = True
            yield _binding("tail")

        result, metadata, counts = _run(bindings(), original=original)
        outcomes.append((_signature(result), metadata, effects, counts["equal"]))
    assert outcomes[0] == outcomes[1]


def test_lazy_admission_includes_retained_nodes_detached_by_earlier_equality():
    outcomes = []
    for original in (True, False):
        effects = []
        retained = [_binding(index) for index in range(32)]
        source = list(retained)
        removed = False

        class DetachingLeaf:
            def __eq__(self, other, _effects=effects, _source=source):
                nonlocal removed
                _effects.append(other)
                if not removed:
                    _source.pop(0)
                    removed = True
                if other == 999:
                    raise LookupError("detached retained comparison")
                return False

        retained[0]["state"]["value"] = DetachingLeaf()
        with pytest.raises(LookupError, match="detached retained comparison"):
            _run([_union(source), _binding(999)], original=original)
        outcomes.append((effects, len(source)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][1] == 31


def test_lazy_admission_includes_pending_nodes_in_already_expanded_tuple():
    outcomes = []
    for original in (True, False):
        effects = []
        source = [_binding(index) for index in range(32)]
        removed = False
        removed_ids = set()

        class DetachingLeaf:
            def __eq__(self, other, _effects=effects, _source=source, _removed_ids=removed_ids):
                nonlocal removed
                _effects.append("detach")
                if not removed:
                    _source[:] = [item for item in _source if id(item) not in _removed_ids]
                    removed = True
                return False

        class RaisingLeaf:
            def __eq__(self, other, _effects=effects):
                _effects.append("raise")
                raise LookupError("detached pending comparison")

        trigger = _binding(DetachingLeaf())
        danger = _binding(RaisingLeaf())
        removed_ids.update((id(trigger), id(danger)))
        source.extend([trigger, _binding("pure tail"), danger])
        with pytest.raises(LookupError, match="detached pending comparison"):
            _run([_union(source, truncated=False)], original=original)
        outcomes.append((effects, len(source)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][1] == 33


def test_detached_custom_http_member_names_reject_admission():
    class ForeignName(str):
        pass

    assert not module.EndpointDetector()._flow_union_inputs_are_native(
        [_binding("tail")], (), {ForeignName("get")},
    )


def test_custom_callable_membership_cannot_invalidate_cached_admission():
    outcomes = []
    for original in (True, False):
        effects = []
        retained = [_binding(index) for index in range(32)]

        class Membership:
            def __contains__(self, kind, _effects=effects, _retained=retained):
                _effects.append(kind)
                _retained[0]["declared"] = True
                return False

        def configure(detector):
            detector._FLOW_CALLABLE_KINDS = Membership()

        result, metadata, counts = _run(
            [_union(retained), _binding("tail"), _binding("tail2")],
            original=original, configure=configure,
        )
        outcomes.append((_signature(result), metadata, effects, counts["equal"]))
    assert outcomes[0] == outcomes[1]


def test_callable_kind_data_descriptor_is_not_hidden_by_instance_value(monkeypatch):
    effects = []
    detector = module.EndpointDetector()
    detector._FLOW_CALLABLE_KINDS = frozenset()
    monkeypatch.setattr(
        module.EndpointDetector, "_FLOW_CALLABLE_KINDS",
        property(lambda self: effects.append("descriptor") or frozenset()),
    )
    assert not detector._flow_union_inputs_are_native([_binding("tail")])
    assert effects == []


@pytest.mark.parametrize("token_type", [module._FlowArrayAllocation, module._FlowLexicalScopeToken])
@pytest.mark.parametrize("method", ["__eq__", "__ne__", "__hash__"])
def test_changed_identity_token_methods_reject_admission(monkeypatch, token_type, method):
    token = token_type()
    assert module.EndpointDetector()._flow_union_inputs_are_native([_binding((token,))])
    monkeypatch.setattr(token_type, method, lambda *args: 0)
    assert not module.EndpointDetector()._flow_union_inputs_are_native([_binding((token,))])


def test_token_method_descriptor_cannot_impersonate_object_equality(monkeypatch):
    effects = []

    class EqualityDescriptor:
        def __get__(self, instance, owner):
            effects.append("descriptor")
            return object.__eq__

    monkeypatch.setattr(module._FlowArrayAllocation, "__eq__", EqualityDescriptor())
    assert not module.EndpointDetector()._flow_union_inputs_are_native([
        _binding(module._FlowArrayAllocation()),
    ])
    assert effects == []


@pytest.mark.parametrize("shape", ["dict_subclass", "list_subclass", "tuple_subclass", "key", "compound_key", "compound_set"])
def test_non_native_or_recursing_hash_shapes_reject_admission(shape):
    class ForeignDict(dict):
        pass

    class ForeignList(list):
        pass

    class ForeignTuple(tuple):
        pass

    class ForeignKey(str):
        pass

    values = {
        "dict_subclass": ForeignDict(a=1),
        "list_subclass": ForeignList([1]),
        "tuple_subclass": ForeignTuple((1,)),
        "key": {ForeignKey("x"): 1},
        "compound_key": {("x",): 1},
        "compound_set": frozenset({("x",)}),
    }
    assert not module.EndpointDetector()._flow_union_inputs_are_native([_binding(values[shape])])


def test_native_compound_frozenset_keeps_original_comparison_path():
    left = right = 0
    for _ in range(512):
        left, right = (left,), (right,)
    retained = [_binding(frozenset({left})), *[_binding(index) for index in range(1, 32)]]
    bindings = [_union(retained), _binding(frozenset({right}))]
    baseline, baseline_metadata, baseline_counts = _run(bindings, original=True)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    assert counts["equal"] == baseline_counts["equal"]
    assert counts["admission"] == 1


def test_admission_failure_is_bounded_by_entries_and_cached_per_invocation(monkeypatch):
    bindings = [_union([_binding(index) for index in range(32)]), *[_binding("tail") for _ in range(8)]]
    baseline, baseline_metadata, baseline_counts = _run(bindings, original=True)
    # Every pair here fails built-in equality, so the comparator's node cap is unused.
    monkeypatch.setattr(module, "_MAX_FLOW_STATE_COMPARE_NODES", 1)
    result, metadata, counts = _run(bindings)
    assert _signature(result) == _signature(baseline)
    assert metadata == baseline_metadata
    assert counts["admission"] == 1
    assert counts["equal"] == baseline_counts["equal"]
    assert not module.EndpointDetector()._flow_union_inputs_are_native([[None] * 33])


def test_detector_subclass_is_not_admitted():
    class OtherDetector(module.EndpointDetector):
        pass

    assert not OtherDetector()._flow_union_inputs_are_native([_binding("tail")])
