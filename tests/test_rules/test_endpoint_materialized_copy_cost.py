"""Materialized AST copies retain ownership without allocating overwritten fields."""

from __future__ import annotations

import hashlib
import tracemalloc
from dataclasses import asdict

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module


def _replace(source, field, replacement, *, optimized):
    result = (
        module._clone_flow_graph_without_root_field(source, field)
        if optimized
        else module._clone_flow_graph(source)
    )
    result[field] = replacement
    return result


@pytest.mark.parametrize("position", ["first", "middle", "last", "absent"])
def test_replaced_field_keeps_original_key_position(position):
    entries = [("before", {"value": 1}), ("after", [2])]
    if position != "absent":
        entries.insert({"first": 0, "middle": 1, "last": 2}[position], ("value", {"old": 3}))
    source = dict(entries)
    replacement = {"owned": []}

    expected = _replace(source, "value", replacement, optimized=False)
    actual = _replace(source, "value", replacement, optimized=True)

    assert list(actual) == list(expected)
    assert actual == expected
    assert actual["value"] is replacement
    assert actual["before"] is not source["before"]
    assert actual["after"] is not source["after"]


def test_skipped_subtree_reachable_elsewhere_is_cloned_with_root_cycles():
    source = {"type": "ObjectExpression"}
    old = {"root": source, "children": []}
    old["children"].extend([old, source])
    source.update({"properties": old, "metadata": old, "self": source})
    replacement = []

    for optimized in (False, True):
        result = _replace(source, "properties", replacement, optimized=optimized)
        assert list(result) == ["type", "properties", "metadata", "self"]
        assert result["properties"] is replacement
        assert result["self"] is result
        surviving = result["metadata"]
        assert surviving is not old
        assert surviving["root"] is result
        assert surviving["children"][0] is surviving
        assert surviving["children"][1] is result
        surviving["children"].append("changed")
        assert len(old["children"]) == 2


def test_omitted_edge_can_be_a_self_cycle_and_default_clone_is_unchanged():
    source = {"before": 1}
    source["value"] = source
    source["after"] = 2

    copied = module._clone_flow_graph_without_root_field(source, "value")
    assert copied == {"before": 1, "value": None, "after": 2}
    assert source["value"] is source
    ordinary = module._clone_flow_graph(source)
    assert ordinary is not source and ordinary["value"] is ordinary


@pytest.mark.parametrize(
    "custom_location",
    ["root", "omitted-dict", "omitted-list", "survivor", "key", "leaf", "field"],
)
def test_custom_shapes_delegate_once_without_early_hooks(monkeypatch, custom_location):
    events = []

    class CustomDict(dict):
        def items(self):
            events.append("dict.items")
            return super().items()

    class CustomList(list):
        def __iter__(self):
            events.append("list.iter")
            return super().__iter__()

    class CustomKey(str):
        pass

    source = {"before": {"one": 1}, "value": {"two": [2]}, "after": [3]}
    field = "value"
    if custom_location == "root":
        source = CustomDict(source)
    elif custom_location == "omitted-dict":
        source["value"] = CustomDict(source["value"])
    elif custom_location == "omitted-list":
        source["value"]["two"] = CustomList([2])
    elif custom_location == "survivor":
        source["after"] = CustomDict({"three": 3})
    elif custom_location == "key":
        source["value"] = {CustomKey("two"): 2}
    elif custom_location == "leaf":
        source["value"] = object()
    else:
        field = CustomKey(field)
    replacement = []
    native = module._clone_flow_graph
    expected = native(source)
    expected[field] = replacement
    expected_events = list(events)
    events.clear()
    delegated = []

    def ordinary(value):
        delegated.append(value)
        return native(value)

    monkeypatch.setattr(module, "_clone_flow_graph", ordinary)
    actual = _replace(source, field, replacement, optimized=True)

    assert delegated == [source]
    assert events == expected_events
    assert actual == expected and list(actual) == list(expected)
    assert actual[field] is replacement


@pytest.mark.parametrize("position", ["dict-value", "list-element", "omitted-subtree"])
def test_custom_metaclass_leaves_delegate_before_hash_hooks(monkeypatch, position):
    events = []

    class HookedMeta(type):
        def __hash__(cls):
            events.append("metaclass.hash")
            return type.__hash__(cls)

    class CustomLeaf(metaclass=HookedMeta):
        pass

    leaf = CustomLeaf()
    source = {"value": {"old": [1]}, "retained": {}}
    if position == "dict-value":
        source["retained"] = leaf
    elif position == "list-element":
        source["retained"] = [leaf]
    else:
        source["value"] = {"old": [leaf]}
    replacement = []
    native = module._clone_flow_graph
    expected = native(source)
    expected["value"] = replacement
    expected_events = list(events)
    events.clear()
    delegated = []
    fallback_entry_events = []

    def ordinary(value):
        delegated.append(value)
        fallback_entry_events.append(tuple(events))
        return native(value)

    monkeypatch.setattr(module, "_clone_flow_graph", ordinary)
    actual = _replace(source, "value", replacement, optimized=True)

    assert delegated == [source]
    assert fallback_entry_events == [()]
    assert events == expected_events == ["metaclass.hash"]
    assert actual == expected and list(actual) == list(expected)
    assert actual["value"] is replacement


def _container_count(value):
    pending = [value]
    seen = set()
    while pending:
        current = pending.pop()
        if type(current) not in {dict, list} or id(current) in seen:
            continue
        seen.add(id(current))
        pending.extend(current.values() if type(current) is dict else current)
    return len(seen)


def test_discarded_native_subtree_is_not_allocated():
    source = {
        "type": "ArrayExpression",
        "elements": [
            {
                "type": "Literal",
                "value": index,
                "loc": {"start": {"line": 1, "column": index}, "end": {"line": 1, "column": index + 1}},
                "range": [index, index + 1],
            }
            for index in range(1024)
        ],
        "range": [0, 1024],
    }
    ordinary = module._clone_flow_graph(source)
    optimized = module._clone_flow_graph_without_root_field(source, "elements")
    assert _container_count(ordinary) == 5123
    assert _container_count(optimized) == 2
    assert optimized["elements"] is None
    assert optimized["range"] == source["range"] and optimized["range"] is not source["range"]

    def peak(optimized):
        tracemalloc.start()
        try:
            result = _replace(source, "elements", [], optimized=optimized)
            _current, maximum = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert result == {"type": "ArrayExpression", "elements": [], "range": [0, 1024]}
        return maximum

    # Allocation evidence only; elapsed time is measured separately on frozen real ASTs.
    ordinary_peak = peak(False)
    optimized_peak = peak(True)
    assert optimized_peak < ordinary_peak * 0.75


_GOLDENS = (
    (
        "object-config",
        "const cfg={method:'POST',headers:{'X-Mode':'one'},body:JSON.stringify({enabled:true})};fetch('/api/materialized',cfg);",
        "a35b6dcf495a0f0ba7948b4d1cced397d5a54a1fb644fdb952937150b68ad4f7",
        1,
    ),
    (
        "object-method",
        "const service={base:'/api/root',send(v){fetch(this.base+v,{method:'PUT'})}};service.send('/item');",
        "c0e528c2b7177196faf93284d60067b2094c1a16134512f6156d690e113a2789",
        2,
    ),
    (
        "array-alias",
        "const urls=['/api/first','/api/last'];const alias=urls;alias[0]='/api/replaced';fetch(urls[0]);fetch(urls[1]);",
        "40acf413dd08ddebe2652d32fdbb8b7ca1d633a79c3f749fce2c991e9c11a00c",
        3,
    ),
    (
        "object-spread",
        "const shared={method:'GET',headers:{'X-Mode':'old'}};const cfg={...shared,method:'PATCH',headers:{'X-Mode':'new'}};fetch('/api/spread',cfg);",
        "2bd38dd317d114b095525995569e6894355e439435a8726fffb7509bc0926416",
        1,
    ),
    (
        "object-getter",
        "const obj={get value(){fetch('/api/getter');return '/api/read'}};fetch(obj.value);",
        "dce4b8e52bc6d39d1d14ce01f1617b6aa9e99ea8818134cee063c521fdfc931e",
        2,
    ),
    (
        "abrupt-value",
        "try{const cfg={a:(()=>{throw 1})(),b:fetch('/api/unreachable')};fetch('/api/unreachable-2',cfg)}catch{fetch('/api/caught')}",
        "788912a66ef0a9a109d1be322e9467bdf2697cd3550acf18f4b6d9d239cc0845",
        1,
    ),
)


def _snapshot(source):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, "file:///materialized-copy.js", file_hash)
    context = AnalysisContext("file:///materialized-copy.js", file_hash, source)
    rows = [asdict(row) for row in module.EndpointDetector().match(ir, context)]
    return {"rows": rows, "metadata": context.metadata}


@pytest.mark.parametrize("_name,source,_historical_hash,expected_count", _GOLDENS, ids=[case[0] for case in _GOLDENS])
def test_full_rule_results_and_metadata_match_ordinary_copy(
    monkeypatch, _name, source, _historical_hash, expected_count,
):
    # The historical digests predate source provenance fields. Compare every
    # field against the ordinary copy path, including new fields and diagnostics.
    optimized = _snapshot(source)
    monkeypatch.setattr(
        module, "_clone_flow_graph_without_root_field",
        lambda node, field: module._clone_flow_graph(node),
    )
    assert optimized == _snapshot(source)
    assert len(optimized["rows"]) == expected_count
    assert not optimized["metadata"].get("analysis_incomplete")
