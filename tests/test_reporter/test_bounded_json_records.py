"""Small native records retain incremental JSON behavior and allocation bounds."""

import json
import weakref

import pytest

from bundleInspector.reporter import streaming


@pytest.mark.parametrize("options", [
    {}, {"ensure_ascii": False}, {"separators": (",", ":")},
    {"sort_keys": True}, {"indent": 2}, {"skipkeys": True},
])
def test_native_records_preserve_json_bytes(options):
    value = {"z": [None, True, False, 12, -1, 1.25, -0.0],
             "a": {"text": "한글🙂</script>\\\n\t\ud800", "tuple": ("a", "b")}}
    expected = json.dumps(value, **options)
    pieces = list(streaming.iter_json_chunks(value, bounded_native_records=True, **options))
    assert "".join(pieces) == expected
    assert max(map(len, pieces)) <= 4096


@pytest.mark.parametrize("value", [
    {1: "integer", 1.5: "float", False: "boolean", None: "null"},
    [float("nan"), float("inf"), -float("inf"), 2**1000],
    {"long": "🙂</script>\ud800" * 600},
    [{"nested": [index]} for index in range(150)],
])
def test_native_record_fallback_and_scalar_formatting(value):
    for ensure_ascii in (True, False):
        expected = "".join(streaming.iter_json_chunks(value, ensure_ascii=ensure_ascii))
        pieces = list(streaming.iter_json_chunks(
            value, ensure_ascii=ensure_ascii, bounded_native_records=True,
        ))
        assert "".join(pieces) == expected
        assert max(map(len, pieces)) <= 4096


def test_admission_rejects_aliases_cycles_and_large_values_without_hooks():
    class HostileMeta(type):
        def __eq__(self, other):
            raise AssertionError("admission must not invoke metaclass equality")

    class Hostile(metaclass=HostileMeta):
        def __str__(self):
            raise AssertionError("admission must not coerce unsupported values")

    class HostileList(list):
        def __iter__(self):
            raise AssertionError("admission must not traverse subclasses")

    item = {}
    circular = [item]
    item["back"] = circular
    deep = []
    for _ in range(14):
        deep = [deep]
    for value in ([item, item], circular, deep, {"text": "x" * 1025},
                  {"integer": 2**1025}, {"a": "x" * 1024, "b": "x" * 1024,
                                      "c": "x" * 1024, "d": "x" * 1024},
                  Hostile(), HostileList([1]), {Hostile(): "key"}):
        assert streaming._bounded_native_record(value) is False
    with pytest.raises(ValueError, match="Circular reference"):
        list(streaming.iter_json_chunks(circular, bounded_native_records=True))


def test_nested_custom_containers_keep_streaming_hooks():
    calls = []

    class CustomList(list):
        def __iter__(self):
            calls.append("iter")
            yield "custom"

    value = {"records": CustomList(["backing"])}
    baseline = "".join(streaming.iter_json_chunks(value))
    assert calls == ["iter"]
    calls.clear()
    assert "".join(streaming.iter_json_chunks(value, bounded_native_records=True)) == baseline
    assert calls == ["iter"]


def test_projected_array_keeps_all_rows_and_releases_each_record():
    references = []

    class TrackedList(list):
        pass

    def project(index):
        assert all(reference() is None for reference in references)
        record = TrackedList([index, "one record"])
        references.append(weakref.ref(record))
        return record

    values = streaming.ProjectedArray(range(20), project)
    result = "".join(streaming.iter_json_chunks(values, bounded_native_records=True))
    assert json.loads(result) == [[index, "one record"] for index in range(20)]
    assert all(reference() is None for reference in references)


def test_encoder_override_disables_native_record_path(monkeypatch):
    class Encoder(json.JSONEncoder):
        def encode(self, value):
            raise AssertionError("custom encoder must stay on incremental path")

    monkeypatch.setattr(streaming.json, "JSONEncoder", Encoder)
    assert "".join(streaming.iter_json_chunks(
        {"value": [1, 2]}, bounded_native_records=True,
    )) == '{"value": [1, 2]}'


@pytest.mark.parametrize("value", [[float("nan")], {float("inf"): 1}])
def test_nonfinite_rejection_is_preserved(value):
    with pytest.raises(ValueError, match="Out of range float"):
        list(streaming.iter_json_chunks(value, allow_nan=False, bounded_native_records=True))
