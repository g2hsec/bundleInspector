"""Independent stdlib oracle and allocation-boundary checks for JSON output."""

import json
import weakref
from enum import IntEnum

import pytest

from bundleInspector.reporter.streaming import ProjectedArray, iter_json_chunks


@pytest.mark.parametrize("ensure_ascii", [False, True])
@pytest.mark.parametrize("indent", [None, 0, -1, 2, "\t"])
def test_json_bytes_match_stdlib_across_string_and_layout_boundaries(ensure_ascii, indent):
    text = (
        "x" * 1023 + '\\"\n\r\t\b\f' + "".join(map(chr, range(32)))
        + "한글🦉\ud800\udfff</script>\u2028\u2029" + "z" * 2050
    )
    data = {"string": text, text: [{None: True, 17: False, 1.25: None}], "empty": [[], {}]}
    options = {"ensure_ascii": ensure_ascii, "indent": indent}
    chunks = list(iter_json_chunks(data, **options))
    assert all(len(chunk) <= 4096 for chunk in chunks)
    assert "".join(chunks) == json.dumps(data, **options)


def test_numeric_subclasses_sort_separators_default_and_skipkeys_match_stdlib():
    class Number(IntEnum):
        ONE = 1

    class Text(str):
        def __len__(self):
            raise AssertionError("unicode hooks must not run")

        def __getitem__(self, _index):
            raise AssertionError("unicode hooks must not run")

    marker = object()
    data = {"z": (Number.ONE, -0.0, float("nan"), float("inf"), -float("inf")), "a": Text("data"), "d": marker}
    options = {"sort_keys": True, "separators": (",", ":"), "default": lambda _value: ["fallback"]}
    assert "".join(iter_json_chunks(data, **options)) == json.dumps(data, **options)
    for indent in (None, 2):
        invalid_keys = {marker: "ignored"}
        assert "".join(iter_json_chunks(invalid_keys, skipkeys=True, indent=indent)) == "".join(
            json.JSONEncoder(skipkeys=True, indent=indent).iterencode(invalid_keys)
        )


@pytest.mark.parametrize("indent", [None, 0, 2, "\t"])
def test_objects_emptied_by_skipkeys_match_stdlib_layout(indent):
    # Python 3.14 and recent 3.13 releases write an indented object whose keys are all skipped as
    # "{}", where older releases open a member line and close it; the stream follows the stdlib.
    marker = object()
    data = {
        "only_skipped": {marker: 1},
        "mixed": {marker: 2, "kept": 1},
        "nested": [{marker: 3}, {}, {"inner": {marker: 4}}],
        marker: "top-level key skipped",
    }
    encoder = json.JSONEncoder(skipkeys=True, indent=indent)
    assert "".join(iter_json_chunks(data, skipkeys=True, indent=indent)) == "".join(
        encoder.iterencode(data)
    )
    assert "".join(iter_json_chunks(data, skipkeys=True, indent=indent)) == json.dumps(
        data, skipkeys=True, indent=indent
    )


@pytest.mark.parametrize("kind", ["cycle", "key", "object", "nan", "sort"])
def test_encoding_errors_match_stdlib(kind):
    cyclic = []
    cyclic.append(cyclic)
    data, options = {
        "cycle": (cyclic, {}), "key": ({object(): 1}, {}), "object": (object(), {}),
        "nan": ([float("nan")], {"allow_nan": False}),
        "sort": ({"key": 1, 2: "value"}, {"sort_keys": True}),
    }[kind]
    with pytest.raises((TypeError, ValueError)) as expected:
        "".join(json.JSONEncoder(**options).iterencode(data))
    with pytest.raises(type(expected.value)) as actual:
        "".join(iter_json_chunks(data, **options))
    assert str(actual.value) == str(expected.value)


@pytest.mark.parametrize("ensure_ascii", [False, True])
def test_native_string_codec_never_receives_the_whole_large_field(monkeypatch, ensure_ascii):
    data = {"field": ('a\\"\n🦉' * 10000)}
    expected = json.dumps(data, ensure_ascii=ensure_ascii)
    name = "encode_basestring_ascii" if ensure_ascii else "encode_basestring"
    original = getattr(json.encoder, name)
    sizes = []

    def bounded(text):
        sizes.append(len(text))
        assert len(text) <= 1024
        return original(text)

    monkeypatch.setattr(json.encoder, name, bounded)
    assert "".join(iter_json_chunks(data, ensure_ascii=ensure_ascii)) == expected
    assert len(sizes) > 2


def test_lazy_projection_releases_previous_record_before_advancing():
    class Record(dict):
        pass

    previous = []

    def project(index):
        assert not previous or previous[-1]() is None
        record = Record(index=index, text="x" * 5000)
        previous.append(weakref.ref(record))
        return record

    output = "".join(iter_json_chunks(ProjectedArray(range(3), project)))
    assert json.loads(output) == [{"index": index, "text": "x" * 5000} for index in range(3)]
    assert all(reference() is None for reference in previous)
