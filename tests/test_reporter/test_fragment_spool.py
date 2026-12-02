"""Authenticated fragment replay, bounded disk indexing and exact ownership."""

import math
import os
import struct

import pytest

from bundleInspector.reporter import fragment_spool as spool_module
from bundleInspector.reporter.fragment_spool import (
    FragmentSpool,
    FragmentSpoolIntegrityError,
    FragmentSpoolLimitError,
    FragmentSpoolUnsupported,
)
from bundleInspector.reporter.streaming import ProjectedObject
from bundleInspector.storage.atomic import UnsafePathError


@pytest.fixture
def temp_base(tmp_path, monkeypatch):
    monkeypatch.setattr(spool_module.tempfile, "gettempdir", lambda: str(tmp_path))
    return tmp_path


def test_empty_sealed_mapping_and_lifecycle(temp_base):
    spool = FragmentSpool(max_bytes=0)
    view = spool.view
    with pytest.raises(FragmentSpoolIntegrityError, match="sealed"):
        len(view)
    spool.seal()
    spool.seal()
    assert not view and len(view) == 0 and list(view.items()) == []
    assert view == {} and {} == view
    assert isinstance(view, ProjectedObject) and not isinstance(view, dict)
    with pytest.raises(TypeError):
        dict.__setitem__(view, "0", {"bypass": True})
    with pytest.raises(TypeError, match="read-only"):
        view["0"] = {}
    assert view.get("0", "missing") == "missing"
    with pytest.raises(KeyError):
        view["0"]
    assert not list(temp_base.iterdir())
    spool.close()
    spool.close()
    assert spool.closed and spool._cipher is None
    with pytest.raises(FragmentSpoolIntegrityError):
        bool(view)


def test_exact_inert_replay_ordinal_view_and_independent_reads(temp_base):
    fragment = {
        "snippet_html": "unique plaintext marker <script>\ud800</script>",
        "nested": {7: "integer", False: "boolean", None: "null", 1.5: "float", (2, "key"): "tuple"},
        "tuple": ("before", [1, 2], {"text": "\udfff"}),
        "numbers": [float("nan"), float("inf"), -0.0, -(2**4096)],
    }
    with FragmentSpool() as spool:
        for ordinal in range(12):
            spool.append({**fragment, "ordinal": ordinal})
        fragment["tuple"][1].append(3)
        spool.seal()
        view = spool.view
        assert view and len(view) == 12 and isinstance(view, ProjectedObject)
        assert list(view) == list(view.keys()) == [str(i) for i in range(12)]
        assert list(reversed(view)) == [str(i) for i in reversed(range(12))]
        assert [key for key, _value in view.items()] == list(view)
        assert [value["ordinal"] for value in view.values()] == list(range(12))
        assert all(key not in view for key in (0, "00", "-1", "12", "١", "1" * 1000))
        first, second = view["0"], view.get("0")
        assert first is not second
        assert first["nested"] == fragment["nested"]
        assert [type(key) for key in first["nested"]] == [int, bool, type(None), float, tuple]
        assert type(first["tuple"]) is tuple
        assert first["tuple"][1] == [1, 2]
        assert first["snippet_html"] == fragment["snippet_html"]
        assert math.isnan(first["numbers"][0]) and first["numbers"][1] == float("inf")
        assert math.copysign(1, first["numbers"][2]) == -1
        assert first["numbers"][3] == fragment["numbers"][3]
        first["tuple"][1].append("consumer change")
        assert second["tuple"][1] == view["0"]["tuple"][1] == [1, 2]
        files = list(spool._directory.iterdir())
        assert len(files) == len(spool._files) == 2
        assert sum(path.stat().st_size for path in files) == spool.size_bytes
        assert all(b"unique plaintext marker" not in path.read_bytes() for path in files)
        assert spool._files["index"].size == len(spool_module._INDEX_MAGIC) + 12 * spool_module._INDEX.size
        assert not any(type(value) in (list, dict) and len(value) > 2 for value in vars(spool).values())
    assert not list(temp_base.iterdir())


def test_unsupported_and_cycles_never_invoke_custom_hooks(temp_base):
    calls = []

    class TrapMeta(type):
        def __hash__(cls):
            calls.append("class hash")
            raise AssertionError("custom class hash")

        def __eq__(cls, _other):
            calls.append("class eq")
            raise AssertionError("custom class equality")

    class Trap(metaclass=TrapMeta):
        def __reduce__(self):
            calls.append("pickle")
            raise AssertionError("pickle callback")

        def __str__(self):
            calls.append("str")
            raise AssertionError("string callback")

    class TrapDict(dict):
        def items(self):
            calls.append("items")
            raise AssertionError("mapping callback")

    cycle = []
    cycle.append(cycle)
    with FragmentSpool() as spool:
        for unsupported in (TrapDict(), {"value": Trap()}, {"bytes": b"unsupported"}, {"cycle": cycle}):
            with pytest.raises(FragmentSpoolUnsupported):
                spool.append(unsupported)
        assert calls == [] and spool.size_bytes == 0 and not spool._files
        assert not list(temp_base.iterdir())
        spool.append({"accepted": True})
        spool.seal()
        assert spool.view == {"0": {"accepted": True}}


def test_ciphertext_and_index_quota_exact_boundary(temp_base):
    fragment = {"text": "quota fixture"}
    with FragmentSpool() as spool:
        spool.append(fragment)
        exact = spool.size_bytes
    with FragmentSpool(max_bytes=exact) as accepted:
        accepted.append(fragment)
        accepted.seal()
        assert accepted.size_bytes == exact and accepted.view["0"] == fragment
        with pytest.raises(FragmentSpoolIntegrityError, match="sealed"):
            accepted.append(fragment)
    with FragmentSpool(max_bytes=exact - 1) as rejected:
        with pytest.raises(FragmentSpoolLimitError) as caught:
            rejected.append(fragment)
        assert (caught.value.scope, caught.value.size_bytes, caught.value.max_bytes) == ("total", exact, exact - 1)
        assert rejected.size_bytes == 0 and not rejected._files
    with FragmentSpool(max_record_bytes=32) as limited:
        limited.append({"small": True})
        before = limited.size_bytes
        with pytest.raises(FragmentSpoolLimitError) as caught:
            limited.append({"large": "x" * 100})
        assert caught.value.scope == "record" and caught.value.max_bytes == 32
        assert limited.size_bytes == before
        limited.seal()
        assert list(limited.view.values()) == [{"small": True}]
    assert not list(temp_base.iterdir())


@pytest.mark.parametrize("damage", ["ciphertext", "ordinal", "index_offset", "index_length", "index_truncate", "payload_trailing", "payload_header", "index_header"])
def test_authentication_framing_and_index_damage_are_fatal(temp_base, damage):
    with FragmentSpool() as spool:
        spool.append({"text": "first"})
        spool.append({"text": "second"})
        spool.seal()
        payload, index = spool._files["payload"], spool._files["index"]
        start = len(spool_module._PAYLOAD_MAGIC)
        if damage == "ciphertext":
            payload.handle.seek(start + spool_module._FRAME.size)
            byte = payload.handle.read(1)
            payload.handle.seek(-1, 1)
            payload.handle.write(bytes((byte[0] ^ 1,)))
        elif damage == "ordinal":
            payload.handle.seek(start + 4)
            payload.handle.write(struct.pack(">Q", 1))
        elif damage == "index_offset":
            index.handle.seek(len(spool_module._INDEX_MAGIC) + spool_module._INDEX.size)
            second_entry = index.handle.read(spool_module._INDEX.size)
            index.handle.seek(len(spool_module._INDEX_MAGIC))
            index.handle.write(second_entry)
        elif damage == "index_length":
            index.handle.seek(len(spool_module._INDEX_MAGIC) + 8)
            index.handle.write(struct.pack(">I", 2**32 - 1))
        elif damage == "index_truncate":
            index.handle.truncate(index.size - 1)
        elif damage == "payload_trailing":
            payload.handle.seek(0, 2)
            payload.handle.write(b"unexpected")
        else:
            owned = payload if damage == "payload_header" else index
            owned.handle.seek(0)
            owned.handle.write(b"!")
        with pytest.raises(FragmentSpoolIntegrityError):
            spool.view["0"]
        with pytest.raises(FragmentSpoolIntegrityError):
            spool.view["1"]
    assert not list(temp_base.iterdir())


@pytest.mark.parametrize("boundary", ["fstat", "fdopen", "private_mode", "directory_identity", "index_create"])
def test_partial_setup_adopts_exact_resources_before_fallible_checks(temp_base, monkeypatch, boundary):
    descriptors = []
    real_mkstemp, real_fstat = spool_module.tempfile.mkstemp, os.fstat
    real_directory_identity = spool_module._directory_identity
    failure = OSError("fixture setup failure")
    failed = False

    def create(*args, **kwargs):
        if boundary == "index_create" and descriptors:
            raise failure
        result = real_mkstemp(*args, **kwargs)
        descriptors.append(result[0])
        return result

    def fail(*_args, **_kwargs):
        raise failure

    def fstat(descriptor):
        nonlocal failed
        if descriptors and descriptor == descriptors[0] and not failed:
            failed = True
            raise failure
        return real_fstat(descriptor)

    def directory_identity(path):
        nonlocal failed
        if path.name.startswith(".bundleinspector-fragments-") and not failed:
            failed = True
            raise failure
        return real_directory_identity(path)

    monkeypatch.setattr(spool_module.tempfile, "mkstemp", create)
    if boundary == "fstat":
        monkeypatch.setattr(spool_module.os, "fstat", fstat)
    elif boundary == "fdopen":
        monkeypatch.setattr(spool_module.os, "fdopen", fail)
    elif boundary == "private_mode":
        monkeypatch.setattr(spool_module, "_set_private_mode", fail)
    elif boundary == "directory_identity":
        monkeypatch.setattr(spool_module, "_directory_identity", directory_identity)
    with FragmentSpool() as spool:
        with pytest.raises(OSError) as caught:
            spool.append({"fragment": "fixture"})
        assert caught.value is failure
        with pytest.raises(FragmentSpoolIntegrityError):
            spool.seal()
    assert not list(temp_base.iterdir())
    for descriptor in descriptors:
        with pytest.raises(OSError):
            real_fstat(descriptor)


def test_cleanup_preserves_foreign_file_and_unowned_directory_entry(temp_base):
    spool = FragmentSpool()
    spool.append({"owned": True})
    directory = spool._directory
    owned = spool._files["payload"]
    original = owned.path
    foreign = directory / "foreign.txt"
    foreign.write_bytes(b"preserve foreign identity")
    owned.path = foreign
    with pytest.raises(UnsafePathError):
        spool.close()
    assert spool.closed and spool._cipher is None
    assert all(value.handle.closed for value in spool._files.values())
    assert foreign.read_bytes() == b"preserve foreign identity" and original.exists()
    assert directory.exists()
    original.unlink()
    foreign.unlink()
    directory.rmdir()
    spool.close()


def test_consumer_failure_context_cleanup_and_partial_iteration(temp_base):
    spool = FragmentSpool()
    with pytest.raises(RuntimeError, match="consumer"):
        with spool:
            for ordinal in range(3):
                spool.append({"ordinal": ordinal})
            spool.seal()
            values = iter(spool.view.items())
            assert next(values) == ("0", {"ordinal": 0})
            raise RuntimeError("consumer failure")
    assert not list(temp_base.iterdir())
    with pytest.raises(FragmentSpoolIntegrityError):
        next(values)
