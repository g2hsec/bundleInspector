"""Offline resource/authority checks; these are not performance benchmarks."""

from array import array
from dataclasses import replace

import pytest

from bundleInspector.storage import worker_transport as transport
from bundleInspector.storage.worker_transport import (
    Transport,
    TransportCleanupError,
    TransportPolicy,
    WorkerResourceError,
    bounded_dumps,
    bounded_size,
)


@pytest.fixture
def channel(tmp_path):
    policy = TransportPolicy(
        ipc_bytes=32768,
        payload_bytes=65536,
        chunk_bytes=8192,
        free_reserve_bytes=0,
        free_reserve_fraction=0,
    )
    instance = Transport.create(tmp_path, policy)
    yield instance
    if instance.root.exists():
        instance.cleanup()


@pytest.mark.parametrize("size", [10, 16300, 16384, 20000, 65000])
def test_roundtrip_bounded_inline_or_encrypted_chunks(channel, size):
    value = {"content": b"private-source-marker" + b"x" * size}
    raw = bounded_dumps(value, channel.policy.payload_bytes)
    reference = channel.pack(raw, "a" * 32, "input")
    assert channel.unpack(reference, "a" * 32, "input") == value
    assert len(bounded_dumps(reference, channel.policy.ipc_bytes)) <= channel.policy.ipc_bytes
    assert bool(reference.count) == (len(raw) > channel.policy.inline_bytes)
    for path in channel.root.iterdir():
        assert b"private-source-marker" not in path.read_bytes()
        assert channel.key not in path.read_bytes()
        assert path.stat().st_size <= channel.policy.chunk_bytes + 28


@pytest.mark.parametrize(
    "result,code", [(False, "asset_payload_limit"), (True, "asset_result_limit")]
)
def test_serialization_rejects_during_write(result, code):
    with pytest.raises(WorkerResourceError, match=f"^{code}$"):
        bounded_dumps(b"private" * 100, 100, result=result)
    buffer = transport._BoundedBuffer(8, code)
    buffer.write(b"12345678")
    with pytest.raises(WorkerResourceError):
        buffer.write(b"9" * 1000)
    assert buffer.tell() == 8


def test_counting_matches_serialization_and_byte_bound_uses_nbytes():
    value = {"data": b"x" * 20000, "numbers": [1, 2, 3]}
    assert bounded_size(value, 65536) == len(bounded_dumps(value, 65536))
    with pytest.raises(WorkerResourceError, match="asset_payload_limit"):
        bounded_size(value, 100)
    buffer = transport._BoundedBuffer(2, "asset_payload_limit")
    with pytest.raises(WorkerResourceError):
        buffer.write(memoryview(array("I", [1, 2])))
    assert buffer.tell() == 0


def test_unserializable_failure_is_source_free():
    with pytest.raises(WorkerResourceError, match="^asset_transport_serialization_failed$"):
        bounded_dumps(lambda: "private", 1000)


@pytest.mark.parametrize(
    "mutation",
    [
        {"owner": "../outside"},
        {"owner": "b" * 32},
        {"direction": "output"},
        {"size": True},
        {"size": 0},
        {"size": 65537},
        {"size": "1"},
        {"count": True},
        {"count": -1},
        {"count": 10000000},
        {"digest": "z" * 64},
        {"digest": "b" * 64},
        {"signature": b"x" * 32},
        {"inline": b"replaced"},
    ],
)
def test_descriptor_rejected_before_deserialization(channel, monkeypatch, mutation):
    reference = channel.pack(bounded_dumps(b"x" * 20000, 65536), "a" * 32, "input")
    calls = []
    monkeypatch.setattr(transport.pickle, "loads", lambda raw: calls.append(raw))
    with pytest.raises(WorkerResourceError, match="^asset_transport_integrity_failed$"):
        channel.unpack(replace(reference, **mutation), "a" * 32, "input")
    assert calls == []


@pytest.mark.parametrize("damage", ["missing", "truncated", "oversized", "tampered", "reordered"])
def test_bad_chunk_rejected_before_deserialization(channel, monkeypatch, damage):
    reference = channel.pack(bounded_dumps(b"x" * 20000, 65536), "a" * 32, "output")
    first = channel._path("a" * 32, "output", 0)
    if damage == "missing":
        first.unlink()
    elif damage == "truncated":
        first.write_bytes(first.read_bytes()[:-1])
    elif damage == "oversized":
        first.write_bytes(first.read_bytes() + b"x")
    elif damage == "tampered":
        value = first.read_bytes()
        first.write_bytes(value[:-1] + bytes([value[-1] ^ 1]))
    else:
        second = channel._path("a" * 32, "output", 1)
        a, b = first.read_bytes(), second.read_bytes()
        first.write_bytes(b)
        second.write_bytes(a)
    calls = []
    monkeypatch.setattr(transport.pickle, "loads", lambda raw: calls.append(raw))
    with pytest.raises(WorkerResourceError, match="asset_transport_integrity_failed"):
        channel.unpack(reference, "a" * 32, "output")
    assert not calls


def test_replay_wrong_direction_wrong_key_and_cross_run_rejected(channel, tmp_path):
    reference = channel.pack(bounded_dumps(b"source", 65536), "a" * 32, "input")
    for candidate, owner, direction in (
        (channel, "b" * 32, "input"),
        (channel, "a" * 32, "output"),
        (replace(channel, key=b"b" * 32), "a" * 32, "input"),
    ):
        with pytest.raises(WorkerResourceError):
            candidate.unpack(reference, owner, direction)
    second = Transport.create(tmp_path, channel.policy)
    try:
        with pytest.raises(WorkerResourceError):
            second.unpack(reference, "a" * 32, "input")
    finally:
        second.cleanup()


def test_inline_content_authenticated_before_loading(channel, monkeypatch):
    reference = channel.pack(bounded_dumps(b"source", 65536), "a" * 32, "input")
    changed = replace(reference, inline=b"z" * reference.size)
    calls = []
    monkeypatch.setattr(transport.pickle, "loads", lambda raw: calls.append(raw))
    with pytest.raises(WorkerResourceError):
        channel.unpack(changed, "a" * 32, "input")
    assert not calls


def test_free_space_reserve_is_enforced_before_write(channel, monkeypatch):
    monkeypatch.setattr(
        transport.shutil, "disk_usage", lambda _: type("Usage", (), {"free": 1, "total": 100})()
    )
    with pytest.raises(WorkerResourceError, match="^asset_spill_space_limit$"):
        channel.pack(bounded_dumps(b"x" * 20000, 65536), "a" * 32, "output")
    assert list(channel.root.iterdir()) == []


def test_owner_cleanup_preserves_other_transfer(channel):
    raw = bounded_dumps(b"x" * 20000, 65536)
    channel.pack(raw, "a" * 32, "input")
    other = channel.pack(raw, "b" * 32, "output")
    channel.cleanup("a" * 32)
    assert all(path.name.startswith("b" * 32) for path in channel.root.iterdir())
    assert channel.unpack(other, "b" * 32, "output") == b"x" * 20000


def test_cleanup_rejects_unknown_files_without_recursion(channel):
    outside = channel.root / "not-owned.txt"
    outside.write_text("preserve")
    try:
        with pytest.raises(TransportCleanupError):
            channel.cleanup()
        assert outside.read_text() == "preserve"
    finally:
        outside.unlink()


def test_replaced_directory_is_not_read_or_deleted(tmp_path):
    channel = Transport.create(tmp_path, TransportPolicy())
    old_path = channel.root
    moved = tmp_path / "original"
    old_path.rename(moved)
    old_path.mkdir()
    (old_path / "preserve").write_text("untouched")
    with pytest.raises(WorkerResourceError):
        channel.pack(bounded_dumps("value", 100), "a" * 32, "input")
    with pytest.raises(TransportCleanupError):
        channel.cleanup()
    assert (old_path / "preserve").read_text() == "untouched"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ipc_bytes": 0},
        {"ipc_bytes": 2097153},
        {"ipc_bytes": True},
        {"payload_bytes": 0},
        {"payload_bytes": 268435457},
        {"chunk_bytes": 0},
        {"chunk_bytes": 1},
        {"free_reserve_bytes": -1},
        {"free_reserve_fraction": float("nan")},
        {"free_reserve_fraction": 1},
    ],
)
def test_transport_policy_is_strict(kwargs):
    with pytest.raises(ValueError):
        TransportPolicy(**kwargs)
