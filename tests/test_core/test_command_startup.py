"""Private startup framing and descriptor ownership; no child process or cgroup."""

import os
import sys
from types import SimpleNamespace

import pytest

from bundleInspector.core import command_startup as startup


def test_anonymous_pipe_frame_is_incremental_and_ack_is_explicit():
    channel = startup.StartupChannel()
    try:
        tokens = channel.child_tokens()
        assert len(tokens) == 2 and all(token.isdecimal() for token in tokens)
        assert all(os.get_inheritable(fd) for fd in channel.child_fds)
        assert not os.get_inheritable(channel.report_read)
        assert not os.get_inheritable(channel.ack_write)
        assert channel.poll() is None
        frame = (5).to_bytes(4, "big") + b"roots"
        os.write(channel.report_write, frame[:2])
        assert channel.poll() is None
        os.write(channel.report_write, frame[2:6])
        assert channel.poll() is None
        os.write(channel.report_write, frame[6:])
        assert channel.poll() == b"roots"
        channel.acknowledge()
        assert os.read(channel.ack_read, 1) == b"\x01"
        channel.close_child_ends()
        assert channel.ack_read is channel.report_write is None
    finally:
        channel.close()
    assert channel._descriptors() == ()


@pytest.mark.parametrize("frame", [
    b"", (0).to_bytes(4, "big"), (startup.MAX_PREFLIGHT_BYTES + 1).to_bytes(4, "big"),
    (1).to_bytes(4, "big") + b"too much",
])
def test_eof_oversized_and_extra_data_fail_closed(monkeypatch, frame):
    channel = startup.StartupChannel()
    monkeypatch.setattr(startup, "_read_available", lambda *_args: frame)
    try:
        with pytest.raises(startup.StartupError, match="command_start_failed"):
            channel.poll()
    finally:
        channel.close()


def test_maximum_frame_is_bounded_without_large_native_pipe_write(monkeypatch):
    channel = startup.StartupChannel()
    payload = b"x" * startup.MAX_PREFLIGHT_BYTES
    frame = len(payload).to_bytes(4, "big") + payload
    monkeypatch.setattr(startup, "_read_available", lambda _fd, maximum: frame[:maximum])
    try:
        assert channel.poll() == payload
        assert len(channel._buffer) == startup.MAX_PREFLIGHT_BYTES + 4
    finally:
        channel.close()


def test_second_pipe_failure_closes_first_owned_pair(monkeypatch):
    calls = []

    def pipe():
        if not calls:
            calls.append("created")
            return 10, 11
        raise OSError("private")

    monkeypatch.setattr(startup, "os", SimpleNamespace(pipe=pipe, close=lambda fd: calls.append(fd)))
    with pytest.raises(OSError):
        startup.StartupChannel()
    assert calls == ["created", 10, 11]


def test_close_failure_retains_exact_channel_ownership(monkeypatch):
    channel = object.__new__(startup.StartupChannel)
    channel.ack_read, channel.ack_write, channel.report_read, channel.report_write = 10, 11, 12, 13
    closed = []
    fail = True

    def close(fd):
        if fail and fd == 12:
            raise OSError("private")
        closed.append(fd)

    monkeypatch.setattr(startup, "os", SimpleNamespace(close=close))
    try:
        with pytest.raises(startup.StartupCleanupError):
            channel.close()
        assert channel in startup._unclosed_channels and channel._descriptors() == (12,)
        fail = False
        channel.close()
        assert channel not in startup._unclosed_channels and channel._descriptors() == ()
        assert sorted(closed) == [10, 11, 12, 13]
    finally:
        if channel in startup._unclosed_channels:
            startup._unclosed_channels.remove(channel)


@pytest.mark.parametrize("platform", ["nt", "posix"])
def test_child_endpoints_are_private_before_cli_import(platform, monkeypatch):
    changes = []
    monkeypatch.setattr(startup, "os", SimpleNamespace(
        name=platform,
        set_handle_inheritable=lambda *args: changes.append(("handle", *args)),
        set_inheritable=lambda *args: changes.append(("fd", *args)),
    ))
    startup.privatize_child_endpoints("31", "32")
    kind = "handle" if platform == "nt" else "fd"
    assert changes == [(kind, 31, False), (kind, 32, False)]
    with pytest.raises(startup.StartupError):
        startup.privatize_child_endpoints("31", "31")


def test_windows_child_adopts_handle_only_after_disabling_inheritance(monkeypatch):
    calls = []
    monkeypatch.setattr(startup, "os", SimpleNamespace(
        name="nt", O_WRONLY=1, O_RDONLY=0, O_BINARY=32768,
        set_handle_inheritable=lambda *args: calls.append(("handle", *args)),
        set_inheritable=lambda *args: calls.append(("fd", *args)),
    ))

    def adopt(handle, flags):
        calls.append(("adopt", handle, flags))
        return 21

    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(open_osfhandle=adopt))
    assert startup._adopt_child_endpoint("51", write=True) == 21
    assert calls == [("handle", 51, False), ("adopt", 51, 32769), ("fd", 21, False)]


@pytest.mark.parametrize("answer", [b"\x01", b"", b"no"])
def test_child_partial_write_waits_for_explicit_ack_and_closes_both_ends(monkeypatch, answer):
    writes, closed = [], []
    answers = iter([None, answer])
    monkeypatch.setattr(startup, "_adopt_child_endpoint", lambda _token, *, write: 32 if write else 31)
    monkeypatch.setattr(startup, "_read_available", lambda *_args: next(answers))

    def write(fd, data):
        assert fd == 32
        part = bytes(data[:2])
        writes.append(part)
        return len(part)

    monkeypatch.setattr(startup, "os", SimpleNamespace(write=write, close=closed.append))
    if answer == b"\x01":
        startup.exchange_preflight(b"roots", "31", "32")
    else:
        with pytest.raises(startup.StartupError):
            startup.exchange_preflight(b"roots", "31", "32")
    assert b"".join(writes) == b"\x00\x00\x00\x05roots"
    assert closed == [32, 31]


def test_child_ack_deadline_closes_owned_endpoints(monkeypatch):
    clock = iter([0.0, 0.0, 1.0])
    closed = []
    monkeypatch.setattr(startup, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(startup, "_adopt_child_endpoint", lambda _token, *, write: 32 if write else 31)
    monkeypatch.setattr(startup, "os", SimpleNamespace(write=lambda _fd, data: len(data), close=closed.append))
    with pytest.raises(startup.StartupError):
        startup.exchange_preflight(b"roots", "31", "32", timeout=0.5)
    assert closed == [32, 31]


@pytest.mark.parametrize("payload", [b"", b"x" * (startup.MAX_PREFLIGHT_BYTES + 1), "text"],
                         ids=["empty", "oversized", "wrong-type"])
def test_invalid_child_payload_cannot_adopt_any_handle(monkeypatch, payload):
    monkeypatch.setattr(startup, "_adopt_child_endpoint", lambda *_a, **_k: pytest.fail("adopted"))
    with pytest.raises(startup.StartupError):
        startup.exchange_preflight(payload, "31", "32")
