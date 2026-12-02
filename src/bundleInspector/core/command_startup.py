"""Bounded private preflight messages over two inherited anonymous pipes.

Only the capped child can write the report. The supervisor reads without
blocking, monitors its owned tree, and acknowledges only after its callback
succeeds. No endpoint name, temporary file, listener, or source enters status.
"""

from __future__ import annotations

import math
import os
import select
import time
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from bundleInspector.core.windows_platform_types import WindowsCRT, WindowsCTypes, WindowsOS

MAX_PREFLIGHT_BYTES = 32 * 1024
_ACK = b"\x01"
_peek_pipe = None
_unclosed_channels: list[StartupChannel] = []


class StartupError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("command_start_failed")


class StartupCleanupError(StartupError):
    pass


def validate_timeout(value: float) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 60:
        raise ValueError("command_startup_timeout_invalid")
    return float(value)


def _deadline(timeout: float) -> float:
    return time.monotonic() + validate_timeout(timeout)


def _require_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise StartupError()


def _windows_available(descriptor: int) -> int | None:
    """PeekNamedPipe also accepts anonymous pipes and never drains their data."""
    import ctypes as ct
    import msvcrt

    global _peek_pipe
    if _peek_pipe is None:
        function = cast("WindowsCTypes", ct).WinDLL("kernel32", use_last_error=True).PeekNamedPipe
        function.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_uint32, ct.c_void_p,
                             ct.POINTER(ct.c_uint32), ct.c_void_p]
        function.restype = ct.c_int32
        _peek_pipe = function
    available = ct.c_uint32()
    if not _peek_pipe(cast("WindowsCRT", msvcrt).get_osfhandle(descriptor), None, 0, None, ct.byref(available), None):
        if cast("WindowsCTypes", ct).get_last_error() in {109, 232, 233}:  # broken/closing/disconnected pipe
            return None
        raise StartupError()
    return available.value


def _read_available(descriptor: int, maximum: int) -> bytes | None:
    if os.name == "nt":
        available = _windows_available(descriptor)
        if available is None:
            return b""
        if not available:
            return None
        return os.read(descriptor, min(available, maximum))
    if not select.select((descriptor,), (), (), 0)[0]:
        return None
    return os.read(descriptor, maximum)


class StartupChannel:
    """Own both pipe pairs until inheritance is settled and the child is released."""

    def __init__(self) -> None:
        self.ack_read = self.ack_write = self.report_read = self.report_write = None
        self._buffer = bytearray()
        self._expected: int | None = None
        try:
            self.ack_read, self.ack_write = os.pipe()
            self.report_read, self.report_write = os.pipe()
            if any(descriptor < 3 for descriptor in self._descriptors()):
                raise StartupError()
            for descriptor in self._descriptors():
                os.set_inheritable(descriptor, False)
        except BaseException:
            self.close()
            raise

    def _descriptors(self) -> tuple[int, ...]:
        return tuple(descriptor for descriptor in (
            self.ack_read, self.ack_write, self.report_read, self.report_write,
        ) if descriptor is not None)

    @property
    def child_fds(self) -> tuple[int, int]:
        if self.ack_read is None or self.report_write is None:
            raise StartupError()
        return self.ack_read, self.report_write

    def inherited_handles(self) -> tuple[int, int]:
        if os.name == "nt":
            import msvcrt

            first, second = self.child_fds
            native = cast("WindowsCRT", msvcrt)
            return native.get_osfhandle(first), native.get_osfhandle(second)
        return self.child_fds

    def child_tokens(self) -> tuple[str, str]:
        for descriptor in self.child_fds:
            os.set_inheritable(descriptor, True)
        first, second = self.inherited_handles()
        return str(first), str(second)

    def _close(self, names: tuple[str, ...]) -> None:
        failed = False
        for name in names:
            descriptor = getattr(self, name)
            if descriptor is not None:
                try:
                    os.close(descriptor)
                    setattr(self, name, None)
                except BaseException:
                    failed = True
        if failed:
            if self not in _unclosed_channels:
                _unclosed_channels.append(self)
            raise StartupCleanupError()

    def close_child_ends(self) -> None:
        self._close(("ack_read", "report_write"))

    def close(self) -> None:
        self._close(("ack_read", "report_write", "report_read", "ack_write"))
        if self in _unclosed_channels:
            _unclosed_channels.remove(self)

    def poll(self) -> bytes | None:
        if self.report_read is None:
            raise StartupError()
        chunk = _read_available(self.report_read, MAX_PREFLIGHT_BYTES + 5 - len(self._buffer))
        if chunk is None:
            return None
        if not chunk:
            raise StartupError()
        self._buffer.extend(chunk)
        if self._expected is None and len(self._buffer) >= 4:
            self._expected = int.from_bytes(self._buffer[:4], "big")
            if not 1 <= self._expected <= MAX_PREFLIGHT_BYTES:
                raise StartupError()
        if self._expected is not None:
            if len(self._buffer) > self._expected + 4:
                raise StartupError()
            if len(self._buffer) == self._expected + 4:
                return bytes(self._buffer[4:])
        return None

    def acknowledge(self) -> None:
        if self.ack_write is None or os.write(self.ack_write, _ACK) != len(_ACK):
            raise StartupError()


def _endpoint_token(token: str) -> int:
    if (
        type(token) is not str or not token.isascii() or not token.isdecimal()
        or len(token) > 20 or not 0 < int(token) < 2**64
    ):
        raise StartupError()
    descriptor = int(token)
    if os.name != "nt" and descriptor < 3:
        raise StartupError()
    return descriptor


def privatize_child_endpoints(read_token: str, write_token: str) -> None:
    """Remove inheritance before importing CLI/config code in the bounded child."""
    reader, writer = _endpoint_token(read_token), _endpoint_token(write_token)
    if reader == writer:
        raise StartupError()
    for endpoint in (reader, writer):
        if os.name == "nt":
            cast("WindowsOS", os).set_handle_inheritable(endpoint, False)
        else:
            os.set_inheritable(endpoint, False)


def _adopt_child_endpoint(token: str, *, write: bool) -> int:
    descriptor = _endpoint_token(token)
    if os.name == "nt":
        import msvcrt

        # Mark the inherited HANDLE private before creating its CRT owner.
        native = cast("WindowsOS", os)
        native.set_handle_inheritable(descriptor, False)
        descriptor = cast("WindowsCRT", msvcrt).open_osfhandle(
            descriptor, (os.O_WRONLY if write else os.O_RDONLY) | native.O_BINARY,
        )
    try:
        os.set_inheritable(descriptor, False)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def exchange_preflight(
    payload: bytes, read_token: str, write_token: str, *, timeout: float = 30.0,
) -> None:
    """Send a bounded child report and wait for the supervisor's explicit ACK.

    Only this capped child uses blocking report writes. The supervisor drains
    the pipe while monitoring its startup deadline, and closes/kills the owned
    child on timeout, cancellation, or error. ACK reads have their own deadline.
    """
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_PREFLIGHT_BYTES:
        raise StartupError()
    deadline = _deadline(timeout)
    reader = writer = None
    try:
        if read_token == write_token:
            raise StartupError()
        reader = _adopt_child_endpoint(read_token, write=False)
        writer = _adopt_child_endpoint(write_token, write=True)
        frame = memoryview(len(payload).to_bytes(4, "big") + payload)
        while frame:
            _require_time(deadline)
            written = os.write(writer, frame)
            if written <= 0:
                raise StartupError()
            frame = frame[written:]
        os.close(writer)
        writer = None
        while True:
            _require_time(deadline)
            answer = _read_available(reader, 2)
            if answer is not None:
                if answer != _ACK:
                    raise StartupError()
                return
            time.sleep(0.01)
    finally:
        for descriptor in (writer, reader):
            if descriptor is not None:
                os.close(descriptor)
