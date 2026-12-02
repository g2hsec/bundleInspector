"""Offline host protocol tests. These do not launch or attest a native provider."""

from __future__ import annotations

import copy
import ctypes as ct
import hashlib
import os
import struct
from types import SimpleNamespace

import pytest

from bundleInspector.core import command_host_windows as host
from bundleInspector.core.command_host_boundary import HostBoundaryError

PATH = r"C:\Trusted\host.exe"
DIGEST = "a" * 64
LIMIT = 1024 * 1024


class FakeNative:
    def __init__(self):
        self.child = os.getpid()
        self.provider = self.child + 10000
        self.parent = self.provider
        self.image = host._path(PATH)
        self.created = 100
        self.child_created = 200
        self.live = True
        self.peer = self.provider
        self.closed = []
        self.fail_close = set()
        self.pin_failure = False
        self.adopt_failure = False
        self.peak = 100
        self.mutate = lambda values: values
        self.request = bytearray()
        self.response = bytearray()
        self.requests = []
        self.chunk = 1000
        self.after_read = lambda: None

    def adopt_channel(self, handle, owned):
        owned.append(handle)
        if self.adopt_failure:
            raise OSError("private failure")

    def server_pid(self, channel):
        return self.peer

    def open_process(self, pid):
        return 22

    def current_identity(self):
        return self.child, self.child_created

    def process_identity(self, handle):
        return self.provider, self.created

    def parent_pid(self, pid, owned, deadline):
        return self.parent

    def process_image(self, handle):
        return self.image

    def alive(self, handle):
        return self.live

    def pin_image(self, path, digest, owned, deadline):
        self.pin = (path, digest)
        owned.extend([33, 44])
        if self.pin_failure:
            raise OSError("private digest mismatch")

    def write(self, handle, data):
        size = min(len(data), self.chunk)
        self.request.extend(data[:size])
        if len(self.request) == host._REQUEST.size:
            magic, seq, nonce = host._REQUEST.unpack(self.request)
            assert magic == host._REQUEST_MAGIC
            self.requests.append((seq, nonce))
            values = [host._RESPONSE_MAGIC, seq, nonce, self.provider, self.child,
                      self.created, self.child_created, LIMIT, self.peak, host._FLAGS, 1]
            self.response.extend(host._RESPONSE.pack(*self.mutate(values)))
            self.request.clear()
        return size

    def read(self, handle, maximum):
        size = min(maximum, self.chunk, len(self.response))
        result = bytes(self.response[:size])
        del self.response[:size]
        self.after_read()
        return result

    def close(self, handle):
        self.closed.append(handle)
        if handle in self.fail_close:
            raise OSError("private cleanup failure")


@pytest.fixture
def native(monkeypatch):
    value = FakeNative()
    monkeypatch.setattr(host, "_Native", lambda: value)
    monkeypatch.setattr(host, "os", SimpleNamespace(name="nt", getpid=lambda: value.child))
    monkeypatch.setattr(host.time, "sleep", lambda _: None)
    host._unclosed_boundaries.clear()
    yield value
    host._unclosed_boundaries.clear()


def verify():
    return host.verify_windows_host_boundary(PATH, DIGEST, LIMIT, channel_handle=11)


def test_verified_provider_binding_and_lifecycle(native):
    boundary = verify()
    assert host._is_verified_windows_boundary(boundary)
    assert (boundary.backend, boundary.memory_metric, boundary.limit_bytes) == (
        "windows-native-host", "committed_bytes", LIMIT,
    )
    assert native.pin == (host._path(PATH), DIGEST)
    native.peak = 200
    boundary.check()
    assert boundary.observed_peak_bytes() == 200
    assert [seq for seq, _ in native.requests] == [1, 2]
    boundary.close()
    assert native.closed == [44, 33, 22, 11]
    assert not host._is_verified_windows_boundary(boundary)
    boundary.close()
    assert native.closed == [44, 33, 22, 11]


def test_partial_pipe_io_preserves_frame_and_nonce(native):
    native.chunk = 3
    boundary = verify()
    assert len(native.requests) == 1
    assert not native.request and not native.response
    boundary.close()


@pytest.mark.parametrize("kwargs", [
    {"path": r"relative\host.exe"}, {"path": r"\\server\share\host.exe"},
    {"path": r"C:\Trusted\..\host.exe"}, {"path": r"C:\Trusted\host.exe:stream"},
    {"path": r"C:\Trusted\host.exe."}, {"sha256": ""}, {"sha256": "A" * 64},
    {"sha256": True}, {"limit_bytes": True}, {"limit_bytes": 0},
    {"channel_handle": True}, {"channel_handle": 0}, {"channel_handle": -1},
])
def test_missing_or_invalid_independent_provisioning_fails_before_adoption(native, kwargs):
    args = {"path": PATH, "sha256": DIGEST, "limit_bytes": LIMIT, "channel_handle": 11}
    args.update(kwargs)
    with pytest.raises(HostBoundaryError, match="^command_memory_limit_unavailable$"):
        host.verify_windows_host_boundary(**args)
    assert not native.closed and not native.requests


@pytest.mark.parametrize("field,value", [
    ("parent", 999), ("image", r"c:\other\host.exe"), ("created", 201),
    ("created", 0), ("live", False), ("pin_failure", True), ("adopt_failure", True),
])
def test_provider_admission_failures_close_all_adopted_handles(native, field, value):
    setattr(native, field, value)
    with pytest.raises(HostBoundaryError, match="^command_memory_limit_unavailable$"):
        verify()
    assert 11 in native.closed
    assert not host._issued


@pytest.mark.parametrize("index,value", [
    (0, b"INVALID!"), (1, 77), (2, 0), (3, 1), (4, 1), (5, 1),
    (6, 1), (7, LIMIT + 1), (9, 0x200), (10, 0),
])
def test_response_cannot_substitute_creation_binding_or_limit(native, monkeypatch, index, value):
    monkeypatch.setattr(host.secrets, "randbits", lambda _: 123)
    def mutate(values):
        values[index] = value
        return values
    native.mutate = mutate
    with pytest.raises(HostBoundaryError, match="^command_memory_limit_unavailable$"):
        verify()
    assert native.closed == [44, 33, 22, 11]


@pytest.mark.parametrize("field,value", [("live", False), ("peer", 7), ("created", 101), ("child_created", 201), ("image", r"c:\changed.exe")])
def test_runtime_provider_or_child_drift_is_monitor_failure(native, field, value):
    boundary = verify()
    setattr(native, field, value)
    with pytest.raises(HostBoundaryError) as caught:
        boundary.check()
    assert (caught.value.status, caught.value.code) == ("monitor_failed", "command_memory_monitor_failed")
    boundary.close()


def test_provider_death_during_response_is_detected(native):
    boundary = verify()
    native.after_read = lambda: setattr(native, "live", False)
    with pytest.raises(HostBoundaryError, match="command_memory_monitor_failed"):
        boundary.check()
    boundary.close()


def test_peak_monotonicity_and_early_resource_limit(native):
    boundary = verify()
    native.peak = 99
    with pytest.raises(HostBoundaryError, match="command_memory_monitor_failed"):
        boundary.check()
    native.peak = LIMIT
    with pytest.raises(HostBoundaryError) as caught:
        boundary.check()
    assert (caught.value.status, caught.value.code) == ("resource_limit", "command_memory_limit")
    assert boundary.observed_peak_bytes() == LIMIT
    boundary.close()


def test_initial_resource_limit_is_not_disguised_as_start_failure(native):
    native.peak = LIMIT
    with pytest.raises(HostBoundaryError, match="^command_memory_limit$"):
        verify()
    assert native.closed == [44, 33, 22, 11]


@pytest.mark.parametrize("operation", ["read", "write"])
def test_pipe_stall_has_one_absolute_deadline(native, monkeypatch, operation):
    clock = [100.0]
    monkeypatch.setattr(host.time, "monotonic", lambda: clock[0])
    def stalled(*args):
        clock[0] += 0.75
        return b"" if operation == "read" else 0
    setattr(native, operation, stalled)
    with pytest.raises(HostBoundaryError, match="^command_memory_limit_unavailable$"):
        verify()
    assert clock[0] <= 103.0
    assert native.closed == [44, 33, 22, 11]


def test_cleanup_failure_retains_handles_and_blocks_reuse(native):
    boundary = verify()
    native.fail_close.add(22)
    with pytest.raises(HostBoundaryError, match="command_cleanup_failed"):
        boundary.close()
    assert boundary._handles == [22]
    assert not host._is_verified_windows_boundary(boundary)
    with pytest.raises(HostBoundaryError, match="command_cleanup_failed"):
        verify()
    native.fail_close.clear()
    boundary.close()
    assert not host._unclosed_boundaries


def test_admission_cleanup_failure_takes_priority(native):
    native.pin_failure = True
    native.fail_close.add(11)
    with pytest.raises(HostBoundaryError, match="command_cleanup_failed"):
        verify()
    assert host._unclosed_boundaries[0]._handles == [11]


def test_fabrication_copy_reentry_and_closed_objects_are_not_verified(native):
    boundary = verify()
    fabricated = host.WindowsHostBoundary()
    fabricated._identity = boundary._identity
    fabricated._provider = 22
    fabricated._channel = 11
    assert not host._is_verified_windows_boundary(fabricated)
    assert not host._is_verified_windows_boundary(copy.copy(boundary))
    assert not host._is_verified_windows_boundary({"verified": True})
    boundary._lock.acquire()
    with pytest.raises(HostBoundaryError, match="command_memory_monitor_failed"):
        boundary.check()
    boundary._lock.release()
    boundary.close()
    with pytest.raises(HostBoundaryError, match="command_memory_monitor_failed"):
        boundary.check()


def test_keyboard_interrupt_is_preserved_after_owned_cleanup(native):
    def interrupted(*args):
        raise KeyboardInterrupt
    native.pin_image = interrupted
    with pytest.raises(KeyboardInterrupt):
        verify()
    assert native.closed == [22, 11]


def test_protocol_frame_sizes_are_fixed():
    assert host._REQUEST.size == 24
    assert host._RESPONSE.size == 72
    assert struct.calcsize("<8sQQIIQQQQII") == 72


class ImageAPI:
    def __init__(self, content=b"MZ" + b"x" * 100):
        self.content = content
        self.offset = 0
        self.handles = {}
        self.opens = []
        self.reparse = None
        self.alias = False
        self.drive_type = 3
        self.size_override = None

    def GetDriveTypeW(self, root):
        return self.drive_type

    def CreateFileW(self, path, access, sharing, security, creation, flags, template):
        handle = len(self.handles) + 100
        self.handles[handle] = path
        self.opens.append((path, access, sharing, flags))
        return handle

    def GetFileInformationByHandle(self, handle, pointer):
        info = pointer._obj
        path = self.handles[handle]
        info.attributes = 0 if path.endswith(".exe") else 0x10
        if self.reparse == path:
            info.attributes |= 0x400
        size = len(self.content) if self.size_override is None else self.size_override
        info.size_high, info.size_low = size >> 32, size & 0xFFFFFFFF
        return True

    def GetFinalPathNameByHandleW(self, handle, output, size, flags):
        output.value = "\\\\?\\" + (r"C:\alias.exe" if self.alias else self.handles[handle])
        return len(output.value)

    def GetFileType(self, handle):
        return 1

    def ReadFile(self, handle, output, maximum, length, overlapped):
        chunk = self.content[self.offset:self.offset + maximum]
        self.offset += len(chunk)
        ct.memmove(output, chunk, len(chunk))
        length._obj.value = len(chunk)
        return True


def image_native(api):
    native = object.__new__(host._Native)
    native.api = api
    return native


def test_native_image_hashes_bounded_bytes_and_pins_every_component():
    api = ImageAPI()
    native = image_native(api)
    owned = []
    path = host._path(PATH)
    native.pin_image(path, hashlib.sha256(api.content).hexdigest(), owned, host.time.monotonic() + 2)
    assert owned == [100, 101]
    assert [item[0] for item in api.opens] == [r"c:\trusted", path]
    assert all(sharing == 1 and flags & 0x00200000 for _, _, sharing, flags in api.opens)
    assert api.offset == len(api.content)


@pytest.mark.parametrize("change", ["parent_reparse", "image_reparse", "path_alias", "remote_disk", "empty", "oversize", "bad_magic", "wrong_hash", "early_eof"])
def test_native_image_rejects_untrusted_files_and_keeps_owned_pins(change):
    api = ImageAPI()
    digest = hashlib.sha256(api.content).hexdigest()
    if change == "parent_reparse":
        api.reparse = r"c:\trusted"
    elif change == "image_reparse":
        api.reparse = host._path(PATH)
    elif change == "path_alias":
        api.alias = True
    elif change == "remote_disk":
        api.drive_type = 4
    elif change == "empty":
        api.content = b""
    elif change == "oversize":
        api.size_override = host._MAX_IMAGE_BYTES + 1
    elif change == "bad_magic":
        api.content = b"xx" + b"a" * 100
    elif change == "wrong_hash":
        digest = "0" * 64
    elif change == "early_eof":
        api.size_override = len(api.content) + 1
    native = image_native(api)
    owned = []
    with pytest.raises(OSError):
        native.pin_image(host._path(PATH), digest, owned, host.time.monotonic() + 2)
    assert owned == list(api.handles)


def test_native_channel_adopts_before_privatisation_failure():
    class API:
        def GetFileType(self, handle):
            return 3

        def GetNamedPipeInfo(self, handle, flags, *args):
            flags._obj.value = 0
            return True

        def SetHandleInformation(self, *args):
            return False
    native = image_native(API())
    owned = []
    with pytest.raises(OSError, match="inheritance"):
        native.adopt_channel(77, owned)
    assert owned == [77]


@pytest.mark.parametrize("flags", [1, 4, 5])
def test_native_channel_rejects_server_or_message_end_before_adoption(flags):
    class API:
        def GetFileType(self, handle):
            return 3

        def GetNamedPipeInfo(self, handle, output, *args):
            output._obj.value = flags
            return True
    native = image_native(API())
    owned = []
    with pytest.raises(OSError, match="channel_invalid"):
        native.adopt_channel(77, owned)
    assert not owned


def test_native_channel_explicitly_clears_inheritance_and_sets_nowait():
    calls = []
    class API:
        def GetFileType(self, handle):
            return 3

        def GetNamedPipeInfo(self, handle, flags, *args):
            flags._obj.value = 0
            return True

        def SetHandleInformation(self, handle, mask, flags):
            calls.append(("inherit", handle, mask, flags))
            return True

        def SetNamedPipeHandleState(self, handle, mode, *args):
            calls.append(("mode", handle, mode._obj.value))
            return True
    owned = []
    image_native(API()).adopt_channel(77, owned)
    assert owned == [77]
    assert calls == [("inherit", 77, 1, 0), ("mode", 77, 1)]


@pytest.mark.parametrize("operation", ["read", "write"])
@pytest.mark.parametrize("error", [232, 109])
def test_native_nowait_empty_is_distinct_from_broken_pipe(monkeypatch, operation, error):
    api = SimpleNamespace(ReadFile=lambda *args: False, WriteFile=lambda *args: False)
    monkeypatch.setattr(host.ct, "get_last_error", lambda: error, raising=False)
    native = image_native(api)
    argument = 4 if operation == "read" else b"test"
    if error == 232:
        assert getattr(native, operation)(77, argument) == (b"" if operation == "read" else 0)
    else:
        with pytest.raises(OSError):
            getattr(native, operation)(77, argument)


def test_native_parent_snapshot_is_owned_if_close_fails():
    class API:
        def CreateToolhelp32Snapshot(self, *args):
            return 88

        def Process32FirstW(self, snapshot, entry):
            entry._obj.pid, entry._obj.parent = 100, 99
            return True

        def CloseHandle(self, handle):
            return False
    owned = []
    with pytest.raises(OSError, match="close_failed"):
        image_native(API()).parent_pid(100, owned, host.time.monotonic() + 2)
    assert owned == [88]
