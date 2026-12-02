"""Verify an explicitly trusted external Windows command host.

The operator supplies both the provider path and SHA256 independently. The
provider owns the only outer Job handle and created this interpreter with
JOB_LIST. A private inherited pipe carries observations, never authority by
itself. Trusted installation/configuration and the ordinary trusted-process
model are prerequisites; this is not loaded-image attestation against hostile
same-user injection or replacement before admission. Native acceptance is
separate from the source and mocked protocol tests.
"""

from __future__ import annotations

import ctypes as ct
import hashlib
import ntpath
import os
import re
import secrets
import struct
import threading
import time
import weakref
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from bundleInspector.core.command_host_boundary import HostBoundaryError

if TYPE_CHECKING:
    from bundleInspector.core.windows_platform_types import WindowsCTypes

_REQUEST = struct.Struct("<8sQQ")
_RESPONSE = struct.Struct("<8sQQIIQQQQII")
_REQUEST_MAGIC = b"BIWHQ1\0\0"
_RESPONSE_MAGIC = b"BIWHR1\0\0"
_FLAGS = 0x2200  # JOB_OBJECT_LIMIT_JOB_MEMORY | KILL_ON_JOB_CLOSE
_QUERY_SECONDS = 2.0
_MAX_IMAGE_BYTES = 16 * 1024 * 1024
_MAX_PROCESSES = 65536
_HANDLE = ct.c_void_p
_DWORD = ct.c_uint32
_BOOL = ct.c_int32
_INVALID_HANDLE = _HANDLE(-1).value
_issued: weakref.WeakKeyDictionary[WindowsHostBoundary, _Identity] = weakref.WeakKeyDictionary()
_unclosed_boundaries: list[WindowsHostBoundary] = []


class _FileTime(ct.Structure):
    _fields_ = [("low", _DWORD), ("high", _DWORD)]


class _FileInfo(ct.Structure):
    _fields_ = [
        ("attributes", _DWORD), ("creation", _FileTime), ("access", _FileTime),
        ("write", _FileTime), ("volume", _DWORD), ("size_high", _DWORD),
        ("size_low", _DWORD), ("links", _DWORD), ("index_high", _DWORD),
        ("index_low", _DWORD),
    ]


class _ProcessEntry(ct.Structure):
    _fields_ = [
        ("size", _DWORD), ("usage", _DWORD), ("pid", _DWORD),
        ("heap", ct.c_size_t), ("module", _DWORD), ("threads", _DWORD),
        ("parent", _DWORD), ("priority", ct.c_int32), ("flags", _DWORD),
        ("exe", ct.c_wchar * 260),
    ]


def _path(value: str) -> str:
    if (
        type(value) is not str or not 4 <= len(value) <= 260
        or not re.fullmatch(r"[A-Za-z]:\\[^\x00-\x1f]+", value)
        or any(c in value[3:] for c in '/:*?"<>|')
        or any(p in ("", ".", "..") or p[-1:] in (" ", ".") for p in value[3:].split("\\"))
    ):
        raise ValueError("host_provider_path_invalid")
    return ntpath.normcase(value)


def _require_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise OSError("host_query_timeout")


class _Native:
    """Small native seam, replaced wholesale by deterministic tests."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("host_windows_required")
        self.api = cast("WindowsCTypes", ct).WinDLL("kernel32", use_last_error=True)
        signatures = {
            "CloseHandle": ([_HANDLE], _BOOL),
            "GetFileType": ([_HANDLE], _DWORD),
            "SetHandleInformation": ([_HANDLE, _DWORD, _DWORD], _BOOL),
            "GetNamedPipeInfo": ([_HANDLE, ct.POINTER(_DWORD), _HANDLE, _HANDLE, _HANDLE], _BOOL),
            "SetNamedPipeHandleState": ([_HANDLE, ct.POINTER(_DWORD), _HANDLE, _HANDLE], _BOOL),
            "GetNamedPipeServerProcessId": ([_HANDLE, ct.POINTER(_DWORD)], _BOOL),
            "OpenProcess": ([_DWORD, _BOOL, _DWORD], _HANDLE),
            "GetProcessId": ([_HANDLE], _DWORD),
            "GetCurrentProcess": ([], _HANDLE),
            "GetProcessTimes": ([_HANDLE, ct.POINTER(_FileTime), ct.POINTER(_FileTime), ct.POINTER(_FileTime), ct.POINTER(_FileTime)], _BOOL),
            "WaitForSingleObject": ([_HANDLE, _DWORD], _DWORD),
            "QueryFullProcessImageNameW": ([_HANDLE, _DWORD, ct.c_wchar_p, ct.POINTER(_DWORD)], _BOOL),
            "CreateToolhelp32Snapshot": ([_DWORD, _DWORD], _HANDLE),
            "Process32FirstW": ([_HANDLE, ct.POINTER(_ProcessEntry)], _BOOL),
            "Process32NextW": ([_HANDLE, ct.POINTER(_ProcessEntry)], _BOOL),
            "GetDriveTypeW": ([ct.c_wchar_p], _DWORD),
            "CreateFileW": ([ct.c_wchar_p, _DWORD, _DWORD, _HANDLE, _DWORD, _DWORD, _HANDLE], _HANDLE),
            "GetFileInformationByHandle": ([_HANDLE, ct.POINTER(_FileInfo)], _BOOL),
            "GetFinalPathNameByHandleW": ([_HANDLE, ct.c_wchar_p, _DWORD, _DWORD], _DWORD),
            "ReadFile": ([_HANDLE, _HANDLE, _DWORD, ct.POINTER(_DWORD), _HANDLE], _BOOL),
            "WriteFile": ([_HANDLE, _HANDLE, _DWORD, ct.POINTER(_DWORD), _HANDLE], _BOOL),
        }
        for name, (args, result) in signatures.items():
            function = getattr(self.api, name)
            function.argtypes, function.restype = args, result

    def close(self, handle: int) -> None:
        if not self.api.CloseHandle(handle):
            raise OSError("host_handle_close_failed")

    def adopt_channel(self, handle: int, owned: list[int]) -> None:
        flags = _DWORD()
        if (
            self.api.GetFileType(handle) != 3
            or not self.api.GetNamedPipeInfo(handle, ct.byref(flags), None, None, None)
            # Real local-only pipes also report PIPE_REJECT_REMOTE_CLIENTS.
            # Still require a byte-type client end and reject unknown flags.
            or flags.value not in (0, 0x8)
        ):
            raise OSError("host_channel_invalid")
        owned.append(handle)
        if not self.api.SetHandleInformation(handle, 1, 0):
            raise OSError("host_channel_inheritance_failed")
        mode = _DWORD(1)  # PIPE_READMODE_BYTE | PIPE_NOWAIT: actual nonblocking I/O
        if not self.api.SetNamedPipeHandleState(handle, ct.byref(mode), None, None):
            raise OSError("host_channel_mode_failed")

    def server_pid(self, channel: int) -> int:
        pid = _DWORD()
        if not self.api.GetNamedPipeServerProcessId(channel, ct.byref(pid)) or not pid.value:
            raise OSError("host_channel_peer_invalid")
        return pid.value

    def open_process(self, pid: int) -> int:
        handle = self.api.OpenProcess(0x1000 | 0x100000, False, pid)
        if not handle:
            raise OSError("host_process_open_failed")
        return int(handle)

    def process_identity(self, handle: int) -> tuple[int, int]:
        created, exited, kernel, user = (_FileTime() for _ in range(4))
        pid = self.api.GetProcessId(handle)
        if not pid or not self.api.GetProcessTimes(handle, ct.byref(created), ct.byref(exited), ct.byref(kernel), ct.byref(user)):
            raise OSError("host_process_identity_failed")
        return pid, (created.high << 32) | created.low

    def current_identity(self) -> tuple[int, int]:
        return self.process_identity(self.api.GetCurrentProcess())

    def alive(self, handle: int) -> bool:
        result = self.api.WaitForSingleObject(handle, 0)
        if result not in (0, 258):
            raise OSError("host_process_wait_failed")
        return bool(result == 258)

    def process_image(self, handle: int) -> str:
        buffer = ct.create_unicode_buffer(261)
        size = _DWORD(len(buffer))
        if not self.api.QueryFullProcessImageNameW(handle, 0, buffer, ct.byref(size)) or not 0 < size.value <= 260:
            raise OSError("host_process_image_failed")
        return _path(buffer.value)

    def parent_pid(self, pid: int, owned: list[int], deadline: float) -> int:
        snapshot = self.api.CreateToolhelp32Snapshot(2, 0)
        if snapshot in (None, 0, _INVALID_HANDLE):
            raise OSError("host_process_snapshot_failed")
        owned.append(snapshot)
        entry = _ProcessEntry()
        entry.size = ct.sizeof(entry)
        more = self.api.Process32FirstW(snapshot, ct.byref(entry))
        for _ in range(_MAX_PROCESSES):
            _require_time(deadline)
            if not more:
                raise OSError("host_parent_missing")
            if entry.pid == pid:
                parent = entry.parent
                self.close(snapshot)
                owned.remove(snapshot)
                return int(parent)
            more = self.api.Process32NextW(snapshot, ct.byref(entry))
        raise OSError("host_process_snapshot_limit")

    def pin_image(self, path: str, expected: str, owned: list[int], deadline: float) -> None:
        if self.api.GetDriveTypeW(path[:3]) != 3:
            raise OSError("host_provider_local_disk_required")
        components = path[3:].split("\\")
        for index in range(len(components)):
            _require_time(deadline)
            item = path[:3] + "\\".join(components[:index + 1])
            directory = index + 1 < len(components)
            # Deny write/delete sharing throughout the pinned directory chain.
            handle = self.api.CreateFileW(item, 0x80 if directory else 0x80000000, 1, None, 3, 0x00200000 | (0x02000000 if directory else 0), None)
            if handle in (None, 0, _INVALID_HANDLE):
                raise OSError("host_provider_pin_failed")
            owned.append(handle)
            info = _FileInfo()
            if (
                not self.api.GetFileInformationByHandle(handle, ct.byref(info))
                or info.attributes & 0x400 or bool(info.attributes & 0x10) != directory
            ):
                raise OSError("host_provider_reparse_or_type")
            final = ct.create_unicode_buffer(265)
            length = self.api.GetFinalPathNameByHandleW(handle, final, len(final), 0)
            if not 0 < length < len(final) or final.value[:4] != "\\\\?\\" or _path(final.value[4:]) != _path(item):
                raise OSError("host_provider_path_alias")
            if directory:
                continue
            size = (info.size_high << 32) | info.size_low
            if not 64 <= size <= _MAX_IMAGE_BYTES or self.api.GetFileType(handle) != 1:
                raise OSError("host_provider_image_size")
            digest = hashlib.sha256()
            offset = 0
            while offset < size:
                _require_time(deadline)
                chunk = self.read(handle, min(65536, size - offset))
                if not chunk or (offset == 0 and chunk[:2] != b"MZ"):
                    raise OSError("host_provider_image_invalid")
                digest.update(chunk)
                offset += len(chunk)
            _require_time(deadline)
            if digest.hexdigest() != expected:
                raise OSError("host_provider_digest_mismatch")

    def read(self, handle: int, maximum: int) -> bytes:
        buffer = ct.create_string_buffer(maximum)
        length = _DWORD()
        if not self.api.ReadFile(handle, buffer, maximum, ct.byref(length), None):
            if cast("WindowsCTypes", ct).get_last_error() == 232:  # PIPE_NOWAIT and no data yet
                return b""
            raise OSError("host_channel_read_failed")
        if length.value > maximum:
            raise OSError("host_channel_read_size")
        return buffer.raw[:length.value]

    def write(self, handle: int, data: bytes) -> int:
        buffer = ct.create_string_buffer(data)
        length = _DWORD()
        if not self.api.WriteFile(handle, buffer, len(data), ct.byref(length), None):
            if cast("WindowsCTypes", ct).get_last_error() == 232:
                return 0
            raise OSError("host_channel_write_failed")
        if length.value > len(data):
            raise OSError("host_channel_write_failed")
        return length.value


@dataclass(frozen=True)
class _Identity:
    provider_pid: int
    provider_created: int
    child_pid: int
    child_created: int
    path: str
    digest: str
    limit: int


class WindowsHostBoundary:
    """Read-only observer; the native provider remains sole outer Job owner."""

    backend = "windows-native-host"
    memory_metric = "committed_bytes"
    creation_provenance = "pinned-native-provider-job-list"
    includes_supervisor = True

    def __init__(self) -> None:
        self._native: _Native | None = None
        self._handles: list[int] = []
        self._channel: int | None = None
        self._provider: int | None = None
        self._identity: _Identity | None = None
        self._closed = False
        self._peak = 0
        self._sequence = 0
        self._lock = threading.Lock()

    @property
    def limit_bytes(self) -> int:
        return self._identity.limit if self._identity is not None else 0

    def _exchange(self, deadline: float) -> tuple:
        native, identity = self._native, self._identity
        assert native is not None and identity is not None and self._channel is not None and self._provider is not None
        if self._sequence >= (1 << 64) - 1:
            raise OSError("host_sequence_exhausted")
        self._sequence += 1
        nonce = secrets.randbits(64)
        request = _REQUEST.pack(_REQUEST_MAGIC, self._sequence, nonce)
        offset = 0
        reply = bytearray()
        while offset < len(request) or len(reply) < _RESPONSE.size:
            _require_time(deadline)
            if not native.alive(self._provider):
                raise OSError("host_provider_exited")
            if offset < len(request):
                offset += native.write(self._channel, request[offset:])
            else:
                reply.extend(native.read(self._channel, _RESPONSE.size - len(reply)))
            if offset < len(request) or len(reply) < _RESPONSE.size:
                time.sleep(0.002)
        _require_time(deadline)
        values = _RESPONSE.unpack(reply)
        if values[:3] != (_RESPONSE_MAGIC, self._sequence, nonce):
            raise OSError("host_response_binding_invalid")
        return values

    def _check(self) -> None:
        native, identity = self._native, self._identity
        if self._closed or native is None or identity is None or self._provider is None or self._channel is None:
            raise OSError("host_boundary_closed")
        if native.current_identity() != (identity.child_pid, identity.child_created):
            raise OSError("host_child_changed")
        if (
            not native.alive(self._provider)
            or native.server_pid(self._channel) != identity.provider_pid
            or native.process_identity(self._provider) != (identity.provider_pid, identity.provider_created)
            or native.process_image(self._provider) != identity.path
        ):
            raise OSError("host_provider_changed")
        values = self._exchange(time.monotonic() + _QUERY_SECONDS)
        _, _, _, provider, child, provider_time, child_time, limit, peak, flags, member = values
        if (
            (provider, child, provider_time, child_time, limit, flags, member)
            != (identity.provider_pid, identity.child_pid, identity.provider_created, identity.child_created, identity.limit, _FLAGS, 1)
            or peak < self._peak or not native.alive(self._provider)
            or native.server_pid(self._channel) != provider
        ):
            raise OSError("host_response_state_invalid")
        self._peak = peak
        if peak * 10 > limit * 9:
            raise HostBoundaryError("resource_limit", "command_memory_limit")

    def check(self) -> None:
        if not _is_verified_windows_boundary(self) or not self._lock.acquire(blocking=False):
            raise HostBoundaryError("monitor_failed", "command_memory_monitor_failed")
        try:
            self._check()
        except (KeyboardInterrupt, SystemExit, HostBoundaryError):
            raise
        except BaseException:
            raise HostBoundaryError("monitor_failed", "command_memory_monitor_failed") from None
        finally:
            self._lock.release()

    def observed_peak_bytes(self) -> int:
        return self._peak

    def close(self) -> None:
        if not self._lock.acquire(blocking=False):
            raise HostBoundaryError("cleanup_failed", "command_cleanup_failed")
        try:
            self._closed = True
            _issued.pop(self, None)
            failed = []
            for handle in reversed(self._handles):
                try:
                    assert self._native is not None
                    self._native.close(handle)
                except BaseException:
                    failed.append(handle)
            self._handles = list(reversed(failed))
            if failed:
                if self not in _unclosed_boundaries:
                    _unclosed_boundaries.append(self)
                raise HostBoundaryError("cleanup_failed", "command_cleanup_failed")
            if self in _unclosed_boundaries:
                _unclosed_boundaries.remove(self)
        finally:
            self._lock.release()


def _is_verified_windows_boundary(boundary: object) -> bool:
    if type(boundary) is not WindowsHostBoundary:
        return False
    identity = boundary._identity
    return (
        identity is not None
        and _issued.get(boundary) is identity
        and not boundary._closed and boundary._channel is not None and boundary._provider is not None
        and os.getpid() == identity.child_pid
    )


def verify_windows_host_boundary(
    path: str, sha256: str, limit_bytes: int, *, channel_handle: int,
) -> WindowsHostBoundary:
    """Consume an inherited pipe handle only with independently provisioned pins."""
    boundary = None
    try:
        if _unclosed_boundaries:
            raise HostBoundaryError("cleanup_failed", "command_cleanup_failed")
        canonical = _path(path)
        if (
            os.name != "nt" or type(sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", sha256)
            or type(limit_bytes) is not int or not 1 <= limit_bytes <= 65536 * 1024 * 1024
            or type(channel_handle) is not int or not 0 < channel_handle < (1 << (8 * ct.sizeof(_HANDLE))) - 1
        ):
            raise ValueError("host_boundary_request_invalid")
        boundary = WindowsHostBoundary()
        boundary._native = native = _Native()
        native.adopt_channel(channel_handle, boundary._handles)
        boundary._channel = channel_handle
        provider_pid = native.server_pid(channel_handle)
        child_pid, child_created = native.current_identity()
        if provider_pid == child_pid or child_pid != os.getpid():
            raise OSError("host_provider_is_child")
        provider = native.open_process(provider_pid)
        boundary._provider = provider
        boundary._handles.append(provider)
        actual_pid, provider_created = native.process_identity(provider)
        deadline = time.monotonic() + _QUERY_SECONDS
        if (
            actual_pid != provider_pid or not native.alive(provider)
            or not 0 < provider_created <= child_created
            or native.parent_pid(child_pid, boundary._handles, deadline) != provider_pid
            or native.process_image(provider) != canonical
        ):
            raise OSError("host_provider_binding_invalid")
        native.pin_image(canonical, sha256, boundary._handles, deadline)
        _require_time(deadline)
        boundary._identity = _Identity(provider_pid, provider_created, child_pid, child_created, canonical, sha256, limit_bytes)
        boundary._check()
        _issued[boundary] = boundary._identity
        return boundary
    except BaseException as error:
        if boundary is not None:
            boundary.close()
        if isinstance(error, (KeyboardInterrupt, SystemExit, HostBoundaryError)):
            raise
        raise HostBoundaryError() from None
