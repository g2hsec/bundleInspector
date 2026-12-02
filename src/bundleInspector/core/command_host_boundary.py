"""Verify a pre-existing systemd service boundary without creating or owning it.

The service manager must have launched this interpreter as its Type=exec main
process inside a delegated supervisor subgroup. This adapter only queries the
existing boundary. It never migrates a process, changes limits, or kills/removes
the outer group, which contains this process. Native acceptance is separate.
"""

from __future__ import annotations

import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from bundleInspector.core.linux_platform_types import LinuxOS, LinuxSignals

_CGROUP_ROOT = "/sys/fs/cgroup"
_QUERY_BYTES = 32 * 1024
_QUERY_SECONDS = 2.0
_QUERY_PROPERTIES = (
    "Id", "LoadState", "ActiveState", "Type", "MainPID", "ExecMainPID", "InvocationID",
    "ControlGroup", "Delegate", "DelegateControllers", "DelegateSubgroup", "MemoryMax",
    "StartupMemoryMax", "MemorySwapMax", "StartupMemorySwapMax", "OOMPolicy",
    "KillMode", "SendSIGKILL", "NotifyAccess",
)
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,239}\.service\Z")
_INVOCATION = re.compile(r"[0-9a-f]{32}\Z")
_unreaped_queries: list[object] = []
_unclosed_boundaries: list[object] = []


class HostBoundaryError(RuntimeError):
    def __init__(self, status: str = "start_failed", code: str = "command_memory_limit_unavailable") -> None:
        self.status, self.code = status, code
        super().__init__(code)


def _monitor_failed() -> HostBoundaryError:
    return HostBoundaryError("monitor_failed", "command_memory_monitor_failed")


def _cleanup_failed() -> HostBoundaryError:
    return HostBoundaryError("cleanup_failed", "command_cleanup_failed")


def _read_proc(path: str, maximum: int) -> str:
    native = cast("LinuxOS", os)
    descriptor = os.open(path, os.O_RDONLY | native.O_CLOEXEC | native.O_NOFOLLOW | native.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("host_proc_file_invalid")
        chunks: list[bytes] = []
        length = 0
        while True:
            chunk = os.read(descriptor, maximum + 1 - length)
            if not chunk:
                return b"".join(chunks).decode("ascii", errors="strict")
            chunks.append(chunk)
            length += len(chunk)
            if length > maximum:
                raise OSError("host_proc_file_too_large")
    finally:
        os.close(descriptor)


def _canonical_path(value: str) -> str:
    if (
        type(value) is not str or not value.startswith("/") or value == "/"
        or len(value) > 4096 or len(value.split("/")) > 65 or "\\" in value
        or any(ord(character) < 32 or ord(character) > 126 for character in value)
        or any(component in {"", ".", ".."} for component in value[1:].split("/"))
    ):
        raise ValueError("host_cgroup_path_invalid")
    return value


def _current_cgroup() -> str:
    lines = _read_proc("/proc/self/cgroup", 16384).splitlines()
    if len(lines) != 1 or not lines[0].startswith("0::"):
        raise OSError("host_unified_membership_required")
    return _canonical_path(lines[0][3:])


def _cgroup_mount() -> tuple[str, str, str]:
    matches = []
    for line in _read_proc("/proc/self/mountinfo", 256 * 1024).splitlines():
        before, separator, after = line.partition(" - ")
        fields, filesystem = before.split(), after.split()
        if not separator or len(fields) < 6 or len(filesystem) < 3:
            raise OSError("host_mount_inventory_invalid")
        if fields[4] == _CGROUP_ROOT:
            if fields[3] != "/" or filesystem[0] != "cgroup2" or "rw" not in fields[5].split(","):
                raise OSError("host_cgroup_mount_ambiguous")
            matches.append((fields[0], fields[2], filesystem[0]))
    if len(matches) != 1:
        raise OSError("host_cgroup_mount_missing")
    return matches[0]


def _directory_identity(descriptor: int) -> tuple[int, int]:
    metadata = os.fstat(descriptor)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_ino <= 0 or metadata.st_nlink == 0:
        raise OSError("host_cgroup_directory_invalid")
    return metadata.st_dev, metadata.st_ino


class _PinnedDirectory:
    """Retain every path component so replacement/rename cannot become authority."""

    def __init__(self, path: str) -> None:
        self.path = _canonical_path(path)
        self._chain: list[tuple[int, str | None, tuple[int, int] | None]] = []
        native = cast("LinuxOS", os)
        flags = os.O_RDONLY | native.O_DIRECTORY | native.O_NOFOLLOW | native.O_CLOEXEC
        try:
            descriptor = os.open("/", flags)
            self._chain.append((descriptor, None, None))
            self._chain[-1] = (descriptor, None, _directory_identity(descriptor))
            for component in path[1:].split("/"):
                descriptor = os.open(component, flags, dir_fd=descriptor)
                self._chain.append((descriptor, component, None))
                self._chain[-1] = (descriptor, component, _directory_identity(descriptor))
            self.verify()
        except BaseException:
            self.close()
            raise

    @property
    def descriptor(self) -> int:
        if not self._chain:
            raise OSError("host_cgroup_handle_closed")
        return self._chain[-1][0]

    def verify(self) -> None:
        from bundleInspector.core.worker_memory_linux import _verify_cgroup2

        if not self._chain:
            raise OSError("host_cgroup_handle_closed")
        previous = None
        for descriptor, name, identity in self._chain:
            if _directory_identity(descriptor) != identity:
                raise OSError("host_cgroup_identity_changed")
            if previous is not None:
                if name is None:
                    raise OSError("host_cgroup_path_changed")
                current = os.stat(name, dir_fd=previous, follow_symlinks=False)
                if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != identity:
                    raise OSError("host_cgroup_path_changed")
            previous = descriptor
        _verify_cgroup2(self.descriptor)

    def read(self, name: str) -> str:
        from bundleInspector.core.worker_memory_linux import _read_control

        return _read_control(self.descriptor, name)

    def close(self) -> None:
        failed = []
        for item in reversed(self._chain):
            try:
                os.close(item[0])
            except BaseException:
                failed.append(item)
        self._chain = list(reversed(failed))
        if failed:
            if self not in _unclosed_boundaries:
                _unclosed_boundaries.append(self)
            raise _cleanup_failed()
        if self in _unclosed_boundaries:
            _unclosed_boundaries.remove(self)


def _parse_properties(payload: bytes) -> dict[str, str]:
    if type(payload) is not bytes or len(payload) > _QUERY_BYTES:
        raise ValueError("host_service_reply_invalid")
    result = {}
    for line in payload.decode("ascii", errors="strict").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in _QUERY_PROPERTIES or key in result:
            raise ValueError("host_service_reply_invalid")
        result[key] = value
    if result.keys() != set(_QUERY_PROPERTIES):
        raise ValueError("host_service_reply_incomplete")
    return result


def _systemctl_descriptor() -> int:
    native = cast("LinuxOS", os)
    descriptor = os.open("/usr/bin/systemctl", os.O_RDONLY | native.O_NOFOLLOW | native.O_CLOEXEC)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
            or metadata.st_mode & 0o022 or not metadata.st_mode & 0o111
            or os.read(descriptor, 4) != b"\x7fELF"
        ):
            raise OSError("host_service_query_executable_invalid")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _settle_query(process: subprocess.Popen[bytes] | None, executable: int | None) -> None:
    failed = False
    if process is not None:
        try:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=0.5)
        except BaseException:
            failed = True
        if process.stdout is not None:
            try:
                process.stdout.close()
            except BaseException:
                failed = True
    if not failed and executable is not None:
        try:
            os.close(executable)
        except BaseException:
            failed = True
    if failed:
        _unreaped_queries.append((process, executable))
        raise _cleanup_failed()


def _query_service(unit: str, *, user_manager: bool) -> dict[str, str]:
    """A bounded, reaped read-only helper already inside the verified kernel cap."""
    executable, process = None, None
    native_os = cast("LinuxOS", os)
    native_signal = cast("LinuxSignals", signal)
    try:
        executable = _systemctl_descriptor()
        environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                       "SYSTEMD_PAGER": "cat", "SYSTEMD_COLORS": "0", "SYSTEMD_URLIFY": "0"}
        if user_manager:
            environment["XDG_RUNTIME_DIR"] = f"/run/user/{native_os.getuid()}"
        arguments = ["/usr/bin/systemctl"]
        if user_manager:
            arguments.append("--user")
        arguments.extend(("show", "--no-pager", "--no-ask-password",
                          "--property=" + ",".join(_QUERY_PROPERTIES), "--", unit))
        # Adopt the exact Popen before a pending Python signal can interrupt.
        # This query needs no signal handling; SIGKILL still settles timeouts.
        blocked = signal.valid_signals() - {native_signal.SIGKILL, native_signal.SIGSTOP}
        previous = native_signal.pthread_sigmask(native_signal.SIG_BLOCK, blocked)
        try:
            process = subprocess.Popen(
                arguments, executable=f"/proc/self/fd/{executable}", env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True, pass_fds=(executable,), start_new_session=True,
            )
        finally:
            native_signal.pthread_sigmask(native_signal.SIG_SETMASK, previous)
        output = process.stdout
        if output is None:
            raise OSError("host_service_query_pipe_missing")
        native_os.set_blocking(output.fileno(), False)
        deadline, payload, eof = time.monotonic() + _QUERY_SECONDS, bytearray(), False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("host_service_query_timeout")
            if not eof and select.select((output,), (), (), min(0.05, remaining))[0]:
                chunk = os.read(output.fileno(), min(4096, _QUERY_BYTES + 1 - len(payload)))
                if not chunk:
                    eof = True
                payload.extend(chunk)
                if len(payload) > _QUERY_BYTES:
                    raise OSError("host_service_query_too_large")
            code = process.poll()
            if code is not None:
                if code != 0:
                    raise OSError("host_service_query_failed")
                if eof:
                    return _parse_properties(bytes(payload))
            if eof:
                time.sleep(min(0.01, remaining))
    finally:
        _settle_query(process, executable)


@dataclass(frozen=True, slots=True)
class _ServiceIdentity:
    unit: str
    invocation: str
    control_group: str
    supervisor_group: str
    pid: int


def _validate_service(
    values: dict[str, str], *, unit: str, limit_bytes: int, supervisor_group: str,
) -> _ServiceIdentity:
    pid, invocation = os.getpid(), os.environ.get("INVOCATION_ID", "")
    expected = {
        "Id": unit, "LoadState": "loaded", "ActiveState": "active", "Type": "exec",
        "MainPID": str(pid), "ExecMainPID": str(pid), "InvocationID": invocation,
        "ControlGroup": supervisor_group.rsplit("/", 1)[0], "Delegate": "yes",
        "DelegateSubgroup": "supervisor", "MemoryMax": str(limit_bytes),
        "StartupMemoryMax": str(limit_bytes), "MemorySwapMax": "0", "StartupMemorySwapMax": "0",
        "OOMPolicy": "kill", "KillMode": "control-group", "SendSIGKILL": "yes",
        "NotifyAccess": "none",
    }
    if (
        not _INVOCATION.fullmatch(invocation) or invocation == "0" * 32
        or any(values.get(name) != value for name, value in expected.items())
        or "memory" not in values.get("DelegateControllers", "").split()
    ):
        raise ValueError("host_service_creation_not_verified")
    return _ServiceIdentity(unit, invocation, expected["ControlGroup"], supervisor_group, pid)


class HostBoundary:
    """Read-only outer authority; the OS service manager owns termination."""

    backend = "linux-systemd-service"
    memory_metric = "cgroup_memory_bytes"
    creation_provenance = "systemd-type-exec-main-process"
    includes_supervisor = True

    def __init__(self, limit_bytes: int) -> None:
        self.limit_bytes = limit_bytes
        self._outer: _PinnedDirectory | None = None
        self._supervisor: _PinnedDirectory | None = None
        self._delegated: _PinnedDirectory | None = None
        self._mount: tuple[str, str, str] | None = None
        self._identity: _ServiceIdentity | None = None
        self._membership = ""
        self._peak = 0
        self._events: dict[str, int] | None = None
        self._closed = self._breached = False

    def _check_kernel(self) -> None:
        from bundleInspector.core.worker_memory_linux import _flat_values, _unsigned, _words

        if self._closed or self._outer is None or self._supervisor is None or self._delegated is None:
            raise OSError("host_boundary_closed")
        if _cgroup_mount() != self._mount or _current_cgroup() != self._membership:
            raise OSError("host_boundary_membership_changed")
        for directory in (self._outer, self._supervisor, self._delegated):
            directory.verify()
        for name, value in (("memory.max", self.limit_bytes), ("memory.swap.max", 0), ("memory.oom.group", 1)):
            if _unsigned(self._outer.read(name)) != value:
                raise OSError("host_boundary_limits_changed")
        if (
            self._outer.read("cgroup.type").strip() != "domain"
            or "memory" not in _words(self._outer.read("cgroup.subtree_control"))
            or self._delegated.read("cgroup.type").strip() != "domain"
            or "memory" not in _words(self._delegated.read("cgroup.controllers"))
            or "memory" not in _words(self._delegated.read("cgroup.subtree_control"))
        ):
            raise OSError("host_boundary_delegation_changed")
        member_lines = self._supervisor.read("cgroup.procs").splitlines()
        if len(member_lines) > 4096:
            raise OSError("host_supervisor_membership_invalid")
        members = {_unsigned(line) for line in member_lines}
        if (
            len(members) != len(member_lines) or any(not 1 <= pid <= 2**31 - 1 for pid in members)
            or os.getpid() not in members
        ):
            raise OSError("host_supervisor_membership_changed")
        peak = _unsigned(self._outer.read("memory.peak"))
        events = _flat_values(self._outer.read("memory.events"))
        if (
            not {"low", "high", "max", "oom", "oom_kill"}.issubset(events)
            or peak < self._peak
            or (self._events is not None and (
                events.keys() != self._events.keys()
                or any(value < self._events[name] for name, value in events.items())
            ))
        ):
            raise OSError("host_boundary_counters_invalid")
        self._peak, self._events = peak, events
        if peak > max(1, self.limit_bytes * 9 // 10) or any(
            events.get(name, 0) for name in ("max", "oom", "oom_kill", "oom_group_kill")
        ):
            self._breached = True

    def check(self) -> None:
        if self._breached:
            raise HostBoundaryError("resource_limit", "command_memory_limit")
        try:
            self._check_kernel()
            if self._identity is None or os.getpid() != self._identity.pid:
                raise OSError("host_boundary_process_changed")
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:
            raise _monitor_failed() from None
        if self._breached:
            raise HostBoundaryError("resource_limit", "command_memory_limit")

    def observed_peak_bytes(self) -> int:
        return self._peak

    def close(self) -> None:
        failed = False
        for name in ("_delegated", "_supervisor", "_outer"):
            directory = getattr(self, name)
            if directory is not None:
                try:
                    directory.close()
                    setattr(self, name, None)
                except BaseException:
                    failed = True
        if failed:
            if self not in _unclosed_boundaries:
                _unclosed_boundaries.append(self)
            raise _cleanup_failed()
        self._closed = True
        if self in _unclosed_boundaries:
            _unclosed_boundaries.remove(self)


def verify_systemd_host_boundary(
    unit: str, limit_bytes: int, *, cgroup_parent: str, user_manager: bool = False,
) -> HostBoundary:
    """Require an OS service that already capped this interpreter before exec."""
    boundary = None
    try:
        if _unreaped_queries or _unclosed_boundaries:
            raise _cleanup_failed()
        if (
            sys.platform != "linux" or os.name != "posix" or type(user_manager) is not bool
            or type(unit) is not str or not _UNIT.fullmatch(unit)
            or type(limit_bytes) is not int or not 1 <= limit_bytes <= 65536 * 1024 * 1024
        ):
            raise ValueError("host_boundary_request_invalid")
        from bundleInspector.core.command_envelope_linux import _require_launch_context

        _require_launch_context()
        parent = _canonical_path(cgroup_parent)
        membership = _current_cgroup()
        if not membership.endswith("/supervisor"):
            raise ValueError("host_supervisor_subgroup_required")
        outer_path = _CGROUP_ROOT + membership.rsplit("/", 1)[0]
        if parent != outer_path and not parent.startswith(outer_path + "/"):
            raise ValueError("host_inner_parent_outside_boundary")
        boundary = HostBoundary(limit_bytes)
        boundary._mount, boundary._membership = _cgroup_mount(), membership
        boundary._outer = _PinnedDirectory(outer_path)
        boundary._supervisor = _PinnedDirectory(_CGROUP_ROOT + membership)
        boundary._delegated = _PinnedDirectory(parent)
        # No query helper is launched until an actual kernel cap covering this
        # process and its future children has been checked through pinned FDs.
        boundary._check_kernel()
        if boundary._breached:
            raise HostBoundaryError("resource_limit", "command_memory_limit")
        values = _query_service(unit, user_manager=user_manager)
        boundary._identity = _validate_service(
            values, unit=unit, limit_bytes=limit_bytes, supervisor_group=membership,
        )
        boundary.check()
        return boundary
    except BaseException as error:
        if boundary is not None:
            boundary.close()
        if isinstance(error, (HostBoundaryError, KeyboardInterrupt, SystemExit)):
            raise
        raise HostBoundaryError() from None
