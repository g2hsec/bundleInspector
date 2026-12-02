"""Opt-in Linux command ownership, joined before the actual CLI exec.

The supervisor, guardian and the small fork-to-join bootstrap are outside the
inner cgroup. An optional verified external service boundary includes them.
Neither boundary is a process-tree RSS cap or an untrusted-code sandbox. The
trusted command inherits one verified leaf; nested worker/envelope migration
is explicitly unavailable in this mode.
"""

from __future__ import annotations

import errno
import math
import os
import select
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, TypedDict, cast

from bundleInspector.core.command_envelope import (
    CommandOutcome,
    _CommandDeadline,
    _CommandFailure,
    _run_preflight,
    _validate_argv,
    _validate_command_timeout,
    _validate_host_boundary,
)
from bundleInspector.core.command_host_boundary import HostBoundary, HostBoundaryError
from bundleInspector.core.command_startup import (
    StartupChannel,
    StartupCleanupError,
    validate_timeout,
)
from bundleInspector.core.worker_memory import MemoryJobCleanupError
from bundleInspector.core.worker_memory_linux import (
    LinuxMemoryJob,
    LinuxMemoryJobSpec,
    join_linux_memory_job,
)
from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.core.linux_platform_types import LinuxOS, LinuxSignals, LinuxSockets

COMMAND_CGROUP_MARKER = "BUNDLEINSPECTOR_COMMAND_CGROUP"
_STARTUP_TIMEOUT = 15.0
_READY, _GO, _FAILED = b"R", b"G", b"F"
_unreaped_linux_commands: list[_OwnedLinuxCommand] = []


class _OwnerOptions(TypedDict, total=False):
    host_boundary: HostBoundary
    deadline: _CommandDeadline


class _HostFields(TypedDict, total=False):
    host_boundary_backend: str
    host_memory_metric: str
    host_memory_limit_bytes: int
    host_peak_memory_bytes: int | None


def _unavailable() -> _CommandFailure:
    return _CommandFailure("start_failed", "command_memory_limit_unavailable")


def _require_launch_context() -> None:
    """Never run Python after fork from a multithreaded/reaping supervisor."""
    if (
        sys.platform != "linux" or os.name != "posix"
        or not all(hasattr(os, name) for name in ("fork", "pidfd_open", "waitpid", "execvpe"))
        or not all(hasattr(signal, name) for name in ("pidfd_send_signal", "pthread_sigmask"))
        or threading.current_thread() is not threading.main_thread()
        or os.environ.get(COMMAND_CGROUP_MARKER) == "1"
    ):
        raise _unavailable()
    try:
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise _unavailable()
        with os.scandir("/proc/self/task") as entries:
            first = next(entries, None)
            if first is None or first.name != str(os.getpid()) or next(entries, None) is not None:
                raise _unavailable()
    except _CommandFailure:
        raise
    except Exception:
        raise _unavailable() from None


def _prepare_inherited_descriptors(keep: tuple[int, ...] = ()) -> None:
    """Only stdio/explicit IPC survive exec; keep Python FD owners valid until then."""
    descriptors: list[int] = []
    with os.scandir("/proc/self/fd") as entries:
        for entry in entries:
            if not entry.name.isascii() or not entry.name.isdecimal() or len(descriptors) >= 4096:
                raise OSError("command_descriptor_inventory_invalid")
            descriptors.append(int(entry.name))
    for descriptor in descriptors:
        if descriptor > 2:
            try:
                # Raw closes would leave inherited socket/file objects owning
                # recycled numbers while guarded_join opens its own handles.
                # CLOEXEC releases these atomically before the CLI can run.
                os.set_inheritable(descriptor, descriptor in keep)
            except OSError as error:
                # scandir's own descriptor is already closed after enumeration.
                if error.errno != errno.EBADF:
                    raise


def _send(channel: socket.socket, packet: bytes) -> None:
    if channel.send(packet) != len(packet):
        raise OSError("command_startup_channel_failed")


def _prepare_child_exec(
    spec: LinuxMemoryJobSpec, channel: socket.socket, parent_channel: socket.socket,
    previous_mask: Iterable[int], environment: dict[str, str], inherited_fds: tuple[int, ...] = (),
) -> dict[str, str]:
    """Join and await exact-parent binding before any requested command runs."""
    parent_channel.close()
    native_signal = cast("LinuxSignals", signal)
    native_signal.pthread_sigmask(native_signal.SIG_SETMASK, previous_mask)
    cast("LinuxOS", os).setsid()  # The supervisor handles terminal Ctrl+C and owns tree cleanup.
    if inherited_fds:
        _prepare_inherited_descriptors(inherited_fds)
    else:
        _prepare_inherited_descriptors()
    os.set_inheritable(channel.fileno(), False)
    join_linux_memory_job(spec)
    _send(channel, _READY)
    if not select.select((channel,), (), (), _STARTUP_TIMEOUT)[0] or channel.recv(2) != _GO:
        raise OSError("command_parent_release_missing")
    if os.getppid() != spec.guardian.controller_pid:
        raise OSError("command_parent_gone")
    environment[COMMAND_CGROUP_MARKER] = "1"
    return environment


def _exec_child(
    argv: tuple[str, ...], spec: LinuxMemoryJobSpec, channel: socket.socket, parent_channel: socket.socket,
    previous_mask: Iterable[int], environment: dict[str, str], inherited_fds: tuple[int, ...] = (),
) -> None:
    try:
        environment = _prepare_child_exec(
            spec, channel, parent_channel, previous_mask, environment, inherited_fds,
        )
        os.execvpe(argv[0], argv, environment)
    except BaseException:
        # Neither native exception text nor command arguments cross this channel.
        try:
            _send(channel, _FAILED)
        except BaseException:
            pass
    finally:
        os._exit(127)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("command_deadline")
    return remaining


class _OwnedLinuxCommand:
    """Retain exact cgroup, guardian, direct-child and pidfd ownership."""

    def __init__(
        self, cgroup_parent: str | None, *, host_boundary: HostBoundary | None = None,
        deadline: _CommandDeadline | None = None,
    ) -> None:
        self.cgroup_parent = cgroup_parent
        self.host_boundary = host_boundary
        self._deadline = deadline
        self.job: LinuxMemoryJob | None = None
        self.pid: int | None = None
        self.pidfd: int | None = None
        self.peak: int | None = None
        self.channel: socket.socket | None = None
        self.child_channel: socket.socket | None = None
        self.exit_code: int | None = None
        self.reaped = False
        self.bound = False

    def setup(self, limit_bytes: int) -> None:
        _require_launch_context()
        try:
            if self.cgroup_parent is None:
                raise _unavailable()
            self.job = LinuxMemoryJob(
                limit_bytes, cgroup_parent=self.cgroup_parent, startup_timeout=_STARTUP_TIMEOUT,
            )
        except MemoryJobCleanupError:
            raise _CommandFailure("cleanup_failed", "command_cleanup_failed") from None
        except KeyboardInterrupt:
            raise
        except BaseException:
            raise _unavailable() from None

    def _fork_child(self, argv: tuple[str, ...], *, inherited_fds: tuple[int, ...] = ()) -> None:
        assert self.job is not None
        environment = dict(os.environ)
        # A Python signal handler must not interrupt between fork and recording
        # the returned child/pidfd. The child restores this mask before joining.
        native_signal = cast("LinuxSignals", signal)
        native_os = cast("LinuxOS", os)
        signals = signal.valid_signals() - {native_signal.SIGKILL, native_signal.SIGSTOP}
        previous = native_signal.pthread_sigmask(native_signal.SIG_BLOCK, signals)
        child = False
        try:
            _require_launch_context()
            self.channel, self.child_channel = socket.socketpair(cast("LinuxSockets", socket).AF_UNIX, socket.SOCK_SEQPACKET)
            self.channel.setblocking(False)
            self.child_channel.setblocking(False)
            pid = native_os.fork()
            if pid == 0:
                child = True
                _exec_child(
                    argv, self.job.spec, self.child_channel, self.channel, previous, environment,
                    inherited_fds,
                )
                os._exit(127)
            self.pid = pid
            self.pidfd = native_os.pidfd_open(pid, 0)
            self.child_channel.close()
            self.child_channel = None
        finally:
            if not child:
                native_signal.pthread_sigmask(native_signal.SIG_SETMASK, previous)

    def _poll_child(self) -> int | None:
        if self.pid is None:
            return None
        if self.reaped:
            return self.exit_code
        pid, status = os.waitpid(self.pid, cast("LinuxOS", os).WNOHANG)
        if pid == 0:
            return None
        if pid != self.pid:
            raise OSError("command_child_identity_invalid")
        code = os.waitstatus_to_exitcode(status)
        self.exit_code = code if code >= 0 else 128 - code
        self.reaped = True
        return self.exit_code

    def _receive_startup(self, deadline: float) -> bytes:
        while True:
            self.check()
            channel = self.channel
            if channel is None:
                raise OSError("command_startup_channel_missing")
            if select.select((channel,), (), (), min(0.05, _remaining(deadline)))[0]:
                return channel.recv(2)

    def launch(self, argv: tuple[str, ...], *, inherited_fds: tuple[int, ...] = ()) -> None:
        assert self.job is not None
        try:
            deadline = time.monotonic() + _STARTUP_TIMEOUT
            if inherited_fds:
                self._fork_child(argv, inherited_fds=inherited_fds)
            else:
                self._fork_child(argv)
            if self._receive_startup(deadline) != _READY:
                raise OSError("command_join_not_confirmed")
            if self.pid is None or self.channel is None:
                raise OSError("command_startup_owner_missing")
            self.job.bind_worker(self.pid)
            self.bound = True
            self.check()
            _send(self.channel, _GO)
            # EOF after READY/GO is the exec-close boundary. An exec failure
            # sends a fixed byte instead; a killed helper never runs unchecked.
            if self._receive_startup(deadline) != b"":
                raise OSError("command_exec_failed")
            self.channel.close()
            self.channel = None
        except (KeyboardInterrupt, _CommandFailure, HostBoundaryError):
            raise
        except WorkerResourceError as error:
            self._resource_failure(error)
        except BaseException:
            raise _CommandFailure("start_failed", "command_start_failed") from None

    def _resource_failure(self, error: WorkerResourceError) -> None:
        if self.job is not None:
            # LinuxMemoryJob records only validated monotonic snapshots before
            # raising its latched limit error, including during bind_worker.
            self.peak = self.job._peak
        if error.code == "asset_os_memory_limit":
            raise _CommandFailure("resource_limit", "command_memory_limit") from None
        raise _CommandFailure("monitor_failed", "command_memory_monitor_failed") from None

    def check(self) -> None:
        assert self.job is not None
        if self._deadline is not None:
            self._deadline.check()
        if self.host_boundary is not None:
            self.host_boundary.check()
        try:
            try:
                self.job.check()
            finally:
                self.peak = self.job._peak
            if self.bound and self._poll_child() is None:
                group = self.job._group
                if group is None:
                    raise OSError("command_cgroup_missing")
                if self.pid not in group.members():
                    # An exit between waitpid and membership read is ordinary;
                    # a live root outside its verified leaf is not.
                    if self._poll_child() is None:
                        raise OSError("command_left_owned_cgroup")
        except KeyboardInterrupt:
            raise
        except WorkerResourceError as error:
            self._resource_failure(error)
        except BaseException:
            raise _CommandFailure("monitor_failed", "command_memory_monitor_failed") from None
        if self._deadline is not None:
            self._deadline.check()

    def wait(self, milliseconds: int) -> int | None:
        try:
            code = self._poll_child()
            if code is None:
                if self.pidfd is None:
                    raise OSError("command_pidfd_missing")
                select.select((self.pidfd,), (), (), milliseconds / 1000)
                code = self._poll_child()
            return code
        except KeyboardInterrupt:
            raise
        except BaseException:
            raise _CommandFailure("monitor_failed", "command_memory_monitor_failed") from None

    def close(self, grace: float) -> None:
        deadline = time.monotonic() + grace
        failed = False
        for name in ("channel", "child_channel"):
            channel = getattr(self, name)
            if channel is not None:
                try:
                    channel.close()
                    setattr(self, name, None)
                except BaseException:
                    failed = True
        if self.job is not None:
            try:
                self.job.close(_remaining(deadline))
            except BaseException:
                failed = True
        if self.pid is not None:
            try:
                if self._poll_child() is None:
                    if self.pidfd is not None:
                        native_signal = cast("LinuxSignals", signal)
                        native_signal.pidfd_send_signal(self.pidfd, native_signal.SIGKILL)
                    else:
                        # Failed pidfd_open: waitpid above proves this is still
                        # our unreaped direct child. Its PID cannot be reused
                        # before we reap it; an external reaper was rejected.
                        os.kill(self.pid, cast("LinuxSignals", signal).SIGKILL)
                while self._poll_child() is None:
                    time.sleep(min(0.01, _remaining(deadline)))
            except BaseException:
                failed = True
        if not failed and self.pidfd is not None:
            try:
                os.close(self.pidfd)
                self.pidfd = None
            except BaseException:
                failed = True
        if failed:
            if self not in _unreaped_linux_commands:
                _unreaped_linux_commands.append(self)
            raise _CommandFailure("cleanup_failed", "command_cleanup_failed")
        if self in _unreaped_linux_commands:
            _unreaped_linux_commands.remove(self)


def run_linux_command(
    argv: tuple[str, ...], limit_bytes: int, *, cgroup_parent: str | None,
    on_started: Callable[[int], None] | None = None, stop_grace: float = 5.0,
    on_preflight: Callable[[int, bytes], None] | None = None, startup_timeout: float = 30.0,
    host_boundary: HostBoundary | None = None,
    timeout_s: float | None = None,
) -> CommandOutcome:
    """Internal backend for validated run_command arguments; no native fallback."""
    if type(stop_grace) not in (int, float) or not math.isfinite(stop_grace) or not 0 < stop_grace <= 10:
        raise ValueError("command_stop_grace_invalid")
    if on_preflight is not None and (not callable(on_preflight) or on_started is not None):
        raise ValueError("command_preflight_callback_invalid")
    startup_timeout = validate_timeout(startup_timeout)
    timeout_s = _validate_command_timeout(timeout_s)
    _validate_host_boundary(host_boundary)
    if host_boundary is not None and (
        type(host_boundary) is not HostBoundary
        or host_boundary.limit_bytes != limit_bytes
        or host_boundary._delegated is None
        or host_boundary._delegated.path != cgroup_parent
    ):
        # Authority is bound to the actual admitted request. A caller cannot
        # reuse an outer verification while launching into a different parent.
        raise ValueError("command_host_boundary_invalid")
    deadline = _CommandDeadline(timeout_s)
    owner_options: _OwnerOptions = {}
    if host_boundary is not None:
        owner_options["host_boundary"] = host_boundary
    if timeout_s is not None:
        owner_options["deadline"] = deadline
    owner = _OwnedLinuxCommand(cgroup_parent, **owner_options)
    status = "start_failed"
    code: str | None = "command_start_failed"
    exit_code: int | None = None
    cleanup_confirmed = False
    constructor_cleanup_failed = False
    startup = None
    try:
        deadline.check()
        if host_boundary is not None:
            host_boundary.check()
        deadline.check()
        try:
            owner.setup(limit_bytes)
        except _CommandFailure as error:
            constructor_cleanup_failed = error.status == "cleanup_failed" and owner.job is None
            raise
        deadline.check()
        if host_boundary is not None:
            host_boundary.check()
        deadline.check()
        if on_preflight is not None:
            startup = StartupChannel()
            expanded = (*argv, *startup.child_tokens())
            _validate_argv(expanded)
            owner.launch(expanded, inherited_fds=startup.child_fds)
            deadline.check()
            startup.close_child_ends()
            _run_preflight(owner, startup, on_preflight, startup_timeout, command_deadline=deadline)
            startup.close()
            startup = None
        else:
            owner.launch(argv)
        deadline.check()
        if on_started is not None:
            try:
                if owner.pid is None:
                    raise OSError("command_owner_pid_missing")
                on_started(owner.pid)
            except KeyboardInterrupt:
                raise
            except BaseException:
                raise _CommandFailure("status_failed", "command_status_failed") from None
        deadline.check()
        while True:
            deadline.check()
            owner.check()
            deadline.check()
            exit_code = owner.wait(50)
            deadline.check()
            if exit_code is not None:
                owner.check()
                deadline.check()
                status, code = "process_exited", None
                break
    except KeyboardInterrupt:
        status, code, exit_code = "cancelled", "command_cancelled", None
    except StartupCleanupError:
        status, code, exit_code = "cleanup_failed", "command_cleanup_failed", None
        constructor_cleanup_failed = True
    except (_CommandFailure, HostBoundaryError) as error:
        status, code, exit_code = error.status, error.code, None
    except BaseException:
        status, code, exit_code = "start_failed", "command_start_failed", None
    finally:
        startup_cleanup_failed = False
        if startup is not None:
            try:
                startup.close()
            except BaseException:
                startup_cleanup_failed = True
        try:
            owner.close(float(stop_grace))
            cleanup_confirmed = not constructor_cleanup_failed and not startup_cleanup_failed
        except BaseException:
            startup_cleanup_failed = True
        if startup_cleanup_failed:
            status, code, exit_code = "cleanup_failed", "command_cleanup_failed", None
        if host_boundary is not None:
            try:
                host_boundary.check()
            except KeyboardInterrupt:
                if status != "cleanup_failed":
                    status, code, exit_code = "cancelled", "command_cancelled", None
            except HostBoundaryError as error:
                if status != "cleanup_failed":
                    status, code, exit_code = error.status, error.code, None
            except BaseException:
                if status != "cleanup_failed":
                    status, code, exit_code = "monitor_failed", "command_memory_monitor_failed", None
    host_fields: _HostFields = {} if host_boundary is None else {
        "host_boundary_backend": host_boundary.backend,
        "host_memory_metric": host_boundary.memory_metric,
        "host_memory_limit_bytes": host_boundary.limit_bytes,
        "host_peak_memory_bytes": host_boundary.observed_peak_bytes(),
    }
    return CommandOutcome(
        status, exit_code, owner.pid, None, cleanup_confirmed, code,
        backend="linux-cgroup-v2", memory_metric="cgroup_memory_bytes", peak_memory_bytes=owner.peak,
        **host_fields,
    )
