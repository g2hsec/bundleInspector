"""Owned Linux cgroup guardian and bounded, source-free registration protocol.

The guardian stays outside the worker's cgroup. A pidfd opened by the controller
itself pins the controller lifetime; inherited socketpairs identify its two
control channels without a listener, PID search, or filesystem socket path.
Native Linux capability/cleanup validation is separate from offline tests.
"""

from __future__ import annotations

import json
import math
import os
import select
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from bundleInspector.core.worker_memory import MemoryJobCleanupError
from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from bundleInspector.core.worker_memory_linux import CgroupIdentity, OwnedCgroup

_PACKET = struct.Struct("!BQQ")
_READY, _BIND, _BOUND, _STOP, _CLOSED, _HEARTBEAT = range(1, 7)
_JOIN, _PERMIT, _JOINED, _ACCEPTED, _FAILURE, _PARENT_GONE = range(7, 13)
_ABORT = 13
_PULSE_ACK = 14
_REFRESH, _FRESH = 15, 16
_HEARTBEAT_INTERVAL = 0.25
_HEALTH_TIMEOUT = 2.0
_MAX_PACKET_DRAIN = 128
_CONTROLLER_DEATH_GRACE = 1.0
_UINT64_MAX = (1 << 64) - 1


class _ProtocolError(RuntimeError):
    pass


class _ControllerGone(_ProtocolError):
    pass


def _deadline(seconds: float) -> float:
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ValueError("guardian_timeout_invalid")
    if not math.isfinite(seconds) or not 0 < seconds <= 600:
        raise ValueError("guardian_timeout_invalid")
    return time.monotonic() + seconds


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("guardian_deadline")
    return remaining


def _wait_readable(handles: tuple[Any, ...], timeout: float) -> list[Any]:
    return select.select(handles, (), (), timeout)[0]


def _controller_alive(pidfd: int) -> bool:
    return not _wait_readable((pidfd,), 0)


def _send(channel: socket.socket, kind: int, sequence: int = 0, value: int = 0) -> None:
    if channel.send(_PACKET.pack(kind, sequence, value)) != _PACKET.size:
        raise _ProtocolError("guardian_packet_send_failed")


def _receive(channel: socket.socket, deadline: float) -> tuple[int, int, int]:
    if not _wait_readable((channel,), _remaining(deadline)):
        raise TimeoutError("guardian_deadline")
    packet = channel.recv(_PACKET.size + 1)
    if len(packet) != _PACKET.size:
        raise _ProtocolError("guardian_packet_invalid")
    return _PACKET.unpack(packet)


def _close_socket(channel: socket.socket | None) -> None:
    if channel is not None:
        channel.close()


def _open_owned(identity: CgroupIdentity) -> OwnedCgroup:
    # Lazy import keeps the common memory API and spawned guardian acyclic.
    from bundleInspector.core.worker_memory_linux import open_owned_cgroup

    return open_owned_cgroup(identity)


def _cleanup_owned(owned: OwnedCgroup, deadline: float) -> None:
    """Kill only this retained leaf; removal closes the last possible join race."""
    while True:
        _remaining(deadline)
        try:
            owned.kill()
        except OSError:
            # remove() may accept an already unlinked inode, but must reject a
            # renamed live inode or a replacement at the original parent entry.
            if owned.remove():
                return
            raise
        while owned.populated():
            time.sleep(min(0.01, _remaining(deadline)))
        if owned.remove():
            return
        # A process may have joined between the empty observation and rmdir.
        # Never acknowledge that observation alone or signal a scanned PID.
        time.sleep(min(0.01, _remaining(deadline)))


@dataclass(frozen=True)
class GuardianJoinSpec:
    controller_pid: int
    guardian_pid: int
    channel: socket.socket
    timeout: float


class _Registration:
    """One trusted worker, registered before its initializer and parent ACK."""

    def __init__(self, owned: OwnedCgroup, controller_pidfd: int) -> None:
        self.owned = owned
        self.controller_pidfd = controller_pidfd
        self.worker_pid: int | None = None
        self.joined = False
        self.bound = False

    def require_controller(self) -> None:
        if not _controller_alive(self.controller_pidfd):
            raise _ControllerGone("guardian_controller_gone")

    def permit(self, pid: int) -> None:
        self.require_controller()
        if type(pid) is not int or not 1 <= pid <= _UINT64_MAX or self.worker_pid is not None:
            raise _ProtocolError("guardian_registration_invalid")
        self.owned.verify_identity()
        if self.owned.members():
            raise _ProtocolError("guardian_registration_not_empty")
        self.worker_pid = pid

    def complete(self, pid: int) -> None:
        self.require_controller()
        if self.worker_pid != pid or self.joined:
            raise _ProtocolError("guardian_registration_invalid")
        self.owned.verify_identity()
        if self.owned.members() != {pid}:
            raise _ProtocolError("guardian_registration_membership")
        self.require_controller()
        self.joined = True

    def bind(self, pid: int) -> None:
        self.require_controller()
        if self.worker_pid != pid or not self.joined or self.bound:
            raise _ProtocolError("guardian_registration_invalid")
        self.owned.verify_identity()
        if self.owned.members() != {pid}:
            raise _ProtocolError("guardian_registration_membership")
        self.bound = True


@contextmanager
def guarded_join(spec: GuardianJoinSpec) -> Iterator[None]:
    """Require live controller/guardian handshakes around self-only migration."""
    if type(spec) is not GuardianJoinSpec:
        raise WorkerResourceError("asset_os_memory_limit_unavailable")
    channel = spec.channel
    pid = os.getpid()

    def parent_present() -> None:
        if os.getppid() != spec.controller_pid:
            # Once the controller has gone there is nobody to consume a typed
            # initializer failure. Do not leave an orphan waiting in the pool.
            os._exit(1)

    try:
        parent_present()
        deadline = _deadline(spec.timeout)
        _send(channel, _JOIN, 1, pid)
        kind, sequence, value = _receive(channel, deadline)
        if kind == _PARENT_GONE:
            os._exit(1)
        if (kind, sequence, value) != (_PERMIT, 1, spec.guardian_pid):
            raise _ProtocolError("guardian_join_refused")
        parent_present()
        try:
            yield
        except BaseException:
            parent_present()
            try:
                _send(channel, _ABORT, 2, pid)
            except (OSError, _ProtocolError):
                pass
            raise
        parent_present()
        _send(channel, _JOINED, 2, pid)
        kind, sequence, value = _receive(channel, deadline)
        if kind == _PARENT_GONE:
            os._exit(1)
        if (kind, sequence, value) != (_ACCEPTED, 2, spec.guardian_pid):
            raise _ProtocolError("guardian_join_refused")
        parent_present()
    except (OSError, _ProtocolError, TimeoutError, ValueError) as exc:
        parent_present()
        raise WorkerResourceError("asset_os_memory_limit_unavailable") from exc
    finally:
        channel.close()


_unreaped_guardians: list[Guardian] = []


class Guardian:
    """Controller-owned guardian subprocess, channels and exact leaf handles."""

    def __init__(
        self, process: subprocess.Popen, control: socket.socket, worker: socket.socket,
        controller_pidfd: int, owned: OwnedCgroup, *, startup_timeout: float,
    ) -> None:
        self.process = process
        self.control = control
        self.worker = worker
        self.controller_pidfd = controller_pidfd
        self.owned = owned
        self.timeout = startup_timeout
        self.last_heartbeat = time.monotonic()
        self.sequence = 0
        self.closed = False
        self.bound_pid: int | None = None
        self.spec = GuardianJoinSpec(os.getpid(), process.pid, worker, startup_timeout)

    def _observe(self, packet: tuple[int, int, int]) -> bool:
        kind, sequence, sent_ns = packet
        if kind == _HEARTBEAT and sequence == 0:
            # Linux CLOCK_MONOTONIC has the same origin in these processes.
            # Receipt of an old queued pulse is not fresh liveness evidence.
            if not 0 < sent_ns <= time.monotonic_ns():
                raise _ProtocolError("guardian_heartbeat_clock_invalid")
            _send(self.control, _PULSE_ACK, 0, sent_ns)
            self.last_heartbeat = max(self.last_heartbeat, sent_ns / 1_000_000_000)
            return True
        return False

    def _exchange(self, kind: int, value: int, expected: int, deadline: float) -> None:
        self.sequence += 1
        _send(self.control, kind, self.sequence, value)
        for _ in range(_MAX_PACKET_DRAIN):
            packet = _receive(self.control, deadline)
            if self._observe(packet):
                continue
            if packet != (expected, self.sequence, self.process.pid):
                raise _ProtocolError("guardian_reply_invalid")
            self.last_heartbeat = time.monotonic()
            return
        raise _ProtocolError("guardian_reply_flood")

    def check(self) -> None:
        try:
            if self.closed or self.process.poll() is not None:
                raise _ProtocolError("guardian_not_running")
            for _ in range(_MAX_PACKET_DRAIN):
                if not _wait_readable((self.control,), 0):
                    break
                packet = _receive(self.control, _deadline(0.01))
                if not self._observe(packet):
                    raise _ProtocolError("guardian_status_invalid")
            else:
                raise _ProtocolError("guardian_status_flood")
            if time.monotonic() - self.last_heartbeat > _HEALTH_TIMEOUT:
                raise _ProtocolError("guardian_heartbeat_missing")
        except (OSError, _ProtocolError, TimeoutError, ValueError) as exc:
            raise WorkerResourceError("asset_os_memory_monitor_failed") from exc

    def bind_worker(self, pid: int) -> None:
        if type(pid) is not int or not 1 <= pid <= _UINT64_MAX or self.bound_pid is not None:
            raise WorkerResourceError("asset_os_memory_monitor_failed")
        try:
            if self.closed or self.process.poll() is not None:
                raise _ProtocolError("guardian_not_running")
            # A long user initializer may leave an old pulse queued. This fresh
            # request/reply, rather than that pulse, establishes readiness.
            self._exchange(_BIND, pid, _BOUND, _deadline(min(self.timeout, _HEALTH_TIMEOUT)))
            self.bound_pid = pid
            self.worker.close()  # The worker has completed its own descriptor use.
        except (OSError, _ProtocolError, TimeoutError, ValueError) as exc:
            raise WorkerResourceError("asset_os_memory_monitor_failed") from exc

    def refresh(self) -> None:
        """Fresh bounded liveness evidence at an offloaded lifecycle boundary."""
        try:
            if self.closed or self.process.poll() is not None:
                raise _ProtocolError("guardian_not_running")
            self._exchange(_REFRESH, 0, _FRESH, _deadline(min(self.timeout, _HEALTH_TIMEOUT)))
        except (OSError, _ProtocolError, TimeoutError, ValueError) as exc:
            raise WorkerResourceError("asset_os_memory_monitor_failed") from exc

    def _reap(self, deadline: float) -> None:
        if self.process.poll() is None:
            self.process.wait(timeout=_remaining(deadline))
        else:
            self.process.wait(timeout=0)

    def _release(self) -> None:
        self.control.close()
        self.worker.close()
        if self.controller_pidfd >= 0:
            os.close(self.controller_pidfd)
            self.controller_pidfd = -1
        self.owned.close_handles()
        self.closed = True
        if self in _unreaped_guardians:
            _unreaped_guardians.remove(self)

    def close(self, grace: float) -> None:
        if self.closed:
            return
        deadline = _deadline(grace)
        try:
            try:
                if self.process.poll() is not None:
                    raise _ProtocolError("guardian_exited_before_cleanup")
                milliseconds = max(1, int(_remaining(deadline) * 1000))
                self._exchange(_STOP, milliseconds, _CLOSED, deadline)
                self._reap(deadline)
                # A reply is not sufficient if owned-directory identity was
                # replaced. remove() verifies the retained inode was unlinked.
                if not self.owned.remove():
                    raise _ProtocolError("guardian_cleanup_unconfirmed")
            except (OSError, _ProtocolError, TimeoutError, subprocess.TimeoutExpired):
                _cleanup_owned(self.owned, deadline)
                # Only our exact direct child is terminated, after no live
                # member can still use the spill owned by this slot.
                if self.process.poll() is None:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=min(0.1, _remaining(deadline)))
                    except subprocess.TimeoutExpired:
                        self.process.kill()
                self._reap(deadline)
            self._release()
        except BaseException as exc:
            if self not in _unreaped_guardians:
                _unreaped_guardians.append(self)
            raise MemoryJobCleanupError() from exc


def arm_guardian(identity: CgroupIdentity, *, startup_timeout: float) -> Guardian:
    """Arm parent-death ownership before publishing a worker join capability."""
    deadline = _deadline(startup_timeout)
    if sys.platform != "linux" or not hasattr(os, "pidfd_open"):
        raise WorkerResourceError("asset_os_memory_limit_unavailable")
    owned = _open_owned(identity)
    controller_pidfd = -1
    channels: list[socket.socket] = []
    guardian: Guardian | None = None
    process: subprocess.Popen | None = None
    try:
        controller_pidfd = os.pidfd_open(os.getpid(), 0)
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        channels.extend((parent, child))
        worker, worker_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        channels.extend((worker, worker_child))
        for channel in channels:
            channel.setblocking(False)
        payload = json.dumps(asdict(identity), separators=(",", ":"))
        if len(payload.encode("utf-8")) > 16384:
            raise _ProtocolError("guardian_identity_too_large")
        process = subprocess.Popen(
            [
                sys.executable, "-m", __name__, "--guardian", str(controller_pidfd),
                str(child.fileno()), str(worker_child.fileno()), payload,
            ],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, pass_fds=(controller_pidfd, child.fileno(), worker_child.fileno()),
            start_new_session=True,
        )
        guardian = Guardian(
            process, parent, worker, controller_pidfd, owned, startup_timeout=startup_timeout,
        )
        child.close()
        worker_child.close()
        if _receive(parent, deadline) != (_READY, 0, process.pid) or process.poll() is not None:
            raise _ProtocolError("guardian_not_ready")
        # Importing the child may consume most of startup_timeout. An old
        # constructor timestamp must neither fail a live child nor make a
        # queued READY count as current health after a controller pause.
        guardian._exchange(_REFRESH, 0, _FRESH, min(deadline, _deadline(_HEALTH_TIMEOUT)))
        guardian.check()
        return guardian
    except BaseException as exc:
        if guardian is not None:
            # No spec escaped, but a successfully spawned guardian already owns
            # the leaf. Keep that ownership if cleanup cannot be confirmed.
            guardian.close(max(1.0, min(startup_timeout, 10.0)))
        else:
            for channel in channels:
                channel.close()
            if controller_pidfd >= 0:
                os.close(controller_pidfd)
            owned.close_handles()
        if isinstance(exc, MemoryError) or not isinstance(exc, Exception):
            raise
        raise WorkerResourceError("asset_os_memory_limit_unavailable") from exc


def _notify(channel: socket.socket, kind: int, sequence: int, value: int) -> None:
    try:
        _send(channel, kind, sequence, value)
    except (OSError, _ProtocolError):
        pass


def _guardian_loop(
    owned: OwnedCgroup, controller_pidfd: int,
    parent: socket.socket, worker: socket.socket,
) -> None:
    # After the leaf handle is open, even failed startup or monitor operations
    # must retain ownership until the same exact leaf is confirmed removed.
    try:
        _serve_guardian(owned, controller_pidfd, parent, worker)
        return
    except BaseException:
        pass
    while True:
        try:
            _cleanup_owned(owned, _deadline(_CONTROLLER_DEATH_GRACE))
            return
        except BaseException:
            time.sleep(0.01)


def _serve_guardian(
    owned: OwnedCgroup, controller_pidfd: int,
    parent: socket.socket, worker: socket.socket,
) -> None:
    registration = _Registration(owned, controller_pidfd)
    registration.require_controller()
    pid = os.getpid()
    _send(parent, _READY, 0, pid)
    heartbeat_at = time.monotonic() + _HEARTBEAT_INTERVAL
    heartbeat_pending: int | None = None
    parent_sequence = 0
    worker_open = True
    stopping = False
    stop_sequence = 0
    stop_grace = _CONTROLLER_DEATH_GRACE
    while True:
        if stopping or not _controller_alive(controller_pidfd):
            _notify(worker, _PARENT_GONE, 0, pid)
            try:
                _cleanup_owned(owned, _deadline(stop_grace))
            except BaseException:
                _notify(parent, _FAILURE, stop_sequence, pid)
                # Do not discard the last live owner after uncertain cleanup,
                # including controller death. A later pass retries exact handles.
                stopping = True
                time.sleep(0.01)
                continue
            _notify(parent, _CLOSED, stop_sequence, pid)
            return
        handles = (controller_pidfd, parent, worker) if worker_open else (controller_pidfd, parent)
        readable = _wait_readable(handles, max(0, heartbeat_at - time.monotonic()))
        if controller_pidfd in readable:
            stopping = True
            continue
        if parent in readable:
            try:
                kind, sequence, value = _receive(parent, _deadline(0.01))
                if kind == _PULSE_ACK and sequence == 0:
                    if heartbeat_pending is None or value != heartbeat_pending:
                        raise _ProtocolError("guardian_heartbeat_ack_invalid")
                    heartbeat_pending = None
                    continue
                if sequence != parent_sequence + 1 or sequence > _UINT64_MAX:
                    raise _ProtocolError("guardian_parent_sequence")
                parent_sequence = sequence
                if kind == _STOP and 1 <= value <= 600000:
                    stopping, stop_sequence, stop_grace = True, sequence, value / 1000
                    continue
                if kind == _REFRESH and value == 0:
                    registration.require_controller()
                    owned.verify_identity()
                    _send(parent, _FRESH, sequence, pid)
                    continue
                if kind != _BIND:
                    raise _ProtocolError("guardian_parent_command")
                registration.bind(value)
                _send(parent, _BOUND, sequence, pid)
            except BaseException:
                stopping = True
                continue
        if worker_open and worker in readable:
            try:
                kind, sequence, value = _receive(worker, _deadline(0.01))
                if (kind, sequence) == (_JOIN, 1):
                    registration.permit(value)
                    _send(worker, _PERMIT, sequence, pid)
                elif (kind, sequence) == (_JOINED, 2):
                    registration.complete(value)
                    _send(worker, _ACCEPTED, sequence, pid)
                    worker_open = False
                elif (kind, sequence) == (_ABORT, 2):
                    stopping = True
                else:
                    raise _ProtocolError("guardian_worker_command")
            except BaseException:
                stopping = True
                continue
        if time.monotonic() >= heartbeat_at:
            try:
                # At most one pending heartbeat: a slow initializer does not
                # fill the pipe or manufacture an unbounded parent-side drain.
                if heartbeat_pending is None:
                    heartbeat_pending = time.monotonic_ns()
                    _send(parent, _HEARTBEAT, 0, heartbeat_pending)
            except OSError:
                stopping = True
            heartbeat_at = time.monotonic() + _HEARTBEAT_INTERVAL


def _main() -> int:
    if sys.platform != "linux" or len(sys.argv) != 6 or sys.argv[1] != "--guardian":
        return 2
    from bundleInspector.core.worker_memory_linux import CgroupIdentity

    owned = parent = worker = None
    controller_pidfd = -1
    try:
        controller_pidfd, parent_fd, worker_fd = map(int, sys.argv[2:5])
        if len(sys.argv[5].encode("utf-8")) > 16384:
            return 2
        identity = CgroupIdentity(**json.loads(sys.argv[5]))
        parent = socket.socket(fileno=parent_fd)
        worker = socket.socket(fileno=worker_fd)
        parent.setblocking(False)
        worker.setblocking(False)
        owned = _open_owned(identity)
        _guardian_loop(owned, controller_pidfd, parent, worker)
        return 0
    except BaseException:
        # Startup has not published READY. The controller retains its own exact
        # leaf handles and confirms cleanup before releasing the failed slot.
        return 1
    finally:
        _close_socket(parent)
        _close_socket(worker)
        if owned is not None:
            owned.close_handles()
        if controller_pidfd >= 0:
            os.close(controller_pidfd)


if __name__ == "__main__":
    raise SystemExit(_main())
