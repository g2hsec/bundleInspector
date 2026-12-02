"""Explicitly delegated cgroup-v2 worker limits; never migrate the controller.

The limit covers charges made after a worker joins its fresh leaf, not earlier
Python bootstrap charges or a process-tree RSS sum. Native Linux acceptance is
separate from the offline contract tests for this module.
"""

from __future__ import annotations

import ctypes
import errno
import math
import os
import re
import stat
import sys
import time
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, cast

from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.core.linux_platform_types import LinuxOS
    from bundleInspector.core.worker_memory_guardian import GuardianJoinSpec

_CGROUP2_MAGIC = 0x63677270
_MAX_CONTROL_BYTES = 65536
_MAX_MEMBERS = 4096
_MAX_COUNTER = (1 << 64) - 1
_LEAF_PATTERN = re.compile(r"bundleinspector-worker-[0-9a-f]{32}\Z")
_CONTROLS = frozenset({
    "cgroup.controllers", "cgroup.subtree_control", "cgroup.type", "cgroup.procs",
    "cgroup.events", "cgroup.stat", "cgroup.kill", "cgroup.max.descendants",
    "cgroup.max.depth", "memory.max", "memory.swap.max", "memory.oom.group",
    "memory.peak", "memory.events",
})
_WRITABLE_CONTROLS = frozenset({
    "cgroup.procs", "cgroup.kill", "cgroup.max.descendants", "cgroup.max.depth",
    "memory.max", "memory.swap.max", "memory.oom.group",
})
_REQUIRED_MEMORY_EVENTS = frozenset({"low", "high", "max", "oom", "oom_kill"})
_LIMIT_EVENTS = frozenset({"max", "oom", "oom_kill", "oom_group_kill"})
_unreaped_linux_jobs: list[object] = []
_unreaped_cgroup_creations: list[object] = []


def _unavailable() -> WorkerResourceError:
    return WorkerResourceError("asset_os_memory_limit_unavailable")


def _monitor_failed() -> WorkerResourceError:
    return WorkerResourceError("asset_os_memory_monitor_failed")


def _require_linux() -> None:
    if sys.platform != "linux" or os.name != "posix" or not all(
        hasattr(os, name) for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "pidfd_open")
    ):
        raise _unavailable()


def _canonical_parent(value: str) -> str:
    if (
        type(value) is not str or not value.startswith("/") or value == "/"
        or value.endswith("/") or "\\" in value
        or any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in value)
        or any(part in {"", ".", ".."} for part in value[1:].split("/"))
    ):
        raise _unavailable()
    return value


def _identity(descriptor: int) -> tuple[int, int]:
    value = os.fstat(descriptor)
    if not stat.S_ISDIR(value.st_mode) or value.st_ino <= 0:
        raise OSError("invalid_cgroup_directory")
    return value.st_dev, value.st_ino


def _verify_cgroup2(descriptor: int) -> None:
    # f_type is the first native __fsword_t. The oversized, long-aligned buffer
    # accommodates native Linux statfs layouts without assuming trailing fields.
    native = ctypes.CDLL(None, use_errno=True)
    function = native.fstatfs
    function.argtypes = [ctypes.c_int, ctypes.c_void_p]
    function.restype = ctypes.c_int
    result = (ctypes.c_long * 64)()
    if function(descriptor, ctypes.byref(result)) != 0:
        raise OSError(ctypes.get_errno(), "cgroup_filesystem_query_failed")
    if result[0] != _CGROUP2_MAGIC:
        raise OSError("not_cgroup_v2")


def _directory_flags() -> int:
    native = cast("LinuxOS", os)
    return os.O_RDONLY | native.O_DIRECTORY | native.O_NOFOLLOW | native.O_CLOEXEC


def _open_absolute_directory(path: str) -> int:
    """Resolve each component without following a link, then retain the handle."""
    _canonical_parent(path)
    descriptor = os.open("/", _directory_flags())
    try:
        for component in path[1:].split("/"):
            following = os.open(component, _directory_flags(), dir_fd=descriptor)
            os.close(descriptor)
            descriptor = following
        _identity(descriptor)
        _verify_cgroup2(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_control(directory: int, name: str, *, write: bool = False) -> int:
    if name not in _CONTROLS or (write and name not in _WRITABLE_CONTROLS):
        raise OSError("invalid_cgroup_control")
    native = cast("LinuxOS", os)
    flags = (os.O_WRONLY if write else os.O_RDONLY) | native.O_NOFOLLOW | native.O_CLOEXEC | native.O_NONBLOCK
    descriptor = os.open(name, flags, dir_fd=directory)
    try:
        value = os.fstat(descriptor)
        if not stat.S_ISREG(value.st_mode) or value.st_dev != os.fstat(directory).st_dev:
            raise OSError("invalid_cgroup_control_identity")
        _verify_cgroup2(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_control(directory: int, name: str, max_bytes: int = _MAX_CONTROL_BYTES) -> str:
    if type(max_bytes) is not int or not 1 <= max_bytes <= _MAX_CONTROL_BYTES:
        raise ValueError("invalid_cgroup_read_limit")
    descriptor = _open_control(directory, name)
    try:
        chunks: list[bytes] = []
        length = 0
        while True:
            chunk = os.read(descriptor, max_bytes + 1 - length)
            if not chunk:
                return b"".join(chunks).decode("ascii", errors="strict")
            chunks.append(chunk)
            length += len(chunk)
            if length > max_bytes:
                raise OSError("cgroup_control_too_large")
    finally:
        os.close(descriptor)


def _unsigned(text: str) -> int:
    value = text.strip()
    if not value or len(value) > 20 or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid_cgroup_unsigned_value")
    result = int(value)
    if result > _MAX_COUNTER:
        raise ValueError("invalid_cgroup_unsigned_value")
    return result


def _flat_values(text: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if (
            len(parts) != 2 or not re.fullmatch(r"[a-z][a-z0-9_]*", parts[0])
            or parts[0] in result or len(result) >= 64
        ):
            raise ValueError("invalid_cgroup_counter_record")
        result[parts[0]] = _unsigned(parts[1])
    if not result:
        raise ValueError("missing_cgroup_counter_records")
    return result


def _words(text: str) -> set[str]:
    words = text.split()
    if len(words) > 64 or len(set(words)) != len(words) or any(
        not re.fullmatch(r"[a-z][a-z0-9_]*", word) for word in words
    ):
        raise ValueError("invalid_cgroup_controller_list")
    return set(words)


@dataclass(frozen=True)
class CgroupIdentity:
    parent_path: str
    parent_device: int
    parent_inode: int
    leaf_name: str
    leaf_device: int
    leaf_inode: int


def _validate_cgroup_identity(identity: CgroupIdentity) -> None:
    if type(identity) is not CgroupIdentity:
        raise ValueError("invalid_owned_cgroup_identity")
    _canonical_parent(identity.parent_path)
    if not _LEAF_PATTERN.fullmatch(identity.leaf_name) or any(
        type(value) is not int or value < 0 for value in (
            identity.parent_device, identity.parent_inode, identity.leaf_device, identity.leaf_inode,
        )
    ) or min(identity.parent_inode, identity.leaf_inode) <= 0:
        raise ValueError("invalid_owned_cgroup_identity")


class OwnedCgroup:
    """Only the exact exclusive leaf; retained descriptors authorize mutations."""

    def __init__(self, identity: CgroupIdentity, parent_fd: int, leaf_fd: int) -> None:
        self.identity = identity
        self.parent_fd, self.leaf_fd = parent_fd, leaf_fd

    def verify_identity(self) -> None:
        identity = self.identity
        if (
            self.parent_fd is None or self.leaf_fd is None
            or _identity(self.parent_fd) != (identity.parent_device, identity.parent_inode)
            or _identity(self.leaf_fd) != (identity.leaf_device, identity.leaf_inode)
        ):
            raise OSError("owned_cgroup_identity_changed")
        current = os.stat(identity.leaf_name, dir_fd=self.parent_fd, follow_symlinks=False)
        if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (
            identity.leaf_device, identity.leaf_inode,
        ):
            raise OSError("owned_cgroup_entry_changed")
        _verify_cgroup2(self.parent_fd)
        _verify_cgroup2(self.leaf_fd)

    def read(self, name: str, max_bytes: int = _MAX_CONTROL_BYTES) -> str:
        self.verify_identity()
        return _read_control(self.leaf_fd, name, max_bytes)

    def write(self, name: str, ascii_value: str) -> None:
        self.verify_identity()
        if type(ascii_value) is not str or not re.fullmatch(r"[0-9]{1,20}", ascii_value):
            raise ValueError("invalid_cgroup_control_value")
        descriptor = _open_control(self.leaf_fd, name, write=True)
        try:
            payload = (ascii_value + "\n").encode("ascii")
            if os.write(descriptor, payload) != len(payload):
                raise OSError("incomplete_cgroup_control_write")
        finally:
            os.close(descriptor)

    def probe_write(self, name: str) -> None:
        self.verify_identity()
        descriptor = _open_control(self.leaf_fd, name, write=True)
        os.close(descriptor)

    def members(self) -> set[int]:
        lines = self.read("cgroup.procs").splitlines()
        if len(lines) > _MAX_MEMBERS:
            raise OSError("cgroup_membership_limit")
        members = {_unsigned(line) for line in lines}
        if len(members) != len(lines) or any(not 1 <= pid <= (1 << 31) - 1 for pid in members):
            raise ValueError("invalid_cgroup_membership")
        return members

    def populated(self) -> bool:
        values = _flat_values(self.read("cgroup.events"))
        if values.get("populated") not in {0, 1} or values.get("frozen", 0) not in {0, 1}:
            raise ValueError("invalid_cgroup_population")
        return bool(values["populated"])

    def kill(self) -> None:
        self.write("cgroup.kill", "1")

    def removed(self) -> bool:
        if self.parent_fd is None or self.leaf_fd is None:
            return False
        identity = self.identity
        if (
            _identity(self.parent_fd) != (identity.parent_device, identity.parent_inode)
            or _identity(self.leaf_fd) != (identity.leaf_device, identity.leaf_inode)
        ):
            raise OSError("owned_cgroup_identity_changed")
        _verify_cgroup2(self.parent_fd)
        _verify_cgroup2(self.leaf_fd)
        try:
            os.stat(identity.leaf_name, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            return False
        # kernfs reports directory nlink as subdirectories + 2 even after rmdir.
        # A live renamed cgroup still exposes this mandatory kernel-owned file;
        # only its absence through the retained cgroup2 inode proves removal.
        # Permission errors and other query failures are not removal evidence.
        try:
            descriptor = _open_control(self.leaf_fd, "cgroup.events")
        except FileNotFoundError:
            return True
        os.close(descriptor)
        return False

    def remove(self) -> bool:
        try:
            self.verify_identity()
        except FileNotFoundError:
            # A renamed still-live leaf is not proof of removal.
            if self.removed():
                return True
            raise
        if self.populated() or self.members():
            return False
        try:
            os.rmdir(self.identity.leaf_name, dir_fd=self.parent_fd)
        except OSError as exc:
            if exc.errno in {errno.EBUSY, errno.ENOTEMPTY}:
                return False
            raise
        if not self.removed():
            raise OSError("owned_cgroup_removal_unconfirmed")
        return True

    def close_handles(self) -> None:
        for name in ("leaf_fd", "parent_fd"):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)


def open_owned_cgroup(identity: CgroupIdentity) -> OwnedCgroup:
    """Used independently by the guardian/worker, without creating or adopting."""
    _require_linux()
    _validate_cgroup_identity(identity)
    parent = _open_absolute_directory(identity.parent_path)
    leaf = None
    try:
        if _identity(parent) != (identity.parent_device, identity.parent_inode):
            raise OSError("owned_cgroup_parent_changed")
        leaf = os.open(identity.leaf_name, _directory_flags(), dir_fd=parent)
        owned = OwnedCgroup(identity, parent, leaf)
        owned.verify_identity()
        return owned
    except BaseException:
        if leaf is not None:
            os.close(leaf)
        os.close(parent)
        raise


def _create_owned_cgroup(parent_path: str) -> OwnedCgroup:
    parent = _open_absolute_directory(parent_path)
    name, leaf, created, identity = f"bundleinspector-worker-{uuid.uuid4().hex}", None, False, None
    owned: OwnedCgroup | None
    try:
        if (
            _read_control(parent, "cgroup.type").strip() != "domain"
            or "memory" not in _words(_read_control(parent, "cgroup.controllers"))
            or "memory" not in _words(_read_control(parent, "cgroup.subtree_control"))
        ):
            raise OSError("memory_not_delegated_to_children")
        os.mkdir(name, mode=0o700, dir_fd=parent)
        created = True
        new = os.stat(name, dir_fd=parent, follow_symlinks=False)
        identity = CgroupIdentity(parent_path, *_identity(parent), name, new.st_dev, new.st_ino)
        leaf = os.open(name, _directory_flags(), dir_fd=parent)
        owned = OwnedCgroup(identity, parent, leaf)
        owned.verify_identity()
        return owned
    except BaseException:
        if not created:
            os.close(parent)
            raise
        owned = OwnedCgroup(identity, parent, leaf) if identity is not None and leaf is not None else None
        try:
            if owned is not None:
                _cleanup_unpublished(owned, 1.0)
            else:
                # No spec was issued. The failed open must not cause an existing
                # alias or replacement to be adopted as cleanup authority.
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if identity is None or (current.st_dev, current.st_ino) != (
                    identity.leaf_device, identity.leaf_inode,
                ):
                    raise OSError("unconfirmed_cgroup_creation_cleanup")
                os.rmdir(name, dir_fd=parent)
                os.close(parent)
        except BaseException as cleanup:
            from bundleInspector.core.worker_memory import MemoryJobCleanupError

            _unreaped_cgroup_creations.append(owned if owned is not None else (parent, name, identity))
            raise MemoryJobCleanupError() from cleanup
        raise


def _verify_settings(group: OwnedCgroup, limit_bytes: int) -> None:
    expected = {
        "memory.max": limit_bytes, "memory.swap.max": 0, "memory.oom.group": 1,
        "cgroup.max.descendants": 0, "cgroup.max.depth": 0,
    }
    if any(_unsigned(group.read(name)) != value for name, value in expected.items()):
        raise OSError("cgroup_limit_settings_changed")
    if group.read("cgroup.type").strip() != "domain" or _words(group.read("cgroup.subtree_control")):
        raise OSError("cgroup_leaf_type_changed")
    counts = _flat_values(group.read("cgroup.stat"))
    if counts.get("nr_descendants") != 0 or counts.get("nr_dying_descendants") != 0:
        raise OSError("cgroup_leaf_has_descendants")


def _memory_snapshot(group: OwnedCgroup) -> tuple[int, dict[str, int]]:
    peak = _unsigned(group.read("memory.peak"))
    events = _flat_values(group.read("memory.events"))
    if not _REQUIRED_MEMORY_EVENTS.issubset(events):
        raise ValueError("missing_memory_events")
    return peak, events


def _configure_fresh_leaf(group: OwnedCgroup, limit_bytes: int) -> tuple[int, dict[str, int]]:
    if group.members() or group.populated():
        raise OSError("new_cgroup_not_empty")
    for name, value in (
        ("cgroup.max.descendants", 0), ("cgroup.max.depth", 0),
        ("memory.max", limit_bytes), ("memory.swap.max", 0), ("memory.oom.group", 1),
    ):
        group.write(name, str(value))
    _verify_settings(group, limit_bytes)
    group.probe_write("cgroup.kill")
    peak, events = _memory_snapshot(group)
    if any(events.get(name, 0) for name in _LIMIT_EVENTS):
        raise OSError("new_cgroup_has_limit_events")
    return peak, events


def _cleanup_unpublished(group: OwnedCgroup, grace: float) -> None:
    # No worker can have received this leaf yet. Still confirm removal rather
    # than treating a missing pathname or a successful kill write as cleanup.
    deadline = time.monotonic() + grace
    while True:
        if group.remove():
            group.close_handles()
            return
        group.kill()
        if time.monotonic() >= deadline:
            raise OSError("unpublished_cgroup_cleanup_timeout")
        time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))


@dataclass(frozen=True)
class LinuxMemoryJobSpec:
    limit_bytes: int
    cgroup: CgroupIdentity
    guardian: GuardianJoinSpec
    backend: Literal["linux-cgroup-v2"] = field(default="linux-cgroup-v2", init=False)


class LinuxMemoryJob:
    """One exclusive leaf plus an armed guardian; monitor uncertainty is fatal."""

    def __init__(self, limit_bytes: int, *, cgroup_parent: str, startup_timeout: float = 15) -> None:
        if type(limit_bytes) is not int or not 1 <= limit_bytes <= 65536 * 1024 * 1024:
            raise ValueError("worker_memory_limit_bytes_invalid")
        if type(startup_timeout) not in {int, float} or not math.isfinite(startup_timeout) or startup_timeout <= 0:
            raise ValueError("worker_memory_startup_timeout_invalid")
        _require_linux()
        _canonical_parent(cgroup_parent)
        self._group = self._guardian = None
        self._worker_pid: int | None = None
        self._closed = self.breached = False
        self.notification_bytes = max(1, limit_bytes * 9 // 10)
        try:
            self._group = _create_owned_cgroup(cgroup_parent)
            self._peak, self._events = _configure_fresh_leaf(self._group, limit_bytes)
            from bundleInspector.core.worker_memory_guardian import arm_guardian

            self._guardian = arm_guardian(self._group.identity, startup_timeout=startup_timeout)
            self.spec = LinuxMemoryJobSpec(limit_bytes, self._group.identity, self._guardian.spec)
            self.check()
        except BaseException as exc:
            from bundleInspector.core.worker_memory import MemoryJobCleanupError

            try:
                if self._guardian is not None:
                    self._guardian.close(startup_timeout)
                    if self._group is None:
                        raise OSError("owned_cgroup_missing")
                    self._group.close_handles()
                elif self._group is not None:
                    _cleanup_unpublished(self._group, startup_timeout)
            except BaseException as cleanup:
                _unreaped_linux_jobs.append(self)
                raise MemoryJobCleanupError() from cleanup
            if isinstance(exc, MemoryJobCleanupError):
                raise
            if isinstance(exc, (MemoryError, KeyboardInterrupt, SystemExit)):
                raise
            if not isinstance(exc, Exception):
                raise
            raise _unavailable() from exc

    def check(self) -> None:
        if self.breached:
            raise WorkerResourceError("asset_os_memory_limit")
        if self._closed or self._group is None or self._guardian is None:
            raise _monitor_failed()
        try:
            self._guardian.check()
            self._group.verify_identity()
            _verify_settings(self._group, self.spec.limit_bytes)
            peak, events = _memory_snapshot(self._group)
            if peak < self._peak or events.keys() != self._events.keys() or any(
                value < self._events[name] for name, value in events.items()
            ):
                raise OSError("cgroup_memory_counter_regressed")
            self._peak, self._events = peak, events
            if peak > self.notification_bytes or any(events.get(name, 0) for name in _LIMIT_EVENTS):
                self.breached = True
        except (MemoryError, KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            raise _monitor_failed() from exc
        if self.breached:
            raise WorkerResourceError("asset_os_memory_limit")

    def bind_worker(self, pid: int) -> None:
        if type(pid) is not int or pid <= 0 or (self._worker_pid is not None and self._worker_pid != pid):
            raise _monitor_failed()
        if self._closed or self._group is None or self._guardian is None:
            raise _monitor_failed()
        try:
            self._guardian.bind_worker(pid)
        except (MemoryError, KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            raise _monitor_failed() from exc
        # The fresh bind exchange precedes the cached-health check: a long
        # initializer may leave an old heartbeat queued without a dead guardian.
        self.check()
        try:
            if pid not in self._group.members():
                raise OSError("owned_worker_not_in_cgroup")
            self._worker_pid = pid
        except (MemoryError, KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            raise _monitor_failed() from exc

    def ensure_quiescent(self) -> None:
        if self._closed or self._group is None or self._guardian is None:
            raise _monitor_failed()
        try:
            # A delayed queued heartbeat cannot authorize a durable completion.
            # This bounded fresh exchange runs off the executor's event loop.
            self._guardian.refresh()
        except (MemoryError, KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            raise _monitor_failed() from exc
        self.check()
        if self._worker_pid is None:
            raise _monitor_failed()
        try:
            members = self._group.members()
            populated = self._group.populated()
        except (MemoryError, KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            raise _monitor_failed() from exc
        if members != {self._worker_pid} or not populated:
            raise WorkerResourceError("asset_worker_descendants_remaining")

    def close(self, grace: float) -> None:
        if self._closed:
            return
        from bundleInspector.core.worker_memory import MemoryJobCleanupError

        try:
            if self._guardian is None or self._group is None:
                raise OSError("missing_linux_memory_owner")
            # Guardian.close owns normal and parent-fallback kill/empty/remove,
            # then joins its exact subprocess. A failed acknowledgement is not
            # converted into success by an empty membership snapshot here.
            self._guardian.close(grace)
            if not self._group.removed():
                raise OSError("owned_cgroup_removal_unconfirmed")
            self._group.close_handles()
            self._closed = True
            if self in _unreaped_linux_jobs:
                _unreaped_linux_jobs.remove(self)
        except BaseException as exc:
            if self not in _unreaped_linux_jobs:
                _unreaped_linux_jobs.append(self)
            raise MemoryJobCleanupError() from exc


def join_linux_memory_job(spec: LinuxMemoryJobSpec) -> None:
    """The worker alone migrates itself, before any user initializer is called."""
    _require_linux()
    if (
        type(spec) is not LinuxMemoryJobSpec or spec.backend != "linux-cgroup-v2"
        or type(spec.limit_bytes) is not int or not 1 <= spec.limit_bytes <= 65536 * 1024 * 1024
    ):
        raise _unavailable()
    group = None
    try:
        from bundleInspector.core.worker_memory_guardian import guarded_join

        group = open_owned_cgroup(spec.cgroup)
        with guarded_join(spec.guardian):
            _verify_settings(group, spec.limit_bytes)
            if group.members() or group.populated():
                raise OSError("worker_cgroup_already_populated")
            pid = os.getpid()
            group.write("cgroup.procs", str(pid))
            _verify_settings(group, spec.limit_bytes)
            if group.members() != {pid} or not group.populated():
                raise OSError("worker_cgroup_join_not_confirmed")
    except (MemoryError, KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        raise _unavailable() from exc
    finally:
        if group is not None:
            group.close_handles()
