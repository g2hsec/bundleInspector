"""New-only, source-free diagnostic status for an explicitly bounded command.

This file conveys no checkpoint, report, ownership or resume authority. Its
parent directory must already exist. Each update owns the exact prior file.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path

from bundleInspector.core.command_envelope import (
    COMMAND_OUTCOME_CODES,
    COMMAND_OUTCOME_STATUSES,
    CommandOutcome,
)
from bundleInspector.storage.atomic import atomic_file_transaction, safe_regular_file_stat
from bundleInspector.storage.identifiers import validate_portable_component

MAX_COMMAND_STATUS_BYTES = 16 * 1024
_MAX_INTEGER = 2**63 - 1
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_FAILURE_CODES = {
    "start_failed": {"command_memory_limit_unavailable", "command_start_failed", "command_arguments_invalid"},
    "resource_limit": {"command_memory_limit"},
    "monitor_failed": {"command_memory_monitor_failed"},
    "cancelled": {"command_cancelled"},
    "cleanup_failed": {"command_cleanup_failed"},
    "status_failed": {"command_status_failed"},
    "timed_out": {"command_timeout"},
}
_BACKEND_METRICS = {
    "windows-job-object": "committed_bytes",
    "linux-cgroup-v2": "cgroup_memory_bytes",
}
_HOST_BACKENDS = {
    "linux-systemd-service": ("linux-cgroup-v2", "cgroup_memory_bytes"),
    "windows-native-host": ("windows-job-object", "committed_bytes"),
}


class CommandStatusError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("command_status_failed")


def _identity(metadata: os.stat_result) -> tuple[int, int]:
    return metadata.st_dev, metadata.st_ino


def _directory_identity(path: Path) -> tuple[int, int]:
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
        or getattr(metadata, "st_file_attributes", 0) & _REPARSE_POINT
    ):
        raise CommandStatusError()
    return _identity(metadata)


def _integer(value: object, *, minimum: int = 0, maximum: int = _MAX_INTEGER) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _encode(record: dict[str, object]) -> bytes:
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(payload) > MAX_COMMAND_STATUS_BYTES:
        raise CommandStatusError()
    return payload


class CommandStatusFile:
    """An exact process-local ownership handle for one small diagnostic file."""

    def __init__(
        self, path: Path, *, job_id: str, command: str, limit_bytes: int,
        forbidden_roots: tuple[Path, ...] = (),
        backend: str = "windows-job-object",
        host_boundary_backend: str | None = None,
        host_memory_limit_bytes: int | None = None,
    ) -> None:
        try:
            validate_portable_component(job_id, label="job_id")
            if command not in ("scan", "analyze") or not _integer(limit_bytes, minimum=1):
                raise CommandStatusError()
            if type(backend) is not str or backend not in _BACKEND_METRICS:
                raise CommandStatusError()
            self._backend = backend
            if host_boundary_backend is None:
                if host_memory_limit_bytes is not None:
                    raise CommandStatusError()
            elif (
                type(host_boundary_backend) is not str
                or _HOST_BACKENDS.get(host_boundary_backend) != (backend, _BACKEND_METRICS[backend])
                or not _integer(host_memory_limit_bytes, minimum=1)
                or host_memory_limit_bytes != limit_bytes
            ):
                raise CommandStatusError()
            self._host_backend = host_boundary_backend
            self._host_limit = host_memory_limit_bytes
            expanded = path.expanduser()
            if ".." in expanded.parts:
                raise CommandStatusError()
            self.path = Path(os.path.abspath(expanded))
            directories = (*reversed(self.path.parent.parents), self.path.parent)
            self._directories = tuple((item, _directory_identity(item)) for item in directories)
            resolved = self.path.resolve(strict=False)
            for root in forbidden_roots:
                root = root.expanduser().resolve(strict=False)
                if resolved == root or root in resolved.parents:
                    raise CommandStatusError()
            self._record: dict[str, object] = {
                "schema_version": "CommandStatus/v1",
                "attempt_id": secrets.token_hex(16),
                "job_id": job_id,
                "command": command,
                "status": "starting",
                "code": None,
                "memory_limit_bytes": limit_bytes,
                "child_pid": None,
                "exit_code": None,
                "peak_committed_bytes": None,
                "cleanup_confirmed": False,
            }
            if backend != "windows-job-object":
                self._record.update({
                    "schema_version": "CommandStatus/v2",
                    "backend": backend,
                    "memory_metric": _BACKEND_METRICS[backend],
                    "peak_memory_bytes": None,
                })
            if host_boundary_backend is not None:
                self._record.update({
                    "schema_version": "CommandStatus/v3",
                    "host_boundary_backend": host_boundary_backend,
                    "host_memory_metric": _HOST_BACKENDS[host_boundary_backend][1],
                    "host_memory_limit_bytes": host_memory_limit_bytes,
                    "host_peak_memory_bytes": None,
                })
            self._payload = _encode(self._record)
            self._validate_directories()
            with atomic_file_transaction(self.path) as transaction:
                self._validate_directories()
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                for name in ("O_BINARY", "O_CLOEXEC", "O_NOINHERIT", "O_NOFOLLOW"):
                    flags |= getattr(os, name, 0)
                descriptor = os.open(self.path, flags, 0o600)
                try:
                    with os.fdopen(descriptor, "wb") as handle:
                        descriptor = -1
                        handle.write(self._payload)
                        handle.flush()
                        os.fsync(handle.fileno())
                        opened = _identity(os.fstat(handle.fileno()))
                        if _identity(safe_regular_file_stat(self.path)) != opened:
                            raise CommandStatusError()
                finally:
                    if descriptor != -1:
                        os.close(descriptor)
                self._file_identity = opened
                if transaction.read_bytes(self.path, max_bytes=MAX_COMMAND_STATUS_BYTES) != self._payload:
                    raise CommandStatusError()
                self._validate_directories()
        except Exception:
            raise CommandStatusError() from None

    def _validate_directories(self) -> None:
        for path, identity in self._directories:
            if _directory_identity(path) != identity:
                raise CommandStatusError()

    def _replace(self, record: dict[str, object]) -> None:
        payload = _encode(record)
        self._validate_directories()
        with atomic_file_transaction(self.path, existing_only=True) as transaction:
            self._validate_directories()
            if _identity(safe_regular_file_stat(self.path)) != self._file_identity:
                raise CommandStatusError()
            current = transaction.read_bytes(self.path, max_bytes=MAX_COMMAND_STATUS_BYTES)
            if current != self._payload:
                raise CommandStatusError()
            transaction.write_bytes(self.path, payload)
            identity = _identity(safe_regular_file_stat(self.path))
            if transaction.read_bytes(self.path, max_bytes=MAX_COMMAND_STATUS_BYTES) != payload:
                raise CommandStatusError()
            self._validate_directories()
        self._record, self._payload, self._file_identity = record, payload, identity

    def running(self, child_pid: int) -> None:
        try:
            if self._record["status"] != "starting" or not _integer(child_pid, minimum=1, maximum=2**32 - 1):
                raise CommandStatusError()
            self._replace({**self._record, "status": "running", "child_pid": child_pid})
        except Exception:
            raise CommandStatusError() from None

    def finished(self, outcome: CommandOutcome) -> None:
        try:
            if type(outcome) is not CommandOutcome or self._record["status"] not in ("starting", "running"):
                raise CommandStatusError()
            if outcome.status not in COMMAND_OUTCOME_STATUSES or type(outcome.cleanup_confirmed) is not bool:
                raise CommandStatusError()
            if outcome.child_pid is not None and not _integer(outcome.child_pid, minimum=1, maximum=2**32 - 1):
                raise CommandStatusError()
            if self._record["child_pid"] not in (None, outcome.child_pid):
                raise CommandStatusError()
            if outcome.peak_committed_bytes is not None and not _integer(outcome.peak_committed_bytes):
                raise CommandStatusError()
            if (
                outcome.backend != self._backend
                or outcome.memory_metric != _BACKEND_METRICS[self._backend]
                or (outcome.peak_memory_bytes is not None and not _integer(outcome.peak_memory_bytes))
                or (self._backend == "linux-cgroup-v2" and outcome.peak_committed_bytes is not None)
                or (self._backend == "windows-job-object" and outcome.peak_memory_bytes is not None)
            ):
                raise CommandStatusError()
            if self._host_backend is None:
                if any(value is not None for value in (
                    outcome.host_boundary_backend, outcome.host_memory_metric,
                    outcome.host_memory_limit_bytes, outcome.host_peak_memory_bytes,
                )):
                    raise CommandStatusError()
            elif (
                outcome.host_boundary_backend != self._host_backend
                or outcome.host_memory_metric != _HOST_BACKENDS[self._host_backend][1]
                or outcome.host_memory_limit_bytes != self._host_limit
                or not _integer(outcome.host_memory_limit_bytes, minimum=1)
                or (outcome.host_peak_memory_bytes is not None and not _integer(outcome.host_peak_memory_bytes))
            ):
                raise CommandStatusError()
            if outcome.status == "process_exited":
                if (
                    outcome.code is not None or not outcome.cleanup_confirmed
                    or not _integer(outcome.exit_code, minimum=-(2**31), maximum=2**32 - 1)
                ):
                    raise CommandStatusError()
            elif (
                outcome.exit_code is not None or outcome.code not in COMMAND_OUTCOME_CODES
                or outcome.code not in _FAILURE_CODES[outcome.status]
            ):
                raise CommandStatusError()
            record = {
                **self._record,
                "status": outcome.status,
                "code": outcome.code,
                "child_pid": outcome.child_pid,
                "exit_code": outcome.exit_code,
                "peak_committed_bytes": outcome.peak_committed_bytes,
                "cleanup_confirmed": outcome.cleanup_confirmed,
            }
            if self._backend != "windows-job-object":
                record["peak_memory_bytes"] = outcome.peak_memory_bytes
            if self._host_backend is not None:
                record["host_peak_memory_bytes"] = outcome.host_peak_memory_bytes
            self._replace(record)
        except Exception:
            raise CommandStatusError() from None
