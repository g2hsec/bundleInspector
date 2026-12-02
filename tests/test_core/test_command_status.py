"""Diagnostic status refuses paths or records it no longer owns."""

import json
import os
from dataclasses import replace

import pytest

from bundleInspector.core.command_envelope import CommandOutcome
from bundleInspector.core.command_status import (
    MAX_COMMAND_STATUS_BYTES,
    CommandStatusError,
    CommandStatusFile,
)


def test_status_has_closed_bounded_schema_and_one_way_transitions(tmp_path):
    path = tmp_path / "status.json"
    status = CommandStatusFile(path, job_id="status-unit", command="scan", limit_bytes=1024)
    record = json.loads(path.read_bytes())
    assert set(record) == {
        "schema_version", "attempt_id", "job_id", "command", "status", "code", "memory_limit_bytes",
        "child_pid", "exit_code", "peak_committed_bytes", "cleanup_confirmed",
    }
    assert record["schema_version"] == "CommandStatus/v1" and record["status"] == "starting"
    assert len(record["attempt_id"]) == 32 and len(path.read_bytes()) <= MAX_COMMAND_STATUS_BYTES
    status.running(42)
    outcome = CommandOutcome("process_exited", 0, 42, 1000, True)
    status.finished(outcome)
    terminal = path.read_bytes()
    with pytest.raises(CommandStatusError):
        status.running(42)
    with pytest.raises(CommandStatusError):
        status.finished(outcome)
    assert path.read_bytes() == terminal


@pytest.mark.parametrize("change", ["bytes", "identity", "hardlink", "parent"])
def test_status_refuses_changed_file_or_parent_without_overwriting(tmp_path, change):
    parent = tmp_path / "owned"
    parent.mkdir()
    path = parent / "status.json"
    status = CommandStatusFile(path, job_id="status-unit", command="analyze", limit_bytes=1024)
    if change == "bytes":
        path.write_bytes(b"foreign bytes")
    elif change == "identity":
        replacement = parent / "replacement.json"
        replacement.write_bytes(path.read_bytes())
        os.replace(replacement, path)
    elif change == "hardlink":
        os.link(path, parent / "alias.json")
    else:
        parent.rename(tmp_path / "moved")
        parent.mkdir()
        path.write_bytes(b"foreign parent")
    before = path.read_bytes()
    with pytest.raises(CommandStatusError, match="^command_status_failed$"):
        status.running(42)
    assert path.read_bytes() == before


def test_invalid_outcome_cannot_claim_success_or_replace_owned_status(tmp_path):
    path = tmp_path / "status.json"
    status = CommandStatusFile(path, job_id="status-unit", command="analyze", limit_bytes=1024)
    status.running(42)
    before = path.read_bytes()
    valid = CommandOutcome("process_exited", 0, 42, 1000, True)
    for outcome in (
        replace(valid, status="SOURCE_CANARY"),
        replace(valid, cleanup_confirmed=False),
        replace(valid, exit_code=True),
        replace(valid, child_pid=43),
        replace(valid, peak_committed_bytes=-1),
        replace(valid, code="SOURCE_CANARY"),
        replace(valid, status="resource_limit", exit_code=None, code="command_start_failed"),
    ):
        with pytest.raises(CommandStatusError, match="^command_status_failed$"):
            status.finished(outcome)
        assert path.read_bytes() == before


def test_linux_status_rejects_cross_backend_or_mislabeled_memory(tmp_path):
    path = tmp_path / "status.json"
    status = CommandStatusFile(
        path, job_id="linux-status", command="analyze", limit_bytes=1024,
        backend="linux-cgroup-v2",
    )
    status.running(42)
    before = path.read_bytes()
    valid = CommandOutcome(
        "process_exited", 0, 42, None, True,
        backend="linux-cgroup-v2", memory_metric="cgroup_memory_bytes", peak_memory_bytes=1000,
    )
    for outcome in (
        replace(valid, backend="windows-job-object"),
        replace(valid, memory_metric="committed_bytes"),
        replace(valid, peak_committed_bytes=1000),
        replace(valid, peak_memory_bytes=-1),
        replace(valid, peak_memory_bytes=True),
    ):
        with pytest.raises(CommandStatusError, match="^command_status_failed$"):
            status.finished(outcome)
        assert path.read_bytes() == before
    status.finished(valid)
    record = json.loads(path.read_bytes())
    assert record["peak_committed_bytes"] is None
    assert record["peak_memory_bytes"] == 1000
    assert record["memory_metric"] == "cgroup_memory_bytes"


def test_wall_timeout_status_keeps_cleanup_observation(tmp_path):
    path = tmp_path / "status.json"
    status = CommandStatusFile(path, job_id="deadline", command="analyze", limit_bytes=1024)
    status.running(42)
    status.finished(CommandOutcome("timed_out", None, 42, 1000, True, "command_timeout"))
    record = json.loads(path.read_bytes())
    assert record["status"] == "timed_out" and record["code"] == "command_timeout"
    assert record["cleanup_confirmed"] is True and record["exit_code"] is None
