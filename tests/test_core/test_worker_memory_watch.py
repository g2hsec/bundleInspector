"""The automatic memory limit: the parent watches the worker, on every operating system (F10-f)."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from bundleInspector.core import worker_memory_watch as watch
from bundleInspector.storage.worker_transport import WorkerResourceError

_MIB = 1024 * 1024


@pytest.fixture
def child():
    """A process that holds as many MiB as it is told on its standard input."""
    process = subprocess.Popen(
        # The launcher of a Windows virtual environment would start a second process.
        [getattr(sys, "_base_executable", None) or sys.executable, "-S", "-c", (
            "import sys\nheld = []\n"
            "for line in sys.stdin:\n"
            "    held.append(bytearray(b'x') * (int(line) << 20))\n"
            "    print('ok', flush=True)\n"
        )],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    assert process.stdin is not None and process.stdout is not None

    def hold(mib):
        process.stdin.write(f"{mib}\n")
        process.stdin.flush()
        assert process.stdout.readline() == "ok\n"

    process.hold = hold  # type: ignore[attr-defined]
    yield process
    process.kill()
    process.wait()
    process.stdin.close()
    process.stdout.close()


def test_a_worker_above_the_limit_is_reported_until_it_is_closed(child, monkeypatch):
    monkeypatch.setattr(watch, "_READ_INTERVAL", 0.0)
    job = watch.WatchedMemoryLimit(120 * _MIB)
    job.check()  # nothing to read before a worker is bound
    job.bind_worker(child.pid)
    job.check()
    child.hold(200)
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit"):
        job.check()
    child.kill()
    child.wait()
    # The reason of the failure stays, also when the process is gone.
    with pytest.raises(WorkerResourceError, match="asset_os_memory_limit"):
        job.check()
    job.ensure_quiescent()
    job.close(1.0)
    job.close(1.0)


def test_the_memory_is_read_at_most_once_per_interval(monkeypatch):
    clock, readings = [100.0], []
    monkeypatch.setattr(watch.time, "monotonic", lambda: clock[0])

    class Reader:
        def read(self):
            readings.append(clock[0])
            return 0

        def close(self):
            readings.append("closed")

    job = watch.WatchedMemoryLimit(1)
    job._reader = Reader()
    for step in (0.0, 0.01, 0.03, 0.02, 0.01):
        clock[0] += step
        job.check()
    assert readings == [100.0, pytest.approx(100.06)]
    job.close(0)
    assert readings[-1] == "closed"
    job.check()
    assert len(readings) == 3


@pytest.mark.parametrize("platform, reader", [
    ("win32", "_WindowsReader"), ("linux", "_LinuxReader"), ("darwin", "_PsReader"), ("freebsd14", "_PsReader"),
])
def test_every_system_has_a_reader(monkeypatch, platform, reader):
    created = []
    monkeypatch.setattr(watch.sys, "platform", platform)
    monkeypatch.setattr(watch, reader, lambda pid: created.append(pid) or object())
    job = watch.WatchedMemoryLimit(1)
    job.bind_worker(4711)
    assert created == [4711]
    # Starting a process to read the memory is only worth it once a second.
    assert job._interval == (watch._PS_INTERVAL if reader == "_PsReader" else watch._READ_INTERVAL)


def test_unreadable_memory_is_no_failure(child):
    child.kill()
    child.wait()
    job = watch.WatchedMemoryLimit(1)
    job._reader = watch._PsReader(child.pid)
    job._reader._command = ("bundleinspector-no-such-program",)
    job.check()
    assert not job.breached and watch._LinuxReader(2**31 - 1).read() is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX ps")
def test_ps_and_proc_agree_about_a_process(child):
    child.hold(64)
    shown = watch._PsReader(child.pid).read()
    assert shown is not None and 64 * _MIB < shown < 128 * _MIB
    if sys.platform.startswith("linux"):
        read = watch._LinuxReader(child.pid).read()
        assert read is not None and abs(read - shown) < 8 * _MIB


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, None])
def test_the_limit_is_a_positive_number_of_bytes(limit):
    with pytest.raises(ValueError, match="worker_memory_limit_bytes_invalid"):
        watch.WatchedMemoryLimit(limit)
