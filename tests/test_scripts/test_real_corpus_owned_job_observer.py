"""The exact native owner uses Job membership without changing child outcomes."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import real_corpus_process_observer as observer
from scripts.benchmark_pipeline import NativeProcessBackend, ProcessPoint, ProcessSnapshot


@pytest.fixture
def simulated_native_owner(monkeypatch):
    """Patch behavior, retaining the exact classes captured by public defaults."""
    calls: list[str] = []

    def setup(self):
        calls.append("setup")
        self.pid = 321
        self._test_waits = 0

    def launch(self, argv, *, environment, cwd):
        calls.append("launch")

    def resume(self):
        calls.append("resume")

    def wait(self, milliseconds):
        if milliseconds == 0:
            return None
        self._test_waits += 1
        return 37 if self._test_waits == 3 else None

    def close(self, grace):
        assert grace == 2.0
        calls.append("close")

    class SelectedBackend:
        metric = "windows_working_set_bytes"

        def snapshot(self, root_pid, tracked):
            return ProcessSnapshot((ProcessPoint(root_pid, 1, 999, 4096),))

    def owned_backend(self):
        calls.append("owned_backend")
        return SelectedBackend()

    def generic_init(self):
        calls.append("generic_backend_zero_args")
        self.metric = "windows_working_set_bytes"

    monkeypatch.setattr(observer._Owner, "setup", setup)
    monkeypatch.setattr(observer._Owner, "launch", launch)
    monkeypatch.setattr(observer._Owner, "resume", resume)
    monkeypatch.setattr(observer._Owner, "wait", wait)
    monkeypatch.setattr(observer._Owner, "check", lambda self: None)
    monkeypatch.setattr(observer._Owner, "active_count", lambda self: 0)
    monkeypatch.setattr(observer._Owner, "close", close)
    monkeypatch.setattr(observer._Owner, "_observation_backend", owned_backend)
    monkeypatch.setattr(NativeProcessBackend, "__init__", generic_init)
    monkeypatch.setattr(NativeProcessBackend, "snapshot", SelectedBackend.snapshot)
    return calls, SelectedBackend


@pytest.mark.parametrize(
    "selection",
    ["defaults", "explicit-native", "wrapped-owner", "subclass-owner", "custom-backend", "wrapped-backend"],
)
def test_only_exact_native_factories_select_owned_job_backend(tmp_path, simulated_native_owner, selection):
    calls, selected_backend = simulated_native_owner
    arguments = {}
    if selection == "explicit-native":
        arguments = {"owner_factory": observer._Owner, "backend_factory": NativeProcessBackend}
    elif selection == "wrapped-owner":
        arguments = {"owner_factory": lambda: observer._Owner()}
    elif selection == "subclass-owner":
        class CustomOwner(observer._Owner):
            pass

        arguments = {"owner_factory": CustomOwner}
    elif selection == "custom-backend":
        class CustomBackend(selected_backend):
            def __init__(self):
                calls.append("custom_backend_zero_args")

        arguments = {"backend_factory": CustomBackend}
    elif selection == "wrapped-backend":
        arguments = {"backend_factory": lambda: NativeProcessBackend()}
    ticks = iter(range(1_000_000, 50_000_000, 1000))
    result = observer.observe_process(
        (sys.executable, "-c", "pass"), environment={}, cwd=tmp_path,
        clock=lambda: next(ticks), **arguments,
    )
    assert result["status"] == "process_exited" and result["exit_code"] == 37
    assert result["observation_valid"] and result["cleanup_confirmed"]
    assert calls[-1] == "close"
    if selection in {"defaults", "explicit-native"}:
        assert calls.count("owned_backend") == 1
        assert not any("zero_args" in call for call in calls)
    else:
        assert "owned_backend" not in calls
        expected = "custom_backend_zero_args" if selection == "custom-backend" else "generic_backend_zero_args"
        assert calls.count(expected) == 1


def test_owned_backend_constructor_failure_preserves_native_child_exit(
    tmp_path, simulated_native_owner, monkeypatch,
):
    calls, _backend = simulated_native_owner

    def broken_backend(self):
        calls.append("owned_backend")
        raise OSError("PRIVATE_NATIVE_CONSTRUCTOR_DETAIL")

    monkeypatch.setattr(observer._Owner, "_observation_backend", broken_backend)
    result = observer.observe_process((sys.executable, "-c", "pass"), environment={}, cwd=tmp_path)
    assert result["status"] == "process_exited" and result["exit_code"] == 37
    assert result["cleanup_confirmed"] and not result["observation_valid"]
    assert "observation_sampler_failed" in result["codes"]
    assert calls.count("owned_backend") == 1 and "generic_backend_zero_args" not in calls
    assert calls[-1] == "close" and "PRIVATE_" not in repr(result)


def test_constructor_close_race_cannot_publish_an_unrevoked_backend(monkeypatch):
    owner = observer._Owner()
    owner.job, owner.process, owner.pid = SimpleNamespace(job=11), 22, 321
    started, release, close_attempted = threading.Event(), threading.Event(), threading.Event()
    cleaned = threading.Event()
    events, errors, created = [], [], []
    native_lock = threading.RLock()

    class ObservedLock:
        def __enter__(self):
            if threading.current_thread().name == "owner-close-race":
                close_attempted.set()
            native_lock.acquire()
            return self

        def __exit__(self, *_args):
            native_lock.release()

    owner._observation_lock = ObservedLock()

    class PausedBackend:
        def __init__(self, **kwargs):
            assert kwargs == {
                "job_handle": 11, "root_process_handle": 22,
                "root_pid": 321, "lifetime_lock": owner._observation_lock,
            }
            events.append("constructor_enter")
            started.set()
            assert release.wait(5)
            events.append("constructor_exit")
            created.append(self)

        def revoke(self):
            events.append("revoke")

        def close(self):
            events.append("backend_close")
            return True

    def super_close(self, grace):
        assert grace == 2.0
        # A different thread must acquire the lifetime lock while exact owned
        # process termination runs. The close path may not keep that lock held.
        lock_available = threading.Event()

        def check_lock():
            with self._observation_lock:
                lock_available.set()

        checker = threading.Thread(target=check_lock, daemon=True)
        checker.start()
        assert lock_available.wait(5)
        checker.join(5)
        assert not checker.is_alive()
        events.append("super_close")
        cleaned.set()

    def run(action):
        try:
            action()
        except BaseException as error:
            errors.append(error)

    monkeypatch.setattr(observer, "_OwnedWindowsJobBackend", PausedBackend)
    monkeypatch.setattr(observer.envelope._OwnedCommand, "close", super_close)
    monkeypatch.setattr(observer.envelope, "_unreaped_commands", [])
    constructor = threading.Thread(target=lambda: run(owner._observation_backend), daemon=True)
    closer = threading.Thread(target=lambda: run(lambda: owner.close(2.0)), name="owner-close-race", daemon=True)
    constructor.start()
    try:
        assert started.wait(5)
        closer.start()
        assert close_attempted.wait(5)
        assert not cleaned.is_set()
    finally:
        release.set()
        constructor.join(5)
        if closer.ident is not None:
            closer.join(5)
    assert not constructor.is_alive() and not closer.is_alive()
    assert errors == []
    assert events == ["constructor_enter", "constructor_exit", "revoke", "super_close", "backend_close"]
    assert owner._observation_closed and owner._observer_backend is created[0]
    with pytest.raises(observer.ObservationError, match="observation_owner_closed"):
        owner._observation_backend()
    assert len(created) == 1 and not observer.envelope._unreaped_commands


def test_no_backend_creation_after_close_without_an_existing_backend(monkeypatch):
    owner = observer._Owner()
    events = []

    def unexpected_backend(**_kwargs):
        raise AssertionError("a closed owner must never construct an observer")

    monkeypatch.setattr(observer, "_OwnedWindowsJobBackend", unexpected_backend)
    monkeypatch.setattr(observer.envelope._OwnedCommand, "close", lambda self, grace: events.append("super_close"))
    owner.close(2.0)
    with pytest.raises(observer.ObservationError, match="observation_owner_closed"):
        owner._observation_backend()
    assert events == ["super_close"] and owner._observer_backend is None


@pytest.mark.parametrize("fault", ["revoke", "close-false", "close-throw"])
def test_backend_cleanup_fault_keeps_super_cleanup_and_owner_for_retry(monkeypatch, fault):
    owner = observer._Owner()
    owner.job, owner.process, owner.pid = SimpleNamespace(job=11), 22, 321
    events = []

    class Backend:
        def __init__(self, **_kwargs):
            self.failed = False

        def revoke(self):
            events.append("revoke")

        def close(self):
            events.append("backend_close")
            return True

    class FaultyBackend(Backend):
        def revoke(self):
            super().revoke()
            if fault == "revoke" and not self.failed:
                self.failed = True
                raise OSError("PRIVATE_REVOKE_DETAIL")

        def close(self):
            super().close()
            if fault in {"close-false", "close-throw"} and not self.failed:
                self.failed = True
                if fault == "close-throw":
                    raise OSError("PRIVATE_CLOSE_DETAIL")
                return False
            return True

    def super_close(self, grace):
        assert grace == 2.0
        events.append("super_close")
        if self in observer.envelope._unreaped_commands:
            observer.envelope._unreaped_commands.remove(self)

    monkeypatch.setattr(observer, "_OwnedWindowsJobBackend", FaultyBackend)
    monkeypatch.setattr(observer.envelope._OwnedCommand, "close", super_close)
    monkeypatch.setattr(observer.envelope, "_unreaped_commands", [])
    backend = owner._observation_backend()
    with pytest.raises(observer.ObservationError, match="^observation_cleanup_failed$"):
        owner.close(2.0)
    assert events == ["revoke", "super_close", "backend_close"]
    assert observer.envelope._unreaped_commands == [owner]
    assert owner._observer_backend is backend and owner._observation_closed
    with pytest.raises(observer.ObservationError, match="observation_owner_closed"):
        owner._observation_backend()
    owner.close(2.0)
    assert events == ["revoke", "super_close", "backend_close"] * 2
    assert not observer.envelope._unreaped_commands


def _wait_for_file(path: Path, owner=None) -> dict[str, int]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if path.is_file():
            # The file has its name a moment before the writer's rename lets others open it.
            with suppress(PermissionError):
                return json.loads(path.read_text(encoding="utf-8"))
        if owner is not None:
            assert owner.wait(0) is None, "owned fixture root exited before publishing its ready file"
        time.sleep(0.01)
    raise AssertionError("owned fixture did not publish its ready file")


def _write_staged_family_script(directory: Path) -> Path:
    script = directory / "owned_family.py"
    script.write_text(
        "import json,os,pathlib,subprocess,sys,time\n"
        "root=pathlib.Path(sys.argv[1])\n"
        "def publish(name,payload):\n"
        "    pending=root/(name+'.pending')\n"
        "    pending.write_text(json.dumps(payload),encoding='utf-8')\n"
        "    pending.replace(root/name)\n"
        "def spawn():\n"
        "    return subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(30)'],"
        "creationflags=subprocess.DETACHED_PROCESS,stdin=subprocess.DEVNULL,"
        "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
        "first=spawn()\n"
        "publish('first.json',{'root':os.getpid(),'root_parent':os.getppid(),'first':first.pid})\n"
        "deadline=time.monotonic()+30\n"
        "while not (root/'second.request').exists() and time.monotonic()<deadline:time.sleep(.01)\n"
        "if time.monotonic()<deadline:\n"
        "    second=spawn()\n"
        "    publish('second.json',{'second':second.pid})\n"
        "    while not (root/'exit.request').exists() and time.monotonic()<deadline:time.sleep(.01)\n",
        encoding="utf-8",
    )
    return script


@pytest.fixture
def owned_native_family(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows exact owned-Job native contract")
    owner = observer._Owner()
    backend = None
    try:
        owner.setup()
        script = _write_staged_family_script(tmp_path)
        # Use the base interpreter so the controlled family has no venv launcher.
        executable = getattr(sys, "_base_executable", sys.executable)
        owner.launch((executable, "-I", str(script), str(tmp_path)), environment=dict(os.environ), cwd=tmp_path)
        backend = owner._observation_backend()
        assert owner._observation_backend() is backend
        enumerations: list[frozenset[int]] = []
        enumerate_parents = backend._api.enumerate_parents

        def counted_enumeration(needed_pids):
            enumerations.append(frozenset(needed_pids))
            return enumerate_parents(needed_pids)

        monkeypatch.setattr(backend._api, "enumerate_parents", counted_enumeration)
        suspended = backend.snapshot(owner.pid, {})
        assert suspended.complete and len(suspended.processes) == 1
        root = suspended.processes[0]
        assert root.pid == owner.pid and root.parent_pid == os.getpid()
        assert root.birth_id == backend._root_birth and root.birth_id > 0
        assert enumerations == [frozenset({owner.pid})]
        owner.resume()
        family = _wait_for_file(tmp_path / "first.json", owner)
        assert family["root"] == owner.pid and family["root_parent"] == os.getpid()
        yield owner, backend, family, enumerations
    finally:
        owner.close(2.0)
        if backend is not None:
            assert backend.close()
        assert not observer._UNREAPED and not observer.envelope._unreaped_commands


def test_native_job_members_keep_real_parent_birth_and_reuse_parent_cache(owned_native_family, tmp_path):
    owner, backend, family, enumerations = owned_native_family
    first = backend.snapshot(owner.pid, {owner.pid: backend._root_birth})
    assert first.complete
    points = {point.pid: point for point in first.processes}
    assert set(points) == set(backend._api.job_pids(owner.job.job)) == {owner.pid, family["first"]}
    assert points[family["first"]].parent_pid == owner.pid
    assert points[owner.pid].parent_pid == os.getpid()
    assert all(point.birth_id > 0 and point.rss_bytes > 0 for point in points.values())
    assert points[owner.pid].birth_id <= points[family["first"]].birth_id
    assert enumerations == [frozenset({owner.pid}), frozenset({family["first"]})]
    tracked = {point.pid: point.birth_id for point in points.values()}
    independent = NativeProcessBackend().snapshot(owner.pid, tracked)
    assert independent.complete
    assert {(point.pid, point.parent_pid, point.birth_id) for point in independent.processes} == {
        (point.pid, point.parent_pid, point.birth_id) for point in first.processes
    }
    for _ in range(3):
        stable = backend.snapshot(owner.pid, tracked)
        assert stable.complete and {point.pid: point.birth_id for point in stable.processes} == tracked
        assert all(backend._parents[(point.pid, point.birth_id)] == point.parent_pid for point in stable.processes)
    assert len(enumerations) == 2
    (tmp_path / "second.request").write_text("go", encoding="utf-8")
    second = _wait_for_file(tmp_path / "second.json", owner)["second"]
    added = backend.snapshot(owner.pid, tracked)
    assert added.complete and {point.pid for point in added.processes} == {*tracked, second}
    assert enumerations[-1] == frozenset({second}) and len(enumerations) == 3
    added_points = {point.pid: point for point in added.processes}
    assert added_points[second].parent_pid == owner.pid
    tracked[second] = added_points[second].birth_id
    for _ in range(3):
        assert backend.snapshot(owner.pid, tracked).complete
    assert len(enumerations) == 3


@pytest.mark.skipif(os.name != "nt", reason="Windows native root-exit and residual Job cleanup")
def test_native_default_observer_keeps_residual_exit_invalid_and_cleans_exact_job(tmp_path, monkeypatch):
    ready = tmp_path / "residual.json"
    script = tmp_path / "residual_root.py"
    script.write_text(
        "import json,os,pathlib,subprocess,sys,time\n"
        "child=subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(30)'],"
        "creationflags=subprocess.DETACHED_PROCESS,stdin=subprocess.DEVNULL,"
        "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
        f"pathlib.Path({str(ready)!r}).write_text(json.dumps({{'root':os.getpid(),'child':child.pid}}),encoding='utf-8')\n"
        "time.sleep(.7)\n", encoding="utf-8",
    )
    backends = []
    samples = []
    original = observer._Owner._observation_backend

    def capture_backend(self):
        backend = original(self)
        backends.append(backend)
        snapshot = backend.snapshot

        def capture_snapshot(root_pid, tracked):
            value = snapshot(root_pid, tracked)
            samples.append(value)
            return value

        monkeypatch.setattr(backend, "snapshot", capture_snapshot)
        return backend

    monkeypatch.setattr(observer._Owner, "_observation_backend", capture_backend)
    executable = getattr(sys, "_base_executable", sys.executable)
    result = observer.observe_process((executable, "-I", str(script)), environment=dict(os.environ), cwd=tmp_path)
    family = _wait_for_file(ready)
    assert len(backends) == 1
    assert any({point.pid for point in sample.processes} == {family["root"], family["child"]}
               for sample in samples)
    assert result["status"] == "process_exited" and result["exit_code"] == 0
    assert result["cleanup_confirmed"] and not result["observation_valid"]
    assert result["active_processes_at_root_exit"] >= 1 and result["residual_tree_at_root_exit"]
    assert "observation_residual_tree_at_root_exit" in result["codes"]
    assert result["memory_limit_bytes"] is result["cpu_limit_seconds"] is result["workload_deadline_seconds"] is None
    # Ownership cleanup is established by the retained Job, never by reopening
    # a potentially reused PID after the owned handles have closed.
    assert not observer._UNREAPED and not observer.envelope._unreaped_commands
    after = backends[0].snapshot(family["root"], {})
    assert not after.complete and after.processes == ()
    assert backends[0].close()
