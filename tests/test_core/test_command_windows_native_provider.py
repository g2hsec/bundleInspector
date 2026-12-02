"""Opt-in native provider acceptance using independently supplied local test pins.

Set BI_WINDOWS_NATIVE_PROVIDER and BI_WINDOWS_NATIVE_SHA256 to a previously
built native/windows_host/launcher.c binary. No compiler/download or trusted
installation is performed by these tests. The pins establish local test trust,
not production deployment acceptance.
"""

from __future__ import annotations

import ctypes as ct
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows provider")


_PROBE = r'''
import ctypes as ct
import json
import os
from pathlib import Path
import subprocess
import sys
import time

api = ct.WinDLL("kernel32", use_last_error=True)
api.GetCurrentProcess.restype = ct.c_void_p
api.IsProcessInJob.argtypes = [ct.c_void_p, ct.c_void_p, ct.POINTER(ct.c_int32)]
api.IsProcessInJob.restype = ct.c_int32
member = ct.c_int32()
assert api.IsProcessInJob(api.GetCurrentProcess(), None, ct.byref(member))
assert member.value == 1

from bundleInspector.core import command_host_windows as host
from bundleInspector.core.command_host_boundary import HostBoundaryError

def option(name):
    return sys.argv[sys.argv.index(name) + 1]

channel = int(option("--host-windows-channel"))
limit = int(option("--memory-limit-mib")) * 1024 * 1024
mode = os.environ["BI_NATIVE_CASE"]
result = {"pid": os.getpid(), "first_in_job": bool(member.value), "mode": mode}
destination = Path(os.environ["BI_NATIVE_RESULT"])
def publish():
    destination.write_text(json.dumps(result), encoding="utf-8")

if mode in ("bad_magic", "partial"):
    native = host._Native()
    native.adopt_channel(channel, [])
    data = b"x" if mode == "partial" else b"x" * 24
    assert native.write(channel, data) == len(data)
    publish()
    time.sleep(30)
    raise AssertionError("provider did not reject malformed frame")

pin = option("--host-windows-sha256")
if mode == "bad_pin":
    try:
        host.verify_windows_host_boundary(option("--host-windows-provider"), "0" * 64,
                                          limit, channel_handle=channel)
    except HostBoundaryError:
        result["pin_rejected"] = True
        publish()
        raise SystemExit(7)
    raise AssertionError("bad provider pin accepted")

boundary = host.verify_windows_host_boundary(option("--host-windows-provider"), pin,
                                             limit, channel_handle=channel)
result.update(backend=boundary.backend, limit=boundary.limit_bytes,
              peak=boundary.observed_peak_bytes(),
              provider_pid=boundary._identity.provider_pid,
              child_creation=boundary._identity.child_created,
              provider_creation=boundary._identity.provider_created)
boundary.check()
if mode == "replay":
    frame = host._REQUEST.pack(host._REQUEST_MAGIC, 1, 123)
    assert boundary._native.write(channel, frame) == len(frame)
    publish()
    time.sleep(30)
    raise AssertionError("provider accepted replayed sequence")
if mode == "cap":
    api.VirtualAlloc.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_uint32, ct.c_uint32]
    api.VirtualAlloc.restype = ct.c_void_p
    api.VirtualFree.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_uint32]
    api.VirtualFree.restype = ct.c_int32
    allocation = api.VirtualAlloc(None, 64 * 1024 * 1024, 0x3000, 4)
    assert allocation
    try:
        boundary.check()
        result["peak_after_commit"] = boundary.observed_peak_bytes()
        assert result["peak_after_commit"] >= 64 * 1024 * 1024
        assert result["peak_after_commit"] > result["peak"]
    finally:
        assert api.VirtualFree(allocation, 0, 0x8000)
    allocation = api.VirtualAlloc(None, limit * 2, 0x3000, 4)
    assert not allocation, "Job cap allowed oversized commit"
    result["oversized_commit_error"] = ct.get_last_error()
    assert result["oversized_commit_error"] != 0
    # Windows may include the rejected charge in its Job peak. The adapter
    # deliberately treats a high-water mark beyond 90% as resource_limit.
    try:
        boundary.check()
    except HostBoundaryError as error:
        assert error.status == "resource_limit"
        result["cap_monitor_status"] = error.status
if mode in ("residual", "provider_kill", "control"):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                             creationflags=subprocess.CREATE_NO_WINDOW)
    result["grandchild_pid"] = child.pid
    publish()
    # Parent opens exact process handles before allowing normal completion.
    deadline = time.monotonic() + 10
    while not Path(os.environ["BI_NATIVE_RELEASE"]).exists():
        assert time.monotonic() < deadline
        time.sleep(.01)
    if mode in ("provider_kill", "control"):
        time.sleep(30)
        raise AssertionError("provider death did not terminate Job")
if mode == "handles":
    api.GetProcessHandleCount.argtypes = [ct.c_void_p, ct.POINTER(ct.c_uint32)]
    api.GetProcessHandleCount.restype = ct.c_int32
    def handle_count():
        count = ct.c_uint32()
        assert api.GetProcessHandleCount(api.GetCurrentProcess(), ct.byref(count))
        return count.value
    result["handles_before_checks"] = handle_count()
    for _ in range(64):
        boundary.check()
    result["handles_after_checks"] = handle_count()
    assert result["handles_after_checks"] == result["handles_before_checks"]
    owned_count = len(boundary._handles)
boundary.close()
if mode == "handles":
    result["handles_after_close"] = handle_count()
    assert result["handles_after_close"] <= result["handles_after_checks"] - owned_count
time.sleep(.1)
result["after_channel_close"] = True
result["tail"] = sys.argv[sys.argv.index("--") + 1:]
publish()
'''


@pytest.fixture(scope="module")
def provider():
    path = os.environ.get("BI_WINDOWS_NATIVE_PROVIDER")
    digest = os.environ.get("BI_WINDOWS_NATIVE_SHA256")
    if not path or not digest:
        pytest.skip("independent native provider path and SHA-256 are required")
    binary = Path(path).resolve(strict=True)
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
    return binary, digest


def _arguments(provider, tail, limit=128):
    binary, digest = provider
    return [str(binary), "--memory-limit-mib", str(limit), "--provider-path", str(binary),
            "--provider-sha256", digest, "--python", sys._base_executable, "--", *tail]


def _wait_file(path, process, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        assert process.poll() is None, "provider exited before child evidence"
        time.sleep(.01)
    pytest.fail("native child evidence timed out")


def _process_handle(pid):
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.OpenProcess.argtypes = [ct.c_uint32, ct.c_int32, ct.c_uint32]
    api.OpenProcess.restype = ct.c_void_p
    api.WaitForSingleObject.argtypes = [ct.c_void_p, ct.c_uint32]
    api.WaitForSingleObject.restype = ct.c_uint32
    api.CloseHandle.argtypes = [ct.c_void_p]
    api.CloseHandle.restype = ct.c_int32
    handle = api.OpenProcess(0x100000, False, pid)
    assert handle, f"cannot pin owned process {pid}"
    return api, handle


def _probe_environment(tmp_path, mode):
    package = tmp_path / "probe" / "bundleInspector"
    package.mkdir(parents=True)
    source = Path(__file__).resolve().parents[2] / "src" / "bundleInspector"
    (package / "__init__.py").write_text(f"__path__.append({str(source)!r})\n", encoding="utf-8")
    (package / "__main__.py").write_text(_PROBE, encoding="utf-8")
    result_path, release = tmp_path / "result.json", tmp_path / "release"
    environment = os.environ.copy()
    environment.update(PYTHONPATH=os.pathsep.join((str(package.parent), str(Path(sys.prefix) / "Lib/site-packages"))), BI_NATIVE_CASE=mode,
                       BI_NATIVE_RESULT=str(result_path), BI_NATIVE_RELEASE=str(release))
    return environment, result_path, release


@pytest.mark.parametrize("mode", ["normal", "cap", "residual", "provider_kill", "control", "handles",
                                  "bad_magic", "partial", "replay", "bad_pin"])
def test_native_provider_protocol_and_job_lifetime(provider, tmp_path, mode):
    environment, result_path, release = _probe_environment(tmp_path, mode)
    tail = ["--job-id", "native-probe", "--status", str(tmp_path / "unused.json"),
            "--", "analyze", "space path", 'quote"inside', "trailing\\", ""]
    handles = []
    started = time.monotonic()
    startup = subprocess.STARTUPINFO()
    startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0  # Hidden even when creating a separate test console.
    with (tmp_path / "stdout").open("wb") as stdout, (tmp_path / "stderr").open("wb") as stderr:
        process = subprocess.Popen(_arguments(provider, tail), cwd=tmp_path, env=environment,
                                   stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                   startupinfo=startup,
                                   creationflags=subprocess.CREATE_NEW_CONSOLE if mode == "control" else subprocess.CREATE_NO_WINDOW)
        try:
            if mode in ("residual", "provider_kill", "control"):
                early = _wait_file(result_path, process)
                handles = [_process_handle(early[name]) for name in ("pid", "grandchild_pid")]
                release.touch()
                if mode == "provider_kill":
                    process.kill()  # Exact owned provider; last Job handle closure kills its tree.
                elif mode == "control":
                    signal = subprocess.run([
                        sys._base_executable, "-c",
                        "import ctypes as c,sys,time; a=c.WinDLL('kernel32',use_last_error=True); "
                        "a.FreeConsole(); "
                        "assert a.AttachConsole(int(sys.argv[1])), ('attach',c.get_last_error()); "
                        "handler=c.WINFUNCTYPE(c.c_int32,c.c_uint32)(lambda event: 1); "
                        "assert a.SetConsoleCtrlHandler(handler,True); "
                        "assert a.GenerateConsoleCtrlEvent(1,0), ('signal',c.get_last_error()); time.sleep(.1); "
                        "assert a.FreeConsole(), ('detach',c.get_last_error())", str(process.pid)],
                        capture_output=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
                    assert signal.returncode == 0, signal.stderr
            code = process.wait(timeout=15)
            for api, handle in handles:
                assert api.WaitForSingleObject(handle, 5000) == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            for api, handle in handles:
                assert api.WaitForSingleObject(handle, 5000) == 0
                assert api.CloseHandle(handle)
    assert result_path.exists(), (tmp_path / "stderr").read_text()
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert result["first_in_job"] is True
    if mode in ("bad_magic", "partial", "replay"):
        assert code == 1
        assert "command_windows_host_monitor_failed" in (tmp_path / "stderr").read_text()
        if mode == "partial":
            assert 1.5 <= time.monotonic() - started < 10
    elif mode == "bad_pin":
        assert code == 7 and result["pin_rejected"]
    elif mode == "provider_kill":
        assert code != 0
    elif mode == "control":
        assert code == 130 and "command_windows_host_cancelled" in (tmp_path / "stderr").read_text()
    else:
        assert code == 0, (tmp_path / "stderr").read_text()
        assert result["backend"] == "windows-native-host"
        assert 0 < result["peak"] < result["limit"] == 128 * 1024 * 1024
        assert result["provider_pid"] == process.pid
        assert 0 < result["provider_creation"] <= result["child_creation"]
        assert result["after_channel_close"] is True
        assert result["tail"] == tail[tail.index("--") + 1:]


def test_native_provider_inside_existing_owned_job(provider, tmp_path, monkeypatch):
    from bundleInspector.core.command_envelope import run_command

    environment, result_path, _release = _probe_environment(tmp_path, "normal")
    for key in ("PYTHONPATH", "BI_NATIVE_CASE", "BI_NATIVE_RESULT", "BI_NATIVE_RELEASE"):
        monkeypatch.setenv(key, environment[key])
    tail = ["--job-id", "nested-native", "--status", str(tmp_path / "unused"), "--", "analyze", "input"]
    outcome = run_command(tuple(_arguments(provider, tail)), 256 * 1024 * 1024, timeout_s=15)
    assert outcome.status == "process_exited" and outcome.exit_code == 0 and outcome.cleanup_confirmed
    record = json.loads(result_path.read_text(encoding="utf-8"))
    assert record["first_in_job"] and record["after_channel_close"]
    assert record["limit"] == 128 * 1024 * 1024
    assert outcome.peak_committed_bytes >= record["peak"]


def test_native_provider_rejects_interpreter_redirector(provider, tmp_path):
    if Path(sys.executable).resolve() == Path(sys._base_executable).resolve():
        pytest.skip("test runner does not use a virtual-environment redirector")
    environment, result_path, _release = _probe_environment(tmp_path, "normal")
    arguments = _arguments(provider, ["--job-id", "redirector", "--status", str(tmp_path / "unused"),
                                      "--", "analyze", "input"])
    arguments[arguments.index("--python") + 1] = sys.executable
    result = subprocess.run(arguments, env=environment, cwd=tmp_path, capture_output=True,
                            stdin=subprocess.DEVNULL, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
    assert result.returncode == 1
    assert b"command_memory_limit_unavailable" in result.stderr and not result_path.exists()


def test_native_provider_runs_actual_bounded_cli(provider, tmp_path):
    source = tmp_path / "input.js"
    source.write_text("fetch('/api/native-host-acceptance');", encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"cache_dir": str(tmp_path / "cache"),
                                 "temp_dir": str(tmp_path / "temp"),
                                 "performance": {"execution": "isolated", "workers": 1,
                                                 "worker_memory_limit_mib": 512}}), encoding="utf-8")
    status, report = tmp_path / "status.json", tmp_path / "report.json"
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join((str(Path(__file__).resolve().parents[2] / "src"),
                                               str(Path(sys.prefix) / "Lib/site-packages")))
    result = subprocess.run(_arguments(provider, ["--job-id", "native-host-cli", "--status", str(status),
                                                 "--", "analyze", str(source), "--config", str(config),
                                                 "--format", "json", "--output", str(report), "--quiet"], 1024),
                            cwd=tmp_path, env=environment, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=40, creationflags=subprocess.CREATE_NO_WINDOW)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    record = json.loads(status.read_text(encoding="utf-8"))
    assert record["status"] == "process_exited" and record["exit_code"] == 0
    assert record["host_boundary_backend"] == "windows-native-host"
    assert record["cleanup_confirmed"] is True
    assert 0 < record["host_peak_memory_bytes"] < record["host_memory_limit_bytes"] == 1024 * 1024 * 1024
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["job_id"] == "native-host-cli" and document["findings"]


@pytest.mark.parametrize("flags", [0, 8, 1, 4, 5, 9, 12, 16])
def test_native_pipe_client_flags_accept_local_only_and_reject_other_bits(flags):
    from bundleInspector.core import command_host_windows as host

    calls = []
    class API:
        def GetFileType(self, handle):
            return 3

        def GetNamedPipeInfo(self, handle, output, *args):
            output._obj.value = flags
            return True

        def SetHandleInformation(self, handle, mask, value):
            calls.append(("inherit", mask, value))
            return True

        def SetNamedPipeHandleState(self, handle, mode, *args):
            calls.append(("mode", mode._obj.value))
            return True

    native = object.__new__(host._Native)
    native.api = API()
    owned = []
    if flags in (0, 8):
        native.adopt_channel(77, owned)
        assert owned == [77] and calls == [("inherit", 1, 0), ("mode", 1)]
    else:
        with pytest.raises(OSError, match="channel_invalid"):
            native.adopt_channel(77, owned)
        assert not owned and not calls
