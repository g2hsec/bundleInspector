"""One frozen local diagnostic inside an owned Windows command memory boundary.

The supervisor is outside the boundary. Optional profiling changes execution cost; this
is neither a performance comparison nor a quality or release acceptance run.
"""

from __future__ import annotations

import argparse
import copy
import cProfile
import ipaddress
import math
import os
import pstats
import re
import sys
import threading
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path

from bundleInspector.core.command_envelope import (
    COMMAND_OUTCOME_CODES,
    COMMAND_OUTCOME_STATUSES,
    run_command,
)
from scripts.benchmark_observability import _digest, _file_digest, _identity
from scripts.benchmark_real_corpus import _corpus, _environment, _observation, _read_json, _save

_ROOT = Path(__file__).resolve().parents[1]
_PRIVATE_KEYS = {
    "schema", "manifest", "corpus_root", "manifest_sha256", "config_sha256",
    "environment_sha256", "launch_environment_sha256", "identity", "stack_delay_seconds",
    "profile_enabled",
}
_MAX_PROFILE_BYTES = 16 * 1024 * 1024
_MAX_STACK_BYTES = 4 * 1024 * 1024
_STACK_SAMPLE_BYTES = 128 * 1024
_STACK_SAMPLE_THREADS = 32
_STACK_SAMPLE_FRAMES = 100
_STACK_SAMPLER_JOIN_SECONDS = 2.0
_CHILD_FAILURE_CODES = {
    "profile_child_plan_invalid", "profile_child_config_invalid",
    "profile_child_manifest_changed", "profile_child_config_changed",
    "profile_child_environment_changed", "profile_child_identity_changed",
    "profile_child_failed",
    "profile_stack_sampler_failed", "profile_stack_sampler_cleanup_failed",
}


def _profile_environment(temp):
    environment = _environment(temp)
    # Windows CRT mutation removes empty values from the native environment
    # although Python retains the dictionary entries. CreateProcess inherits
    # the native environment, so freeze precisely that representation.
    if sys.platform == "win32":
        environment = {name: value for name, value in environment.items() if value != ""}
    return environment


def _expected_child_environment(environment):
    expected = dict(environment)
    if sys.platform == "win32" and sys.prefix != sys.base_prefix:
        prefix = Path(sys.prefix).resolve(strict=True)
        executable = Path(sys.executable).resolve(strict=True)
        # The observed Windows venv redirector adds this exact base prefix
        # before starting Python. Bind that addition instead of ignoring it.
        if (executable.parent == prefix / "Scripts"
                and executable.name.casefold() in {"python.exe", "pythonw.exe"}):
            expected["PYTHONHOME"] = sys.base_prefix
    return expected


@contextmanager
def _child_environment(environment):
    # This diagnostic is deliberately single-threaded in its supervisor.
    if threading.active_count() != 1:
        raise ValueError("profile_supervisor_threads_present")
    previous = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(environment)
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)


def _local_address(address):
    if type(address) is tuple and address:
        address = address[0]
    if type(address) is not str:
        return False
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _network_guard(event, arguments):
    """A child-only Python audit guard; not an OS network sandbox."""
    if event in {"socket.connect", "socket.sendto"}:
        address = arguments[-1] if arguments else None
    elif event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
                   "socket.getnameinfo"}:
        address = arguments[0] if arguments else None
    else:
        return
    if not _local_address(address):
        raise RuntimeError("profile_external_network_denied")


def _effective_config(config, private):
    config = copy.deepcopy(config)
    performance = config.setdefault("performance", {})
    rules = config.setdefault("rules", {})
    output = config.setdefault("output", {})
    if any(type(value) is not dict for value in (performance, rules, output)):
        raise ValueError("profile_config_invalid")
    if rules.get("custom_rules_file") is not None or performance.get("admission_profile") is not None:
        raise ValueError("profile_external_configuration_unsupported")
    performance.update(execution="legacy", workers=1)
    config.update(cache_dir=str(private / "cache"), temp_dir=str(private / "temp"),
                  job_id="real-corpus-profile", resume=False, quiet=True, verbose=False)
    output.update(output_file=None, output_dir=None)
    return config


def _private_plan(path):
    path = Path(path).resolve(strict=True)
    plan = _read_json(path, 1024 * 1024)
    if (set(plan) != _PRIVATE_KEYS or plan.get("schema") != "LocalRealCorpusProfileChild/v1"
            or path.name != "child-plan.json" or path.parent.name != "private"
            or type(plan["profile_enabled"]) is not bool
            or type(plan["stack_delay_seconds"]) not in (int, float)
            or not math.isfinite(plan["stack_delay_seconds"])
            or not 0 < plan["stack_delay_seconds"] <= 90):
        raise ValueError("profile_child_plan_invalid")
    for key in ("manifest_sha256", "config_sha256", "environment_sha256", "launch_environment_sha256"):
        if type(plan[key]) is not str or not re.fullmatch(r"[0-9a-f]{64}", plan[key]):
            raise ValueError("profile_child_plan_invalid")
    for key in ("manifest", "corpus_root"):
        if type(plan[key]) is not str or not Path(plan[key]).is_absolute():
            raise ValueError("profile_child_plan_invalid")
    private = path.parent
    config_path = private / "config.json"
    config = _read_json(config_path, 1024 * 1024)
    if config != _effective_config(config, private):
        raise ValueError("profile_child_config_invalid")
    paths, manifest_digest = _corpus(plan["manifest"], plan["corpus_root"])
    if manifest_digest != plan["manifest_sha256"]:
        raise ValueError("profile_child_manifest_changed")
    if _file_digest(config_path) != plan["config_sha256"]:
        raise ValueError("profile_child_config_changed")
    if _digest(dict(os.environ)) != plan["environment_sha256"]:
        raise ValueError("profile_child_environment_changed")
    if _identity(paths, config) != plan["identity"]:
        raise ValueError("profile_child_identity_changed")
    return private, plan, paths


def _record_child_failure(path, error):
    try:
        path = Path(path).resolve(strict=True)
        if (path.name != "child-plan.json" or path.parent.name != "private"
                or _read_json(path, 1024 * 1024).get("schema") != "LocalRealCorpusProfileChild/v1"):
            return
        code = str(error) if type(error) is ValueError else "profile_child_failed"
        if code not in _CHILD_FAILURE_CODES:
            code = "profile_child_failed"
        _save(path.parent / "child-failure.json", {
            "schema": "LocalRealCorpusProfileChildFailure/v1", "code": code,
        })
    except (OSError, ValueError, TypeError):
        pass


def _child_failure_observation(private):
    path = private / "child-failure.json"
    try:
        if not path.exists():
            return {"status": "missing", "code": None}
        value = _read_json(path, 1024)
        if (set(value) != {"schema", "code"}
                or value["schema"] != "LocalRealCorpusProfileChildFailure/v1"
                or type(value["code"]) is not str or value["code"] not in _CHILD_FAILURE_CODES):
            return {"status": "invalid", "code": None}
        return {"status": "present", "code": value["code"]}
    except (OSError, ValueError, TypeError):
        return {"status": "invalid", "code": None}


def _bounded_python_stack(cancel):
    """Copy bounded frame metadata through Python's GIL-managed frame API.

    Strong references keep frames alive while their metadata is copied. This is
    a best-effort observation, not an atomic snapshot across running threads.
    No source lines, locals, exception values, or linecache lookups are used.
    """
    if cancel.is_set():
        return b""
    frames = sys._current_frames()
    pinned = []
    selected = []
    output = bytearray()
    marker = b"... stack output limit\n"
    limit = max(0, _STACK_SAMPLE_BYTES - len(marker))

    def append(line):
        encoded = line.encode("ascii", "backslashreplace")
        if len(encoded) > limit - len(output):
            output.extend(marker[:max(0, _STACK_SAMPLE_BYTES - len(output))])
            return False
        output.extend(encoded)
        return True

    def field(value, size):
        return ascii(value[:size] + ("..." if len(value) > size else ""))

    try:
        if not append("Python stack sample (most recent call first; metadata only)\n"):
            return bytes(output)
        # Prefer the analysis/main thread when a process has more threads than
        # the fixed observation budget. The sampler itself adds no useful stack.
        main = threading.main_thread().ident
        own = threading.get_ident()
        if main in frames and main != own:
            selected.append((main, frames[main]))
        for identity, frame in frames.items():
            if identity in (main, own):
                continue
            if len(selected) >= _STACK_SAMPLE_THREADS:
                break
            selected.append((identity, frame))
        for identity, frame in selected:
            if cancel.is_set():
                return b""
            if not append(f"Thread {identity}:\n"):
                break
            for _ in range(_STACK_SAMPLE_FRAMES):
                if frame is None:
                    break
                if cancel.is_set():
                    return b""
                pinned.append(frame)
                code = frame.f_code
                if not append(
                    f"  File {field(code.co_filename, 512)}, line {frame.f_lineno}, "
                    f"in {field(code.co_name, 128)}\n"
                ):
                    return bytes(output)
                frame = frame.f_back
            if frame is not None and not append("  ... frame limit\n"):
                break
        if len(frames) - int(own in frames) > len(selected):
            append("... thread limit\n")
        return bytes(output)
    finally:
        # A current-frames snapshot includes this worker's own frame; release
        # it explicitly instead of leaving a frame/snapshot reference cycle.
        frames.clear()
        pinned.clear()
        selected.clear()


class _PythonStackSampler:
    """One cancellable Python thread owns the private output descriptor."""

    def __init__(self, path, delay):
        self.path = path
        self.delay = delay
        self.cancel = threading.Event()
        self.ready = threading.Event()
        self.failed = False
        self.thread = threading.Thread(target=self._run, name="local-stack-sampler", daemon=True)

    def _run(self):
        descriptor = None
        try:
            descriptor = os.open(
                self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600,
            )
            self.ready.set()
            if self.cancel.wait(self.delay):
                return
            payload = _bounded_python_stack(self.cancel)
            offset = 0
            while offset < len(payload) and not self.cancel.is_set():
                written = os.write(descriptor, memoryview(payload)[offset:])
                if written <= 0:
                    raise OSError("stack write failed")
                offset += written
        except BaseException:
            # Never let threading.excepthook print private paths or raw errors.
            self.failed = True
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    self.failed = True
            self.ready.set()

    def start(self):
        self.thread.start()
        if not self.ready.wait(_STACK_SAMPLER_JOIN_SECONDS):
            raise ValueError("profile_stack_sampler_failed")
        if self.failed:
            raise ValueError("profile_stack_sampler_failed")

    def close(self):
        self.cancel.set()
        if self.thread.ident is not None:
            self.thread.join(_STACK_SAMPLER_JOIN_SECONDS)
            if self.thread.is_alive():
                # The worker retains sole descriptor ownership. Do not close
                # its descriptor from this thread or risk closing a reused fd.
                raise ValueError("profile_stack_sampler_cleanup_failed")
        if self.failed:
            raise ValueError("profile_stack_sampler_failed")


def _profile_child(path):
    private, plan, paths = _private_plan(path)
    sys.addaudithook(_network_guard)
    profiler = cProfile.Profile() if plan["profile_enabled"] else None
    sampler = _PythonStackSampler(private / "stack.txt", plan["stack_delay_seconds"])
    try:
        sampler.start()
        if profiler is not None:
            profiler.enable()
        from scripts.benchmark_pipeline import run_local_cli_benchmark

        record = run_local_cli_benchmark(
            paths, config_file=private / "config.json", output_dir=private / "benchmark",
            telemetry="diagnostic", memory_observer="isolated",
        )
        return 0 if record["cli"]["exit_code"] == 0 else 1
    finally:
        try:
            if profiler is not None:
                profiler.disable()
        finally:
            sampler.close()
            # Abrupt command termination cannot flush cProfile. Do not infer
            # missing timing from the durable one-shot stack observation.
            if profiler is not None:
                profiler.dump_stats(str(private / "profile.pstats"))


def _integer(value):
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def _seconds(value):
    return (float(value) if type(value) in (int, float) and math.isfinite(value)
            and value >= 0 else None)


def _project_function(key):
    if type(key) is not tuple or len(key) != 3:
        return None
    filename, line, function = key
    if (type(filename) is not str or _integer(line) is None or type(function) is not str
            or not re.fullmatch(r"[A-Za-z_<>][A-Za-z0-9_<>.]{0,127}", function)):
        return None
    path = Path(filename)
    if not path.is_absolute():
        return None
    path = path.resolve()
    if (path.suffix != ".py" or not path.is_file()
            or not any(path.is_relative_to(_ROOT / folder) for folder in ("src", "scripts"))):
        return None
    return {"file": path.relative_to(_ROOT).as_posix(), "line": line, "function": function}


def _profile_projection(path):
    try:
        if not path.is_file():
            return {"status": "missing", "functions": []}
        if path.stat().st_size > _MAX_PROFILE_BYTES:
            return {"status": "oversized", "functions": []}
        with open(os.devnull, "w", encoding="utf-8") as quiet:
            stats = pstats.Stats(str(path), stream=quiet)
        rows = []
        for key, value in stats.stats.items():
            function = _project_function(key)
            if function is None or type(value) is not tuple or len(value) != 5:
                continue
            primitive, total, own, cumulative, _callers = value
            if (_integer(primitive) is None or _integer(total) is None
                    or _seconds(own) is None or _seconds(cumulative) is None):
                continue
            rows.append({**function, "primitive_calls": primitive, "total_calls": total,
                         "self_seconds": _seconds(own), "cumulative_seconds": _seconds(cumulative)})
        rows.sort(key=lambda row: (-row["cumulative_seconds"], row["file"], row["line"]))
        return {"status": "present", "functions": rows[:20],
                "project_function_count": len(rows),
                "total_calls": _integer(stats.total_calls),
                "primitive_calls": _integer(stats.prim_calls),
                "total_self_seconds": _seconds(stats.total_tt)}
    except (OSError, ValueError, TypeError, EOFError):
        return {"status": "invalid", "functions": []}


def _stack_observation(path):
    try:
        size = path.stat().st_size
        return {"status": "present" if 0 < size <= _MAX_STACK_BYTES else "empty" if size == 0 else "oversized",
                "bytes": size}
    except OSError:
        return {"status": "missing", "bytes": None}


def _outcome_projection(outcome):
    return {
        "status": outcome.status if outcome.status in COMMAND_OUTCOME_STATUSES else "unobserved",
        "code": outcome.code if outcome.code in COMMAND_OUTCOME_CODES else None,
        "exit_code": outcome.exit_code if type(outcome.exit_code) is int else None,
        "cleanup_confirmed": outcome.cleanup_confirmed is True,
        "backend": "windows-job-object",
        "memory_metric": "committed_bytes",
        "peak_committed_bytes": _integer(outcome.peak_committed_bytes),
    }


def run_profile(manifest_path, *, config_file, output_dir, corpus_root=None,
                deadline=120, memory_limit_mib=4096, profile_enabled=True):
    if (sys.platform != "win32" or type(deadline) is not int or not 1 <= deadline <= 600
            or type(memory_limit_mib) is not int or not 1 <= memory_limit_mib <= 4096
            or type(profile_enabled) is not bool
            or threading.active_count() != 1):
        raise ValueError("profile_policy_unsupported")
    manifest_path, config_file = Path(manifest_path).resolve(strict=True), Path(config_file).resolve(strict=True)
    root = manifest_path.parent if corpus_root is None else Path(corpus_root).resolve(strict=True)
    paths, manifest_digest = _corpus(manifest_path, root)
    source_config_hash = _file_digest(config_file)
    output = Path(output_dir).resolve()
    private = output / "private"
    config = _effective_config(_read_json(config_file, 1024 * 1024), private)
    identity = _identity(paths, config)
    environment = _profile_environment(private / "temp")
    output.mkdir(parents=True, exist_ok=False)
    private.mkdir(mode=0o700)
    (private / "temp").mkdir(mode=0o700)
    _save(private / "config.json", config)
    child_plan = {
        "schema": "LocalRealCorpusProfileChild/v1", "manifest": str(manifest_path),
        "corpus_root": str(root), "manifest_sha256": manifest_digest,
        "config_sha256": _file_digest(private / "config.json"),
        "environment_sha256": _digest(_expected_child_environment(environment)),
        "launch_environment_sha256": _digest(environment), "identity": identity,
        "stack_delay_seconds": min(90.0, deadline * 0.75),
        "profile_enabled": profile_enabled,
    }
    child_plan_path = private / "child-plan.json"
    _save(child_plan_path, child_plan)
    child_plan_hash = _file_digest(child_plan_path)
    plan = {
        "schema": "LocalRealCorpusProfilePlan/v1", "identity": identity,
        "corpus_manifest_sha256": manifest_digest, "source_config_sha256": source_config_hash,
        "config_sha256": child_plan["config_sha256"],
        "environment_sha256": child_plan["environment_sha256"],
        "launch_environment_sha256": child_plan["launch_environment_sha256"],
        "child_plan_sha256": child_plan_hash,
        "deadline_seconds": deadline, "memory_limit_bytes": memory_limit_mib * 1024 * 1024,
        "stack_delay_seconds": child_plan["stack_delay_seconds"], "stack_dump_count": 1,
        "profile_enabled": profile_enabled,
        "execution": "legacy", "workers": 1, "telemetry": "diagnostic",
        "memory_observer": "isolated", "profile": "fresh_process_fresh_application_cache_not_cold_os_cache",
        "enforcement_scope": "owned_child_tree_including_observer_excludes_supervisor",
        "network_guard": "python_audit_external_socket_denial_not_os_sandbox",
        "environment_policy": "windows_native_nonempty_values_with_frozen_venv_pythonhome",
        "semantic_parity": "NOT_ESTABLISHED", "reference_gate_eligible": False,
    }
    _save(output / "plan.json", plan)

    def unchanged():
        try:
            return (_file_digest(manifest_path) == manifest_digest
                    and _file_digest(config_file) == source_config_hash
                    and _file_digest(private / "config.json") == child_plan["config_sha256"]
                    and _file_digest(child_plan_path) == child_plan_hash
                    and _digest(environment) == child_plan["launch_environment_sha256"]
                    and _digest(_expected_child_environment(environment)) == child_plan["environment_sha256"]
                    and _identity(paths, config) == identity)
        except (OSError, ValueError):
            return False

    outcome = {"status": "not_started", "code": "frozen_identity_changed", "exit_code": None,
               "cleanup_confirmed": True, "backend": "windows-job-object",
               "memory_metric": "committed_bytes", "peak_committed_bytes": None}
    if unchanged():
        try:
            with _child_environment(environment):
                outcome = _outcome_projection(run_command(
                    (sys.executable, "-B", "-m", "scripts.profile_real_corpus", "--child", str(child_plan_path)),
                    plan["memory_limit_bytes"], timeout_s=deadline,
                ))
        except (Exception, KeyboardInterrupt):
            outcome.update(status="unobserved", code="profile_backend_failed", cleanup_confirmed=False)
    identity_matches = unchanged()
    observed = _observation(private)
    profile = ({"status": "disabled", "functions": []} if not profile_enabled
               else _profile_projection(private / "profile.pstats") if outcome["status"] == "process_exited"
               else {"status": "unobserved", "functions": []})
    normal_exit = outcome["status"] == "process_exited" and outcome["exit_code"] == 0
    complete = (normal_exit and outcome["cleanup_confirmed"] and identity_matches
                and observed is not None and observed["native_analysis_complete"]
                and all(value == "completed" for value in observed["terminal"].values())
                and observed["observer_cleanup_confirmed"] and observed["runner_code_count"] == 0)
    result = {
        "schema": "LocalRealCorpusProfile/v1", "plan_sha256": _digest(plan), "outcome": outcome,
        "censored": outcome["status"] in {"timed_out", "resource_limit", "cancelled"},
        "identity_matches": identity_matches, "analysis_complete": bool(complete),
        "observation": observed, "stack": _stack_observation(private / "stack.txt"),
        "child_failure": _child_failure_observation(private),
        "profile": profile,
        "profile_enabled": profile_enabled,
        "profile_usable": bool(normal_exit and outcome["cleanup_confirmed"] and identity_matches
                               and profile["status"] == "present"),
        "timing_semantics": (
            "cProfile changes cost; cumulative function durations overlap; main child thread only"
            if profile_enabled else "cProfile disabled; diagnostic telemetry and isolated memory sampling remain enabled"
        ),
        "memory_semantics": "job committed bytes include observer; sampled RSS excludes observer and bootstrap",
        "semantic_parity": "NOT_ESTABLISHED", "quality_claim": False,
        "reference_gate_evaluated": False, "retries": 0,
    }
    _save(output / "summary.json", result)
    return result


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else list(argv)
    if arguments[:1] == ["--child"]:
        if len(arguments) != 2:
            return 2
        with open(os.devnull, "w", encoding="utf-8") as quiet:
            with redirect_stdout(quiet), redirect_stderr(quiet):
                try:
                    return _profile_child(arguments[1])
                except (Exception, KeyboardInterrupt) as error:
                    _record_child_failure(arguments[1], error)
                    return 1
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-manifest", required=True, type=Path)
    parser.add_argument("--corpus-root", type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--deadline", type=int, default=120)
    parser.add_argument("--memory-limit-mib", type=int, default=4096)
    parser.add_argument("--no-profile", action="store_false", dest="profile_enabled", default=True)
    args = parser.parse_args(arguments)
    try:
        result = run_profile(args.corpus_manifest, corpus_root=args.corpus_root, config_file=args.config,
                             output_dir=args.output_dir, deadline=args.deadline,
                             memory_limit_mib=args.memory_limit_mib, profile_enabled=args.profile_enabled)
    except (OSError, ValueError, TypeError):
        print("real_corpus_profile_rejected", file=sys.stderr)
        return 2
    import json

    print(json.dumps({"status": result["outcome"]["status"], "censored": result["censored"],
                      "cleanup_confirmed": result["outcome"]["cleanup_confirmed"],
                      "analysis_complete": result["analysis_complete"], "quality_claim": False}, sort_keys=True))
    return 0 if result["analysis_complete"] and (not result["profile_enabled"] or result["profile_usable"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
