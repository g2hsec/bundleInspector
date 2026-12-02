"""Predeclared, uncapped baseline/candidate runs over one frozen local corpus.

Raw legacy run identities are retained verbatim. A separate comparison identity
removes only the three explicitly allowed run-location/job configuration keys.
No semantic-parity, representative-environment or release-acceptance claim is
inferred from successful child exits or sampled resource observations.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import functools
import hashlib
import importlib
import importlib.metadata
import ipaddress
import json
import os
import platform
import shutil
import sys
import uuid
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_RUN_KEYS = frozenset({"job_id", "cache_dir", "temp_dir"})
_ENV_RUN_KEYS = frozenset({"PYTHONPATH", "TEMP", "TMP", "TMPDIR"})
_RESOLVED_RUN_FIELDS = ("job_id", "cache_dir", "temp_dir", "output.output_file")
_MAX_JSON = 16 * 1024 * 1024
_MAX_CORPUS_BYTES = 64 * 1024 * 1024


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _file_digest(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _read(path, maximum=_MAX_JSON):
    with Path(path).open("rb") as stream:
        encoded = stream.read(maximum + 1)
    if len(encoded) > maximum:
        raise ValueError("pair_document_too_large")
    value = json.loads(encoded)
    if type(value) is not dict:
        raise ValueError("pair_document_invalid")
    return value


def _save(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
        stream.write("\n")


def _relative(name):
    if (type(name) is not str or not name or "\\" in name or ":" in name
            or any(part in ("", ".", "..") for part in name.split("/"))):
        raise ValueError("pair_relative_path_invalid")
    return Path(name)


def _regular(root, relative):
    path = root / relative
    for candidate in (path, *path.parents):
        if candidate == root.parent:
            break
        if candidate.is_symlink():
            raise ValueError("pair_symlink_unsupported")
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("pair_regular_file_required")
    return resolved


def _copy_checked(source, target):
    before = _file_digest(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as reader, target.open("xb") as writer:
        shutil.copyfileobj(reader, writer)
    if _file_digest(source) != before or _file_digest(target) != before:
        raise ValueError("pair_copy_identity_changed")
    return before


def _freeze_source(root, target):
    root = Path(root).resolve(strict=True)
    rows = []
    names = [Path("pyproject.toml")]
    for directory in ("src", "scripts"):
        for path in sorted((root / directory).rglob("*")):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            if path.is_symlink():
                raise ValueError("pair_symlink_unsupported")
            if path.is_file():
                names.append(path.relative_to(root))
    if not any(name.as_posix() == "src/bundleInspector/cli.py" for name in names):
        raise ValueError("pair_source_layout_invalid")
    if not any(name.as_posix() == "scripts/benchmark_observability.py" for name in names):
        raise ValueError("pair_source_identity_unsupported")
    for relative in sorted(names):
        source = _regular(root, relative)
        rows.append({"path": relative.as_posix(), "sha256": _copy_checked(source, target / relative),
                     "bytes": source.stat().st_size})
    return rows


def _freeze_corpus(manifest_path, root, target):
    manifest_path = Path(manifest_path).resolve(strict=True)
    root = Path(root).resolve(strict=True)
    manifest = _read(manifest_path)
    rows = manifest.get("files")
    if type(rows) is not list or not 1 <= len(rows) <= 64:
        raise ValueError("pair_corpus_invalid")
    selected, seen, total = [], set(), 0
    for row in rows:
        if type(row) is not dict:
            raise ValueError("pair_corpus_invalid")
        relative = _relative(row.get("path"))
        source = _regular(root, relative)
        size, digest = row.get("bytes"), row.get("sha256")
        if (source in seen or type(size) is not int or size < 0
                or source.stat().st_size != size or _file_digest(source) != digest):
            raise ValueError("pair_corpus_identity_changed")
        seen.add(source)
        total += size
        if total > _MAX_CORPUS_BYTES:
            raise ValueError("pair_corpus_too_large")
        if _copy_checked(source, target / relative) != digest:
            raise ValueError("pair_corpus_identity_changed")
        selected.append({"path": relative.as_posix(), "sha256": digest, "bytes": size})
    manifest_hash = _copy_checked(manifest_path, target / "original-manifest.json")
    return selected, manifest_hash


def _runtime():
    dependencies = sorted((item.metadata.get("Name", ""), item.version)
                          for item in importlib.metadata.distributions())
    return {
        "identity_sha256": _digest([sys.version, sys.platform, platform.machine(), dependencies]),
        "executable_sha256": _file_digest(Path(sys.executable)),
    }


def _policy(config):
    return {key: value for key, value in config.items() if key not in _RUN_KEYS}


def _resolved_policy(config, private, supplied_config):
    """Normalize only exact, predeclared actual run-destination values."""
    expected = {"job_id": supplied_config["job_id"], "cache_dir": str(private / "cache"),
                "temp_dir": str(private / "temp")}
    if any(config.get(key) != value for key, value in expected.items()):
        raise ValueError("pair_resolved_run_destination_changed")
    output = config.get("output")
    if type(output) is not dict or output.get("output_file") != str(private / "report.json"):
        raise ValueError("pair_resolved_output_destination_changed")
    normalized = copy.deepcopy(config)
    for key in expected:
        normalized.pop(key)
    normalized["output"].pop("output_file")
    return normalized


@contextlib.contextmanager
def _capture_resolved_config(cli_module, private, supplied_config):
    """Observe the actual builder result; return the same object unchanged."""
    state = {"calls": 0, "valid": False, "sha256": None, "comparison_sha256": None}
    original = getattr(cli_module, "_build_local_config", None)
    if not callable(original):
        yield state
        return

    @functools.wraps(original)
    def observed(*args, **kwargs):
        result = original(*args, **kwargs)
        state["calls"] += 1
        try:
            dump = result.model_dump(mode="json")
            if state["calls"] != 1 or type(dump) is not dict:
                raise ValueError("pair_resolved_config_observation_invalid")
            _save(private / "resolved-config.json", dump)
            state["sha256"] = _file_digest(private / "resolved-config.json")
            state["comparison_sha256"] = _digest(_resolved_policy(dump, private, supplied_config))
            state["valid"] = True
        except Exception:
            state["valid"] = False
        return result

    cli_module._build_local_config = observed
    try:
        yield state
    finally:
        if cli_module._build_local_config is observed:
            cli_module._build_local_config = original
        else:
            state["valid"] = False


def _validate_config(config):
    if config.get("resume", False) is not False:
        raise ValueError("pair_resume_unsupported")
    for section, keys in (("output", ("output_file", "output_dir")),
                          ("rules", ("custom_rules_file",)),
                          ("performance", ("admission_profile",))):
        value = config.get(section, {})
        if type(value) is not dict or any(value.get(key) is not None for key in keys):
            raise ValueError("pair_external_configuration_unsupported")


def _environment(source, temp):
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith("BUNDLEINSPECTOR_")
                   and key.upper() not in {"PYTHONHOME", "PYTHONPATH"}}
    environment.update(PYTHONPATH=os.pathsep.join((str(source / "src"), str(source))),
                       PYTHONDONTWRITEBYTECODE="1", TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp))
    return environment


def _expected_child_environment(environment):
    expected = dict(environment)
    if sys.platform == "win32" and sys.prefix != sys.base_prefix:
        prefix, executable = Path(sys.prefix).resolve(), Path(sys.executable).resolve()
        if executable.parent == prefix / "Scripts" and executable.name.casefold() in {"python.exe", "pythonw.exe"}:
            # The Windows venv redirector adds PYTHONHOME, but an actual CPython
            # executable copied under the same normal filename does not.
            base_executable = Path(sys._base_executable).resolve(strict=True)
            if _file_digest(executable) != _file_digest(base_executable):
                expected["PYTHONHOME"] = sys.base_prefix
    return expected


def _environment_policy(environment):
    return {key: value for key, value in environment.items() if key.upper() not in _ENV_RUN_KEYS}


def _files_match(root, rows, *, exact=False):
    try:
        if exact:
            found = {path.relative_to(root).as_posix() for path in root.rglob("*")
                     if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"}
            if found != {row["path"] for row in rows}:
                return False
        return all(_file_digest(_regular(root, _relative(row["path"]))) == row["sha256"]
                   and (root / row["path"]).stat().st_size == row["bytes"] for row in rows)
    except (OSError, ValueError, KeyError):
        return False


def _bind_instrumentation(private):
    """Retain the observer's own source separately from both workload variants."""
    from scripts.real_corpus_process_observer import observe_process

    rows = _freeze_source(_ROOT, private / "instrumentation")
    loaded = []
    for name, module in tuple(sys.modules.items()):
        if not (name.startswith("bundleInspector.") or name == "bundleInspector"
                or name in {"scripts.real_corpus_process_observer", "scripts.benchmark_pipeline"}):
            continue
        filename = getattr(module, "__file__", None)
        if filename is None:
            raise ValueError("pair_instrumentation_source_unavailable")
        path = Path(filename).resolve(strict=True)
        if not path.is_relative_to(_ROOT) or path.suffix != ".py":
            raise ValueError("pair_instrumentation_source_outside_checkout")
        loaded.append({"module": name, "path": path.relative_to(_ROOT).as_posix()})
    return observe_process, {"source_files": rows, "loaded_source_modules": sorted(loaded, key=lambda row: row["module"]),
                             "binding_scope": "checkout_source_files_before_and_after_not_loaded_bytecode_attestation"}


def _instrumentation_matches(binding):
    if binding is None:
        return True
    if not _files_match(_ROOT, binding["source_files"]):
        return False
    try:
        return all(Path(sys.modules[row["module"]].__file__).resolve() == _ROOT / row["path"]
                   for row in binding["loaded_source_modules"])
    except (KeyError, AttributeError, TypeError, OSError):
        return False


def _expected_identity(source_rows, input_rows, config, runtime):
    sources = [(row["path"], row["sha256"]) for row in source_rows
               if row["path"].endswith(".py") and (
                   row["path"].startswith("src/")
                   or row["path"].startswith("scripts/") and row["path"].count("/") == 1)]
    return {
        "candidate_sha256": _digest(sorted(sources, key=lambda row: Path(row[0]))),
        "runtime_sha256": runtime["identity_sha256"],
        "inputs": [{"sha256": row["sha256"], "bytes": row["bytes"]} for row in input_rows],
        "effective_policy_sha256": _digest({key: value for key, value in config.items()
                                           if key not in {"cache_dir", "temp_dir"}}),
    }


def _artifact_observations(private, job_id):
    """Bounded structural projections, not authentication or semantic parity."""
    from scripts.benchmark_pipeline import _cli_receipt_observation

    receipt = _cli_receipt_observation(private / "receipt.json")
    report = {"status": "missing", "analysis_complete": None, "counts": None}
    try:
        value = _read(private / "report.json", 128 * 1024 * 1024)
        report["status"] = "invalid"
        complete = value.get("completeness")
        fields = ("assets", "findings", "correlations", "clusters", "errors", "warnings")
        if (value.get("job_id") == job_id and type(complete) is dict
                and complete.get("status") in {"complete", "partial"}
                and type(complete.get("issues")) is list
                and type(complete.get("is_complete")) is bool
                and all(type(value.get(field)) is list for field in fields)):
            is_complete = complete["status"] == "complete" and not complete["issues"]
            if is_complete == complete["is_complete"]:
                report.update(status="present", analysis_complete=is_complete,
                              counts={field: len(value[field]) for field in fields})
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError):
        report["status"] = "invalid"
    return {"validation_scope": "bounded_structural_projection_not_authentication",
            "report": report, "receipt": receipt}


def _network_guard(event, arguments):
    if event in {"socket.connect", "socket.sendto"}:
        address = arguments[-1] if arguments else None
    elif event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"}:
        address = arguments[0] if arguments else None
    else:
        return
    if type(address) is tuple and address:
        address = address[0]
    try:
        allowed = type(address) is str and ipaddress.ip_address(address).is_loopback
    except ValueError:
        allowed = False
    if not allowed:
        raise RuntimeError("pair_external_network_denied")


def _child(plan_path):
    plan_path = Path(plan_path).resolve(strict=True)
    plan = _read(plan_path)
    private = plan_path.parent
    source, corpus = Path(plan["source_root"]), Path(plan["corpus_root"])
    config = _read(private / "config.json")
    if (plan.get("schema") != "RealCorpusPairChild/v1"
            or _file_digest(private / "config.json") != plan["config_sha256"]
            or _runtime() != plan["runtime"]
            or _digest(dict(os.environ)) != plan["child_environment_sha256"]
            or not _files_match(source, plan["source_files"], exact=True)
            or not _files_match(corpus, plan["inputs"])):
        raise ValueError("pair_child_identity_changed")
    # -I removes ambient PYTHONPATH/user-site configuration; these exact frozen
    # roots are inserted before importing either variant's product modules.
    sys.path[:0] = [str(source / "src"), str(source)]
    from scripts.benchmark_observability import _identity

    paths = tuple(corpus / row["path"] for row in plan["inputs"])
    identity = _identity(paths, config)
    _save(private / "raw-identity-before.json", identity)
    if identity != plan["expected_raw_identity"]:
        raise ValueError("pair_child_raw_identity_changed")
    sys.addaudithook(_network_guard)
    code = 1
    resolved = {"calls": 0, "valid": False, "sha256": None, "comparison_sha256": None}
    try:
        with (private / "cli.log").open("x", encoding="utf-8") as log:
            with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                cli_module = importlib.import_module("bundleInspector.cli")
                with _capture_resolved_config(cli_module, private, config) as resolved:
                    try:
                        cli_module.main(args=["analyze", "--config", str(private / "config.json"),
                                              "--format", "json", "--output", str(private / "report.json"),
                                              "--performance-receipt", str(private / "receipt.json"),
                                              "--performance-telemetry", "diagnostic", "--", *map(str, paths)],
                                        prog_name="bundleInspector")
                        code = 0
                    except SystemExit as error:
                        code = error.code if type(error.code) is int else 0 if error.code is None else 1
    finally:
        after = _identity(paths, config)
        _save(private / "raw-identity-after.json", after)
        _save(private / "child-result.json", {
            "schema": "RealCorpusPairChildResult/v1", "exit_code": code,
            "raw_identity_unchanged": after == identity,
            "comparison_policy_sha256": _digest(_policy(config)),
            "resolved_config_observation": resolved,
        })
    return code


def run_pair(manifest_path, *, baseline_root, candidate_root, config_file, output_dir,
             corpus_root=None, order=("baseline", "candidate"), observe=None):
    if type(order) is not tuple or sorted(order) != ["baseline", "candidate"]:
        raise ValueError("pair_order_invalid")
    manifest_path, config_file = Path(manifest_path).resolve(strict=True), Path(config_file).resolve(strict=True)
    corpus_root = manifest_path.parent if corpus_root is None else Path(corpus_root).resolve(strict=True)
    config = _read(config_file)
    _validate_config(config)
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    private = output / "private"
    private.mkdir()
    instrumentation = None
    if observe is None:
        observe, instrumentation = _bind_instrumentation(private)
    frozen = private / "sources"
    roots = {"baseline": Path(baseline_root), "candidate": Path(candidate_root)}
    source_rows = {name: _freeze_source(root, frozen / name) for name, root in roots.items()}
    corpus = private / "corpus"
    inputs, manifest_hash = _freeze_corpus(manifest_path, corpus_root, corpus)
    driver = private / "driver.py"
    driver_hash = _copy_checked(Path(__file__), driver)
    runtime = _runtime()
    policy_hash = _digest(_policy(config))
    attempts, child_plans, environments = [], [], []
    for index, variant in enumerate(order):
        attempt = private / f"attempt-{index + 1:02d}-{variant}"
        attempt.mkdir()
        (attempt / "temp").mkdir()
        effective = copy.deepcopy(config)
        effective.update(job_id=str(uuid.uuid4()), cache_dir=str(attempt / "cache"), temp_dir=str(attempt / "temp"))
        if _policy(effective) != _policy(config):
            raise ValueError("pair_comparison_policy_changed")
        _save(attempt / "config.json", effective)
        expected = _expected_identity(source_rows[variant], inputs, effective, runtime)
        environment = _environment(frozen / variant, attempt / "temp")
        environments.append(environment)
        child = {
            "schema": "RealCorpusPairChild/v1", "source_root": str(frozen / variant),
            "corpus_root": str(corpus), "source_files": source_rows[variant], "inputs": inputs,
            "runtime": runtime, "config_sha256": _file_digest(attempt / "config.json"),
            "expected_raw_identity": expected,
            "launch_environment_sha256": _digest(environment),
            "child_environment_sha256": _digest(_expected_child_environment(environment)),
        }
        _save(attempt / "child-plan.json", child)
        attempts.append({"index": index + 1, "variant": variant, "raw_expected_identity": expected,
                         "artifact_directory": f"private/{attempt.name}",
                         "launch_environment_sha256": child["launch_environment_sha256"],
                         "child_plan_sha256": _file_digest(attempt / "child-plan.json")})
        child_plans.append((attempt, child))
    if _environment_policy(environments[0]) != _environment_policy(environments[1]):
        raise ValueError("pair_environment_policy_changed")
    plan = {
        "schema": "RealCorpusPairPlan/v1", "attempts": attempts, "runtime": runtime,
        "instrumentation": instrumentation,
        "runtime_binding_scope": "legacy_dependency_versions_and_python_launcher_bytes",
        "installed_dependency_bytes_frozen": False, "interpreter_library_bytes_frozen": False,
        "source_files": source_rows, "ordered_inputs": inputs, "corpus_manifest_sha256": manifest_hash,
        "source_config_sha256": _file_digest(config_file), "driver_sha256": driver_hash,
        "comparison_policy_sha256": policy_hash, "allowed_config_differences": sorted(_RUN_KEYS),
        "resolved_config_normalized_fields": list(_RESOLVED_RUN_FIELDS),
        "comparison_environment_sha256": _digest(_environment_policy(environments[0])),
        "allowed_environment_differences": sorted(_ENV_RUN_KEYS),
        "invocation_policy": {"command": "analyze", "format": "json", "telemetry": "diagnostic"},
        "workload_deadline_seconds": None, "memory_limit_bytes": None, "cpu_limit_seconds": None,
        "cache_profile": "fresh_process_fresh_application_cache_not_cold_os_cache",
        "network_guard": "child_python_audit_external_socket_denial_not_os_sandbox",
        "success_selection_or_replacement": False, "reference_gate_eligible": False,
    }
    _save(output / "plan.json", plan)
    rows, stopped = [], False
    for expected, (attempt, child), environment in zip(attempts, child_plans, environments, strict=True):
        row = {"index": expected["index"], "variant": expected["variant"], "state": "not_started",
               "artifact_directory": expected["artifact_directory"]}
        if stopped:
            row["reason"] = "prior_attempt_unusable"
            rows.append(row)
            continue
        frozen_source = Path(child["source_root"])

        def unchanged(frozen_source=frozen_source, child=child, attempt=attempt, expected=expected):
            try:
                return (_runtime() == runtime and _file_digest(driver) == driver_hash
                        and _instrumentation_matches(instrumentation)
                        and _files_match(frozen_source, child["source_files"], exact=True)
                        and _files_match(corpus, inputs)
                        and _file_digest(attempt / "child-plan.json") == expected["child_plan_sha256"]
                        and _file_digest(attempt / "config.json") == child["config_sha256"])
            except (OSError, ValueError):
                return False

        if not unchanged():
            row.update(state="invalid", reason="frozen_identity_changed")
            stopped = True
        else:
            observation = observe(
                (sys.executable, "-I", "-B", str(driver), "--child", str(attempt / "child-plan.json")),
                environment=environment, cwd=attempt,
            )
            row["process_observation"] = observation
            row["identity_matches"] = unchanged()
            row["state"] = "completed" if observation.get("exit_code") == 0 else "failed"
            try:
                row["raw_identity_before"] = _read(attempt / "raw-identity-before.json")
                row["raw_identity_after"] = _read(attempt / "raw-identity-after.json")
                child_result = _read(attempt / "child-result.json")
                row["raw_identity_matches"] = (
                    row["raw_identity_before"] == row["raw_identity_after"] == expected["raw_expected_identity"]
                    and child_result.get("raw_identity_unchanged") is True
                    and child_result.get("exit_code") == observation.get("exit_code")
                    and child_result.get("comparison_policy_sha256") == policy_hash)
                resolved = _read(attempt / "resolved-config.json")
                resolved_hash = _digest(_resolved_policy(resolved, attempt, _read(attempt / "config.json")))
                capture = child_result.get("resolved_config_observation", {})
                row["resolved_policy_sha256"] = resolved_hash
                row["resolved_policy_observed"] = (
                    capture.get("calls") == 1 and capture.get("valid") is True
                    and capture.get("comparison_sha256") == resolved_hash
                    and capture.get("sha256") == _file_digest(attempt / "resolved-config.json"))
                row["artifacts"] = {name: {"sha256": _file_digest(attempt / name),
                                           "bytes": (attempt / name).stat().st_size}
                                    for name in ("report.json", "receipt.json")}
                row["artifact_observations"] = _artifact_observations(attempt, _read(attempt / "config.json")["job_id"])
            except (OSError, ValueError):
                row["raw_identity_matches"] = False
                row["artifact_status"] = "missing_or_invalid"
            artifact_observation = row.get("artifact_observations", {})
            row["diagnostic_usable"] = (row["state"] == "completed" and row["identity_matches"]
                                        and row["raw_identity_matches"] and "artifacts" in row
                                        and artifact_observation.get("report", {}).get("status") == "present"
                                        and artifact_observation.get("receipt", {}).get("status") == "present"
                                        and row.get("resolved_policy_observed") is True
                                        and observation.get("observation_valid") is True
                                        and observation.get("cleanup_confirmed") is True)
            stopped = (observation.get("cleanup_confirmed") is not True
                       or not row["identity_matches"]
                       or observation.get("status") != "process_exited")
        rows.append(row)
        _save(output / f"attempt-{expected['index']:02d}.json", row)
    resolved_match = (len(rows) == 2 and all(row.get("resolved_policy_observed") is True for row in rows)
                      and rows[0]["resolved_policy_sha256"] == rows[1]["resolved_policy_sha256"])
    result = {"schema": "RealCorpusPairResult/v1", "attempts": rows,
              "resolved_policies_match": resolved_match,
              "diagnostic_pair_usable": resolved_match and all(row.get("diagnostic_usable") is True for row in rows),
              "semantic_parity": "NOT_ESTABLISHED", "performance_acceptance": "NOT_ESTABLISHED",
              "quality_claim": False, "success_selection_or_replacement": False}
    _save(output / "result.json", result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", type=Path)
    parser.add_argument("--baseline-root", type=Path)
    parser.add_argument("--candidate-root", type=Path)
    parser.add_argument("--corpus-manifest", type=Path)
    parser.add_argument("--corpus-root", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--order", choices=("baseline,candidate", "candidate,baseline"), default="baseline,candidate")
    args = parser.parse_args(argv)
    if args.child is not None:
        return _child(args.child)
    if any(getattr(args, key) is None for key in ("baseline_root", "candidate_root", "corpus_manifest", "config", "output_dir")):
        parser.error("baseline, candidate, ordered corpus manifest, config and output are required")
    result = run_pair(args.corpus_manifest, baseline_root=args.baseline_root,
                      candidate_root=args.candidate_root, config_file=args.config,
                      output_dir=args.output_dir, corpus_root=args.corpus_root,
                      order=tuple(args.order.split(",")))
    print(json.dumps({"diagnostic_pair_usable": result["diagnostic_pair_usable"],
                      "performance_acceptance": result["performance_acceptance"]}))
    return 0 if result["diagnostic_pair_usable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
