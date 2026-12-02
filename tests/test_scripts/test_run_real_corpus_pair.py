"""Frozen same-input attempts and raw/comparison identity separation."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import run_real_corpus_pair as pair


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    roots = []
    for variant in ("baseline", "candidate"):
        root = tmp_path / variant
        (root / "src/bundleInspector").mkdir(parents=True)
        (root / "scripts").mkdir()
        (root / "src/bundleInspector/cli.py").write_text(f"# {variant}\n")
        (root / "scripts/benchmark_observability.py").write_text("# identity\n")
        (root / "pyproject.toml").write_text("# synthetic\n")
        roots.append(root)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    rows = []
    for name in ("z.js", "a.js"):
        path = corpus / name
        path.write_bytes(b"PRIVATE_SOURCE_CANARY")
        rows.append({"path": name, "sha256": pair._file_digest(path), "bytes": path.stat().st_size})
    manifest = corpus / "manifest.json"
    pair._save(manifest, {"files": rows, "private": "PRIVATE_PROVENANCE"})
    config = tmp_path / "config.json"
    pair._save(config, {"performance": {"execution": "legacy", "workers": 1},
                        "auth": {"headers": {"X-Test": "PRIVATE_CONFIG_CANARY"}}})
    monkeypatch.setattr(pair, "_runtime", lambda: {"identity_sha256": "b" * 64, "executable_sha256": "c" * 64})
    return {"manifest_path": manifest, "baseline_root": roots[0], "candidate_root": roots[1],
            "config_file": config, "output_dir": tmp_path / "result"}


def successful_observer(argv, *, environment, cwd):
    assert argv[1:3] == ("-I", "-B")
    plan = pair._read(Path(argv[-1]))
    assert not (cwd / "cache").exists()
    assert environment["TEMP"] == str(cwd / "temp")
    identity = plan["expected_raw_identity"]
    pair._save(cwd / "raw-identity-before.json", identity)
    pair._save(cwd / "raw-identity-after.json", identity)
    config = pair._read(cwd / "config.json")
    resolved = {**config, "output": {"output_file": str(cwd / "report.json"), "format": "json"}}
    pair._save(cwd / "resolved-config.json", resolved)
    resolved_hash = pair._digest(pair._resolved_policy(resolved, cwd, config))
    pair._save(cwd / "child-result.json", {
        "exit_code": 0, "raw_identity_unchanged": True,
        "comparison_policy_sha256": pair._digest(pair._policy(config)),
        "resolved_config_observation": {"calls": 1, "valid": True,
                                        "sha256": pair._file_digest(cwd / "resolved-config.json"),
                                        "comparison_sha256": resolved_hash},
    })
    pair._save(cwd / "report.json", {
        "job_id": config["job_id"], "completeness": {"status": "complete", "is_complete": True, "issues": []},
        **dict.fromkeys(("assets", "findings", "correlations", "clusters", "errors", "warnings"), []),
    })
    pair._save(cwd / "receipt.json", {
        "schema": "RunPerformanceReceipt/v1", "valid": True, "invalid_reasons": [],
        "terminal": dict.fromkeys(("collection", "analysis", "publication", "output"), "completed"),
    })
    return {"status": "process_exited", "exit_code": 0, "cleanup_confirmed": True,
            "observation_valid": True, "launch_to_exit_wall_ns": 12345}


def test_predeclares_order_freezes_sources_and_retains_raw_identity(fixture):
    calls = []

    def observe(argv, **kwargs):
        public = pair._read(fixture["output_dir"] / "plan.json")
        assert [item["variant"] for item in public["attempts"]] == ["candidate", "baseline"]
        calls.append(Path(argv[-1]).parent)
        return successful_observer(argv, **kwargs)

    result = pair.run_pair(**fixture, order=("candidate", "baseline"), observe=observe)
    assert result["diagnostic_pair_usable"] and len(calls) == 2
    assert result["resolved_policies_match"]
    assert result["performance_acceptance"] == result["semantic_parity"] == "NOT_ESTABLISHED"
    assert not result["quality_claim"]
    public = pair._read(fixture["output_dir"] / "plan.json")
    assert [row["path"] for row in public["ordered_inputs"]] == ["z.js", "a.js"]
    assert public["allowed_config_differences"] == ["cache_dir", "job_id", "temp_dir"]
    assert public["resolved_config_normalized_fields"] == ["job_id", "cache_dir", "temp_dir", "output.output_file"]
    configs = [pair._read(path / "config.json") for path in calls]
    assert configs[0]["job_id"] != configs[1]["job_id"]
    assert pair._policy(configs[0]) == pair._policy(configs[1])
    first, second = (row["raw_identity_before"] for row in result["attempts"])
    assert first["effective_policy_sha256"] != second["effective_policy_sha256"]
    assert first["candidate_sha256"] != second["candidate_sha256"]
    assert first["inputs"] == second["inputs"]
    for path in fixture["output_dir"].glob("*.json"):
        assert "PRIVATE_" not in path.read_text()


@pytest.mark.parametrize("failure", ["observer", "child_nonzero", "missing_artifacts", "malformed_report", "malformed_receipt", "raw_identity", "cleanup", "mutation"])
def test_preserves_failures_without_retry_or_forged_success(fixture, failure):
    calls = []

    def observe(argv, **kwargs):
        calls.append(argv)
        outcome = successful_observer(argv, **kwargs)
        if len(calls) != 1:
            return outcome
        attempt = kwargs["cwd"]
        if failure == "observer":
            outcome["observation_valid"] = False
        elif failure == "child_nonzero":
            outcome["exit_code"] = 1
        elif failure == "missing_artifacts":
            (attempt / "report.json").unlink()
        elif failure in {"malformed_report", "malformed_receipt"}:
            name = "report.json" if failure == "malformed_report" else "receipt.json"
            (attempt / name).write_text('{"synthetic":true}')
        elif failure == "raw_identity":
            identity = pair._read(attempt / "raw-identity-after.json")
            identity["effective_policy_sha256"] = "0" * 64
            (attempt / "raw-identity-after.json").write_text(json.dumps(identity))
        elif failure == "cleanup":
            outcome["cleanup_confirmed"] = False
        elif failure == "mutation":
            child = pair._read(attempt / "child-plan.json")
            (Path(child["source_root"]) / "src/added.py").write_text("# extra\n")
        return outcome

    result = pair.run_pair(**fixture, observe=observe)
    assert not result["diagnostic_pair_usable"]
    assert len(calls) == (1 if failure in {"cleanup", "mutation"} else 2)
    assert result["attempts"][0]["state"] == ("failed" if failure == "child_nonzero" else "completed")
    assert result["performance_acceptance"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("key", ["resume", "quiet", "performance", "auth"])
def test_comparison_projection_removes_only_three_allowed_keys(key):
    original = {"job_id": "one", "cache_dir": "one", "temp_dir": "one", key: False}
    changed = copy.deepcopy(original)
    changed.update(job_id="two", cache_dir="two", temp_dir="two")
    assert pair._policy(original) == pair._policy(changed)
    changed[key] = True
    assert pair._policy(original) != pair._policy(changed)


@pytest.mark.parametrize("case", ["hash", "bytes", "duplicate", "traversal", "resume", "custom_rules"])
def test_refuses_unfrozen_inputs_and_external_configuration(fixture, case):
    if case in {"resume", "custom_rules"}:
        config = pair._read(fixture["config_file"])
        config.update({"resume": True} if case == "resume" else {"rules": {"custom_rules_file": "outside.yml"}})
        fixture["config_file"].write_text(json.dumps(config))
    else:
        manifest = pair._read(fixture["manifest_path"])
        if case == "hash":
            manifest["files"][0]["sha256"] = "0" * 64
        elif case == "bytes":
            manifest["files"][0]["bytes"] += 1
        elif case == "duplicate":
            manifest["files"].append(manifest["files"][0])
        else:
            manifest["files"][0]["path"] = "../escape.js"
        fixture["manifest_path"].write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        pair.run_pair(**fixture, observe=lambda *_args, **_kwargs: pytest.fail("must not launch"))


def test_default_policy_difference_is_not_silently_normalized(fixture):
    calls = 0

    def observe(argv, **kwargs):
        nonlocal calls
        outcome = successful_observer(argv, **kwargs)
        calls += 1
        private = kwargs["cwd"]
        resolved = pair._read(private / "resolved-config.json")
        resolved["new_policy_default"] = calls
        (private / "resolved-config.json").write_text(json.dumps(resolved))
        child = pair._read(private / "child-result.json")
        config = pair._read(private / "config.json")
        child["resolved_config_observation"].update(
            sha256=pair._file_digest(private / "resolved-config.json"),
            comparison_sha256=pair._digest(pair._resolved_policy(resolved, private, config)),
        )
        (private / "child-result.json").write_text(json.dumps(child))
        return outcome

    result = pair.run_pair(**fixture, observe=observe)
    assert all(row["diagnostic_usable"] for row in result["attempts"])
    assert not result["resolved_policies_match"] and not result["diagnostic_pair_usable"]


@pytest.mark.parametrize("fail", [False, True])
def test_actual_config_observation_preserves_object_and_failure_behavior(tmp_path, fail):
    supplied = {"job_id": "job", "cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp")}
    dump = {**supplied, "output": {"output_file": str(tmp_path / "report.json"), "format": "json"},
            "unknown_policy_default": 123}

    class Config:
        def model_dump(self, *, mode):
            assert mode == "json"
            if fail:
                raise OSError("PRIVATE_CAPTURE_FAILURE")
            return copy.deepcopy(dump)

    actual = Config()
    calls = []

    def original(*args, **kwargs):
        calls.append((args, kwargs))
        return actual

    module = SimpleNamespace(_build_local_config=original)
    with pair._capture_resolved_config(module, tmp_path, supplied) as observation:
        assert module._build_local_config(7, x=8) is actual
    assert module._build_local_config is original and calls == [((7,), {"x": 8})]
    assert observation["calls"] == 1 and observation["valid"] is not fail
    if not fail:
        assert pair._read(tmp_path / "resolved-config.json") == dump
        assert observation["comparison_sha256"] == pair._digest({
            "output": {"format": "json"}, "unknown_policy_default": 123})


@pytest.mark.parametrize("field", ["job_id", "cache_dir", "temp_dir", "output.output_file"])
def test_resolved_destination_mismatch_is_rejected_not_normalized(tmp_path, field):
    supplied = {"job_id": "job", "cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp")}
    dump = {**supplied, "output": {"output_file": str(tmp_path / "report.json")}}
    if field == "output.output_file":
        dump["output"]["output_file"] = "elsewhere"
    else:
        dump[field] = "elsewhere"
    with pytest.raises(ValueError):
        pair._resolved_policy(dump, tmp_path, supplied)


def test_report_projection_uses_separate_128_mib_bound(tmp_path, monkeypatch):
    reads = []

    def read(path, maximum):
        reads.append((path, maximum))
        return {"job_id": "job", "completeness": {"status": "partial", "is_complete": False, "issues": [{}]},
                **dict.fromkeys(("assets", "findings", "correlations", "clusters", "errors", "warnings"), [])}

    monkeypatch.setattr(pair, "_read", read)
    result = pair._artifact_observations(tmp_path, "job")
    assert reads == [(tmp_path / "report.json", 128 * 1024 * 1024)]
    assert result["report"]["status"] == "present" and not result["report"]["analysis_complete"]
    assert result["receipt"]["status"] == "missing"


@pytest.mark.parametrize("status", ["cancelled", "start_failed", "wait_failed"])
def test_interrupted_or_unconfirmed_execution_never_starts_next_attempt(fixture, status):
    calls = []

    def observe(argv, **kwargs):
        calls.append(argv)
        return {"status": status, "exit_code": None, "cleanup_confirmed": True,
                "observation_valid": False}

    result = pair.run_pair(**fixture, observe=observe)
    assert len(calls) == 1 and not result["diagnostic_pair_usable"]
    assert result["attempts"][0]["state"] == "failed"
    assert result["attempts"][0]["process_observation"]["status"] == status
    assert result["attempts"][1]["state"] == "not_started"


@pytest.mark.parametrize("filename", ["python.exe", "pythonw.exe"])
@pytest.mark.parametrize("actual_interpreter", [False, True])
def test_child_environment_distinguishes_actual_interpreter_from_redirector(
        tmp_path, monkeypatch, filename, actual_interpreter):
    prefix, base = tmp_path / "venv", tmp_path / "base"
    executable, base_executable = prefix / "Scripts" / filename, base / filename
    executable.parent.mkdir(parents=True)
    base.mkdir()
    base_executable.write_bytes(b"actual interpreter bytes")
    executable.write_bytes(base_executable.read_bytes() if actual_interpreter else b"redirector bytes")
    monkeypatch.setattr(pair, "sys", SimpleNamespace(
        platform="win32", prefix=str(prefix), base_prefix=str(base),
        executable=str(executable), _base_executable=str(base_executable)))
    supplied = {"UNCHANGED": "retained", "TEMP": "run-specific"}
    expected = pair._expected_child_environment(supplied)
    assert expected == (supplied if actual_interpreter else {**supplied, "PYTHONHOME": str(base)})
    assert supplied == {"UNCHANGED": "retained", "TEMP": "run-specific"}
    assert expected is not supplied


@pytest.mark.parametrize("failure", ["missing_base", "unreadable_base", "unreadable_executable"])
def test_child_environment_refuses_unverified_interpreter_bytes(tmp_path, monkeypatch, failure):
    prefix, base = tmp_path / "venv", tmp_path / "base"
    executable, base_executable = prefix / "Scripts/python.exe", base / "python.exe"
    executable.parent.mkdir(parents=True)
    base.mkdir()
    executable.write_bytes(b"actual interpreter bytes")
    if failure != "missing_base":
        base_executable.write_bytes(executable.read_bytes())
    monkeypatch.setattr(pair, "sys", SimpleNamespace(
        platform="win32", prefix=str(prefix), base_prefix=str(base),
        executable=str(executable), _base_executable=str(base_executable)))
    original_digest = pair._file_digest

    def digest(path):
        blocked = base_executable if failure == "unreadable_base" else executable
        if failure != "missing_base" and path == blocked:
            raise PermissionError("fixture cannot read interpreter")
        return original_digest(path)

    monkeypatch.setattr(pair, "_file_digest", digest)
    with pytest.raises(FileNotFoundError if failure == "missing_base" else PermissionError):
        pair._expected_child_environment({"UNCHANGED": "retained"})
