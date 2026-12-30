"""The repository quality gates must remain executable CI contracts."""

import ast
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest
import yaml

from bundleInspector.reporter.public_view import PUBLIC_PROJECTION_SCHEMA_VERSION

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "quality.yml"
PYPROJECT = REPO_ROOT / "pyproject.toml"
CONSTRAINTS = REPO_ROOT / "benchmarks" / "performance-constraints.txt"
PACKAGING_CONSTRAINTS = REPO_ROOT / "benchmarks" / "packaging-constraints.txt"
PRIVILEGED_INSTALLED_SMOKE = REPO_ROOT / "scripts" / "smoke_installed_privileged_mcp.py"


def _parse_exact_constraints(path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        assert line.count("==") == 1
        name, pinned = line.split("==", 1)
        assert name not in parsed and name and pinned
        parsed[name] = pinned
    return parsed


def _literal_assignment(path: Path, name: str) -> object:
    module = ast.parse(path.read_text(encoding="utf-8"))
    for statement in module.body:
        if not isinstance(statement, ast.Assign):
            continue
        if any(isinstance(target, ast.Name) and target.id == name for target in statement.targets):
            return ast.literal_eval(statement.value)
    raise AssertionError(f"missing literal assignment {name} in {path}")


def test_quality_workflow_enforces_every_release_gate() -> None:
    content = WORKFLOW.read_text(encoding="utf-8")

    required_fragments = (
        "permissions:\n  contents: read",
        "actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0",
        "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0",
        'python-version: ["3.10", "3.11", "3.12", "3.13", "3.14"]',
        "windows-tests:\n    name: Windows filesystem and full regression suite",
        "windows-wheel:\n    name: Installed Windows wheel",
        "runs-on: windows-latest",
        'python-version: "3.13"',
        "of the full test suite",
        "of the Windows full test suite",
        "python scripts/update_server_catalog.py --check",
        "dashboard-browser:\n    name: Dashboard file browser contracts",
        'BUNDLEINSPECTOR_DASHBOARD_BROWSER: "1"',
        "tests/test_reporter/test_dashboard_ui.py",
        'python -m pip install --upgrade "pip==26.1.2"',
        'python -m pip install -c benchmarks/packaging-constraints.txt -e ".[dev,mcp]"',
        "python -m ruff check --no-cache src tests scripts",
        "python -m mypy --no-incremental src/bundleInspector",
        "python scripts/run_detection_metrics.py --corpus tests/corpus\n          --fail-on-regression",
        "--fail-under=80",
        "python -m build",
        "Verify distribution metadata and exact contents",
        "python scripts/update_distribution_manifest.py --check",
        "python scripts/verify_distribution_contents.py",
        "--manifest packaging/distribution-manifest.json",
        'python -m twine check dist/*',
        'check-wheel-contents dist/*.whl',
        "Build and smoke-test the installed Windows wheel",
        'Scripts/bundleInspector.exe',
        'Scripts/bundleInspector-mcp.exe',
        'Scripts/bundleInspector-mcp-config.exe',
        'Scripts/bundleInspector-mcp-privileged.exe',
        '$wheelSpec = "$($wheel.FullName)[mcp]"',
        'bin/bundleInspector" version',
        'python" -m pip install "${wheel}[mcp]"',
        'bin/bundleInspector-mcp-config" --help',
        'bin/bundleInspector-mcp-privileged" --help',
        'MCP_ENTRYPOINT="$RUNNER_TEMP/bundleinspector-wheel/bin/bundleInspector-mcp"',
        "from mcp import ClientSession",
        "await client.initialize()",
        "await client.list_tools()",
        "await client.list_resource_templates()",
        "await client.read_resource(",
        'template.mimeType == "application/json"',
        'assert "wheel-job-1" not in encoded',
        'assert "wheel-report-1" not in encoded',
        'assert "WHEEL_PRIVATE_" not in encoded',
        'assert "wheel-job-1" not in stderr',
        'assert "wheel-report-1" not in stderr',
        'assert "WHEEL_PRIVATE_" not in stderr',
        "assert tree_hash(cache_path) == before",
        f'assert listed_payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}',
        f'assert listed_payload["jobs"][0]["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}',
        f'assert status_payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}',
        f'assert report_payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}',
        "scripts/smoke_installed_privileged_mcp.py",
        "--entrypoint",
        "await asyncio.wait_for(smoke(), timeout=30)",
        'python" -m playwright install --with-deps chromium',
        "await playwright.chromium.launch(headless=True)",
        'r.parser_used == "tree-sitter-tsx"',
        'schedule:\n    - cron: "17 3 * * 1"',
        'tags: ["v*"]',
        "release:\n    types: [published]",
        "heldout-governance:\n    name: Frozen held-out governance release gate",
        "Run committed frozen governance artifact",
        "run: python scripts/run_heldout_detection_gate.py run",
        "-c benchmarks/packaging-constraints.txt",
        "-c benchmarks/performance-constraints.txt",
        "BUNDLEINSPECTOR_BENCHMARK_ORIGIN: github-hosted",
        "python -m pip check",
        "--suite --runs 30 --warmups 2 --assert-gates",
        "--baseline benchmarks/baselines/correlator.json",
        "python scripts/benchmark_detection.py\n          --runs 30 --warmups 2 --assert-gates",
        "--baseline benchmarks/baselines/detection.json",
    )
    missing = [fragment for fragment in required_fragments if fragment not in content]
    assert not missing, f"quality workflow lost mandatory gates: {missing}"
    forbidden_fragments = (
        "DETECTION_HELDOUT_ARCHIVE_URL",
        "DETECTION_HELDOUT_ARCHIVE_SHA256",
        "HELDOUT_ARCHIVE_URL",
        "HELDOUT_ARCHIVE_SHA256",
        "secret-override",
        "import tarfile",
        "import zipfile",
        "pip install --upgrade pip",
    )
    present = [fragment for fragment in forbidden_fragments if fragment in content]
    assert not present, f"quality workflow retained forbidden release paths: {present}"
    assert "continue-on-error:" not in content
    assert "|| true" not in content


def test_branch_coverage_shards_are_complete_private_and_fail_closed() -> None:
    content = WORKFLOW.read_text(encoding="utf-8")
    workflow = yaml.safe_load(content)
    jobs = workflow["jobs"]

    assert workflow["permissions"] == {"contents": "read"}
    plan_job = jobs["branch-coverage-plan"]
    assert plan_job["runs-on"] == "ubuntu-latest"
    assert plan_job["timeout-minutes"] == 10
    assert "if" not in plan_job
    plan_step = next(
        step
        for step in plan_job["steps"]
        if step.get("name") == "Collect and plan every branch-coverage test"
    )
    assert "--collect-only" in plan_step["run"]
    assert "-p scripts.branch_coverage" in plan_step["run"]
    assert "--branch-coverage-shard-count=24" in plan_step["run"]
    plan_upload = next(
        step
        for step in plan_job["steps"]
        if step.get("name") == "Upload authenticated branch-coverage plan"
    )
    assert plan_upload["uses"] == (
        "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a"
    )
    assert plan_upload["with"] == {
        "name": "branch-coverage-plan",
        "path": "${{ runner.temp }}/branch-coverage-plan",
        "if-no-files-found": "error",
        "retention-days": 1,
    }

    shard_job = jobs["branch-coverage"]
    assert shard_job["needs"] == "branch-coverage-plan"
    assert shard_job["runs-on"] == "ubuntu-latest"
    assert shard_job["timeout-minutes"] == 25
    assert shard_job["strategy"] == {
        "fail-fast": False,
        "matrix": {"shard": list(range(24))},
    }
    assert "if" not in shard_job
    shard_download = next(
        step
        for step in shard_job["steps"]
        if step.get("name") == "Download authenticated branch-coverage plan"
    )
    assert shard_download["uses"] == (
        "actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c"
    )
    assert shard_download["with"] == {
        "name": "branch-coverage-plan",
        "path": "${{ runner.temp }}/branch-coverage-plan",
    }
    shard_run = next(
        step
        for step in shard_job["steps"]
        if step.get("name") == "Run exact branch-coverage shard"
    )
    assert shard_run["env"] == {
        "COVERAGE_FILE": (
            "${{ runner.temp }}/branch-coverage-result/.coverage.${{ matrix.shard }}"
        )
    }
    assert "--branch-coverage-plan-dir=" in shard_run["run"]
    assert "--branch-coverage-manifest=" in shard_run["run"]
    assert "--branch-coverage-ledger=" in shard_run["run"]
    assert "--branch-coverage-shard-count=24" in shard_run["run"]
    assert "--branch-coverage-shard-index=${{ matrix.shard }}" in shard_run["run"]
    assert "--cov=bundleInspector" in shard_run["run"]
    assert "--cov-branch" in shard_run["run"]
    assert "--cov-report=" in shard_run["run"]
    assert "scripts/branch_coverage.py finalize-shard" in shard_run["run"]
    assert '--coverage-file "${COVERAGE_FILE}"' in shard_run["run"]
    assert "--shard-index ${{ matrix.shard }}" in shard_run["run"]
    assert "fail-under" not in shard_run["run"]
    assert "omit" not in shard_run["run"]
    shard_upload = next(
        step
        for step in shard_job["steps"]
        if step.get("name") == "Upload exact branch-coverage shard"
    )
    assert shard_upload["uses"] == plan_upload["uses"]
    assert shard_upload["with"] == {
        "name": "branch-coverage-shard-${{ matrix.shard }}",
        "path": (
            "${{ runner.temp }}/branch-coverage-result/.coverage.${{ matrix.shard }}\n"
            "${{ runner.temp }}/branch-coverage-result/receipt-${{ matrix.shard }}.json\n"
        ),
        "include-hidden-files": True,
        "if-no-files-found": "error",
        "retention-days": 1,
    }

    report_job = jobs["branch-coverage-report"]
    assert report_job["needs"] == ["branch-coverage-plan", "branch-coverage"]
    assert report_job["runs-on"] == "ubuntu-latest"
    assert report_job["timeout-minutes"] == 10
    assert "if" not in report_job
    shard_results_download = next(
        step
        for step in report_job["steps"]
        if step.get("name") == "Download every branch-coverage shard"
    )
    assert shard_results_download["uses"] == shard_download["uses"]
    assert shard_results_download["with"] == {
        "pattern": "branch-coverage-shard-*",
        "path": "${{ runner.temp }}/branch-coverage-results",
        "merge-multiple": True,
    }
    combine = next(
        step
        for step in report_job["steps"]
        if step.get("name")
        == "Validate, combine, and enforce aggregate branch coverage"
    )
    assert combine["env"] == {
        "COVERAGE_FILE": "${{ runner.temp }}/branch-coverage-combined/.coverage"
    }
    assert combine["run"].index("validate-results") < combine["run"].index(
        "coverage combine"
    )
    assert combine["run"].index("coverage combine") < combine["run"].index(
        "coverage report"
    )
    assert "--shard-count 24" in shard_run["run"]
    assert "--shard-count 24" in combine["run"]
    assert "coverage combine --keep" in combine["run"]
    assert "coverage report --show-missing --fail-under=80" in combine["run"]
    assert content.count("--fail-under=80") == 1
    assert "--cov-fail-under" not in content
    assert "--cov-omit" not in content
    assert not any(
        step.get("name") == "Branch coverage" for step in jobs["quality"]["steps"]
    )

    reviewed_actions = {
        "actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0",
        "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1",
        "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
        "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a",
        "actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c",
    }
    used_actions = {
        step["uses"]
        for job in jobs.values()
        for step in job.get("steps", ())
        if "uses" in step
    }
    assert used_actions == reviewed_actions


def test_every_test_run_is_split_into_all_of_its_parts() -> None:
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    for name, count, minutes in (("tests", 12, 20), ("windows-tests", 16, 25)):
        job = jobs[name]
        assert job["timeout-minutes"] == minutes and "if" not in job
        assert job["strategy"]["fail-fast"] is False
        assert job["strategy"]["matrix"]["shard"] == list(range(count))
        runs = [step for step in job["steps"] if "pytest" in step.get("run", "")]
        assert len(runs) == 1 and "if" not in runs[0]
        assert runs[0]["run"].split() == [
            "python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=short",
            "-p", "scripts.branch_coverage", *f"--test-shard=${{{{ matrix.shard }}}}/{count}".split(" "),
        ]
    assert jobs["tests"]["strategy"]["matrix"]["python-version"] == ["3.10", "3.11", "3.12", "3.13", "3.14"]
    # The tests compare with Node; its version decides some of the answers.
    for name in ("tests", "windows-tests", "branch-coverage-plan", "branch-coverage"):
        node = [step for step in jobs[name]["steps"] if str(step.get("uses", "")).startswith("actions/setup-node@")]
        assert [step["with"] for step in node] == [{"node-version": "24.15.0"}]


def test_quality_workflow_preserves_governance_runs_and_browser_dependencies() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))
    assert triggers["push"] == {"branches": ["main"], "tags": ["v*"]}
    concurrency = workflow["concurrency"]

    assert concurrency == {
        "group": "quality-${{ github.event_name }}-${{ github.ref }}",
        "cancel-in-progress": (
            "${{ github.event_name == 'push' || "
            "github.event_name == 'pull_request' }}"
        ),
    }
    wheel_smoke = next(
        step["run"]
        for step in workflow["jobs"]["quality"]["steps"]
        if step.get("name") == "Verify wheel in an isolated environment"
    )
    assert "python\" -m playwright install --with-deps chromium" in wheel_smoke
    assert "await playwright.chromium.launch(headless=True)" in wheel_smoke
    assert 'stderr_path.read_text(encoding="utf-8")' in wheel_smoke
    assert wheel_smoke.index("errlog.close()") < wheel_smoke.index("stderr_path.read_text")
    windows_wheel_smoke = next(
        step["run"]
        for step in workflow["jobs"]["windows-wheel"]["steps"]
        if step.get("name") == "Build and smoke-test the installed Windows wheel"
    )
    assert "python -m build --wheel" in windows_wheel_smoke
    assert "Scripts/bundleInspector.exe" in windows_wheel_smoke
    assert "Scripts/bundleInspector-mcp.exe" in windows_wheel_smoke
    assert "Scripts/bundleInspector-mcp-config.exe" in windows_wheel_smoke
    assert "Scripts/bundleInspector-mcp-privileged.exe" in windows_wheel_smoke
    assert "$mcpConfigCli --help" in windows_wheel_smoke
    assert "$privilegedMcpCli --help" in windows_wheel_smoke
    assert 'await client.list_resource_templates()' in windows_wheel_smoke
    assert 'await client.read_resource(' in windows_wheel_smoke
    assert 'stderr_path.read_text(encoding="utf-8")' in windows_wheel_smoke
    assert "asyncio.wait_for(smoke(), timeout=30)" in windows_wheel_smoke
    for installed_smoke in (wheel_smoke, windows_wheel_smoke):
        assert 'assert listed.structuredContent == listed_payload' in installed_smoke
        assert f'assert listed_payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}' in installed_smoke
        assert f'assert listed_payload["jobs"][0]["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}' in installed_smoke
        assert '"get_job_status"' in installed_smoke
        assert 'assert status.structuredContent == status_payload' in installed_smoke
        assert f'assert status_payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}' in installed_smoke
        assert '"get_report_page"' in installed_smoke
        assert 'assert report.structuredContent == report_payload' in installed_smoke
        assert f'assert report_payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}' in installed_smoke
        assert 'assert payload == status_payload' in installed_smoke
        assert f'assert payload["schema_version"] == {PUBLIC_PROJECTION_SCHEMA_VERSION}' in installed_smoke
        assert 'assert report_payload["targets"] == [TARGET_URL]' in installed_smoke
        assert 'assert encoded.count("WHEEL_TARGET_CANARY") == 1' in installed_smoke
        assert 'assert "WHEEL_TARGET_CANARY" not in stderr' in installed_smoke
        assert "scripts/smoke_installed_privileged_mcp.py" in installed_smoke
        assert "--entrypoint" in installed_smoke
    dashboard_job = workflow["jobs"]["dashboard-browser"]
    assert dashboard_job["runs-on"] == "ubuntu-latest"
    assert dashboard_job["timeout-minutes"] == 12
    assert "if" not in dashboard_job
    dashboard_setup = next(
        step
        for step in dashboard_job["steps"]
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    )
    assert dashboard_setup["with"]["python-version"] == "3.13"
    browser_install = next(
        step["run"]
        for step in dashboard_job["steps"]
        if step.get("name") == "Install project and browser dependencies"
    )
    assert '-e ".[dev]"' in browser_install
    assert "python -m pip check" in browser_install
    assert "python -m playwright install --with-deps chromium" in browser_install
    browser_gate = next(
        step
        for step in dashboard_job["steps"]
        if step.get("name") == "Run generated dashboard from file URL"
    )
    assert browser_gate["env"] == {"BUNDLEINSPECTOR_DASHBOARD_BROWSER": "1"}
    assert browser_gate["run"] == (
        "python -m pytest -q -p no:cacheprovider --tb=short "
        "tests/test_reporter/test_dashboard_ui.py"
    )
    assert "if" not in browser_gate
    heldout_condition = workflow["jobs"]["heldout-governance"]["if"]
    assert "github.event_name == 'push'" in heldout_condition
    assert "startsWith(github.ref, 'refs/tags/v')" in heldout_condition
    assert "github.event_name == 'release'" in heldout_condition


def test_installed_privileged_mcp_smoke_is_signed_and_exact() -> None:
    content = PRIVILEGED_INSTALLED_SMOKE.read_text(encoding="utf-8")
    required = (
        "write_signed_config",
        "materialize_startup_config_bindings",
        '"tier": "passive-privileged"',
        '"tier": "collaboration-privileged"',
        '"bundleinspector://capabilities"',
        'client.call_tool("get_capabilities", {})',
        '"list_authorized_analyses"',
        '"get_analysis_manifest"',
        '"get_collaboration_manifest"',
        '"expected_analysis_revision": analysis_revision',
        "len(tools.tools) != len(expected)",
        "len(resource_names) != len(expected)",
        "len(tool_capability_names) != len(expected)",
        "_successful_content_json(",
        '"tool_count": observed_tool_count',
        'environment.pop("BUNDLEINSPECTOR_PRIVILEGED_CONFIG", None)',
        'environment.pop("BUNDLEINSPECTOR_PRIVILEGED_CONFIG_KEY", None)',
        '"disabled by default"',
    )
    missing = [fragment for fragment in required if fragment not in content]
    assert not missing, f"installed privileged smoke lost contract checks: {missing}"


def test_distribution_metadata_keeps_runtime_and_artifact_contracts() -> None:
    content = PYPROJECT.read_text(encoding="utf-8")

    required_fragments = (
        'requires-python = ">=3.10,<3.15"',
        '"Programming Language :: Python :: 3.10"',
        '"Programming Language :: Python :: 3.11"',
        '"Programming Language :: Python :: 3.12"',
        '"Programming Language :: Python :: 3.13"',
        '"Programming Language :: Python :: 3.14"',
        'bundleInspector = "bundleInspector.entrypoint:main"',
        'bundleInspector-mcp = "bundleInspector.mcp_server.server:main"',
        'mcp = [\n    "jsonschema>=4.20,<5",\n    "mcp>=1.28.1,<2"',
        '"PyYAML>=6.0,<7"',
        'requires = ["hatchling==1.31.0"]',
        '"build==1.5.0"',
        '"twine==6.2.0"',
        '"check-wheel-contents==0.6.3"',
        '[tool.hatch.build.targets.wheel]\npackages = ["src/bundleInspector"]',
        '[tool.hatch.build.targets.sdist]\ninclude = [',
        '    "/src",',
        '    "/tests",',
        '    "/scripts",',
        '    "/benchmarks",',
        '    "/packaging",',
    )
    missing = [fragment for fragment in required_fragments if fragment not in content]
    assert not missing, f"distribution metadata lost mandatory contracts: {missing}"
    assert (REPO_ROOT / "src" / "bundleInspector" / "py.typed").is_file()
    assert (REPO_ROOT / "src" / "bundleInspector" / "parser" / "acorn_parse.js").is_file()


def test_performance_constraints_match_benchmark_dependency_contracts() -> None:
    parsed = _parse_exact_constraints(CONSTRAINTS)

    detection = _literal_assignment(
        REPO_ROOT / "scripts" / "benchmark_detection.py",
        "DETECTION_DEPENDENCY_VERSIONS",
    )
    correlator = _literal_assignment(
        REPO_ROOT / "scripts" / "benchmark_correlator.py",
        "CORRELATOR_DEPENDENCY_NAMES",
    )
    assert isinstance(detection, dict)
    assert isinstance(correlator, tuple)
    assert parsed == detection
    assert set(correlator) <= set(parsed)


def test_packaging_constraints_pin_the_reviewed_release_toolchain() -> None:
    assert _parse_exact_constraints(PACKAGING_CONSTRAINTS) == {
        "pip": "26.1.2",
        "hatchling": "1.31.0",
        "build": "1.5.0",
        "twine": "6.2.0",
        "check-wheel-contents": "0.6.3",
        "mypy": "2.3.0",
        "ruff": "0.16.2",
    }
    rationale = PACKAGING_CONSTRAINTS.read_text(encoding="utf-8").casefold()
    assert "does not claim cross-os" in rationale
    assert "timestamp-stable bytes" in rationale


@pytest.mark.parametrize(
    ("job", "step", "script"),
    [
        ("windows-wheel", "Build and smoke-test the installed Windows wheel", r"@'\n(.*?)\n'@ \|"),
        ("quality", "Verify wheel in an isolated environment", r"bundleInspector-mcp\" \\\n[^\n]*<<'PY'\n(.*?)\nPY\n"),
    ],
)
def test_installed_mcp_smoke_script_agrees_with_the_product(tmp_path: Path, job: str, step: str, script: str) -> None:
    """The scripts run late in long jobs, so a check the product outgrew would show only there."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    run = next(item["run"] for item in workflow["jobs"][job]["steps"] if item.get("name") == step)
    found = re.findall(script, run, re.DOTALL)
    assert len(found) == 1 and "ClientSession" in found[0]
    entrypoint = shutil.which("bundleInspector-mcp", path=sysconfig.get_path("scripts"))
    assert entrypoint, "the mcp extra installs this command"

    result = subprocess.run(
        [sys.executable, "-"],
        input=found[0],
        cwd=tmp_path,
        env={**os.environ, "MCP_ENTRYPOINT": entrypoint},
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )

    assert result.returncode == 0, result.stderr
