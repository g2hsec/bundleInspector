"""Production-spelled acceptance for FIX-R3A2 (follow-ups of FIX-R3A).

1. R3-06 x FIX-RX2: a finding the partial-parse replay recovers and `rules.min_confidence` removes is
   counted in the file's one threshold note (it used to vanish silently).
2. R3-06: the threshold note stays visible (JSON completeness issue, CLI `Threshold` row) but no status
   counts it: a run whose only issue is the note is `complete` on every report surface.
3. R3-03: a `gql` / `graphql`-named tag whose only transport is a renamed client recognized by its
   GraphQL endpoint is reported like a renamed (shape) tag.
5. R3-02 (P3): a call of an export of a module whose factory is bundled in the same file and carries
   axios's own signatures is a Lane A request under `bundled_module_identity_by_signatures`.

Item 4 (documents without an in-file transport) changes nothing here: frozen artifacts pin the current
policy (EP-07 and the governed public corpus), so it is reported for the user's decision instead.

Fixtures live in ``tests/fixtures/production_spellings_r3a2``; every value in them is fake. The detection
cases run the in-process ``RuleEngine`` with the parser's path-derived language hint; items 1 and 2 run
the public CLI in a subprocess (``PYTHONPATH`` = the source tree under test) on sources the tests write,
since the only low-confidence finding of a run that has no other completeness issue is a (FAKE) secret
candidate, which the fixture governance below forbids in fixture files. The governance checks of
``test_production_spellings_r3a.py`` are applied to this fixture directory.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import subprocess
import sys
from functools import cache
from pathlib import Path
from typing import Any

import pytest

import bundleInspector
from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from scripts import verify_distribution_contents as distribution_verifier

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_r3a2"
TESTED_SRC = Path(bundleInspector.__file__).resolve().parents[1]
LANE_A = "api_endpoint"
LANE_B = "request_site_candidate"
REQUEST_LANES = frozenset({LANE_A, LANE_B})
IDENTITY_ASSUMPTIONS = ["bundled_module_identity_by_signatures", "external_code_preserves_network_globals"]


@cache
def _analyze(name: str) -> tuple[Finding, ...]:
    source = (FIXTURES / name).read_text(encoding="utf-8")
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url=f"https://shop.example.test/assets/{name}", file_hash=name,
                              source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence="low"))
    engine.register_defaults()
    return tuple(engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context))


def _method(finding: Finding) -> str:
    metadata = finding.metadata or {}
    return str(metadata.get("method") or metadata.get("expected_method") or "")


def _requests(name: str) -> set[tuple[str, str, str]]:
    return {
        (finding.value_type, finding.extracted_value, _method(finding))
        for finding in _analyze(name) if finding.value_type in REQUEST_LANES
    }


# ================================================================================ item 5 (R3-02)


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("wp5_vendor_axios.chunk.js", {
            (LANE_A, "/api/v2/orders", "GET"), (LANE_A, "/api/v2/carts/${...}", "DELETE"),
            (LANE_A, "/api/v2/projects/${...}/members", "POST"), (LANE_A, "/api/v2/admin/users/${...}", "DELETE"),
            # A module with the same verbs and none of axios's signatures stays a candidate.
            (LANE_B, "/cache/warm", "GET"),
        }),
        ("wp4_hashed_axios.chunk.js", {
            (LANE_A, "/invoices?page=${...}", "GET"), (LANE_A, "/invoices/${...}/archive", "POST"),
            (LANE_A, "/tenants/${...}", "DELETE"), (LANE_A, "/admin/keys/${...}/rotate", "POST"),
        }),
    ],
    ids=["webpack5-vendor-chunk", "webpack4-hashed-commonjs-reexport"],
)
def test_r3a2_calls_of_a_bundled_axios_module_are_lane_a_requests(fixture: str, expected: set[tuple[str, str, str]]) -> None:
    assert _requests(fixture) == expected
    for finding in _analyze(fixture):
        if finding.value_type != LANE_A:
            continue
        metadata = finding.metadata or {}
        assert metadata["request_callee_basis"] == "bundled_module_signatures"
        assert metadata["provenance_assumptions"] == IDENTITY_ASSUMPTIONS
        assert "provenance-assumed" in finding.tags
        assert finding.confidence.value in {"low", "medium"}


def test_r3a2_a_bundled_axios_export_this_file_replaces_stays_a_candidate() -> None:
    requests = _requests("wp5_axios_replaced.chunk.js")
    assert (LANE_B, "/profile/summary", "GET") in requests
    assert not [item for item in requests if item[0] == LANE_A and item[1] == "/profile/summary"]
    (candidate,) = [item for item in _analyze("wp5_axios_replaced.chunk.js") if item.extracted_value == "/profile/summary"]
    metadata = candidate.metadata or {}
    assert metadata["request_family"] == "axios"
    assert "callee_replacement_unverified" in metadata["projection_assumptions"]


# ================================================================================ item 3 (R3-03)


def test_r3a2_a_named_tag_behind_a_renamed_client_is_reported_like_a_shape_tag() -> None:
    operations = {
        (finding.extracted_value, finding.confidence.value, (finding.metadata or {}).get("tag_basis"))
        for finding in _analyze("apollo_named_tag_renamed_link.chunk.js") if finding.value_type == "graphql_operation"
    }
    # The third document (`query Broken`) is not an executable document and stays out.
    assert operations == {
        ("query AccountOverview", "medium", "shape"), ("mutation CancelSubscription", "medium", "shape"),
    }


# ================================================================ items 1 and 2 (R3-06, through the CLI)


def _cli(tmp_path: Path, label: str, source: str, *, fmt: str = "json") -> tuple[subprocess.CompletedProcess[str], Path]:
    inputs = tmp_path / f"in-{label}"
    inputs.mkdir()
    (inputs / "bundle.js").write_text(source, encoding="utf-8")
    config = tmp_path / f"config-{label}.yml"
    config.write_text(
        f"cache_dir: {json.dumps((tmp_path / f'cache-{label}').as_posix())}\nrules:\n  min_confidence: medium\n",
        encoding="utf-8",
    )
    output = tmp_path / f"report-{label}.{fmt}"
    environment = dict(os.environ)
    environment.update(PYTHONPATH=str(TESTED_SRC), PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
                       NO_COLOR="1", COLUMNS="240")
    completed = subprocess.run(
        [sys.executable, "-m", "bundleInspector", "analyze", str(inputs), "--config", str(config),
         "-f", fmt, "-o", str(output), "--no-banner"],
        cwd=str(tmp_path), env=environment, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=900, check=False,
    )
    assert completed.returncode in {0, 1}, completed.stderr[-2000:]
    return completed, output


def _threshold_issues(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        issue for issue in (report.get("completeness") or {}).get("issues") or []
        if (issue.get("details") or {}).get("reason") == "confidence_threshold_filtered"
    ]


# A run whose only completeness issue under `medium` is the threshold note (a FAKE low-confidence
# secret candidate is what the threshold removes).
_NOTE_ONLY = 'var settings = {api_key: "abcd1234efgh5678"};\nfetch("/api/v1/items/1", {method: "DELETE"});\n'


def test_r3a2_a_run_whose_only_issue_is_the_threshold_note_is_complete(tmp_path: Path) -> None:
    completed, output = _cli(tmp_path, "json", _NOTE_ONLY)
    report = json.loads(output.read_text(encoding="utf-8"))
    completeness = report["completeness"]
    (issue,) = _threshold_issues(report)
    assert completeness["issues"] == [issue]
    assert issue["details"]["filtered_by_rule"] == {"secret-detector": 1}
    assert (completeness["status"], completeness["is_complete"]) == ("complete", True)
    assert not [finding for finding in report["findings"] if finding.get("confidence") == "low"]
    # Visible in the CLI summary, informational for its coverage cell.
    assert "below rules.min_confidence=medium not reported" in completed.stdout
    coverage_line = next(line for line in completed.stdout.splitlines() if "Coverage" in line)
    assert "complete" in coverage_line and "loss" not in coverage_line
    _, sarif_output = _cli(tmp_path, "sarif", _NOTE_ONLY, fmt="sarif")
    sarif = json.loads(sarif_output.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True


# The replay recovers the flow below the unparsed statement; marked as replayed it is LOW.
_REPLAYED = "var x = location.hash;\ndocument.body.innerHTML = x;\n\nvar broken = ;\n"


def test_r3a2_a_replayed_finding_the_threshold_removes_is_counted(tmp_path: Path) -> None:
    _, output = _cli(tmp_path, "replay", _REPLAYED)
    report = json.loads(output.read_text(encoding="utf-8"))
    (issue,) = _threshold_issues(report)
    assert issue["details"]["filtered_by_rule"].get("taint-flow-detector") == 1
    assert issue["details"]["filtered_count"] == sum(issue["details"]["filtered_by_lane"].values())
    assert not [finding for finding in report["findings"] if finding.get("rule_id") == "taint-flow-detector"]


# ================================================================================ fixture governance

# Fixture -> the test that exercises it.
EXERCISED = {
    "wp5_vendor_axios.chunk.js": "test_r3a2_calls_of_a_bundled_axios_module_are_lane_a_requests",
    "wp4_hashed_axios.chunk.js": "test_r3a2_calls_of_a_bundled_axios_module_are_lane_a_requests",
    "wp5_axios_replaced.chunk.js": "test_r3a2_a_bundled_axios_export_this_file_replaces_stays_a_candidate",
    "apollo_named_tag_renamed_link.chunk.js": "test_r3a2_a_named_tag_behind_a_renamed_client_is_reported_like_a_shape_tag",
}


def test_r3a2_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(EXERCISED)
    module = sys.modules[__name__]
    for name, test in EXERCISED.items():
        # The named test exists and its own parameters or body name the fixture.
        function = getattr(module, test)
        marks = getattr(function, "pytestmark", [])
        parameters = repr([mark.args for mark in marks])
        assert name in inspect.getsource(function) or name in parameters, (name, test)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_r3a2_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = parse_js(source, language_hint=language_hint_from_path(path.name)) if hinted else parse_js(source)
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_r3a2_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
    repository_root = FIXTURES.parents[2]
    rejected = []
    for path in sorted(item for item in FIXTURES.rglob("*") if item.is_file()):
        relative = path.relative_to(repository_root).as_posix()
        try:
            distribution_verifier._validate_archive_path(relative, "fixture")
            distribution_verifier._validate_payload_path(relative, "fixture")
        except distribution_verifier.DistributionVerificationError as error:
            rejected.append(str(error))
    assert not rejected


_URL_HOST = re.compile(r"(?:https?|wss?)://([^/\s\"'`?#]+)")


def test_r3a2_fixtures_hold_fake_values_only() -> None:
    hosts = {
        match.group(1)
        for path in sorted(FIXTURES.glob("*.js"))
        for match in _URL_HOST.finditer(path.read_text(encoding="utf-8"))
    }
    # Every absolute URL points at a reserved test domain (RFC 6761 `.test`).
    assert hosts and all(host == "localhost" or host.endswith(".test") for host in hosts), hosts
    # Nothing in them is a credential.
    secrets = [
        (path.name, finding.value_type, finding.extracted_value)
        for path in sorted(FIXTURES.glob("*.js"))
        for finding in _analyze(path.name)
        if finding.category.value == "secret"
    ]
    assert secrets == []
