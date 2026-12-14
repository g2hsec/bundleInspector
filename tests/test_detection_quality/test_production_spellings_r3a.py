"""Production-spelled acceptance for FIX-R3A (REVIEW-R3 R3-02, R3-03, R3-05, R3-06).

Reviewer R3 confirmed detection losses on spellings the earlier acceptance fixtures never used:
webpack/Vite-renamed axios receivers and terser-renamed jQuery plugins (R3-02), renamed GraphQL
tags and documents sent in a request body (R3-03), uploads whose verb collapsed to `UNKNOWN`
(R3-05), and the silent `rules.min_confidence: medium` filter (R3-06). Each test names its item.

Fixtures live in ``tests/fixtures/production_spellings_r3a``; every value in them is fake. The
detection cases run the in-process ``RuleEngine`` (the asset analyzer's path, with the parser's
path-derived language hint); R3-06 is asserted through the public CLI in a subprocess whose
``PYTHONPATH`` is the source tree under test.

The fixtures live outside ``tests/fixtures/production_shapes``: that tree is governed by the shared
acceptance module (``test_production_bundle_shapes.py::test_gov01_every_production_fixture_is_exercised``
requires every file in it to be named by the two shared modules, which this package does not edit). The
same governance checks are applied here to this directory (every fixture exercised, complete parses,
distribution admissibility) together with a fake-values check.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import shutil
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

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_r3a"
TESTED_SRC = Path(bundleInspector.__file__).resolve().parents[1]
LANE_B = "request_site_candidate"
REQUEST_LANES = frozenset({"api_endpoint", LANE_B})


@cache
def _analyze(name: str, min_confidence: str = "low") -> tuple[Finding, ...]:
    source = (FIXTURES / name).read_text(encoding="utf-8")
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url=f"https://shop.example.test/assets/{name}", file_hash=name,
                              source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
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


def _metadata(name: str, value: str, value_type: str) -> dict[str, Any]:
    (finding,) = [item for item in _analyze(name) if item.value_type == value_type and item.extracted_value == value]
    return dict(finding.metadata or {})


# ======================================================================================== R3-02


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("wp5_axios_default.chunk.js", {
            (LANE_B, "/orders", "GET"), (LANE_B, "/carts/${dynamic}", "DELETE"),
            (LANE_B, "/projects/${dynamic}/members", "POST"), (LANE_B, "/admin/users/${dynamic}", "DELETE"),
            (LANE_B, "/admin/audit/${dynamic}", "PUT"), (LANE_B, "/account/prefs/${dynamic}", "PATCH"),
        }),
        ("wp4_axios_compat.chunk.js", {
            (LANE_B, "/invoices?page=1", "GET"), (LANE_B, "/invoices/${dynamic}/archive", "POST"),
            (LANE_B, "/tenants/${dynamic}", "DELETE"), (LANE_B, "/admin/keys/${dynamic}", "POST"),
        }),
        ("vite_renamed_import.js", {
            (LANE_B, "/orders", "GET"), (LANE_B, "/orders/${dynamic}", "DELETE"),
            (LANE_B, "/orders/${dynamic}", "PATCH"), (LANE_B, "/exports/orders/${dynamic}", "POST"),
        }),
    ],
    ids=["webpack5-default-export", "webpack4-compat-getter", "vite-renamed-import"],
)
def test_r302_bundler_renamed_axios_calls_surface_with_their_verb(fixture: str, expected: set[tuple[str, str, str]]) -> None:
    assert _requests(fixture) == expected
    for _, value, _ in expected:
        rows = [item for item in _analyze(fixture) if item.extracted_value == value and item.value_type == LANE_B]
        assert {(item.metadata or {}).get("request_callee_basis") for item in rows} == {"module_binding_convention"}


def test_r302_terser_renamed_jquery_plugin_and_ready_callbacks_surface_with_their_verb() -> None:
    assert _requests("jquery_plugin.min.js") == {
        (LANE_B, "/carts/${dynamic}/items", "POST"), (LANE_B, "/catalog/featured", "GET"),
        (LANE_B, "/catalog/banners", "GET"), (LANE_B, "/newsletter/subscribe", "POST"),
        (LANE_B, "/session/flags", "GET"),
    }
    metadata = _metadata("jquery_plugin.min.js", "/newsletter/subscribe", LANE_B)
    assert metadata["request_family"] == "jquery"
    assert metadata["request_callee_basis"] == "library_global_binding"


def test_r302_look_alike_receivers_stay_negative() -> None:
    # Map.get, a lodash-style getter, a message catalog, a route registration, an arbitrary
    # parameter, an event handler's argument and an IIFE of another global.
    assert _requests("lookalike_receivers.chunk.js") == set()


def test_r302_request_context_clue_takes_the_static_prefix_when_the_candidate_is_hidden() -> None:
    clues = {
        (finding.extracted_value, (finding.metadata or {}).get("literal_part"))
        for finding in _analyze("wp5_axios_default.chunk.js", "medium") if finding.value_type == "api_path"
    }
    assert {("/admin/users/", "static_prefix"), ("/account/prefs/", "static_prefix")} <= clues


# ======================================================================================== R3-03


def test_r303_operations_behind_renamed_tags_are_reported_by_shape() -> None:
    operations = {
        (finding.extracted_value, finding.confidence.value, (finding.metadata or {}).get("tag_basis"))
        for finding in _analyze("apollo_mangled.chunk.js") if finding.value_type == "graphql_operation"
    }
    assert operations == {
        ("mutation DeleteUser", "medium", "shape"), ("query AdminUsers", "medium", "shape"),
        ("query Me", "medium", "shape"), ("mutation ArchiveOrder", "medium", "shape"),
    }


def test_r303_a_document_no_transport_sends_stays_unreported() -> None:
    assert not [item for item in _analyze("apollo_orphan_documents.chunk.js") if item.value_type == "graphql_operation"]


def test_r303_a_document_in_a_fetch_body_is_reported() -> None:
    operations = [item for item in _analyze("graphql_fetch_body.js") if item.value_type == "graphql_operation"]
    assert [(item.extracted_value, (item.metadata or {}).get("source")) for item in operations] == [
        ("query GetInvoice", "request_body"),
    ]


# ======================================================================================== R3-05


def test_r305_uploads_keep_their_literal_verb_in_the_strict_lane() -> None:
    assert _requests("upload_init.js") == {
        ("api_endpoint", "/api/v2/users/me/avatar", "POST"),
        ("api_endpoint", "/api/v2/docs/${...}", "PUT"),
        ("api_endpoint", "/api/v2/attachments/${...}", "PATCH"),
        # `method` itself unresolved, or replaceable by a later spread.
        ("api_endpoint", "/api/v2/dynamic", "UNKNOWN"),
        ("api_endpoint", "/api/v2/overridable", "UNKNOWN"),
    }
    for value in ("/api/v2/users/me/avatar", "/api/v2/docs/${...}", "/api/v2/attachments/${...}"):
        metadata = _metadata("upload_init.js", value, "api_endpoint")
        # F02-7 §12.2.1: the member-preservation assumption replaced the verb-only one.
        assert metadata["projection_assumptions"] == ["init_member_conversion_preserves_members"]
        assert metadata["request_contract"]["method"] == metadata["method"]


# ======================================================================================== R3-06


def _cli(tmp_path: Path, fixture: str, min_confidence: str, *, quiet: bool) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    inputs = tmp_path / f"in-{min_confidence}-{int(quiet)}"
    inputs.mkdir()
    shutil.copy2(FIXTURES / fixture, inputs / fixture)
    config = tmp_path / f"config-{min_confidence}-{int(quiet)}.yml"
    config.write_text(
        f"cache_dir: {json.dumps((tmp_path / f'cache-{min_confidence}-{int(quiet)}').as_posix())}\n"
        f"rules:\n  min_confidence: {min_confidence}\n",
        encoding="utf-8",
    )
    output = tmp_path / f"report-{min_confidence}-{int(quiet)}.json"
    environment = dict(os.environ)
    environment.update(PYTHONPATH=str(TESTED_SRC), PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
                       NO_COLOR="1", COLUMNS="240")
    completed = subprocess.run(
        [sys.executable, "-m", "bundleInspector", "analyze", str(inputs), "--config", str(config),
         "-f", "json", "-o", str(output), "--no-banner", *(["-q"] if quiet else [])],
        cwd=str(tmp_path), env=environment, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=900, check=False,
    )
    assert completed.returncode in {0, 1}, completed.stderr[-2000:]
    return completed, json.loads(output.read_text(encoding="utf-8"))


def _threshold_issues(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        issue for issue in (report.get("completeness") or {}).get("issues") or []
        if (issue.get("details") or {}).get("reason") == "confidence_threshold_filtered"
    ]


def test_r306_a_medium_profile_discloses_what_its_threshold_removed(tmp_path: Path) -> None:
    completed, report = _cli(tmp_path, "vite_renamed_import.js", "medium", quiet=False)
    (issue,) = _threshold_issues(report)
    details = issue["details"]
    assert issue["code"] == "rule_analysis_incomplete"
    assert details["component"] == "rule_engine" and details["min_confidence"] == "medium"
    assert details["filtered_by_lane"]["lane_b"] == 4
    assert details["filtered_count"] == sum(details["filtered_by_lane"].values())
    assert "coverage_preserved" not in details
    assert not [finding for finding in report.get("findings", []) if finding.get("value_type") == LANE_B]
    assert "Threshold" in completed.stdout
    assert "below rules.min_confidence=medium not reported" in completed.stdout


def test_r305_uploads_rank_as_state_changing_requests(tmp_path: Path) -> None:
    # CLS-01: a state-changing request ranks P2; the UNKNOWN verb used to leave uploads at P3.
    _, report = _cli(tmp_path, "upload_init.js", "low", quiet=True)
    tiers = {
        str(finding.get("extracted_value")): str(
            (finding.get("metadata") or {}).get("effective_risk_tier") or finding.get("risk_tier") or ""
        )
        for finding in report.get("findings", []) if finding.get("value_type") == "api_endpoint"
    }
    assert tiers["/api/v2/users/me/avatar"] == "P2"
    assert tiers["/api/v2/docs/${...}"] == "P2"


def test_r306_the_default_profile_records_no_threshold_note(tmp_path: Path) -> None:
    _, report = _cli(tmp_path, "vite_renamed_import.js", "low", quiet=True)
    assert _threshold_issues(report) == []
    assert len([finding for finding in report.get("findings", []) if finding.get("value_type") == LANE_B]) == 4


# ================================================================================ fixture governance

# Fixture -> the test that exercises it.
EXERCISED = {
    "wp5_axios_default.chunk.js": "test_r302_bundler_renamed_axios_calls_surface_with_their_verb",
    "wp4_axios_compat.chunk.js": "test_r302_bundler_renamed_axios_calls_surface_with_their_verb",
    "vite_renamed_import.js": "test_r302_bundler_renamed_axios_calls_surface_with_their_verb",
    "jquery_plugin.min.js": "test_r302_terser_renamed_jquery_plugin_and_ready_callbacks_surface_with_their_verb",
    "lookalike_receivers.chunk.js": "test_r302_look_alike_receivers_stay_negative",
    "apollo_mangled.chunk.js": "test_r303_operations_behind_renamed_tags_are_reported_by_shape",
    "apollo_orphan_documents.chunk.js": "test_r303_a_document_no_transport_sends_stays_unreported",
    "graphql_fetch_body.js": "test_r303_a_document_in_a_fetch_body_is_reported",
    "upload_init.js": "test_r305_uploads_keep_their_literal_verb_in_the_strict_lane",
}


def test_r3a_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(EXERCISED)
    module = sys.modules[__name__]
    for name, test in EXERCISED.items():
        # The named test exists and its own parameters or body name the fixture.
        function = getattr(module, test)
        marks = getattr(function, "pytestmark", [])
        parameters = repr([mark.args for mark in marks])
        assert name in inspect.getsource(function) or name in parameters, (name, test)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_r3a_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = parse_js(source, language_hint=language_hint_from_path(path.name)) if hinted else parse_js(source)
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_r3a_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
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


def test_r3a_fixtures_hold_fake_values_only() -> None:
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
