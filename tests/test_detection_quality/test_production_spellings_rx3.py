"""Production-spelled acceptance: grammar-gap syntax on the hinted path (FIX-RX3 item 1).

tree-sitter-javascript 0.25.0 rejects reserved words other than ``default`` as module export names
and reserved words as JSX attribute names. Bundlers keep a module's export names, so an HTTP helper
exporting ``delete``/``new`` ends its chunk in ``export{d as delete,p as new}`` and its importers
read ``import{delete as x}``; Preact/Solid/Vue-JSX sources write ``<div class="...">`` and
``<label for="...">`` and reach remote scans through source-map ``sourcesContent``. Before the fix
the hinted parse of these files (local ``analyze``, a source named ``.js``/``.jsx``) was PARTIAL and
lost taint flows, role checks and request methods that the unhinted parse of the same bytes (remote
``scan``) found. Now the hinted parse takes the complete result of the unhinted chain: the findings
equal the unhinted ones and the fallback is disclosed as an analysis note.

Fixtures (synthetic: relative URLs only, no credential, no host) in
``tests/fixtures/production_spellings_rx3``:

* ``Profile-8b1d2e3f.js`` - a Vite route chunk (DOM XSS from ``location.hash``, POST and DELETE
  requests, an ``admin`` role check, a route table) ending in ``export{d as delete,p as new,r as
  default}``;
* ``Profile-plain-tail.js`` - the same chunk ending in ``export{d as remove,p as create,r as
  default}`` (control: the JavaScript grammar reads it, no fallback);
* ``account-2c4f6a8e.js`` - an importer: ``import{delete as x,new as y,default as h}``, a
  reserved-name re-export ``export{if as when,for as each}from`` and a credentialed PUT request;
* ``login-form-7d6e5f4a.js`` - a JSX component in a ``.js`` file (as CRA/Vite projects write them) with
  ``class``/``for`` attributes, a DOM XSS sink, a POST login request and an ``admin`` role check;
* ``login-9a8b7c6d.js`` - a compiled chunk whose inline source map carries that component as
  ``sourcesContent`` named ``src/components/LoginForm.jsx`` (the ``jsx`` hint of a remote scan).

The distribution reviews ``.js`` fixtures only (no ``.jsx``/``.map``), so the ``.jsx`` source travels the
way remote scans meet it: inside a source map.

The same governance checks as the shared acceptance modules apply to this directory: every fixture is
exercised, parses completely on both paths, is admissible to the reviewed distribution, and every
value in it is fake.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

import bundleInspector
from bundleInspector.config import Config
from bundleInspector.core.completeness_semantics import ANALYSIS_NOTE, coverage_class
from bundleInspector.parser import tree_sitter_backend
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding
from scripts import verify_distribution_contents as distribution_verifier

pytestmark = pytest.mark.skipif(
    not tree_sitter_backend.tree_sitter_available(),
    reason="the hinted path is the tree-sitter backend",
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_rx3"
TESTED_SRC = Path(bundleInspector.__file__).resolve().parents[1]
RESERVED_TAIL = "Profile-8b1d2e3f.js"
PLAIN_TAIL = "Profile-plain-tail.js"
IMPORTER = "account-2c4f6a8e.js"
JSX_FORM = "login-form-7d6e5f4a.js"
MAPPED_CHUNK = "login-9a8b7c6d.js"
MAPPED_SOURCE = "src/components/LoginForm.jsx"
FIXTURE_NAMES = (RESERVED_TAIL, PLAIN_TAIL, IMPORTER, JSX_FORM, MAPPED_CHUNK)
GRAMMAR_GAP_FIXTURES = (RESERVED_TAIL, IMPORTER, JSX_FORM)
# Credential spellings a real secret would use; a fixture may hold none of them.
_CREDENTIAL_SHAPES = re.compile(
    r"sk_(?:live|test)_|pk_live_|AKIA[0-9A-Z]{12}|gh[pousr]_[A-Za-z0-9]{20}|xox[abprs]-|"
    r"AIza[0-9A-Za-z_-]{20}|eyJ[A-Za-z0-9_-]{10,}\.|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


def _mapped_sources() -> dict[str, str]:
    """The ``sourcesContent`` of the chunk's inline source map, by source name."""
    chunk = (FIXTURES / MAPPED_CHUNK).read_text(encoding="utf-8")
    marker = "//# sourceMappingURL=data:application/json;base64,"
    payload = chunk[chunk.index(marker) + len(marker) :].strip()
    source_map = json.loads(base64.b64decode(payload))
    return dict(zip(source_map["sources"], source_map["sourcesContent"], strict=True))


def _source(name: str) -> str:
    if name == MAPPED_SOURCE:
        return _mapped_sources()[MAPPED_SOURCE]
    return (FIXTURES / name).read_text(encoding="utf-8")


def _analyze(name: str, *, hinted: bool) -> tuple[Any, list[Finding], list[dict[str, Any]]]:
    source = _source(name)
    parsed = (
        parse_js(source, language_hint=language_hint_from_path(name)) if hinted else parse_js(source)
    )
    assert parsed.success and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(
        file_url=name, file_hash=digest, source_content=source, is_first_party=True
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, name, digest), context)
    events = [
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return parsed, findings, events


def _rows(findings: list[Finding]) -> list[tuple[Any, ...]]:
    return sorted(
        (
            finding.rule_id,
            finding.value_type,
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
            finding.confidence.value,
            finding.severity.value,
            str(finding.metadata.get("method") or finding.metadata.get("expected_method") or ""),
            tuple(sorted(finding.tags)),
        )
        for finding in findings
    )


def _by_type(findings: list[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.value_type, []).append(finding)
    return grouped


@pytest.mark.parametrize("name", (*GRAMMAR_GAP_FIXTURES, MAPPED_SOURCE))
def test_grammar_gap_fixtures_take_the_unhinted_chain_on_the_hinted_path(name: str) -> None:
    hinted, _findings, _events = _analyze(name, hinted=True)
    unhinted, _plain_findings, _plain_events = _analyze(name, hinted=False)

    assert hinted.completeness == "complete" and hinted.partial is False
    assert hinted.parser_used == unhinted.parser_used
    assert hinted.ast["parse_completeness"]["hinted_fallback"] == {
        "requested_language": language_hint_from_path(name),
        "reason": "hinted_syntax_error",
        "outcome": "unhinted_complete",
        "backend": unhinted.parser_used,
    }


def test_the_control_tail_stays_on_the_javascript_grammar() -> None:
    parsed, _findings, events = _analyze(PLAIN_TAIL, hinted=True)

    assert parsed.parser_used == "tree-sitter-javascript"
    assert parsed.completeness == "complete"
    assert "hinted_fallback" not in parsed.ast["parse_completeness"]
    assert not [event for event in events if event.get("component") == "parser"]


def test_reserved_name_chunk_tail_keeps_every_detector() -> None:
    _parsed, findings, _events = _analyze(RESERVED_TAIL, hinted=True)
    grouped = _by_type(findings)

    assert [item.extracted_value for item in grouped.get("taint_flow", [])] == [
        "URL/location -> innerhtml="
    ]
    assert [item.extracted_value for item in grouped.get("client_role_check", [])] == [
        'n.role === "admin"'
    ]
    assert sorted(item.extracted_value for item in grouped.get("client_route", [])) == [
        "/profile/admin/:memberId",
        "/profile/security",
    ]
    requests = sorted(
        (item.extracted_value, item.metadata.get("method"))
        for item in grouped.get("api_endpoint", [])
    )
    assert requests == [
        ("/api/v3/profile/export", "POST"),
        ("/api/v3/profile/sessions/${...}", "DELETE"),
    ]
    assert not any("partial-parse" in item.tags for item in findings)


def test_the_reserved_name_tail_changes_no_finding() -> None:
    _reserved_parse, reserved, _events = _analyze(RESERVED_TAIL, hinted=True)
    _plain_parse, plain, _plain_events = _analyze(PLAIN_TAIL, hinted=True)

    assert _rows(reserved) == _rows(plain)


@pytest.mark.parametrize("name", [JSX_FORM, MAPPED_SOURCE])
def test_jsx_form_with_reserved_attribute_names_keeps_every_detector(name: str) -> None:
    _parsed, findings, _events = _analyze(name, hinted=True)
    grouped = _by_type(findings)

    assert [item.extracted_value for item in grouped.get("taint_flow", [])] == [
        "URL/location -> innerhtml="
    ]
    assert [item.extracted_value for item in grouped.get("dom_html_sink", [])] == ["innerHTML="]
    assert [item.extracted_value for item in grouped.get("client_role_check", [])] == [
        'user && (user.role === "admin")'
    ]
    assert [
        (item.extracted_value, item.metadata.get("method"))
        for item in grouped.get("api_endpoint", [])
    ] == [("/api/v3/auth/login", "POST")]


def test_importer_with_reserved_specifiers_keeps_its_request() -> None:
    _parsed, findings, _events = _analyze(IMPORTER, hinted=True)

    requests = [item for item in findings if item.value_type == "api_endpoint"]
    assert [(item.extracted_value, item.metadata.get("method")) for item in requests] == [
        ("/api/v3/account/password", "PUT")
    ]


@pytest.mark.parametrize("name", (*FIXTURE_NAMES, MAPPED_SOURCE))
def test_local_analyze_equals_remote_scan(name: str) -> None:
    # A local `.js`/`.jsx` file is parsed with its path's hint; a fetched asset without one.
    _hinted_parse, hinted, _hinted_events = _analyze(name, hinted=True)
    _plain_parse, plain, _plain_events = _analyze(name, hinted=False)

    assert _rows(hinted) == _rows(plain)


@pytest.mark.parametrize("name", (*GRAMMAR_GAP_FIXTURES, MAPPED_SOURCE))
def test_the_fallback_is_an_analysis_note_of_the_hinted_path_only(name: str) -> None:
    hinted, _findings, events = _analyze(name, hinted=True)
    _unhinted, _plain, plain_events = _analyze(name, hinted=False)

    notes = [event for event in events if event.get("component") == "parser"]
    assert notes == [
        {
            "component": "parser",
            "phase": "hinted_parse",
            "reason": "hinted_syntax_fallback",
            "partial_results": False,
            "coverage_preserved": True,
            "requested_language": language_hint_from_path(name),
            "backend": hinted.parser_used,
        }
    ]
    assert coverage_class({"code": "rule_analysis_incomplete", "details": notes[0]}) == ANALYSIS_NOTE
    assert not [event for event in plain_events if event.get("component") == "parser"]
    other_events = [event for event in events if event.get("component") != "parser"]
    assert other_events == plain_events


def _cli_report(workdir: Path, name: str) -> Mapping[str, Any]:
    """``python -m bundleInspector analyze`` (the local analyze path) on a copy of ``name``."""
    input_root = workdir / "input"
    input_root.mkdir(parents=True, exist_ok=True)
    shutil.copy2(FIXTURES / name, input_root / name)
    cache_dir = workdir / "cache"
    cache_dir.mkdir(exist_ok=True)
    config_path = workdir / "scan-config.yml"
    config_path.write_text(f"cache_dir: {json.dumps(cache_dir.as_posix())}\n", encoding="utf-8")
    output = workdir / "report.json"
    environment = dict(os.environ)
    environment.update(
        PYTHONPATH=str(TESTED_SRC),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONIOENCODING="utf-8",
        NO_COLOR="1",
    )
    completed = subprocess.run(
        [
            sys.executable, "-m", "bundleInspector", "analyze", str(input_root / name),
            "--config", str(config_path), "-f", "json", "-o", str(output), "--no-banner", "-q",
        ],
        cwd=str(workdir),
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=600,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    report: Mapping[str, Any] = json.loads(output.read_text(encoding="utf-8"))
    return report


def test_cli_analyze_reports_the_fallback_as_an_analysis_note(tmp_path: Path) -> None:
    # The chunk's own code has no finding; the `.jsx` source of its inline source map is analysed
    # as a virtual source with the `jsx` hint, as in a remote scan.
    report = _cli_report(tmp_path, MAPPED_CHUNK)

    mapped = {
        finding["value_type"]
        for finding in report["findings"]
        if (finding.get("evidence") or {}).get("file_url") == MAPPED_SOURCE
    }
    assert {"taint_flow", "client_role_check", "api_endpoint", "dom_html_sink"} <= mapped
    issues = (report.get("completeness") or {}).get("issues") or []
    assert not any(issue.get("code") == "degraded_parse" for issue in issues)
    parser_notes = [
        issue
        for issue in issues
        if (issue.get("details") or {}).get("component") == "parser"
        and (issue.get("details") or {}).get("reason") == "hinted_syntax_fallback"
    ]
    assert parser_notes
    assert all(coverage_class(issue) == ANALYSIS_NOTE for issue in parser_notes)


# ------------------------------------------------------------------------- fixture governance


def test_rx3_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(
        FIXTURE_NAMES
    )


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_rx3_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    names = [path.name for path in sorted(FIXTURES.iterdir()) if path.is_file()]
    for name in (*names, MAPPED_SOURCE):
        source = _source(name)
        parsed = (
            parse_js(source, language_hint=language_hint_from_path(name))
            if hinted
            else parse_js(source)
        )
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((name, parsed.errors[:2]))
    assert not failures


def test_rx3_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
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


@pytest.mark.parametrize("name", (*FIXTURE_NAMES, MAPPED_SOURCE))
def test_rx3_every_fixture_value_is_fake(name: str) -> None:
    # Synthetic code only: no credential spelling, no host (every URL is relative), and the secret
    # detector reports nothing on either parse path - also inside the inline source map.
    source = _source(name)

    assert _CREDENTIAL_SHAPES.search(source) is None
    assert "://" not in source
    for hinted in (False, True):
        _parsed, findings, _events = _analyze(name, hinted=hinted)
        assert [item for item in findings if item.category is Category.SECRET] == []
