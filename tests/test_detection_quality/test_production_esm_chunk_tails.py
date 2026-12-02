"""Production-spelled acceptance: ESM chunk tails (FIX-RX2 item 6, review finding R3-01).

Rollup, Vite and esbuild end every chunk of a module with a default export in
``export{X as default}``; component barrels re-export ``export{default as Y}from"./Y.js"`` and
``export{default}from``; ES2022 allows string module export names. Before the fix, the hinted
JavaScript parse (``analyze`` of a local ``.js`` file, source-map sources named ``.js``) retained the
grammar's ``default`` keyword token as an unsupported node and was PARTIAL: taint flows, role checks,
client routes and request methods vanished while the unhinted parse of the same bytes (remote
``scan``) was complete. These modules must parse completely on the hinted path and produce exactly
the findings of the unhinted path.

Fixtures (synthetic: relative URLs only, no credential, no host) live in
``tests/fixtures/production_spellings_rx2``:

* ``Settings-3e7a9c1b.js`` - a Vite route chunk: DOM XSS from ``location.hash``, a POST request, an
  ``admin`` role check and a route table, ending in ``export{r as default}``;
* ``Settings-named-tail.js`` - the same chunk ending in ``export{r as R}`` (control);
* ``index-5d2f8a0c.js`` - an entry chunk / barrel with ``import{default as h}``,
  ``export{default as Settings}from``, ``export{default}from``, ``export*as"icons-v2"from`` and a
  string export name, plus a credentialed POST request.

The fixtures live outside ``tests/fixtures/production_shapes``: that tree is governed by the shared
acceptance module (``test_production_bundle_shapes.py::test_gov01_every_production_fixture_is_exercised``
requires every file in it to be named by the two shared modules, which this package does not edit). The
same governance checks are applied here to this directory: every fixture is exercised, parses completely
on both paths, is admissible to the reviewed distribution, and every value in it is fake.
"""

from __future__ import annotations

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
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding
from scripts import verify_distribution_contents as distribution_verifier

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_rx2"
TESTED_SRC = Path(bundleInspector.__file__).resolve().parents[1]
DEFAULT_TAIL = "Settings-3e7a9c1b.js"
NAMED_TAIL = "Settings-named-tail.js"
BARREL = "index-5d2f8a0c.js"
FIXTURE_NAMES = (DEFAULT_TAIL, NAMED_TAIL, BARREL)
# Credential spellings a real secret would use; a fixture may hold none of them.
_CREDENTIAL_SHAPES = re.compile(
    r"sk_(?:live|test)_|pk_live_|AKIA[0-9A-Z]{12}|gh[pousr]_[A-Za-z0-9]{20}|xox[abprs]-|"
    r"AIza[0-9A-Za-z_-]{20}|eyJ[A-Za-z0-9_-]{10,}\.|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


def _analyze(name: str, *, hinted: bool) -> tuple[Any, list[Finding]]:
    source = (FIXTURES / name).read_text(encoding="utf-8")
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
    return parsed, engine.analyze(build_ir(parsed.ast, name, digest), context)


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


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_esm_chunk_tails_parse_completely_on_the_hinted_path(name: str) -> None:
    parsed, _findings = _analyze(name, hinted=True)

    assert parsed.parser_used == "tree-sitter-javascript"
    assert parsed.partial is False, parsed.errors
    assert parsed.capability_gaps == ()


def test_vite_chunk_with_a_default_tail_keeps_every_detector() -> None:
    _parsed, findings = _analyze(DEFAULT_TAIL, hinted=True)
    grouped = _by_type(findings)

    flows = grouped.get("taint_flow", [])
    assert [(item.extracted_value, item.metadata.get("confirmed")) for item in flows] == [
        ("URL/location -> innerhtml=", True)
    ]
    assert [item.extracted_value for item in grouped.get("client_role_check", [])] == [
        'n.role === "admin"'
    ]
    assert sorted(item.extracted_value for item in grouped.get("client_route", [])) == [
        "/settings/admin/:userId",
        "/settings/billing",
    ]
    requests = grouped.get("api_endpoint", [])
    assert [(item.extracted_value, item.metadata.get("method")) for item in requests] == [
        ("/api/v2/settings/export", "POST")
    ]
    assert not any("partial-parse" in item.tags for item in findings)


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_local_analyze_equals_remote_scan_for_esm_chunk_tails(name: str) -> None:
    # A local `.js` file is parsed with the javascript hint; a fetched asset without one.
    _hinted_parse, hinted = _analyze(name, hinted=True)
    _plain_parse, plain = _analyze(name, hinted=False)

    assert _rows(hinted) == _rows(plain)


def test_the_default_tail_changes_no_finding() -> None:
    _default_parse, default_tail = _analyze(DEFAULT_TAIL, hinted=True)
    _named_parse, named_tail = _analyze(NAMED_TAIL, hinted=True)

    assert _rows(default_tail) == _rows(named_tail)


def test_barrel_with_default_and_string_reexports_keeps_its_request() -> None:
    parsed, findings = _analyze(BARREL, hinted=True)

    assert parsed.partial is False
    requests = [item for item in findings if item.value_type == "api_endpoint"]
    assert [(item.extracted_value, item.metadata.get("method")) for item in requests] == [
        ("/api/v2/session/refresh", "POST")
    ]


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


def test_cli_analyze_of_a_vite_chunk_tail_is_complete(tmp_path: Path) -> None:
    report = _cli_report(tmp_path, DEFAULT_TAIL)

    value_types = {finding["value_type"] for finding in report["findings"]}
    assert {"taint_flow", "client_role_check", "client_route", "api_endpoint"} <= value_types
    issues = (report.get("completeness") or {}).get("issues") or []
    assert not any(issue.get("code") == "degraded_parse" for issue in issues)


# ------------------------------------------------------------------------- fixture governance


def test_rx2_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(
        FIXTURE_NAMES
    )


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_rx2_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = (
            parse_js(source, language_hint=language_hint_from_path(path.name))
            if hinted
            else parse_js(source)
        )
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_rx2_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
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


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_rx2_every_fixture_value_is_fake(name: str) -> None:
    # Synthetic code only: no credential spelling, no host (every URL is relative), and the secret
    # detector reports nothing on either parse path.
    source = (FIXTURES / name).read_text(encoding="utf-8")

    assert _CREDENTIAL_SHAPES.search(source) is None
    assert "://" not in source
    for hinted in (False, True):
        _parsed, findings = _analyze(name, hinted=hinted)
        assert [item for item in findings if item.category is Category.SECRET] == []
