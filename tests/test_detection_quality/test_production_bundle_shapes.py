"""Production-shape acceptance suite (WP-M, issue GOV-01).

This module is the end-to-end oracle of the 2026-11-29 production-bundle detection upgrade. Every
test name carries the issue ID (``00_WORKPLAN.md`` section 3) whose acceptance criterion it encodes.
The suite is written test-first: against the pre-upgrade source most positive tests fail, each for
exactly its mapped issue; precision guards (benign look-alikes) and controls (behaviour that already
works and must keep working) pass already.

Conventions
-----------
* Evidence lanes (``00_WORKPLAN.md`` section 2.1) are asserted lane-agnostically wherever the design
  leaves the lane to the implementer: a "request" is an endpoint-category finding whose
  ``value_type`` is ``api_endpoint`` (Lane A) or ``request_site_candidate`` (Lane B), and its method is
  ``metadata.method`` or ``metadata.expected_method``. "Never erased" means visible in any endpoint lane
  (A, B or literal-clue Lane C). Dynamic URL parts are matched as any ``${...}`` slot.
* Where section 2.1 fixes the contract (P1 proven negatives, P2 in-file ambiguity stays Lane B, P3
  external-only uncertainty), the contract itself is asserted.
* Most cases use the in-process ``RuleEngine`` path (the same path as the work plan's probe helper);
  classification, completeness, SARIF, api-map and option handling are asserted through the public
  CLI (``python -m bundleInspector analyze``) in a subprocess whose ``PYTHONPATH`` is the source tree
  under test, with a private ``cache_dir``. CLI inputs are copied to a neutral temporary directory so
  the context filter's test-file path heuristics never apply to them.

Fixtures live in ``tests/fixtures/production_shapes``. They are derived from the program's
independent benchmark (``bench/corpus``, ``bench/corpus_xmod``, ``bench/site_js``) plus additional
realistic production shapes. Every credential-shaped value in them is synthetic.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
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
from bundleInspector.storage.models import Category, Confidence, Finding, Severity
from scripts import verify_distribution_contents as distribution_verifier

FIXTURES =Path(__file__).resolve().parents[1] / "fixtures" / "production_shapes"
TESTED_SRC = Path(bundleInspector.__file__).resolve().parents[1]

LANE_A_HTTP = "api_endpoint"
LANE_B = "request_site_candidate"
REQUEST_LANES = frozenset({LANE_A_HTTP, LANE_B})
SOCKET_LANES = frozenset({"websocket_url", LANE_A_HTTP, LANE_B})
SLOT = r"\$\{[^}]*\}"
ASSUMPTION = "external_code_preserves_network_globals"
TIER_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


# =============================================================================================
# In-process analysis harness
# =============================================================================================


@dataclass(frozen=True)
class Analysis:
    """Findings and completeness events of one in-process ``RuleEngine`` run."""

    name: str
    source: str
    findings: tuple[Finding, ...]
    events: tuple[Mapping[str, Any], ...]

    def by_category(self, category: Category) -> list[Finding]:
        return [finding for finding in self.findings if finding.category is category]


def _analyze_source(source: str, name: str) -> Analysis:
    """Parse, build IR and run every default rule plus the context filter, like the probe helper."""
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.success and parsed.ast is not None and not parsed.partial, (
        f"fixture {name} must parse completely: {parsed.errors}"
    )
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, name, digest)
    context = AnalysisContext(
        file_url=name,
        file_hash=digest,
        source_content=source,
        is_first_party=True,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = tuple(engine.analyze(ir, context))
    raw_events = context.metadata.get("analysis_incomplete", [])
    events: tuple[Mapping[str, Any], ...] = ()
    if isinstance(raw_events, list):
        events = tuple(event for event in raw_events if isinstance(event, Mapping))
    return Analysis(name=name, source=source, findings=findings, events=events)


@functools.cache
def _fixture(name: str) -> Analysis:
    path = FIXTURES / name
    return _analyze_source(path.read_text(encoding="utf-8"), path.name)


@functools.cache
def _probe(source: str) -> Analysis:
    return _analyze_source(source, "probe.js")


def _method(finding: Finding) -> str:
    metadata = finding.metadata or {}
    return str(metadata.get("method") or metadata.get("expected_method") or "").upper()


def _describe(findings: Iterable[Finding]) -> list[tuple[str, str, str, str, str]]:
    return [
        (
            finding.category.value,
            finding.value_type,
            (finding.extracted_value or "")[:120],
            _method(finding),
            finding.confidence.value,
        )
        for finding in findings
    ]


def _requests(
    analysis: Analysis,
    pattern: str,
    method: str | None = None,
    *,
    lanes: frozenset[str] = REQUEST_LANES,
) -> list[Finding]:
    matcher = re.compile(pattern)
    return [
        finding
        for finding in analysis.by_category(Category.ENDPOINT)
        if finding.value_type in lanes
        and matcher.search(finding.extracted_value or "")
        and (method is None or _method(finding) == method)
    ]


def _assert_request(
    analysis: Analysis,
    issue: str,
    pattern: str,
    method: str | None,
    *,
    assumed: bool = False,
) -> list[Finding]:
    hits = _requests(analysis, pattern, method)
    assert hits, (
        f"{issue}: no Lane A/B request {method or '(any method)'} matching {pattern!r} in "
        f"{analysis.name}; endpoint findings: {_describe(analysis.by_category(Category.ENDPOINT))}"
    )
    if assumed:
        _assert_assumption_contract(issue, hits)
    return hits


def _assert_assumption_contract(issue: str, hits: Sequence[Finding]) -> None:
    """Section 2.1 P3: Lane A results that rely on external code carry the documented assumption."""
    for finding in hits:
        if finding.value_type != LANE_A_HTTP:
            continue
        metadata = finding.metadata or {}
        assumptions = metadata.get("provenance_assumptions") or ()
        assert finding.confidence in {Confidence.MEDIUM, Confidence.LOW}, (
            f"{issue}: P3 Lane A result must have confidence <= MEDIUM: {_describe([finding])}"
        )
        assert "provenance-assumed" in finding.tags, (
            f"{issue}: P3 Lane A result must be tagged provenance-assumed: {finding.tags}"
        )
        assert ASSUMPTION in list(assumptions), (
            f"{issue}: P3 Lane A result must record provenance_assumptions={ASSUMPTION!r}: "
            f"{assumptions!r}"
        )


def _endpoint_clues(analysis: Analysis, needle: str) -> list[Finding]:
    """Endpoint-category findings of any lane whose value contains ``needle``."""
    return [
        finding
        for finding in analysis.by_category(Category.ENDPOINT)
        if needle in (finding.extracted_value or "")
    ]


def _flows(analysis: Analysis) -> list[Finding]:
    return [finding for finding in analysis.by_category(Category.SINK) if finding.value_type == "taint_flow"]


def _sink_indicators(analysis: Analysis) -> list[Finding]:
    return [finding for finding in analysis.by_category(Category.SINK) if finding.value_type != "taint_flow"]


def _flow_sink_label(finding: Finding) -> str:
    metadata = finding.metadata or {}
    label = str(metadata.get("sink") or "")
    if not label:
        label = (finding.extracted_value or "").rsplit("->", 1)[-1]
    return label.strip().lower()


def _secrets(analysis: Analysis) -> list[Finding]:
    return analysis.by_category(Category.SECRET)


def _string_literal_contents(source: str) -> list[str]:
    """Contents of the quoted / template string literals of a comment-free, regex-free fixture."""
    literals: list[str] = []
    index = 0
    while index < len(source):
        quote = source[index]
        if quote not in "\"'`":
            index += 1
            continue
        end = index + 1
        while end < len(source) and source[end] != quote:
            end += 2 if source[end] == "\\" else 1
        body = source[index + 1:end]
        literals.extend(re.split(r"\$\{[^}]*\}", body) if quote == "`" else [body])
        index = end + 1
    return literals


# =============================================================================================
# CLI harness
# =============================================================================================


@dataclass(frozen=True)
class CliRun:
    returncode: int
    stdout: str
    stderr: str
    output: Path
    workdir: Path

    @property
    def console(self) -> str:
        """Console text with the private work directory path removed (it is not CLI output)."""
        text = f"{self.stdout}\n{self.stderr}"
        for spelling in {str(self.workdir), self.workdir.as_posix(), str(self.workdir.resolve())}:
            text = text.replace(spelling, "<workdir>")
        return text

    def report(self) -> dict[str, Any]:
        assert self.output.is_file(), (
            f"CLI wrote no report (rc={self.returncode}); stderr tail: {self.stderr[-2000:]}"
        )
        loaded = json.loads(self.output.read_text(encoding="utf-8"))
        assert isinstance(loaded, dict)
        return loaded


def _run_cli(
    workdir: Path,
    fixtures: Sequence[str],
    *,
    fmt: str = "json",
    options: Sequence[str] = (),
    config_lines: Sequence[str] = (),
    quiet: bool = True,
) -> CliRun:
    """Run ``python -m bundleInspector analyze`` on copies of ``fixtures`` with a private cache."""
    input_root = workdir / "input"
    input_root.mkdir(parents=True, exist_ok=True)
    targets: list[str] = []
    for name in fixtures:
        source = FIXTURES / name
        destination = input_root / source.name
        assert not destination.exists(), f"duplicate CLI input basename {source.name}"
        if source.is_dir():
            shutil.copytree(source, destination)
        else:
            shutil.copy2(source, destination)
        targets.append(str(destination))
    cache_dir = workdir / "cache"
    cache_dir.mkdir(exist_ok=True)
    config_path = workdir / "scan-config.yml"
    config_path.write_text(
        "\n".join([f"cache_dir: {json.dumps(cache_dir.as_posix())}", *config_lines]) + "\n",
        encoding="utf-8",
    )
    output = workdir / ("report.sarif" if fmt == "sarif" else "report.json")
    environment = dict(os.environ)
    environment.update(
        PYTHONPATH=str(TESTED_SRC),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONIOENCODING="utf-8",
        NO_COLOR="1",
        COLUMNS="240",
    )
    command = [
        sys.executable, "-m", "bundleInspector", "analyze", *targets,
        "--config", str(config_path), "-f", fmt, "-o", str(output), "--no-banner",
        *(["-q"] if quiet else []), *options,
    ]
    completed = subprocess.run(
        command,
        cwd=str(workdir),
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )
    return CliRun(completed.returncode, completed.stdout, completed.stderr, output, workdir)


def _report_findings(report: Mapping[str, Any], file_name: str | None = None) -> list[dict[str, Any]]:
    findings = [finding for finding in report.get("findings", []) if isinstance(finding, dict)]
    if file_name is None:
        return findings
    return [
        finding for finding in findings
        if str(finding.get("evidence", {}).get("file_url", "")).replace("\\", "/").endswith(f"/{file_name}")
    ]


def _tier(finding: Mapping[str, Any]) -> str:
    metadata = finding.get("metadata") or {}
    return str(metadata.get("effective_risk_tier") or finding.get("risk_tier") or "")


def _describe_report(findings: Iterable[Mapping[str, Any]]) -> list[tuple[str, str, str, str]]:
    return [
        (str(f.get("category")), str(f.get("value_type")), str(f.get("extracted_value", ""))[:100], _tier(f))
        for f in findings
    ]


@pytest.fixture(scope="module")
def tier_matrix_run(tmp_path_factory: pytest.TempPathFactory) -> CliRun:
    return _run_cli(tmp_path_factory.mktemp("cli"), ["tiers"])


@pytest.fixture(scope="module")
def credential_run(tmp_path_factory: pytest.TempPathFactory) -> CliRun:
    return _run_cli(
        tmp_path_factory.mktemp("cli"),
        ["credential_lookalikes.js", "aws_sdk_credentials.js"],
    )


@pytest.fixture(scope="module")
def env_credentials_run(tmp_path_factory: pytest.TempPathFactory) -> CliRun:
    return _run_cli(tmp_path_factory.mktemp("cli"), ["env_config_credentials.js"])


@pytest.fixture(scope="module")
def route_tables_run(tmp_path_factory: pytest.TempPathFactory) -> CliRun:
    return _run_cli(tmp_path_factory.mktemp("cli"), ["route_config_tables.js"])


@pytest.fixture(scope="module")
def api_map_run(tmp_path_factory: pytest.TempPathFactory) -> CliRun:
    return _run_cli(
        tmp_path_factory.mktemp("cli"),
        ["legacy_dollar_ajax.js", "realtime_transports.js", "unverified_request_sites.js"],
        options=["--api-map"],
    )


# =============================================================================================
# Deterministic large production bundle (>= 200 KB) with an appended canary request
# =============================================================================================

_LARGE_BUNDLE_MIN_BYTES = 200 * 1024
_BUNDLE_WORDS = (
    "account", "billing", "project", "member", "report", "invoice",
    "session", "device", "policy", "workspace", "audit", "export",
)
_BUNDLE_HEADER = (
    'const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["./assets/settingsView-B34OrIms.js",'
    '"./assets/urlMatch-L3liM589.js","./settingsView.BLFoOugd.css"])))=>i.map(i=>d[i]);\n'
    'import{C as e,D as t,S as r,m}from"./assets/settingsView-B34OrIms.js";'
    'import"./assets/urlMatch-L3liM589.js";var E=m(t()),D=m(r(),1),B=m(e());\n'
)
_BUNDLE_VIEW = (
    "function V0({items:e,onSelect:t}){let[n,a]=E.useState(``);return(0,B.jsxs)(`div`,"
    "{className:`list-view`,children:[(0,B.jsx)(`input`,{value:n,onChange:s=>a(s.target.value),"
    "placeholder:ns0[`account.0.0.title`]}),e.filter(s=>fmt0(s.title).includes(n)).map(s=>"
    "(0,B.jsx)(`div`,{className:`row`,onClick:()=>t(s),title:dur0(s.duration),children:s.title},s.id))]})}\n"
)
# Terminal buffer + server URL taken from the page query: the exact production statement pair that
# makes the pre-upgrade endpoint detector treat the whole program as unreachable (EP-01).
_BUNDLE_BOOTSTRAP = (
    "var U={pending:[],clear:()=>{},write:s=>U.pending.push(s),resize:()=>{}};"
    "var W=new URLSearchParams(window.location.search),G=new URL(W.get(`server`)??`../`,"
    "window.location.href),ge=new URL(W.get(`ws`),G);\n"
    "D.createRoot(document.querySelector(`#root`)).render((0,B.jsx)(V0,{items:[],onSelect:()=>{}}));\n"
)
_BUNDLE_PROVEN_NEGATIVES = (
    'function auditTrail(fetch){return fetch("/api/injected/shadowed",{method:"POST"})}'
    "auditTrail(String);\n"
    'if(false){fetch("/api/injected/unreachable",{method:"POST"})}\n'
)
_BUNDLE_CANARY = 'fetch("/api/injected/canary");\n'


def _bundle_catalog(index: int) -> str:
    entries: dict[str, str] = {}
    for offset in range(24):
        word = _BUNDLE_WORDS[(index + offset) % len(_BUNDLE_WORDS)]
        other = _BUNDLE_WORDS[(index * 7 + offset * 5 + 3) % len(_BUNDLE_WORDS)]
        entries[f"{word}.{index}.{offset}.title"] = f"{word.title()} overview {index}.{offset}"
        entries[f"{word}.{index}.{offset}.empty"] = f"No {word} records match the current {other} filter"
        entries[f"{other}.{index}.{offset}.confirm"] = f"Delete this {other}? This cannot be undone."
    return json.dumps(entries, separators=(",", ":"))


def _bundle_module(index: int) -> str:
    word = _BUNDLE_WORDS[index % len(_BUNDLE_WORDS)]
    other = _BUNDLE_WORDS[(index * 7 + 3) % len(_BUNDLE_WORDS)]
    catalog = _bundle_catalog(index).replace("\\", "\\\\").replace("'", "\\'")
    text = f"var ns{index}=JSON.parse('{catalog}');\n"
    text += (
        f'const ic{index}={{name:"{word}-{other}-{index}",viewBox:"0 0 24 24",'
        f'tags:["{word}","{other}"],size:{16 + index % 3 * 4}}};\n'
    )
    if index % 10 == 0:
        helper = index // 10
        text += (
            f"function fmt{helper}(e,t){{if(e==null)return``;let n=String(e).trim();"
            f"return t&&n.length>t?n.slice(0,t-1)+`...`:n}}\n"
            f"function dur{helper}(e){{if(!isFinite(e))return`-`;if(e<1e3)return`${{Math.round(e)}}ms`;"
            f"let t=e/1e3;return t<60?`${{t.toFixed(1)}}s`:`${{Math.floor(t/60)}}m`}}\n"
        )
    return text


def build_large_vite_bundle(min_bytes: int = _LARGE_BUNDLE_MIN_BYTES) -> str:
    """Deterministically assemble a Vite-style production chunk of at least ``min_bytes`` bytes.

    The body repeats realistic modules (webpack/Vite-style ``JSON.parse`` locale catalogs, icon
    descriptors, formatting helpers), ends with a React-style view, the application bootstrap, two
    proven-negative request shapes (shadowed ``fetch`` parameter, constant-false branch) and the
    appended canary request ``fetch("/api/injected/canary")``.
    """
    tail = _BUNDLE_VIEW + _BUNDLE_BOOTSTRAP + _BUNDLE_PROVEN_NEGATIVES + _BUNDLE_CANARY
    parts = [_BUNDLE_HEADER]
    size = len(_BUNDLE_HEADER.encode("utf-8")) + len(tail.encode("utf-8"))
    index = 0
    while size < min_bytes:
        module = _bundle_module(index)
        parts.append(module)
        size += len(module.encode("utf-8"))
        index += 1
    parts.append(tail)
    return "".join(parts)


@functools.cache
def _large_bundle() -> Analysis:
    return _analyze_source(build_large_vite_bundle(), "settingsView-canary.mjs")


# =============================================================================================
# EP-01: uncertainty must never erase (P4), P1 negatives stay negative, P2 ambiguity is Lane B
# =============================================================================================


def test_ep01_large_bundle_canary_is_never_erased() -> None:
    analysis = _large_bundle()
    assert len(analysis.source.encode("utf-8")) >= _LARGE_BUNDLE_MIN_BYTES
    assert _endpoint_clues(analysis, "/api/injected/canary"), (
        "EP-01: appended canary request disappeared from every endpoint lane (P4 never-erase); "
        f"endpoint findings: {_describe(analysis.by_category(Category.ENDPOINT))}; "
        f"events: {sorted({str(e.get('reason')) for e in analysis.events})}"
    )


def test_ep01_large_bundle_canary_surfaces_as_get_request() -> None:
    _assert_request(_large_bundle(), "EP-01", r"^/api/injected/canary$", "GET")


def test_ep01_large_bundle_proven_negatives_stay_negative() -> None:
    analysis = _large_bundle()
    assert not _requests(analysis, r"/api/injected/(shadowed|unreachable)"), (
        "EP-01/P1: shadowed fetch parameter or constant-false branch produced a request: "
        f"{_describe(_requests(analysis, r'/api/injected/'))}"
    )
    assert not _endpoint_clues(analysis, "/api/injected/unreachable"), (
        "EP-01/P1: proven-unreachable request must produce nothing in any lane"
    )


@pytest.mark.parametrize(
    ("fixture", "fragments"),
    [
        pytest.param(
            "webpack5_chunk_http_client.js",
            ("/users/", "/orders", "/cancel", "/users/me/avatar", "/admin/exports/full"),
            id="webpack5-chunk-axios-interop",
        ),
        pytest.param(
            "ng_portal_service_chunk.js",
            ("/accounts/", "/payments/refund", "/profiles/", "/api-keys/"),
            id="webpack5-chunk-angular-service",
        ),
        pytest.param(
            "webpack4_jsonp_chunk.js",
            ("/api/v1/billing/refund", "/api/v1/billing/invoices/"),
            id="webpack4-jsonp-chunk",
        ),
    ],
)
def test_ep01_chunk_request_literals_are_never_erased(fixture: str, fragments: tuple[str, ...]) -> None:
    analysis = _fixture(fixture)
    missing = [fragment for fragment in fragments if not _endpoint_clues(analysis, fragment)]
    assert not missing, (
        f"EP-01: request literals erased from every endpoint lane in {fixture}: {missing}; "
        f"endpoint findings: {_describe(analysis.by_category(Category.ENDPOINT))}"
    )


_P2_PROBES = {
    "computed-global-write": (
        'var k=location.hash.slice(1);window[k]=null;'
        'fetch("/api/v1/reports/export",{method:"POST"});'
    ),
    "direct-eval": 'eval(location.hash.slice(1));fetch("/api/v1/reports/export",{method:"POST"});',
    "with-scope": 'with(window.__cfg){fetch("/api/v1/reports/export",{method:"POST"})}',
}


@pytest.mark.parametrize("probe", sorted(_P2_PROBES))
def test_ep01_p2_in_file_ambiguity_surfaces_lane_b_candidate(probe: str) -> None:
    analysis = _probe(_P2_PROBES[probe])
    hits = _requests(analysis, r"^/api/v1/reports/export$", "POST", lanes=frozenset({LANE_B}))
    assert hits, (
        f"EP-01/P2: in-file ambiguity ({probe}) must still surface a Lane-B request_site_candidate "
        f"POST /api/v1/reports/export; endpoint findings: "
        f"{_describe(analysis.by_category(Category.ENDPOINT))}"
    )


@pytest.mark.parametrize("probe", sorted(_P2_PROBES))
def test_ep01_p2_in_file_ambiguity_is_never_promoted_to_lane_a(probe: str) -> None:
    analysis = _probe(_P2_PROBES[probe])
    promoted = _requests(analysis, r"/api/v1/reports/export", lanes=frozenset({LANE_A_HTTP}))
    assert not promoted, f"EP-01/P2: ambiguous callee promoted to Lane A ({probe}): {_describe(promoted)}"


_P1_PROBES = {
    "shadowed-parameter": (
        'function audit(fetch){return fetch("/api/injected/shadowed",{method:"POST"})}audit(String);',
        "/api/injected/shadowed",
        False,
    ),
    "explicit-overwrite": (
        'fetch=function(u){return Promise.resolve(u)};fetch("/api/injected/overwritten",{method:"POST"});',
        "/api/injected/overwritten",
        False,
    ),
    "constant-false-branch": (
        'if(false){fetch("/api/injected/unreachable",{method:"POST"})}',
        "/api/injected/unreachable",
        True,
    ),
    "after-return": (
        'function g(){return 1;fetch("/api/injected/after-return",{method:"POST"})}g();',
        "/api/injected/after-return",
        True,
    ),
}


@pytest.mark.parametrize("probe", sorted(_P1_PROBES))
def test_ep01_p1_proven_negatives_produce_no_request(probe: str) -> None:
    source, path, unreachable = _P1_PROBES[probe]
    analysis = _probe(source)
    assert not _requests(analysis, re.escape(path)), (
        f"EP-01/P1: proven negative ({probe}) produced a request: "
        f"{_describe(analysis.by_category(Category.ENDPOINT))}"
    )
    if unreachable:
        assert not _endpoint_clues(analysis, path), (
            f"EP-01/P1: proven-unreachable code ({probe}) must produce nothing in any lane"
        )


# =============================================================================================
# EP-02: module factories and callbacks escaping into ambient objects (P3)
# =============================================================================================


def test_ep02_webpack4_jsonp_chunk_factory_request_surfaces_with_method() -> None:
    _assert_request(
        _fixture("webpack4_jsonp_chunk.js"), "EP-02", r"^/api/v1/billing/refund$", "POST", assumed=True,
    )


@pytest.mark.parametrize(
    ("asset", "pattern", "method"),
    [
        pytest.param("admin.1111aaaa.chunk.js", r"^/api/v1/admin/users/delete$", "POST", id="admin-chunk"),
        pytest.param("billing.2222bbbb.chunk.js", r"^/api/v1/billing/refund$", "POST", id="billing-chunk"),
        pytest.param(
            "592.3333cccc.chunk.js", r"^/api/v1/internal/feature-toggles$", "PUT", id="numeric-chunk",
        ),
        pytest.param("main.3f2a.js", r"^/api/v1/me$", "GET", id="main-chunk"),
    ],
)
def test_ep02_webpack5_site_chunk_factories_surface_requests(asset: str, pattern: str, method: str) -> None:
    _assert_request(_fixture(f"site/{asset}"), "EP-02", pattern, method, assumed=True)


_EP02_AMBIENT_PROBES = {
    "global-queue-push": (
        'window.q=window.q||[];window.q.push(function(){fetch("/api/v1/queue/flush",{method:"POST"})});',
        r"^/api/v1/queue/flush$",
        "POST",
    ),
    "unknown-promise-then": (
        'p.then(function(){return fetch("/api/v1/session/keepalive",{method:"PUT"})});',
        r"^/api/v1/session/keepalive$",
        "PUT",
    ),
    "self-chunk-queue": (
        'self.q=self.q||[];self.q.push([[1],{1:function(e,t,n){fetch("/api/v1/jobs/42",{method:"DELETE"})}}]);',
        r"^/api/v1/jobs/42$",
        "DELETE",
    ),
}


@pytest.mark.parametrize("probe", sorted(_EP02_AMBIENT_PROBES))
def test_ep02_ambient_callback_shapes_keep_method(probe: str) -> None:
    source, pattern, method = _EP02_AMBIENT_PROBES[probe]
    _assert_request(_probe(source), "EP-02", pattern, method, assumed=True)


_EP02_CONTROL_PROBES = {
    "amd-define": (
        'define(["require","exports"],function(r,e){fetch("/api/v1/amd/ping",{method:"POST"})});',
        r"^/api/v1/amd/ping$",
        "POST",
    ),
    "unknown-function-callback": (
        'unknownFn(function(){fetch("/api/v1/cb/ping",{method:"POST"})});',
        r"^/api/v1/cb/ping$",
        "POST",
    ),
}


@pytest.mark.parametrize("probe", sorted(_EP02_CONTROL_PROBES))
def test_ep02_already_supported_callback_shapes_control(probe: str) -> None:
    source, pattern, method = _EP02_CONTROL_PROBES[probe]
    _assert_request(_probe(source), "EP-02 control", pattern, method)


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"^/api/v3/projects/{SLOT}/members$", "GET", id="template-get"),
        pytest.param(rf"^/api/v3/projects/{SLOT}/members/{SLOT}$", "DELETE", id="template-delete"),
        pytest.param(r"/api/v3/search", "GET", id="url-object-get"),
    ],
)
def test_ep02_esm_exported_request_functions_surface(pattern: str, method: str) -> None:
    # Exported functions run only when unknown importers call them. F03 §5: the module's one
    # ambient read, `window.location.origin`, is a known page-location value that runs no code,
    # so no external-code uncertainty is left and the walk verifies these requests exactly as it
    # verifies the same module with a literal URL base.
    hits = _assert_request(_fixture("vite_esm_members.js"), "EP-02", pattern, method)
    for finding in hits:
        assert finding.value_type == LANE_A_HTTP, _describe([finding])
        assert "provenance-assumed" not in finding.tags, finding.tags
        assert not (finding.metadata or {}).get("provenance_assumptions"), _describe([finding])


# =============================================================================================
# EP-03: receiver families (Angular, Vue/Nuxt, AngularJS, ky, jQuery)
# =============================================================================================

_EP03_RECEIVER_PROBES = {
    "angular-this-http-get": (
        'class S{constructor(h){this.http=h}a(){return this.http.get("/accounts/list")}}',
        r"^/accounts/list$",
        "GET",
    ),
    "angular-this-http-post": (
        'class S{constructor(h){this.http=h}b(x){return this.http.post("/payments/refund",x)}}',
        r"^/payments/refund$",
        "POST",
    ),
    "vue-this-dollar-http": (
        'var c={methods:{load:function(){return this.$http.get("/api/v1/profile/summary")}}};',
        r"^/api/v1/profile/summary$",
        "GET",
    ),
    "nuxt-this-dollar-axios": (
        'var c={methods:{save:function(e){return this.$axios.post("/api/v1/orders/checkout",e)}}};',
        r"^/api/v1/orders/checkout$",
        "POST",
    ),
    "angularjs-injected-http": (
        'app.controller("ItemsCtrl",function($http){$http.get("/api/v1/legacy/items")});',
        r"^/api/v1/legacy/items$",
        "GET",
    ),
    "ky-post": ('ky.post("/api/v2/users/register",{json:{email:"a"}});', r"^/api/v2/users/register$", "POST"),
    "dollar-post": ('$.post("/api/comments",{text:"x"});', r"^/api/comments$", "POST"),
    "jquery-post": ('jQuery.post("/api/comments/flag",{id:1});', r"^/api/comments/flag$", "POST"),
    "dollar-get": ('$.get("/internal/healthz");', r"^/internal/healthz$", "GET"),
    "dollar-getjson": (
        '$.getJSON("/api/config.json",function(c){window.cfg=c});', r"^/api/config\.json$", "GET",
    ),
    "dollar-ajax-type-option": (
        '$.ajax({url:"/admin/users/delete",type:"POST",data:{id:1}});', r"^/admin/users/delete$", "POST",
    ),
    "dollar-ajax-url-and-options": (
        '$.ajax("/admin/users/9",{type:"PUT",data:{role:"viewer"}});', r"^/admin/users/9$", "PUT",
    ),
}


@pytest.mark.parametrize("probe", sorted(_EP03_RECEIVER_PROBES))
def test_ep03_receiver_families_are_requests_with_method(probe: str) -> None:
    source, pattern, method = _EP03_RECEIVER_PROBES[probe]
    _assert_request(_probe(source), "EP-03", pattern, method)


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"/accounts/{SLOT}$", "GET", id="get-account"),
        pytest.param(r"/payments/refund$", "POST", id="post-refund"),
        pytest.param(rf"/profiles/{SLOT}$", "PATCH", id="patch-profile"),
        pytest.param(rf"/api-keys/{SLOT}$", "DELETE", id="delete-api-key"),
    ],
)
def test_ep03_angular_compiled_service_chunk_methods(pattern: str, method: str) -> None:
    _assert_request(_fixture("ng_portal_service_chunk.js"), "EP-03", pattern, method, assumed=True)


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(r"^/admin/users/delete$", "POST", id="ajax-type-option"),
        pytest.param(r"^/admin/users/9$", "PUT", id="ajax-url-and-options"),
        pytest.param(r"^/api/comments$", "POST", id="dollar-post"),
        pytest.param(r"^/api/comments/flag$", "POST", id="jquery-post"),
        pytest.param(r"^/api/config\.json$", "GET", id="dollar-getjson"),
        pytest.param(r"^/internal/healthz$", "GET", id="dollar-get"),
    ],
)
def test_ep03_legacy_dollar_bundle_requests_have_methods(pattern: str, method: str) -> None:
    _assert_request(_fixture("legacy_dollar_ajax.js"), "EP-03", pattern, method)


@pytest.mark.parametrize(
    ("fixture", "pattern", "method"),
    [
        pytest.param("component_http_plugins.js", r"^/api/v1/profile/summary$", "GET", id="vue-http"),
        pytest.param("component_http_plugins.js", r"^/api/v1/orders/checkout$", "POST", id="nuxt-axios"),
        pytest.param("component_http_plugins.js", r"^/api/v1/legacy/items$", "GET", id="angularjs-get"),
        pytest.param("component_http_plugins.js", r"^/api/v1/legacy/items$", "POST", id="angularjs-post"),
        pytest.param("ky_client_calls.js", r"^/api/v2/users/register$", "POST", id="ky-post"),
        pytest.param("ky_client_calls.js", r"^/api/v2/users/me$", "GET", id="ky-get"),
        pytest.param("ky_client_calls.js", r"^/api/v2/users/me/preferences$", "PUT", id="ky-put"),
    ],
)
def test_ep03_framework_http_plugins_are_requests_with_method(fixture: str, pattern: str, method: str) -> None:
    _assert_request(_fixture(fixture), "EP-03", pattern, method)


def test_ep03_non_network_get_receivers_are_not_requests() -> None:
    analysis = _fixture("request_lookalike_calls.js")
    requests = [f for f in analysis.by_category(Category.ENDPOINT) if f.value_type in REQUEST_LANES]
    assert not requests, (
        "EP-03: Map.get / lodash _.get / a Map stored in this.http must not become requests: "
        f"{_describe(requests)}"
    )


# =============================================================================================
# EP-04: axios via webpack interop, axios.defaults, RTK Query
# =============================================================================================

_SHOPCORP = r"^https://api\.shopcorp-internal\.io/v2"


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"{_SHOPCORP}/users/{SLOT}$", "GET", id="get-user"),
        pytest.param(rf"{_SHOPCORP}/users/{SLOT}$", "PUT", id="put-user"),
        pytest.param(rf"{_SHOPCORP}/orders/{SLOT}/cancel$", "DELETE", id="delete-order"),
        pytest.param(rf"{_SHOPCORP}/orders(\?.*)?$", "GET", id="list-orders"),
        pytest.param(rf"{_SHOPCORP}/users/me/avatar$", "POST", id="upload-avatar"),
        pytest.param(rf"{_SHOPCORP}/admin/exports/full$", "POST", id="export-all"),
    ],
)
def test_ep04_axios_interop_instance_calls_join_base_url(pattern: str, method: str) -> None:
    _assert_request(_fixture("webpack5_chunk_http_client.js"), "EP-04", pattern, method, assumed=True)


_EP04_INTEROP_PROBES = {
    "interop-a-create": (
        'var r=n(4569),o=n.n(r),a=o.a.create({baseURL:"https://api.ledger-internal.io/v2"});a.get("/users/me");',
        r"^https://api\.ledger-internal\.io/v2/users/me$",
        "GET",
    ),
    "interop-default-create": (
        'var a=(0,o.default).create({baseURL:"https://api.ledger-internal.io/v2"});a.post("/orders",{});',
        r"^https://api\.ledger-internal\.io/v2/orders$",
        "POST",
    ),
    "axios-defaults-base-url": (
        'axios.defaults.baseURL="https://api.ledger-internal.io/v2";axios.delete("/sessions/current");',
        r"^https://api\.ledger-internal\.io/v2/sessions/current$",
        "DELETE",
    ),
}


@pytest.mark.parametrize("probe", sorted(_EP04_INTEROP_PROBES))
def test_ep04_axios_interop_variants_join_base_url(probe: str) -> None:
    source, pattern, method = _EP04_INTEROP_PROBES[probe]
    _assert_request(_probe(source), "EP-04", pattern, method)


@pytest.mark.parametrize("fixture", ["rtk_query_named_api_slice.js", "rtk_query_api_slice.js"])
@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"^/api/v4/users/{SLOT}$", "GET", id="query-get-user"),
        pytest.param(rf"^/api/v4/users/{SLOT}$", "DELETE", id="mutation-delete-user"),
        pytest.param(r"^/api/v4/users/invite$", "POST", id="mutation-invite"),
    ],
)
def test_ep04_rtk_query_endpoints_join_base_url(fixture: str, pattern: str, method: str) -> None:
    _assert_request(_fixture(fixture), "EP-04", pattern, method)


def test_ep04_query_builder_lookalike_is_not_a_request() -> None:
    analysis = _probe(
        'var r=db.query({query:function(t){return "users/"+t}});'
        'var s=db.mutation({query:{url:"users/invite",method:"POST"}});'
    )
    requests = [f for f in analysis.by_category(Category.ENDPOINT) if f.value_type in REQUEST_LANES]
    assert not requests, f"EP-04: a database query builder is not RTK Query: {_describe(requests)}"


# =============================================================================================
# EP-05: '+' / .concat shape projection keeps static parts and base URLs
# =============================================================================================

_EP05_PROBES = {
    "axios-instance-plus": (
        'var a=axios.create({baseURL:"https://api.shopcorp-internal.io/v2"});'
        'var e=location.hash.slice(1);a.get("/users/"+e);',
        rf"^https://api\.shopcorp-internal\.io/v2/users/{SLOT}$",
        "GET",
    ),
    "fetch-plus-constant-base": (
        'const Ve="/api/v3";var e=new URLSearchParams(location.search).get("p");'
        'fetch(Ve+"/projects/"+e+"/members",{method:"POST"});',
        rf"^/api/v3/projects/{SLOT}/members$",
        "POST",
    ),
    "fetch-babel-concat": (
        'var c={API_URL:"https://backend.acme-corp.com"};var e=new URLSearchParams(location.search).get("f");'
        'fetch("".concat(c.API_URL,"/v1/reports?from=").concat(e),{method:"POST"});',
        rf"^https://backend\.acme-corp\.com/v1/reports\?from={SLOT}$",
        "POST",
    ),
}


@pytest.mark.parametrize("probe", sorted(_EP05_PROBES))
def test_ep05_dynamic_concatenation_keeps_static_shape(probe: str) -> None:
    source, pattern, method = _EP05_PROBES[probe]
    _assert_request(_probe(source), "EP-05", pattern, method)


def test_ep05_vite_concat_post_keeps_project_members_shape() -> None:
    _assert_request(_fixture("vite_esm_members.js"), "EP-05", rf"^/api/v3/projects/{SLOT}/members$", "POST")


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"/users/{SLOT}$", "PUT", id="users-concat"),
        pytest.param(rf"/orders/{SLOT}/cancel$", "DELETE", id="orders-cancel-concat"),
    ],
)
def test_ep05_webpack_chunk_concat_calls_keep_static_parts(pattern: str, method: str) -> None:
    _assert_request(_fixture("webpack5_chunk_http_client.js"), "EP-05", pattern, method)


def test_ep05_concatenated_display_string_is_not_a_request() -> None:
    analysis = _fixture("request_lookalike_calls.js")
    assert not _requests(analysis, r"/api/v3/projects/"), (
        "EP-05: a concatenated string written to document.title is not a request: "
        f"{_describe(analysis.by_category(Category.ENDPOINT))}"
    )


# =============================================================================================
# EP-06: literal clues in request contexts; no route-config / asset misreads
# =============================================================================================


@pytest.mark.parametrize(
    "path", ["/orders", "/admin/exports/full", "/internal/healthz", "/auth/refresh-token", "/orders/summary"],
)
def test_ep06_endpoint_constant_map_paths_are_endpoint_clues(path: str) -> None:
    analysis = _probe(
        'const ENDPOINTS={orders:"/orders",exportAll:"/admin/exports/full",health:"/internal/healthz",'
        'refresh:"/auth/refresh-token"};const req={url:"/orders/summary",method:"GET"};'
        "window.__api={ENDPOINTS:ENDPOINTS,req:req};"
    )
    assert [f for f in _endpoint_clues(analysis, path) if f.extracted_value.endswith(path)], (
        f"EP-06: endpoint-constant literal {path} is invisible; findings {_describe(analysis.findings)}"
    )


def test_ep06_unused_refresh_token_constant_is_an_endpoint_clue() -> None:
    analysis = _fixture("endpoint_constant_table.js")
    assert _endpoint_clues(analysis, "/auth/refresh-token"), (
        "EP-06: API.REFRESH='/auth/refresh-token' must be an endpoint clue; findings "
        f"{_describe(analysis.findings)}"
    )


@pytest.mark.parametrize(
    "url", ["https://portal-api.globex.com/api", "wss://events.globex.com/stream"],
)
def test_ep06_hyphenated_host_config_urls_are_endpoint_clues(url: str) -> None:
    analysis = _probe(
        'const i={production:!0,apiUrl:"https://portal-api.globex.com/api",'
        'wsUrl:"wss://events.globex.com/stream"};window.__env=i;'
    )
    assert _endpoint_clues(analysis, url), (
        f"EP-06: configuration URL {url} (hyphenated host label) is invisible; findings "
        f"{_describe(analysis.findings)}"
    )


@pytest.mark.parametrize(
    "path", ["/settings/security", "/internal/debug-tools", "/admin", "/login", "/dashboard"],
)
def test_ep06_route_config_paths_are_not_request_clues(path: str) -> None:
    analysis = _fixture("route_config_tables.js")
    misread = [
        finding for finding in analysis.by_category(Category.ENDPOINT)
        if finding.value_type in {"api_path", "full_url", LANE_A_HTTP, LANE_B}
        and finding.extracted_value == path
    ]
    assert not misread, f"EP-06: client-route config path {path} misread as request clue: {_describe(misread)}"


def test_ep06_asset_mime_i18n_regex_and_date_literals_are_not_endpoint_clues() -> None:
    analysis = _fixture("endpoint_lookalike_literals.js")
    assert not analysis.by_category(Category.ENDPOINT), (
        "EP-06: static assets, MIME types, i18n keys, regex sources, breadcrumbs and dates are not "
        f"endpoints: {_describe(analysis.by_category(Category.ENDPOINT))}"
    )


def test_ep06_angular_lazy_route_table_is_not_a_request_clue() -> None:
    analysis = _fixture("ng_lazy_routes_chunk.js")
    misread = [
        finding for finding in analysis.by_category(Category.ENDPOINT)
        if finding.value_type in {"api_path", "full_url", LANE_A_HTTP, LANE_B}
    ]
    assert not misread, f"EP-06: Angular lazy route table produced request clues: {_describe(misread)}"


# =============================================================================================
# EP-07 .. EP-13
# =============================================================================================


@pytest.mark.parametrize("operation", ["DeleteUser", "AdminUsers"])
def test_ep07_babel_tagged_graphql_operations_surface(operation: str) -> None:
    analysis = _fixture("graphql_babel_tagged.js")
    hits = [
        finding for finding in analysis.by_category(Category.ENDPOINT)
        if operation in (finding.extracted_value or "") or operation in (finding.title or "")
    ]
    assert hits, (
        f"EP-07: Babel tagged-template GraphQL operation {operation} not extracted; findings "
        f"{_describe(analysis.findings)}"
    )


def test_ep07_graphql_transport_endpoint_control() -> None:
    analysis = _fixture("graphql_babel_tagged.js")
    assert any("graph.initech.dev/graphql" in (f.extracted_value or "") for f in analysis.findings), (
        f"EP-07 control: the Apollo transport URI must stay visible; findings {_describe(analysis.findings)}"
    )


def test_ep07_unattached_graphql_document_is_not_a_graphql_operation() -> None:
    analysis = _fixture("unattached_graphql_document.js")
    operations = [f for f in analysis.findings if f.value_type == "graphql_operation"]
    assert not operations, (
        "EP-07: a GraphQL document no transport sends must not be a graphql_operation "
        f"(corpus policy): {_describe(operations)}"
    )


def test_ep08_socket_io_endpoint_keeps_host_and_path() -> None:
    analysis = _fixture("realtime_transports.js")
    hits = _requests(analysis, r"chat\.contoso\.com(?::\d+)?/ws/chat", lanes=SOCKET_LANES)
    assert hits, (
        "EP-08: io('https://chat.contoso.com',{path:'/ws/chat'}) must be a socket endpoint with "
        f"host+path; endpoint findings {_describe(analysis.by_category(Category.ENDPOINT))}"
    )


def test_ep08_event_source_is_a_get_request_site() -> None:
    _assert_request(_fixture("realtime_transports.js"), "EP-08", r"^/api/stream/notifications$", "GET")


@pytest.mark.parametrize(
    ("pattern", "method", "lanes"),
    [
        pytest.param(r"^wss://realtime\.contoso-internal\.com/socket", None, SOCKET_LANES, id="websocket"),
        pytest.param(r"^/analytics/collect$", "POST", REQUEST_LANES, id="send-beacon"),
    ],
)
def test_ep08_websocket_and_beacon_controls(pattern: str, method: str | None, lanes: frozenset[str]) -> None:
    analysis = _fixture("realtime_transports.js")
    assert _requests(analysis, pattern, method, lanes=lanes), (
        f"EP-08 control: {pattern} {method or ''} must stay detected; endpoint findings "
        f"{_describe(analysis.by_category(Category.ENDPOINT))}"
    )


def test_ep09_xhr_request_site_is_reported_once() -> None:
    analysis = _fixture("legacy_dollar_ajax.js")
    same_site = [f for f in analysis.by_category(Category.ENDPOINT) if f.extracted_value == "/api/internal/settings"]
    assert len(same_site) == 1, (
        f"EP-09: the XHR site /api/internal/settings must be reported once, got {_describe(same_site)}"
    )


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(r"^https://backend\.acme-corp\.com/v1/admin/reports\?from=", "POST", id="regenerator-post"),
        pytest.param(rf"^https://backend\.acme-corp\.com/v1/invoices/{SLOT}/pdf$", "GET", id="concat-get"),
    ],
)
def test_ep10_babel_regenerator_requests_keep_method_and_base(pattern: str, method: str) -> None:
    _assert_request(_fixture("babel_regenerator_concat.js"), "EP-10", pattern, method)


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"^https://api\.dunder-mifflin\.com/admin/users/{SLOT}/role$", "POST", id="promote"),
        pytest.param(rf"^https://api\.dunder-mifflin\.com/audit/logs/{SLOT}(\?.*)?$", "GET", id="audit"),
    ],
)
def test_ep11_env_fallback_base_url_is_joined_with_note(pattern: str, method: str) -> None:
    hits = _assert_request(_fixture("env_fallback_client.tsx"), "EP-11", pattern, method)
    annotated = [
        f for f in hits
        if "env_override_possible" in json.dumps(f.metadata, default=str) or "env_override_possible" in f.tags
    ]
    assert annotated, f"EP-11: joined env fallback base must carry the env_override_possible note: {_describe(hits)}"


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(rf"/admin/users/{SLOT}/role$", "POST", id="promote"),
        pytest.param(rf"/audit/logs/{SLOT}", "GET", id="audit"),
    ],
)
def test_ep11_typescript_client_requests_control(pattern: str, method: str) -> None:
    _assert_request(_fixture("env_fallback_client.tsx"), "EP-11 control", pattern, method)


def _candidate_pool() -> list[Finding]:
    analyses = [_fixture("legacy_dollar_ajax.js"), _fixture("realtime_transports.js")]
    analyses.extend(_probe(source) for source in _P2_PROBES.values())
    return [
        finding
        for analysis in analyses
        for finding in analysis.by_category(Category.ENDPOINT)
        if finding.value_type == LANE_B
    ]


def test_ep12_request_site_candidate_titles_include_method() -> None:
    candidates = _candidate_pool()
    assert candidates, "EP-12 precondition: the shapes must surface at least one request_site_candidate"
    untitled = [
        (candidate.title, _method(candidate))
        for candidate in candidates
        if _method(candidate) not in {"", "UNKNOWN"} and _method(candidate) not in (candidate.title or "")
    ]
    assert not untitled, f"EP-12: request_site_candidate titles omit the known method: {untitled}"


def test_ep12_request_sites_carry_header_reconstruction() -> None:
    analysis = _fixture("legacy_dollar_ajax.js")
    sites = _assert_request(analysis, "EP-12", r"^/api/internal/settings$", "PUT")
    assert any("X-CSRF-Token" in json.dumps(f.metadata, default=str) for f in sites), (
        "EP-12: the XHR request site must carry its request contract (setRequestHeader "
        f"X-CSRF-Token) like api_endpoint request_contract; metadata keys "
        f"{[sorted((f.metadata or {}).keys()) for f in sites]}"
    )


@pytest.mark.parametrize(
    "pattern",
    [
        pytest.param(r"(^|/)ping$", id="ping"),
        pytest.param(r"(^|/)contexts\?", id="contexts-query"),
        pytest.param(r"(^|/)file\?path=", id="file-path-query"),
        pytest.param(r"(^|/)sha1/", id="sha1-relative-url"),
        pytest.param(rf"(^|/)snapshot/{SLOT}", id="snapshot-url-object"),
    ],
)
def test_ep13_trace_viewer_relative_request_sites_surface(pattern: str) -> None:
    _assert_request(_fixture("trace_viewer_requests.js"), "EP-13", pattern, "GET")


def test_ep05_string_table_obfuscated_request_control() -> None:
    _assert_request(
        _fixture("string_table_requests.js"),
        "EP-05 control",
        r"^https://secret-api\.vandelay\.io/api/v1/admin/flags$",
        "POST",
    )


@pytest.mark.parametrize(
    ("pattern", "method"),
    [
        pytest.param(r"^/gateway/auth/login$", "POST", id="login"),
        pytest.param(rf"^/gateway/users/{SLOT}/permissions$", "GET", id="permissions"),
        pytest.param(r"^/gateway/admin/export/csv$", "GET", id="export"),
    ],
)
def test_ep06_endpoint_constant_table_base_join_control(pattern: str, method: str) -> None:
    _assert_request(_fixture("endpoint_constant_table.js"), "EP-06 control", pattern, method)


# =============================================================================================
# RT-01 .. RT-06: routes, Next.js build manifest, runtime chunk maps
# =============================================================================================


def _values(analysis: Analysis, value_type: str) -> list[str]:
    return [f.extracted_value for f in analysis.findings if f.value_type == value_type]


@pytest.mark.parametrize("route", ["/admin/users", "/account/:id/billing"])
def test_rt01_next_manifest_routes_come_from_manifest_keys(route: str) -> None:
    routes = _values(_fixture("next_build_manifest.js"), "client_route")
    assert route in routes, f"RT-01: client route {route} missing; client routes {routes}"


def test_rt01_next_manifest_never_reports_hashed_chunk_routes() -> None:
    routes = _values(_fixture("next_build_manifest.js"), "client_route")
    hashed = [route for route in routes if re.search(r"-[0-9a-f]{6}$", route)]
    assert not hashed, f"RT-01: routes derived from hashed chunk file names: {hashed}"


@pytest.mark.parametrize("page", ["/_app", "/_error"])
def test_rt02_next_internal_pages_are_not_hidden_endpoints(page: str) -> None:
    hidden = _values(_fixture("next_build_manifest.js"), "hidden_endpoint")
    assert page not in hidden, f"RT-02: Next.js internal page {page} reported as hidden endpoint: {hidden}"


def test_rt02_genuine_hidden_debug_path_control() -> None:
    hidden = _values(_probe('var consolePath="/__debug/console";window.__dbg=consolePath;'), "hidden_endpoint")
    assert "/__debug/console" in hidden, f"RT-02 control: real hidden debug paths stay reported: {hidden}"


def test_rt03_next_rewrite_destination_is_surfaced() -> None:
    analysis = _fixture("next_build_manifest.js")
    hits = [
        finding for finding in analysis.findings
        if finding.category in {Category.ENDPOINT, Category.DOMAIN}
        and "internal-gw.hooli.xyz" in (finding.extracted_value or "")
    ]
    assert hits, (
        "RT-03: rewrite destination internal-gw.hooli.xyz not surfaced; findings "
        f"{_describe(analysis.findings)}"
    )


@pytest.mark.parametrize(
    "chunk",
    [
        "static/js/admin-panel.8f3a2b1c.chunk.js",
        "static/js/billing.4d5e6f70.chunk.js",
        "static/js/internal-tools.a9b8c7d6.chunk.js",
        "static/js/733.11223344.chunk.js",
    ],
)
def test_rt04_runtime_chunk_map_urls_are_reported(chunk: str) -> None:
    analysis = _fixture("runtime_chunk_map.js")
    assert any(chunk in (f.extracted_value or "") for f in analysis.findings), (
        f"RT-04: webpack runtime chunk URL {chunk} not reported; findings {_describe(analysis.findings)}"
    )


def test_rt05_route_config_sites_are_not_duplicated_as_route_paths(route_tables_run: CliRun) -> None:
    findings = _report_findings(route_tables_run.report(), "route_config_tables.js")
    client_routes = {str(f["extracted_value"]) for f in findings if f["value_type"] == "client_route"}
    raw_paths = {
        str((f.get("metadata") or {}).get("raw_path"))
        for f in findings if f["value_type"] == "client_route" and (f.get("metadata") or {}).get("raw_path")
    }
    duplicates = [
        str(f["extracted_value"]) for f in findings
        if f["value_type"] == "route_path" and str(f["extracted_value"]) in client_routes | raw_paths
    ]
    assert not duplicates, f"RT-05: route_path duplicates of client_route sites: {duplicates}"


def test_rt05_route_config_client_routes_control(route_tables_run: CliRun) -> None:
    findings = _report_findings(route_tables_run.report(), "route_config_tables.js")
    expected = {
        "/", "/login", "/admin", "/admin/users", "/admin/billing/invoices", "/internal/debug-tools",
        "/settings/security", "/dashboard", "/reports/:reportId",
    }
    routes = {str(f["extracted_value"]) for f in findings if f["value_type"] == "client_route"}
    assert expected <= routes, f"RT-05 control: client routes lost: {sorted(expected - routes)}"


def test_rt05_socket_io_path_option_is_not_a_route() -> None:
    routes = _values(_fixture("realtime_transports.js"), "route_path")
    assert "/ws/chat" not in routes, f"RT-05/EP-08: socket.io path option reported as route_path: {routes}"


def test_rt06_next_manifest_chunk_paths_are_not_secrets() -> None:
    secrets = _secrets(_fixture("next_build_manifest.js"))
    noise = [f.extracted_value for f in secrets if "static/chunks/" in f.extracted_value]
    assert not noise, f"RT-06: Next.js chunk paths flagged as secrets: {noise}"


# =============================================================================================
# SEC-01 .. SEC-09: secrets
# =============================================================================================

_DOC_ACCESS_KEY = "AKIA" "IOSFODNN7EXAMPLE"
_DOC_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY"


@pytest.mark.parametrize("fixture", ["credential_lookalikes.js", "aws_documentation_sample.js"])
def test_sec01_aws_documentation_example_key_is_demoted_and_tagged(fixture: str) -> None:
    hits = [f for f in _secrets(_fixture(fixture)) if f.extracted_value == _DOC_ACCESS_KEY]
    assert hits, f"SEC-01: documentation example key must be kept (INV-02), not dropped, in {fixture}"
    for finding in hits:
        assert "documentation_example" in finding.tags, (
            f"SEC-01: documentation example key must be tagged documentation_example: {finding.tags}"
        )
        assert finding.severity in {Severity.LOW, Severity.INFO}, (
            f"SEC-01: documentation example key must be demoted to LOW/INFO, got {finding.severity.value}"
        )


def test_sec01_aws_documentation_example_secret_is_never_high() -> None:
    risky = [
        f for f in _secrets(_fixture("aws_documentation_sample.js"))
        if f.extracted_value == _DOC_SECRET_KEY and f.severity in {Severity.CRITICAL, Severity.HIGH}
    ]
    assert not risky, f"SEC-01: AWS documentation example secret reported as a live credential: {_describe(risky)}"


_REAL_AWS_PAIRS = {
    "env_config_credentials.js": ("AKIA" "4HXQ7TZPLM2N8RWK", "Kq8vR2mX9pL4tZ7wY3nB6cF1hJ5sD0aG2eUiOyTz"),
    "aws_sdk_credentials.js": ("AKIA" "2KZ7QWHT5MNE6RPX", "h7Rk2+Qm9VtL4xWz8Ny3Bc6Df1Gj5Hs0Ka2Pe9Ui"),
}


@pytest.mark.parametrize("fixture", sorted(_REAL_AWS_PAIRS))
def test_sec02_real_aws_key_in_credential_slot_is_not_demoted(fixture: str) -> None:
    access_key, _secret = _REAL_AWS_PAIRS[fixture]
    hits = [f for f in _secrets(_fixture(fixture)) if f.extracted_value == access_key]
    assert hits, f"SEC-02: real AWS access key missing in {fixture}"
    for finding in hits:
        assert finding.severity in {Severity.CRITICAL, Severity.HIGH}, (
            f"SEC-02: real AWS key severity {finding.severity.value}"
        )
        assert finding.confidence is not Confidence.LOW and "context-suppressed" not in finding.tags, (
            f"SEC-02: real AWS key in accessKeyId slot was context-suppressed: {finding.tags} "
            f"{(finding.metadata or {}).get('suppression_reason')}"
        )


@pytest.mark.parametrize("fixture", sorted(_REAL_AWS_PAIRS))
def test_sec03_aws_secret_access_key_is_typed_and_paired(fixture: str) -> None:
    _access_key, secret = _REAL_AWS_PAIRS[fixture]
    hits = [f for f in _secrets(_fixture(fixture)) if f.extracted_value == secret]
    # Coordinator alignment (2026-11-30): WP-C types the AWS secret with the pre-existing
    # `aws_secret_key` value type (kept so the external-tool adapters stay mapped) instead of a new
    # `aws_secret_access_key` name; the contract under test is "typed as an AWS secret, CRITICAL
    # when paired with an AKIA key in the same object", not the type spelling.
    typed = [f for f in hits if f.value_type == "aws_secret_key"]
    assert typed, f"SEC-03: secretAccessKey not typed as an AWS secret key: {_describe(hits)}"
    assert all(f.severity is Severity.CRITICAL for f in typed), (
        f"SEC-03: a secret paired with an AKIA key in the same object must be CRITICAL: {_describe(typed)}"
    )


@pytest.mark.parametrize("fixture", ["query_token_concat.js", "realtime_transports.js"])
def test_sec04_generic_secrets_never_span_string_literals(fixture: str) -> None:
    analysis = _fixture(fixture)
    literals = _string_literal_contents(analysis.source)
    spanning = [
        f.extracted_value for f in _secrets(analysis)
        if not any(f.extracted_value in literal for literal in literals)
    ]
    assert not spanning, f"SEC-04: secret matches spanning string boundaries in {fixture}: {spanning}"


def test_sec04_generic_slot_detection_control() -> None:
    values = [f.extracted_value for f in _secrets(_fixture("env_config_credentials.js"))]
    assert "9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddcc" in values, (
        f"SEC-04 control: a genuine client_secret slot must stay detected: {values}"
    )


def _non_noise_secret_values(run: CliRun, file_name: str) -> list[str]:
    return [
        str(f["extracted_value"])
        for f in _report_findings(run.report(), file_name)
        if f["category"] == "secret" and not (f.get("metadata") or {}).get("effective_noise")
    ]


def test_sec05_self_referential_password_value_is_not_reported(credential_run: CliRun) -> None:
    values = _non_noise_secret_values(credential_run, "credential_lookalikes.js")
    assert "password" not in values, f"SEC-05: password:'password' reported as a secret: {values}"


@pytest.mark.parametrize(
    "value",
    [
        "YOUR_API_KEY",
        "<your-secret-here>",
        "xxxxxxxxxxxxxxxxxxxx",
        "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        "css-1q2w3e4r5t6y7u8i9o0p",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "7d9c2b4e1a3f5c6b8d0e2f4a6c8b0d1e3f5a7c9b",
        "G-ABC123XYZ9",
        "access_token",
        "Enter your password",
    ],
)
def test_sec05_placeholder_and_structured_lookalikes_stay_unreported(credential_run: CliRun, value: str) -> None:
    values = _non_noise_secret_values(credential_run, "credential_lookalikes.js")
    assert value not in values, f"SEC-05: placeholder / structured look-alike {value!r} reported: {values}"


def _encoded_github_token() -> tuple[str, str]:
    source = (FIXTURES / "split_and_atob_tokens.js").read_text(encoding="utf-8")
    match = re.search(r'atob\("([A-Za-z0-9+/=]+)"\)', source)
    assert match is not None
    return match.group(1), base64.b64decode(match.group(1)).decode("ascii")


def test_sec06_atob_encoded_github_token_is_decoded_and_typed() -> None:
    encoded, decoded = _encoded_github_token()
    analysis = _fixture("split_and_atob_tokens.js")
    # Coordinator alignment (2026-11-30): the scanner reports the ORIGINAL source literal (the
    # encoded atob argument) as the finding value and proves the decode with transform metadata and
    # the decoded match digest -- the existing tested non-disclosure contract for decoded values.
    # The contract under test is "decoded, typed github_pat, bound to this literal".
    decoded_digest = hashlib.sha256(decoded.encode("latin-1")).hexdigest()
    typed = [
        f for f in _secrets(analysis)
        if f.value_type == "github_pat"
        and f.extracted_value == encoded
        and (f.metadata or {}).get("static_transform") == "atob"
        and (f.metadata or {}).get("decoded_match_sha256") == decoded_digest
    ]
    assert typed, f"SEC-06: atob-encoded GitHub token not decoded and typed; secrets {_describe(_secrets(analysis))}"


def test_sec06_split_literal_stripe_key_control() -> None:
    secrets = _secrets(_fixture("split_and_atob_tokens.js"))
    values = [f.extracted_value for f in secrets if f.value_type == "stripe_secret_key"]
    assert "sk_live_" "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea" in values, (
        f"SEC-06 control: the statically composed Stripe key must stay detected: {values}"
    )


def test_sec06_benign_or_shadowed_atob_is_not_a_typed_secret() -> None:
    encoded, _decoded = _encoded_github_token()
    plain = _probe('var enc=atob("aGVsbG8gd29ybGQgZnJvbSB0aGUgY2xpZW50IGFwcA==");console.info(enc);')
    shadowed = _probe(
        'function atob(s){return s.split("").reverse().join("")}'
        f'var enc=atob("{encoded}");console.info(enc);'
    )
    typed = [f for f in _secrets(plain) + _secrets(shadowed) if f.value_type != "potential_secret"]
    assert not typed, f"SEC-06: benign or lexically shadowed atob produced typed secrets: {_describe(typed)}"


def test_sec07_database_url_is_reported_once_with_full_url() -> None:
    secrets = _secrets(_fixture("env_config_credentials.js"))
    hits = [f for f in secrets if f.extracted_value.startswith("postgres://admin:")]
    assert len(hits) == 1, f"SEC-07: the database URL must be reported once, got {_describe(hits)}"
    assert hits[0].extracted_value.endswith("/prod"), (
        f"SEC-07: keep the full URL incl. /prod: {hits[0].extracted_value}"
    )


@pytest.mark.parametrize(
    "shape",
    [
        "__playwright_value_",
        "template[__playwright_shadow_root_]",
        "shouldPopulateCanvasFromScreenshot",
        "extraFieldUnicodePath",
        "javascript:void(0)",
        "var(--vscode-editor-background)",
        "chrome-extension://",
        "static/chunks/pages/index-1a2b3c.js",
        "/auth/refresh-token",
    ],
)
def test_sec08_obvious_non_secret_shapes_are_not_emitted(shape: str) -> None:
    emitted = [f for f in _secrets(_fixture("entropy_noise_shapes.js")) if f.extracted_value == shape]
    assert not emitted, f"SEC-08: non-secret shape {shape!r} emitted as {_describe(emitted)}"


def test_sec08_high_entropy_signing_key_control() -> None:
    values = [f.extracted_value for f in _secrets(_fixture("signing_key_entropy.js"))]
    assert "Zq8vR2mX9pL4tZ7wY3nB6cF1hJ5sD0aG2eUiOyTzWv" in values, (
        f"SEC-08 control: a high-entropy signing key in a credential slot stays detected: {values}"
    )


_DSNS = (
    "https://5f2c9a7e1b3d4f6a8c0e2b4d6f8a1c3e@o450123.ingest.sentry.io/5512345",
    "https://8d3b6f1a2c4e5d7f9a0b1c2d3e4f5a6b@sentry.io/1234567",
    "https://0a1b2c3d4e5f60718293a4b5c6d7e8f9@o99812.ingest.us.sentry.io/4501234567890",
)


@pytest.mark.parametrize("dsn", _DSNS, ids=["ingest", "legacy", "ingest-us"])
def test_sec09_sentry_dsn_is_public_config_not_a_secret(dsn: str) -> None:
    analysis = _fixture("error_reporting_dsn.js")
    public_key = dsn.split("//", 1)[1].split("@", 1)[0]
    as_secret = [f for f in _secrets(analysis) if public_key in f.extracted_value]
    assert not as_secret, f"SEC-09: Sentry DSN reported as a secret: {_describe(as_secret)}"
    configs = [f for f in analysis.by_category(Category.CONFIG) if f.value_type == "sentry_dsn"]
    assert dsn in [f.extracted_value for f in configs], (
        f"SEC-09: DSN must classify as public config sentry_dsn; configs {_describe(configs)}"
    )


# =============================================================================================
# TNT-01 .. TNT-09: sinks and intra-file taint
# =============================================================================================


def test_tnt01_compiled_react_dangerously_set_inner_html_sinks() -> None:
    sinks = _sink_indicators(_fixture("compiled_jsx_dangerous_html.js"))
    assert len(sinks) >= 2, (
        f"TNT-01: both (0,r.jsx) dangerouslySetInnerHTML props must be sinks, got {_describe(sinks)}"
    )


def test_tnt01_literal_only_inner_html_props_stay_silent() -> None:
    sinks = _fixture("compiled_jsx_static_html.js").by_category(Category.SINK)
    assert not sinks, f"TNT-01: literal-only __html must not be a sink: {_describe(sinks)}"


def test_tnt09_router_location_search_flows_into_inner_html() -> None:
    flows = _flows(_fixture("compiled_jsx_dangerous_html.js"))
    assert flows, "TNT-09: useLocation().search -> __html flow missing"


@pytest.mark.parametrize(
    ("line", "form"),
    [(2, "createElementBlock"), (3, "createElementVNode"), (4, "h-render"), (5, "vue2-domProps")],
)
def test_tnt02_compiled_vue_inner_html_props_are_sinks(line: int, form: str) -> None:
    analysis = _fixture("compiled_vnode_innerhtml.js")
    on_line = [f for f in _sink_indicators(analysis) if f.evidence.line == line]
    assert on_line, (
        f"TNT-02: compiled Vue innerHTML prop ({form}, line {line}) is not a sink; sinks "
        f"{[(f.value_type, f.evidence.line) for f in analysis.by_category(Category.SINK)]}"
    )


def test_tnt02_static_and_text_vnode_props_are_not_sinks() -> None:
    sinks = _fixture("compiled_vnode_safe_props.js").by_category(Category.SINK)
    assert not sinks, f"TNT-02: literal innerHTML / textContent vnode props are not sinks: {_describe(sinks)}"


_TNT03_SOURCES = {
    "window-name": 'document.getElementById("out").innerHTML=window.name;',
    "top-name": 'document.getElementById("out").innerHTML=top.name;',
}


@pytest.mark.parametrize("probe", sorted(_TNT03_SOURCES))
def test_tnt03_window_name_source_flows(probe: str) -> None:
    assert _flows(_probe(_TNT03_SOURCES[probe])), f"TNT-03: {probe} -> innerHTML flow missing"


_TNT03_LOOKALIKES = {
    "object-name": 'var user={name:"<b>x</b>"};document.getElementById("out").innerHTML=user.name;',
    "shadowed-window": (
        'function render(window){document.getElementById("out").innerHTML=window.name}'
        'render({name:"x"});'
    ),
}


@pytest.mark.parametrize("probe", sorted(_TNT03_LOOKALIKES))
def test_tnt03_unrelated_name_properties_are_not_sources(probe: str) -> None:
    flows = _flows(_probe(_TNT03_LOOKALIKES[probe]))
    assert not flows, f"TNT-03: {probe} is not a window.name source: {_describe(flows)}"


_TNT04_SINKS = {
    "script-src": (
        'var q=new URLSearchParams(location.search);var s=document.createElement("script");'
        's.src=q.get("cb");document.head.appendChild(s);'
    ),
    "frame-src": 'document.getElementById("f").src=location.hash.slice(1);',
    "anchor-href": 'document.getElementById("a").href=location.hash.slice(1);',
    "form-action": "document.forms[0].action=location.hash.slice(1);",
    "dollar-selector": "$(location.hash);",
    "global-eval": '$.globalEval(new URLSearchParams(location.search).get("code"));',
    "new-function": 'new Function(new URLSearchParams(location.search).get("expr"))();',
}


@pytest.mark.parametrize("probe", sorted(_TNT04_SINKS))
def test_tnt04_tainted_url_and_markup_sinks_produce_flows(probe: str) -> None:
    analysis = _probe(_TNT04_SINKS[probe])
    assert _flows(analysis), (
        f"TNT-04: tainted {probe} sink produced no taint_flow; sink findings "
        f"{_describe(analysis.by_category(Category.SINK))}"
    )


_TNT04_CONTROLS = {
    "iframe-srcdoc": (
        'var f=document.createElement("iframe");f.srcdoc=decodeURIComponent(location.hash.slice(1));'
        "document.body.appendChild(f);"
    ),
    "window-open": 'window.open(new URLSearchParams(location.search).get("next"));',
    "set-attribute-href": 'document.getElementById("lnk").setAttribute("href",location.hash.slice(1));',
    "set-attribute-onclick": (
        'document.getElementById("btn").setAttribute("onclick",decodeURIComponent(location.hash.slice(1)));'
    ),
    "location-assign": 'location.assign(new URLSearchParams(location.search).get("to"));',
}


@pytest.mark.parametrize("probe", sorted(_TNT04_CONTROLS))
def test_tnt04_existing_url_sink_flows_control(probe: str) -> None:
    assert _flows(_probe(_TNT04_CONTROLS[probe])), f"TNT-04 control: {probe} flow must stay detected"


_TNT04_LOOKALIKES = {
    "data-attribute": 'document.getElementById("a").setAttribute("data-ref",location.hash.slice(1));',
    "literal-selector": '$("#static-panel").show();',
    "literal-window-open": 'window.open("/help/center");',
    "literal-script-src": (
        'var s=document.createElement("script");s.src="/static/js/widget-3f2a.js";document.head.appendChild(s);'
    ),
    "text-content": 'document.getElementById("a").textContent=location.hash.slice(1);',
    "image-alt": 'document.getElementById("img").alt=location.hash.slice(1);',
}


@pytest.mark.parametrize("probe", sorted(_TNT04_LOOKALIKES))
def test_tnt04_benign_attribute_and_literal_sinks_have_no_flow(probe: str) -> None:
    flows = _flows(_probe(_TNT04_LOOKALIKES[probe]))
    assert not flows, f"TNT-04: benign {probe} produced a taint flow: {_describe(flows)}"


def test_tnt05_flows_survive_an_unrelated_eval_in_the_same_file() -> None:
    labels = [_flow_sink_label(f) for f in _flows(_fixture("dom_flows_with_eval.js"))]
    expectations = {
        "innerHTML (search + message)": lambda: sum("innerhtml" in label for label in labels) >= 2,
        "insertAdjacentHTML": lambda: any("insertadjacenthtml" in label for label in labels),
        "location.href": lambda: any("location.href" in label for label in labels),
        "eval": lambda: any("eval" in label for label in labels),
        "script.src": lambda: any("src" in label for label in labels),
        "document.write": lambda: any("document.write" in label for label in labels),
        "setTimeout(string)": lambda: any("settimeout" in label for label in labels),
    }
    missing = [name for name, present in expectations.items() if not present()]
    assert not missing, f"TNT-05: flows lost in a file containing eval(): {missing}; flows {labels}"


def test_tnt05_safe_dom_writes_have_no_flows() -> None:
    flows = _flows(_fixture("dom_safe_writes.js"))
    assert not flows, (
        "TNT-05: textContent / static HTML / DOMPurify / encodeURIComponent / parseInt must stay "
        f"clean: {_describe(flows)}"
    )


def test_tnt06_origin_checked_message_handler_is_lowered() -> None:
    flows = _flows(_fixture("postmessage_origin_checked.js"))
    assert flows, "TNT-06: the origin-checked flow must be kept (lowered, not dropped)"
    for flow in flows:
        assert flow.confidence is Confidence.LOW, f"TNT-06: origin-checked flow confidence {flow.confidence.value}"
        assert (flow.metadata or {}).get("origin_checked") is True, "TNT-06: metadata origin_checked must be True"


def test_tnt06_unchecked_message_handler_stays_high() -> None:
    message_flows = [
        f for f in _flows(_fixture("dom_flows_with_eval.js"))
        if "message" in str((f.metadata or {}).get("source_kind", "")) or "message" in f.extracted_value
    ]
    assert message_flows, "TNT-06 control: unchecked message handler flow missing"
    assert all(
        f.confidence is Confidence.HIGH and (f.metadata or {}).get("origin_checked") is not True
        for f in message_flows
    ), f"TNT-06 control: unchecked handler must stay HIGH: {_describe(message_flows)}"


def test_tnt06_substring_origin_check_is_not_trusted() -> None:
    flows = _flows(_fixture("postmessage_weak_origin_check.js"))
    assert flows, "TNT-06: a substring origin check must not hide the flow"
    for flow in flows:
        assert (flow.metadata or {}).get("origin_checked") is not True, "TNT-06: indexOf origin check is bypassable"
        assert flow.confidence is not Confidence.LOW, "TNT-06: a bypassable origin check must not lower confidence"


@pytest.mark.parametrize(("line", "kind"), [(1, "cookie"), (2, "referrer")])
def test_tnt07_cookie_and_referrer_flows_use_correct_source_kinds(line: int, kind: str) -> None:
    flows = [f for f in _flows(_fixture("cookie_referrer_sources.js")) if f.evidence.line == line]
    assert flows, f"TNT-07: {kind} -> innerHTML flow (line {line}) missing"
    for flow in flows:
        source_kind = str((flow.metadata or {}).get("source_kind", "")).lower()
        assert kind in source_kind, f"TNT-07: {kind} flow labelled source_kind={source_kind!r}"
        assert "URL/location" not in (flow.title or ""), f"TNT-07: {kind} flow titled {flow.title!r}"


# File-level metadata the reporter copies onto every finding of a file (e.g. ``imports`` lists
# ``./origin.js`` for any finding in view.js); it says nothing about a flow's own locations.
_FILE_LEVEL_METADATA = frozenset({
    "imports", "dynamic_imports", "import_bindings", "re_export_bindings", "exports", "export_scopes",
    "default_object_exports", "named_object_exports", "call_names", "scoped_calls", "call_graph",
    "scope_parents",
})


def _flow_location_text(finding: Mapping[str, Any]) -> str:
    metadata = {
        key: value for key, value in (finding.get("metadata") or {}).items()
        if key not in _FILE_LEVEL_METADATA
    }
    return json.dumps([finding.get("evidence"), metadata])


def test_tnt08_cross_module_flow_connects_both_files(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["xmod"])
    flows = [f for f in _report_findings(run.report()) if f["value_type"] == "taint_flow"]
    linked = [
        f for f in flows
        if "origin.js" in _flow_location_text(f) and "view.js" in _flow_location_text(f)
    ]
    assert linked, (
        "TNT-08: no taint_flow linking origin.js (location.hash) to view.js (innerHTML): "
        f"{_describe_report(flows)}"
    )


# =============================================================================================
# DOM-01 .. DOM-05, FLG-01 .. FLG-03
# =============================================================================================


def _domain_values(analysis: Analysis) -> list[str]:
    return [f.extracted_value for f in analysis.by_category(Category.DOMAIN)]


def test_dom01_corp_internal_hostname_is_detected() -> None:
    values = _domain_values(_fixture("internal_hosts_config.js"))
    assert any("jenkins.corp.umbrella-internal.net" in value for value in values), (
        f"DOM-01: corp / -internal host missed; domains {values}"
    )


@pytest.mark.parametrize(
    "host",
    [
        "10.20.30.40", "staging-api.umbrella.com", "dev.umbrella.com", "umbrella-prod-backups",
        "umbrella-private-assets", "admin.umbrella.local", "payments.default.svc.cluster.local", "192.168.1.15",
    ],
)
def test_dom01_internal_infrastructure_hosts_control(host: str) -> None:
    values = _domain_values(_fixture("internal_hosts_config.js"))
    assert any(host in value for value in values), f"DOM-01 control: {host} must stay detected; domains {values}"


def test_dom01_public_lookalike_hosts_stay_silent() -> None:
    values = _domain_values(_fixture("public_lookalike_hosts.js"))
    assert not values, f"DOM-01: corporate.com / international.org / .int TLD are public hosts: {values}"


def test_dom02_regex_replacement_backreference_is_not_a_host() -> None:
    values = _domain_values(_fixture("regex_replacement_templates.js"))
    backreferences = [value for value in values if re.match(r"^\d+\.internal$", value)]
    assert not backreferences, f"DOM-02: '$1.internal' replacement text read as a host: {values}"


def test_dom02_real_dot_internal_host_control() -> None:
    values = _domain_values(_probe('fetch("https://billing.internal/api/v1/charges");'))
    assert "billing.internal" in values, f"DOM-02 control: real .internal hosts stay detected: {values}"


def test_dom04_hyphen_internal_api_host_is_internal_domain() -> None:
    hits = [
        f for f in _fixture("webpack5_chunk_http_client.js").by_category(Category.DOMAIN)
        if "api.shopcorp-internal.io" in f.extracted_value
    ]
    assert any(f.value_type == "internal_domain" and f.severity is Severity.MEDIUM for f in hits), (
        f"DOM-04: api.shopcorp-internal.io must be internal_domain (medium): {_describe(hits)}"
    )


def _staging_hosts(source: str) -> list[str]:
    return [f.extracted_value for f in _probe(source).findings if f.value_type == "staging_domain"]


def test_dom05_hosts_array_passed_by_variable_is_recovered() -> None:
    hosts = _staging_hosts('const entries=["dev.service.corpnet"];const options={hosts:entries};connect(options);')
    assert hosts == ["dev.service.corpnet"], f"DOM-05: hosts: entries not recovered: {hosts}"


def test_dom05_direct_hosts_array_control() -> None:
    hosts = _staging_hosts('const options={hosts:["dev.service.corpnet"]};connect(options);')
    assert hosts == ["dev.service.corpnet"], f"DOM-05 control: direct hosts array: {hosts}"


_DOM05_USE = "const options={hosts:entries};connect(options);"
_DOM05_MUTATIONS = {
    "index-write": f'const entries=["dev.service.corpnet"];entries[0]="qa.other.corpnet";{_DOM05_USE}',
    "push": f'const entries=["dev.service.corpnet"];entries.push("qa.other.corpnet");{_DOM05_USE}',
    "alias-write": (
        f'const entries=["dev.service.corpnet"];const alias=entries;alias[0]="qa.other.corpnet";{_DOM05_USE}'
    ),
    "opaque-call": f'const entries=["dev.service.corpnet"];opaque(entries);{_DOM05_USE}',
    "other-block": (
        'function a(){const entries=["dev.service.corpnet"];return entries}'
        "function b(entries){const options={hosts:entries};connect(options)}"
    ),
}


@pytest.mark.parametrize("case", sorted(_DOM05_MUTATIONS))
def test_dom05_mutated_or_escaped_hosts_array_is_not_recovered(case: str) -> None:
    hosts = _staging_hosts(_DOM05_MUTATIONS[case])
    assert "dev.service.corpnet" not in hosts, f"DOM-05: original element recovered despite {case}: {hosts}"


def _flag_findings(analysis: Analysis) -> list[Finding]:
    return analysis.by_category(Category.FLAG)


def test_flg01_client_side_role_check_is_reported() -> None:
    flags = _flag_findings(_fixture("role_gate_and_flags.js"))
    role_checks = [
        f for f in flags
        if re.search(r"admin|superuser", f"{f.extracted_value} {f.title}", re.IGNORECASE)
    ]
    assert role_checks, f"FLG-01: standalone client-side role check missing; flags {_describe(flags)}"


def test_flg01_aria_roles_and_role_labels_are_not_role_checks() -> None:
    flags = _flag_findings(_fixture("role_lookalikes.js"))
    role_like = [
        f for f in flags
        if re.search(r"role|admin|presentation|button", f"{f.extracted_value} {f.title}", re.IGNORECASE)
    ]
    assert not role_like, (
        "FLG-01: ARIA roles / i18n role labels / CSS class names are not role checks: "
        f"{_describe(role_like)}"
    )


def test_flg02_launchdarkly_variation_is_flag_sdk() -> None:
    flags = _flag_findings(_fixture("role_gate_and_flags.js"))
    assert [f for f in flags if f.value_type == "flag_sdk" and "enable-new-billing" in f.extracted_value], (
        f"FLG-02: ldClient.variation('enable-new-billing') not reported as flag_sdk; flags {_describe(flags)}"
    )


def test_flg02_generic_variation_method_is_not_flag_sdk() -> None:
    sdk = [f for f in _flag_findings(_fixture("role_lookalikes.js")) if f.value_type == "flag_sdk"]
    assert not sdk, f"FLG-02: palette.variation() on an untracked receiver is not a flag SDK: {_describe(sdk)}"


def test_flg03_feature_flags_property_read_is_feature_flag() -> None:
    flags = _flag_findings(_fixture("role_gate_and_flags.js"))
    assert [f for f in flags if f.value_type == "feature_flag" and "betaPayments" in f.extracted_value], (
        f"FLG-03: featureFlags.betaPayments not reported; flags {_describe(flags)}"
    )


def test_flg03_features_list_outside_conditions_is_not_a_flag() -> None:
    flags = [f for f in _flag_findings(_fixture("role_lookalikes.js")) if f.value_type == "feature_flag"]
    assert not flags, f"FLG-03: a mapped product.features list is not a feature flag: {_describe(flags)}"


@pytest.mark.parametrize(
    ("category", "value_type", "value"),
    [(Category.FLAG, "feature_flag", "debug_mode"), (Category.DEBUG, "debug_logging", "console.log")],
)
def test_flg03_existing_debug_flag_and_token_logging_control(category: Category, value_type: str, value: str) -> None:
    analysis = _fixture("role_gate_and_flags.js")
    assert [f for f in analysis.by_category(category) if f.value_type == value_type and f.extracted_value == value], (
        f"FLG-03 control: {value_type} {value} must stay detected; findings {_describe(analysis.findings)}"
    )


# =============================================================================================
# CLS-01 .. CLS-03: risk tiers and CI gating (public CLI)
# =============================================================================================


def _tier_findings(run: CliRun, file_name: str, value_type: str) -> list[dict[str, Any]]:
    return [f for f in _report_findings(run.report(), file_name) if f["value_type"] == value_type]


def test_cls01_confirmed_dom_xss_flow_is_at_least_p1(tier_matrix_run: CliRun) -> None:
    flows = _tier_findings(tier_matrix_run, "hash_to_preview_html.js", "taint_flow")
    confirmed = [f for f in flows if (f.get("metadata") or {}).get("confirmed") is True]
    assert confirmed, (
        "CLS-01 precondition: the straight-line hash -> innerHTML flow must be confirmed: "
        f"{_describe_report(flows)}"
    )
    assert all(TIER_RANK.get(_tier(f), 9) <= 1 for f in confirmed), (
        f"CLS-01: confirmed HIGH DOM-XSS flow must rank P1 or higher: {_describe_report(confirmed)}"
    )


def test_cls01_probable_dom_xss_flow_is_at_least_p2(tier_matrix_run: CliRun) -> None:
    flows = _tier_findings(tier_matrix_run, "search_param_branch_html.js", "taint_flow")
    assert flows, "CLS-01 precondition: the branch-guarded flow must be reported"
    assert all(TIER_RANK.get(_tier(f), 9) <= 2 for f in flows), (
        f"CLS-01: probable HIGH DOM-XSS flow must rank P2 or higher: {_describe_report(flows)}"
    )


@pytest.mark.parametrize(
    ("file_name", "value"),
    [
        pytest.param("order_delete_request.js", "/api/v1/orders/9", id="state-changing-delete"),
        pytest.param("admin_listing_request.js", "/api/v1/admin/users", id="admin-endpoint"),
    ],
)
def test_cls01_state_changing_and_admin_endpoints_are_p2(tier_matrix_run: CliRun, file_name: str, value: str) -> None:
    hits = [f for f in _tier_findings(tier_matrix_run, file_name, LANE_A_HTTP) if f["extracted_value"] == value]
    assert hits, f"CLS-01 precondition: Lane A endpoint {value} missing"
    assert all(_tier(f) == "P2" for f in hits), f"CLS-01: {value} must be P2: {_describe_report(hits)}"


@pytest.mark.parametrize("value_type", ["staging_domain", "s3_bucket", "private_ip_10"])
def test_cls01_internal_hosts_and_buckets_are_p2(tier_matrix_run: CliRun, value_type: str) -> None:
    hits = _tier_findings(tier_matrix_run, "staging_and_bucket_hosts.js", value_type)
    assert hits, f"CLS-01 precondition: {value_type} finding missing"
    assert all(_tier(f) == "P2" for f in hits), f"CLS-01: {value_type} must be P2: {_describe_report(hits)}"


@pytest.mark.parametrize("value_type", ["api_path", "client_route"])
def test_cls01_plain_information_clues_stay_p3(tier_matrix_run: CliRun, value_type: str) -> None:
    hits = _tier_findings(tier_matrix_run, "plain_route_clues.js", value_type)
    assert hits, f"CLS-01 precondition: {value_type} clue missing"
    assert all(_tier(f) == "P3" for f in hits), (
        f"CLS-01: plain {value_type} clues must stay P3: {_describe_report(hits)}"
    )


def test_cls01_critical_secret_stays_p0(tier_matrix_run: CliRun) -> None:
    hits = _tier_findings(tier_matrix_run, "live_payment_key.js", "stripe_secret_key")
    assert hits and all(_tier(f) == "P0" for f in hits), (
        f"CLS-01 control: critical live key must stay P0: {_describe_report(hits)}"
    )


def test_cls02_aws_documentation_example_ranks_below_real_key(credential_run: CliRun) -> None:
    report = credential_run.report()
    real_key = _REAL_AWS_PAIRS["aws_sdk_credentials.js"][0]
    example = [
        f for f in _report_findings(report, "credential_lookalikes.js")
        if f["extracted_value"] == _DOC_ACCESS_KEY
    ]
    real = [f for f in _report_findings(report, "aws_sdk_credentials.js") if f["extracted_value"] == real_key]
    assert example and real, f"CLS-02 precondition: example {example!r} / real {real!r}"
    assert all(_tier(f) != "P0" for f in example), (
        f"CLS-02: documentation example ranked P0: {_describe_report(example)}"
    )
    assert all(_tier(f) in {"P0", "P1"} for f in real), (
        f"CLS-02: real AWS key ranked too low: {_describe_report(real)}"
    )
    assert max(TIER_RANK[_tier(f)] for f in real) < min(TIER_RANK[_tier(f)] for f in example), (
        f"CLS-02: tier inversion; real {_describe_report(real)} vs example {_describe_report(example)}"
    )


def test_cls03_fail_on_tier_gates_on_effective_tier(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["tiers/live_payment_key.js"], options=["--fail-on-tier", "P1"])
    assert run.output.is_file(), f"CLS-03: --fail-on-tier is not supported: {run.stderr[-600:]}"
    assert run.returncode == 2, f"CLS-03: a P0 finding must trip --fail-on-tier P1 (rc={run.returncode})"


def test_cls03_fail_on_tier_passes_below_threshold(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["tiers/plain_route_clues.js"], options=["--fail-on-tier", "P0"])
    assert run.output.is_file(), f"CLS-03: --fail-on-tier is not supported: {run.stderr[-600:]}"
    assert run.returncode == 0, f"CLS-03: P3-only results must pass --fail-on-tier P0 (rc={run.returncode})"


def test_cls03_exit_code_without_gate_flags_is_unchanged(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["tiers/live_payment_key.js"])
    assert run.output.is_file() and run.returncode == 0, f"CLS-03 control: rc={run.returncode} {run.stderr[-600:]}"


# =============================================================================================
# CMP-01 .. CMP-03: completeness / coverage signal (public outputs only, lane-agnostic)
# =============================================================================================

_CONSOLE_COVERAGE_COMPLETE = re.compile(r"\bcoverage\b[^\w\n]{0,6}complete", re.IGNORECASE)
_CONSOLE_COVERAGE_LOSS = re.compile(r"\bcoverage\b[^\w\n]{0,6}loss", re.IGNORECASE)
_COMPLETE_TOKENS = frozenset({"complete", "full", "preserved", "complete_coverage"})
_LOSS_TOKENS = frozenset({"loss", "coverage_loss", "lost", "partial", "incomplete"})


def _coverage_state(key: str, value: Any) -> str | None:
    if "loss" in key:
        if isinstance(value, (bool, int, list, tuple, dict)):
            return "loss" if value else "complete"
        return None
    if isinstance(value, bool):
        return "complete" if value else "loss"
    if isinstance(value, str):
        token = value.strip().lower().replace("-", "_").replace(" ", "_")
        if token in _COMPLETE_TOKENS:
            return "complete"
        if token in _LOSS_TOKENS:
            return "loss"
        return None
    if isinstance(value, Mapping):
        for field in ("status", "state", "kind"):
            if field in value:
                return _coverage_state(field, value[field])
    return None


def _json_coverage_states(report: Mapping[str, Any]) -> list[str]:
    """States of additive JSON coverage signals (keys containing 'coverage', not per-event flags)."""
    states: list[str] = []

    def visit(node: Any) -> None:
        if isinstance(node, Mapping):
            for key, value in node.items():
                lowered = str(key).lower()
                if lowered in {"findings", "issues", "details", "correlations", "clusters", "assets"}:
                    continue
                if "coverage" in lowered and "preserved" not in lowered:
                    state = _coverage_state(lowered, value)
                    if state is not None:
                        states.append(state)
                visit(value)
        elif isinstance(node, list):
            for item in node:
                visit(item)

    visit(report)
    return states


def _coverage_signals(run: CliRun) -> tuple[bool, bool]:
    states = _json_coverage_states(run.report())
    complete = bool(_CONSOLE_COVERAGE_COMPLETE.search(run.console)) or "complete" in states
    loss = bool(_CONSOLE_COVERAGE_LOSS.search(run.console)) or "loss" in states
    return complete, loss


@pytest.mark.parametrize("fixture", ["internal_hosts_config.js", "coverage/profile_service.js"])
def test_cmp01_precision_notes_only_file_reports_coverage_complete(
    tmp_path_factory: pytest.TempPathFactory, fixture: str,
) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), [fixture], quiet=False)
    complete, loss = _coverage_signals(run)
    assert complete and not loss, (
        f"CMP-01: a file with only precision notes must report complete coverage (console or JSON); "
        f"issues {[i.get('code') for i in run.report().get('completeness', {}).get('issues', [])]}; "
        f"console tail {run.stdout[-1200:]!r}"
    )


def test_cmp03_coverage_loss_is_signalled_separately(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["coverage/actuator_debug_with_map.js"], quiet=False)
    _complete, loss = _coverage_signals(run)
    assert loss, f"CMP-03: a missing source map must surface as coverage loss; console tail {run.stdout[-1200:]!r}"


def test_cmp03_coverage_loss_file_never_claims_complete(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["coverage/actuator_debug_with_map.js"], quiet=False)
    complete, _loss = _coverage_signals(run)
    assert not complete, "CMP-03: a file with a failed source map must not claim complete coverage"


def test_cmp02_same_file_correlation_clique_is_not_truncation(env_credentials_run: CliRun) -> None:
    issues = env_credentials_run.report().get("completeness", {}).get("issues", [])
    truncated = [
        issue for issue in issues
        if "correlation_graph_truncated" in {issue.get("code"), (issue.get("details") or {}).get("reason")}
    ]
    assert not truncated, f"CMP-02: same-file clique truncation reported as incompleteness: {truncated}"


def test_cmp03_json_completeness_contract_is_backward_compatible(env_credentials_run: CliRun) -> None:
    completeness = env_credentials_run.report().get("completeness", {})
    assert {"status", "issues", "is_complete", "retryable"} <= set(completeness), (
        f"CMP-03 control: JSON completeness keeps its contract keys: {sorted(completeness)}"
    )
    assert completeness["status"] in {"complete", "partial", "failed"}, completeness["status"]


# =============================================================================================
# OUT-01 / OUT-04 and SARIF end-to-end
# =============================================================================================

_MASK_CONFIG = ("rules:", "  mask_secrets: true", "  secret_visible_chars: 6")


def _warning_texts(report: Mapping[str, Any]) -> list[str]:
    return [json.dumps(item) if not isinstance(item, str) else item for item in report.get("warnings") or []]


def test_out01_legacy_mask_options_warn_in_console_and_report(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(
        tmp_path_factory.mktemp("cli"),
        ["tiers/live_payment_key.js"],
        config_lines=_MASK_CONFIG,
        quiet=False,
    )
    warnings = [text for text in _warning_texts(run.report()) if "mask" in text.lower()]
    assert warnings, f"OUT-01: Report.warnings lacks the masking-option warning: {_warning_texts(run.report())}"
    assert "mask" in run.console.lower(), "OUT-01: the console lacks the masking-option warning"


def test_out01_default_options_emit_no_mask_warning(tmp_path_factory: pytest.TempPathFactory) -> None:
    run = _run_cli(tmp_path_factory.mktemp("cli"), ["tiers/live_payment_key.js"], quiet=False)
    assert not [text for text in _warning_texts(run.report()) if "mask" in text.lower()]
    assert "mask" not in run.console.lower(), "OUT-01: masking warning without masking options"


def _api_map_sections(node: Any) -> tuple[list[str], set[str]]:
    """Split an api-map JSON into serialized 'unverified' subtrees and keys of the replayable rest."""
    unverified: list[str] = []
    replayable_keys: set[str] = set()

    def visit(item: Any) -> None:
        if isinstance(item, Mapping):
            for key, value in item.items():
                if "unverified" in str(key).lower():
                    unverified.append(json.dumps(value))
                    continue
                replayable_keys.add(str(key))
                visit(value)
        elif isinstance(item, list):
            for element in item:
                visit(element)

    visit(node)
    return unverified, replayable_keys


def _api_map_candidates(run: CliRun) -> list[tuple[str, str]]:
    candidates = []
    for finding in _report_findings(run.report()):
        if finding["value_type"] != LANE_B:
            continue
        metadata = finding.get("metadata") or {}
        method = str(metadata.get("expected_method") or metadata.get("method") or "").upper()
        candidates.append((str(finding["extracted_value"]), method))
    assert candidates, "OUT-04 precondition: the inputs must yield at least one request_site_candidate"
    return candidates


def test_out04_api_map_lists_unverified_request_sites(api_map_run: CliRun) -> None:
    # Coordinator alignment (2026-11-30): WP-H keeps the replayable `api_map.json` schema unchanged
    # and writes the unverified request sites to the separate `api_map_unverified.json` document
    # (plus an "UNVERIFIED REQUEST SITES" section in api_map.txt); read the unverified section there.
    unverified_doc = json.loads(
        (api_map_run.workdir / "api_map_unverified.json").read_text(encoding="utf-8")
    )
    assert unverified_doc.get("section") == "unverified_request_sites"
    assert "UNVERIFIED REQUEST SITES" in (api_map_run.workdir / "api_map.txt").read_text(
        encoding="utf-8"
    )
    unverified = [json.dumps(site) for site in unverified_doc.get("request_sites", [])]
    missing = []
    for url, method in _api_map_candidates(api_map_run):
        tail = url.rstrip("/").rsplit("/", 1)[-1]
        if not any(tail in text and (method in {"", "UNKNOWN"} or method in text) for text in unverified):
            missing.append((method, url))
    assert not missing, f"OUT-04: request_site_candidates absent from an 'unverified' api-map section: {missing}"


def test_out04_unverified_request_sites_are_not_replayable_entries(api_map_run: CliRun) -> None:
    api_map = json.loads((api_map_run.workdir / "api_map.json").read_text(encoding="utf-8"))
    _unverified, replayable_keys = _api_map_sections(api_map)
    replayable_urls = {
        str(f["extracted_value"])
        for f in _report_findings(api_map_run.report())
        if f["value_type"] == LANE_A_HTTP
    }
    mixed = [
        url for url, _method in _api_map_candidates(api_map_run)
        if url not in replayable_urls and url.rstrip("/").rsplit("/", 1)[-1] in replayable_keys
    ]
    assert not mixed, f"OUT-04: unverified sites mixed into replayable api-map entries: {mixed}"


def _sarif_results(run: CliRun) -> list[dict[str, Any]]:
    sarif = run.report()
    assert sarif.get("version") == "2.1.0"
    return [result for sarif_run in sarif.get("runs", []) for result in sarif_run.get("results", [])]


@pytest.fixture(scope="module")
def admin_chunk_sarif(tmp_path_factory: pytest.TempPathFactory) -> CliRun:
    return _run_cli(tmp_path_factory.mktemp("cli"), ["site/admin.1111aaaa.chunk.js"], fmt="sarif")


def test_ep02_sarif_reports_webpack_chunk_request(admin_chunk_sarif: CliRun) -> None:
    endpoints = [
        result for result in _sarif_results(admin_chunk_sarif)
        if (result.get("properties") or {}).get("valueType") in REQUEST_LANES
        and "/api/v1/admin/users/delete" in result.get("message", {}).get("text", "")
        and "POST" in result.get("message", {}).get("text", "")
    ]
    assert endpoints, (
        "EP-02: SARIF lacks the webpack chunk request POST /api/v1/admin/users/delete; results "
        f"{[(r.get('ruleId'), r.get('message', {}).get('text')) for r in _sarif_results(admin_chunk_sarif)]}"
    )


def test_ep02_sarif_webpack_chunk_secret_control(admin_chunk_sarif: CliRun) -> None:
    secrets = [
        result for result in _sarif_results(admin_chunk_sarif)
        if (result.get("properties") or {}).get("valueType") == "stripe_secret_key"
        and (result.get("properties") or {}).get("riskTier") == "P0"
    ]
    assert secrets, "EP-02 control: the live Stripe key inside the chunk must stay a P0 SARIF result"


# =============================================================================================
# GOV-01: fixture inventory hygiene
# =============================================================================================


def test_gov01_large_bundle_builder_is_deterministic_and_large() -> None:
    first = build_large_vite_bundle()
    assert first == build_large_vite_bundle()
    assert len(first.encode("utf-8")) >= _LARGE_BUNDLE_MIN_BYTES
    assert first.endswith(_BUNDLE_CANARY) and first.count("var ns") >= 40


def test_gov01_every_production_fixture_is_exercised() -> None:
    sources = Path(__file__).read_text(encoding="utf-8") + Path(__file__).with_name(
        "test_production_collection_shapes.py"
    ).read_text(encoding="utf-8")
    unused = sorted(
        path.relative_to(FIXTURES).as_posix()
        for path in FIXTURES.rglob("*")
        if path.is_file() and path.name not in sources
    )
    assert not unused, f"GOV-01: fixtures not referenced by any acceptance test: {unused}"


def test_gov01_all_script_fixtures_parse_completely() -> None:
    scripts = sorted(path for path in FIXTURES.rglob("*") if path.suffix in {".js", ".tsx"})
    assert len(scripts) >= 50
    failures = []
    for path in scripts:
        source = path.read_text(encoding="utf-8")
        parsed = parse_js(source, language_hint=language_hint_from_path(path.name))
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.relative_to(FIXTURES).as_posix(), parsed.errors[:2]))
    assert not failures, f"GOV-01: fixtures that do not parse completely: {failures}"


def test_gov01_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
    """The sdist ships ``tests/``; every fixture path must pass the reviewed distribution policy."""
    repository_root = FIXTURES.parents[2]
    rejected = []
    for path in sorted(item for item in FIXTURES.rglob("*") if item.is_file()):
        relative = path.relative_to(repository_root).as_posix()
        try:
            distribution_verifier._validate_archive_path(relative, "fixture")
            distribution_verifier._validate_payload_path(relative, "fixture")
        except distribution_verifier.DistributionVerificationError as error:
            rejected.append(str(error))
    assert not rejected, f"GOV-01: fixtures rejected by the distribution policy: {rejected}"
