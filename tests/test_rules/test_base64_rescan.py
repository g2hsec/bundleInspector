import base64
import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.fp_annotate import annotate_false_positives
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.models import Report


def _encode(value):
    return base64.b64encode(value.encode()).decode()


def _inspect(source, *, min_confidence="low", **settings):
    config = Config(rules={"base64_rescan": settings, "min_confidence": min_confidence})
    analyzer = _build_analyzer(config)
    ctx = AnalysisContext(
        "file:///build/app.js", hashlib.sha256(source.encode()).hexdigest(), source
    )
    parsed = analyzer.parser.parse(source)
    ir = analyzer.ir_builder.build(parsed.ast, ctx.file_url, ctx.file_hash)
    findings = analyzer.analyze_prebuilt_ir(ir, ctx)
    annotate_false_positives(Report(findings=findings))
    return findings, ctx.metadata.get("analysis_incomplete", [])


def test_data_carriers_preserve_parent_location_and_report_the_decoded_credential():
    """A credential carried base64-encoded is reported like one written literally.

    It used to be replaced by a digest placeholder, which named an occurrence but told an
    operator nothing they could act on, while the same credential written in plain text was
    reported in full. The encoded literal is still not copied into the finding:
    `literal_line`, `literal_column` and `literal_length` locate it in the source instead.
    """
    token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
    cfg = _encode(json.dumps({"apiBase": "https://cfg.example.com/api", "token": token}))
    code = _encode('fetch("/api/example",{method:"POST"});')
    raw = f'const cfg="{cfg}";\nconst script="{code}";'
    found, _ = _inspect(raw)
    items = [f for f in found if "decoded-base64" in f.tags]
    secret = next(f for f in items if f.value_type == "github_pat")
    assert secret.extracted_value == token
    assert "encoded-source" in secret.tags
    assert secret.metadata["static_transform"] == "base64_literal"
    payload = secret.metadata["decoded_payload"]
    assert (payload["literal_line"], payload["literal_column"]) == (1, 10)
    assert payload["literal_length"] == len(cfg)
    # The encoded literal itself stays out of the finding.
    assert cfg not in secret.model_dump_json()
    # Only the credential finding reports it, not its sibling endpoint findings.
    assert not any(token in f.extracted_value for f in items if f is not secret)
    assert secret.confidence.value == "medium"
    assert "decoded_snippet" not in secret.metadata["decoded_payload"]
    endpoint = next(f for f in items if f.value_type == "api_endpoint")
    assert (endpoint.extracted_value, endpoint.metadata["method"]) == ("/api/example", "POST")
    assert endpoint.evidence.file_url == "file:///build/app.js"
    # F04 §7.3: non-secret evidence shows the parent source around the encoded literal.
    assert endpoint.evidence.line == 2 and 'const script="' in endpoint.evidence.snippet
    # F04 §7.3: the decoded text around the match, up to 120 characters on each side.
    assert endpoint.metadata["decoded_payload"]["decoded_snippet"] == 'fetch("/api/example",{method:"POST"});'
    assert any(f.extracted_value == "https://cfg.example.com/api" for f in items)


def test_two_occurrences_of_one_credential_in_a_payload_stay_distinct():
    """A credential repeated inside one payload is reported once per occurrence.

    The decoded value is the same for both, and the evidence points at the *encoded
    literal*, so line and column are shared too. What separates them is the match offset,
    which this pass carries in its own `seen` key and reports as
    `transformed_match_start/end`. Losing that would silently merge a credential that
    appears twice into a single finding.
    """
    token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
    other = "ghp_" + "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQ"
    cfg = _encode(json.dumps({"primary": token, "mirror": token, "secondary": other}))
    found, _ = _inspect(f'const cfg="{cfg}";')
    secrets = [f for f in found if f.value_type == "github_pat"]

    repeated = [f for f in secrets if f.extracted_value == token]
    assert len(repeated) == 2, "a repeated credential must not collapse into one finding"
    spans = {
        (f.metadata["transformed_match_start"], f.metadata["transformed_match_end"])
        for f in repeated
    }
    assert len(spans) == 2, "each occurrence keeps its own span in the decoded payload"
    assert any(f.extracted_value == other for f in secrets)


def test_parent_and_child_threshold_counts_share_a_single_note():
    code = _encode('const DEBUG=true; debugger; fetch("/api/reference");')
    raw = f'const blob="{code}";'
    rows, events = _inspect(raw, min_confidence="high")
    assert not any("decoded_payload" in f.metadata for f in rows)
    (note,) = [e for e in events if e.get("reason") == "confidence_threshold_filtered"]
    # One debug finding was below threshold in the child engine. The other was lowered
    # while projecting its evidence back to the encoded source.
    assert note["min_confidence"] == "high" and note["filtered_by_rule"]["debug-detector"] == 2
    # F04 §9.2: a request in a decoded program is a Lane A request, and is counted as one.
    assert note["filtered_by_lane"].get("lane_a", 0) == 1
    assert "lane_c" not in note["filtered_by_lane"]
    for key in ("filtered_by_lane", "filtered_by_category", "filtered_by_rule"):
        assert sum(note[key].values()) == note["filtered_count"]
    assert code not in json.dumps(note)


def test_depth_limits_mime_and_decoder_precedence():
    url = "https://docs.example.com/docs"
    once = _encode(url)
    triple = _encode(_encode(once))
    source = (
        f'let a=atob("{once}"); let b="{once}";\n'
        f'let c="{triple}"; let svg="data:image/svg+xml;base64,{once}";'
    )
    found, events = _inspect(source)
    assert not [f for f in found if f.evidence.line == 1 and "decoded-base64" in f.tags]
    assert any(
        e.get("reason") == "base64_rescan_depth_limit" and e["affected_count"] == 1 for e in events
    )
    found, _ = _inspect(
        f'const c="data:application/javascript;base64,{_encode("var x=1;")}";', enabled=False
    )
    assert not any("decoded-base64" in f.tags for f in found)


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        ({"max_candidates_per_asset": 0}, "base64_rescan_candidate_cap"),
        ({"max_literal_bytes": 12}, "base64_rescan_literal_too_large"),
        ({"max_decoded_bytes_per_asset": 2}, "base64_rescan_decoded_bytes_cap"),
        ({"max_code_payloads_per_asset": 0}, "base64_rescan_code_payload_cap"),
    ],
)
def test_budget_losses_are_counted_and_projected_without_payloads(settings, reason):
    from bundleInspector.reporter.public_view import PublicReportProjector
    from bundleInspector.storage.models import CompletenessIssue

    encoded = _encode('fetch("/api/manual");')
    found, events = _inspect(f'const a="{encoded}";', **settings)
    assert not any("decoded_payload" in f.metadata for f in found)
    (event,) = [e for e in events if e.get("component") == "base64_rescan"]
    assert event["reason"] == reason and event["affected_count"] == 1 and event["partial_results"]
    issue = CompletenessIssue(
        code="rule_analysis_incomplete",
        stage="analyze",
        message=encoded,
        details={**event, "source": encoded},
    )
    view = PublicReportProjector._public_issue_payload(issue)
    assert view["details"]["reason"] == reason and encoded not in json.dumps(view)


def test_html_creates_no_request_or_fuzzing_output_for_a_decoded_string_clue():
    from bundleInspector.core.finding_semantics import is_replayable_http_finding
    from bundleInspector.reporter.wordlist_reporter import generate_wordlists

    private = "local-preview-canary"
    # F04 §9.1/§9.2: a decoded *string* (text or JSON, not a program) reports its decoded value
    # but stays a Lane C clue; a decoded program's request is covered by the request tests.
    text = _encode(f"/api/notes?token={private}")
    rows, _ = _inspect(f'const cfg="{text}";')
    children = [f for f in rows if "decoded_payload" in f.metadata]
    assert children and {f.metadata["decoded_payload"]["mode"] for f in children} == {"text"}
    assert {f.extracted_value for f in children} == {f"/api/notes?token={private}"}
    assert not any(is_replayable_http_finding(f) for f in children)
    assert not any(v.strip() for v in generate_wordlists(Report(findings=children)).values())


# --- F04 §13: the required assertions, through the full engine and the remote asset path ---

_PAGE = "https://app.example.com/"
_ASSET = "https://app.example.com/static/app.js"
_TOKEN = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
_CFG = {"apiBase": "https://cfg.example.com/api", "token": _TOKEN}
_PNG = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)


def _urlsafe(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def _c1():
    """The repro input of F04 §2.1."""
    url = _encode("https://internal-api.example.com/v2/admin/users")
    cfg = _encode(json.dumps(_CFG))
    code = _encode('fetch("/api/hidden/export",{method:"POST"});')
    return (
        f'const a = atob("{url}"); fetch(a + "?q=1");\n'
        f'const cfg = "{cfg}"; window.__CFG = cfg;\n'
        f'const code = "{code}";\n'
        'const notb64 = "ThisIsNotBase64ButLooksLikeIt+/==abc";\n'
        f'const img = "data:image/png;base64,{_PNG}";\n'
    )


def _engine_run(source, settings, first_party):
    from bundleInspector.parser.ir_builder import build_ir
    from bundleInspector.parser.js_parser import parse_js
    from bundleInspector.rules.engine import RuleEngine

    config = Config(rules={"base64_rescan": settings, "min_confidence": "low"})
    engine = RuleEngine(config.rules)
    engine.register_defaults()
    context = AnalysisContext(
        _ASSET, hashlib.sha256(source.encode()).hexdigest(), source, first_party
    )
    findings = engine.analyze(build_ir(parse_js(source).ast, _ASSET, context.file_hash), context)
    return findings, context.metadata.get("analysis_incomplete", [])


def _remote_run(source, settings, first_party):
    from bundleInspector.core import asset_analysis
    from bundleInspector.storage.models import AssetProvenance, JSAsset

    config = Config(rules={"base64_rescan": settings, "min_confidence": "low"})
    content = source.encode()
    asset = JSAsset(
        url=_ASSET,
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=first_party,
        initiator=_PAGE,
        load_context=_PAGE,
        provenance=[AssetProvenance(url=_ASSET, initiator=_PAGE, load_context=_PAGE)],
    )
    asset_analysis.init_worker(config)
    result = asset_analysis.analyze_asset_task_with_telemetry((0, asset, None, None, config))
    return result[5], result[6]


@pytest.fixture(params=["engine", "remote"])
def scan(request, monkeypatch):
    """Analyze a script as `RuleEngine.analyze` does, or as a downloaded asset (worker task)."""
    from bundleInspector.core import asset_analysis

    monkeypatch.setattr(asset_analysis, "_ANALYZER", None)
    run = _engine_run if request.param == "engine" else _remote_run

    def scan_source(source, *, first_party=True, **settings):
        findings, events = run(source, settings, first_party)
        annotate_false_positives(Report(findings=findings))
        return findings, [e for e in events if e.get("component") == "base64_rescan"]

    scan_source.lane = request.param
    return scan_source


@pytest.fixture
def analyzed(monkeypatch):
    """The (decoded text, container) of every payload the rescan hands to its child engine."""
    from bundleInspector.rules.base64_rescan import Base64Rescanner

    seen = []
    original = Base64Rescanner._analyze

    def spy(self, batch, ast):
        seen.extend((p.text, p.carrier.container) for p in batch)
        return original(self, batch, ast)

    monkeypatch.setattr(Base64Rescanner, "_analyze", spy)
    return seen


def _decoded(findings):
    return [f for f in findings if "decoded_payload" in f.metadata]


def test_c1_cfg_reports_the_decoded_url_and_credential(scan):
    found, _ = scan(_c1())
    url = next(f for f in _decoded(found) if f.extracted_value == "https://cfg.example.com/api")
    assert url.metadata["decoded_payload"]["mode"] == "json"
    assert url.metadata["analysis_assumptions"] == ["encoded_literal_decoded_by_runtime"]
    assert url.confidence.value == "medium" and url.evidence.line == 2
    (secret,) = [f for f in found if f.value_type == "github_pat"]
    assert secret.extracted_value == _TOKEN
    assert secret.metadata["static_transform"] == "base64_literal"
    # The length of the whole decoded payload the credential was found in.
    assert secret.metadata["decoded_value_length"] == len(json.dumps(_CFG))
    assert secret.confidence.value == "medium" and "encoded-source" in secret.tags


def test_c1_code_reports_a_replayable_medium_request(scan):
    from bundleInspector.core.finding_semantics import is_replayable_http_finding

    found, _ = scan(_c1())
    (request,) = [f for f in _decoded(found) if f.extracted_value == "/api/hidden/export"]
    assert request.value_type == "api_endpoint" and request.metadata["method"] == "POST"
    assert request.confidence.value == "medium"
    assert request.metadata["analysis_assumptions"] == ["decoded_payload_executed"]
    assert request.metadata["decoded_payload"]["mode"] == "code"
    assert is_replayable_http_finding(request)
    if scan.lane == "remote":
        # F02-8: the decoded request is made absolute in the page that ran the asset.
        (absolute,) = request.metadata["url_resolution"]["absolute"]
        assert (absolute["url"], absolute["page_url"]) == (
            "https://app.example.com/api/hidden/export", _PAGE,
        )


def test_c1_undecodable_and_binary_values_add_nothing(scan):
    found, events = scan(_c1())
    assert {f.evidence.line for f in _decoded(found)} == {2, 3}
    assert events == []
    assert any(
        f.extracted_value == "https://internal-api.example.com/v2/admin/users?q=1" for f in found
    )


def test_data_uri_scripts_are_code_and_svg_is_skipped_by_default(scan, analyzed):
    script = _encode("fetch('/api/data-uri/run');")
    markup = "<svg xmlns='http://www.w3.org/2000/svg'><a href='https://svg.example.com/x'/></svg>"
    source = (
        f'const s = "data:application/javascript;base64,{script}";\n'
        f'const v = "data:image/svg+xml;base64,{_encode(markup)}";'
    )
    found, _ = scan(source)
    (request,) = _decoded(found)
    assert request.extracted_value == "/api/data-uri/run"
    assert request.metadata["decoded_payload"]["mode"] == "code"
    assert request.metadata["decoded_payload"]["container"] == "data_uri"
    assert [text for text, _ in analyzed] == ["fetch('/api/data-uri/run');"]
    scan(source, include_svg_data_uri=True)
    assert (markup, "data_uri") in analyzed


def test_an_embedded_run_is_a_candidate(scan, analyzed):
    scan(f'const header = "Basic {_encode("user:passphrase-1234")}";')
    assert analyzed == [("user:passphrase-1234", "embedded_run")]


def test_a_jwt_payload_url_names_its_container(scan):
    header = _urlsafe(json.dumps({"alg": "HS256", "typ": "JWT"}))
    claims = _urlsafe(json.dumps({"iss": "https://cfg.example.com/api", "sub": "42"}))
    found, _ = scan(f'const t = "{header}.{claims}.c2lnbmF0dXJl";')
    (issuer,) = [f for f in _decoded(found) if f.extracted_value == "https://cfg.example.com/api"]
    assert issuer.metadata["decoded_payload"]["container"] == "jwt"


def test_depth_two_is_decoded_and_depth_three_is_a_coverage_loss(scan):
    url = "https://cfg.example.com/api"
    found, events = scan(f'const d = "{_encode(_encode(url))}";')
    (nested,) = [f for f in _decoded(found) if f.extracted_value == url]
    assert nested.metadata["decoded_payload"]["depth"] == 2 and events == []
    found, events = scan(f'const d = "{_encode(_encode(_encode(url)))}";')
    assert not any(f.extracted_value == url for f in found)
    assert [(e["reason"], e["affected_count"]) for e in events] == [("base64_rescan_depth_limit", 1)]


def test_atob_and_a_bare_copy_of_one_literal_are_reported_once(scan):
    encoded = _encode("https://cfg.example.com/api")
    found, _ = scan(f'fetch(atob("{encoded}"));\nconst b = "{encoded}";')
    (url,) = [f for f in found if f.extracted_value == "https://cfg.example.com/api"]
    # The `atob` lane reports it; the rescan does not report the bare copy again (§13.9).
    assert "decoded_payload" not in url.metadata and url.evidence.line == 1


def test_a_decoded_payload_creates_no_contextless_secret(scan):
    noisy = _encode(json.dumps({"k": "Zq8vN3xR7tW2yB5mK9pL4hJ6", "next": "/docs/guide"}))
    found, _ = scan(f'const t = "{noisy}";')
    assert not any(f.value_type == "potential_secret" for f in _decoded(found))


def test_a_carrier_document_is_marked_and_a_single_token_is_not(scan):
    document = _encode(json.dumps(_CFG))
    text = _encode("https://other.example.com/api/v2")
    found, _ = scan(f'const cfg = "{document}"; window.__CFG = cfg;\nconst tok = "{text}";')
    carriers = {
        f.evidence.line: f.metadata
        for f in found
        if f.value_type == "potential_secret" and "decoded_payload" not in f.metadata
    }
    assert carriers[1]["likely_fp"] and carriers[1]["fp_reason_code"] == "encoded_document_carrier"
    assert carriers[1]["base64_children"] == {"count": 2, "value_types": ["full_url", "github_pat"]}
    # A text payload may itself be the credential: its literal keeps its own annotation.
    assert any(f.evidence.line == 2 for f in _decoded(found))
    assert carriers[2].get("fp_reason_code") != "encoded_document_carrier"
    assert "base64_children" not in carriers[2]


def test_first_party_assets_get_four_times_the_caps(scan):
    source = "\n".join(
        f'const v{i} = "{_encode(f"https://cfg.example.com/api/{i}")}";' for i in range(6)
    )
    found, events = scan(source, first_party=False, max_candidates_per_asset=2)
    assert [(e["reason"], e["affected_count"]) for e in events] == [
        ("base64_rescan_candidate_cap", 4),
    ]
    found, events = scan(source, first_party=True, max_candidates_per_asset=2)
    assert events == [] and len(_decoded(found)) == 6


def test_bounded_first_party_keeps_the_default_caps(monkeypatch):
    """F04 §10.2 raises the caps for F-05 first-party assets only: `--bounded-first-party`
    (``crawler.first_party_unbounded = false``) analyzes every asset with the default caps."""
    from bundleInspector.core import asset_analysis
    from bundleInspector.parser.ir_builder import build_ir
    from bundleInspector.parser.js_parser import parse_js
    from bundleInspector.rules.engine import RuleEngine
    from bundleInspector.storage.models import AssetProvenance, JSAsset

    source = "\n".join(
        f'const v{i} = "{_encode(f"https://cfg.example.com/api/{i}")}";' for i in range(6)
    )
    settings = {"base64_rescan": {"max_candidates_per_asset": 2}, "min_confidence": "low"}
    expected = [("base64_rescan_candidate_cap", 4)]

    config = Config(rules=settings)
    engine = RuleEngine(config.rules)
    engine.register_defaults()
    engine.first_party_unbounded = False
    context = AnalysisContext(_ASSET, hashlib.sha256(source.encode()).hexdigest(), source, True)
    engine.analyze(build_ir(parse_js(source).ast, _ASSET, context.file_hash), context)
    events = [
        e for e in context.metadata.get("analysis_incomplete", [])
        if e.get("component") == "base64_rescan"
    ]
    assert [(e["reason"], e["affected_count"]) for e in events] == expected

    monkeypatch.setattr(asset_analysis, "_ANALYZER", None)
    config = Config(rules=settings, crawler={"first_party_unbounded": False})
    content = source.encode()
    asset = JSAsset(
        url=_ASSET, content=content, content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=True, initiator=_PAGE, load_context=_PAGE,
        provenance=[AssetProvenance(url=_ASSET, initiator=_PAGE, load_context=_PAGE)],
    )
    asset_analysis.init_worker(config)
    result = asset_analysis.analyze_asset_task_with_telemetry((0, asset, None, None, config))
    events = [e for e in result[6] if e.get("component") == "base64_rescan"]
    assert [(e["reason"], e["affected_count"]) for e in events] == expected


def test_two_runs_give_the_same_result(scan):
    def signature(findings):
        return sorted(f.model_dump_json(exclude={"id", "created_at"}) for f in findings)

    first, first_events = scan(_c1())
    second, second_events = scan(_c1())
    assert signature(first) == signature(second) and first_events == second_events


@pytest.mark.parametrize(
    ("statement", "assumptions", "confidence"),
    [
        ('eval(atob("{p}"));', ["decoded_payload_eval_proven"], "high"),
        ('const p = "{p}"; new Function(atob(p))();', ["decoded_payload_eval_proven"], "high"),
        ('setTimeout(window.atob("{p}"), 10);', ["decoded_payload_eval_proven"], "high"),
        ('import("data:text/javascript;base64,{p}");', None, "high"),
        ('new Worker("data:application/javascript;base64,{p}");', None, "high"),
        ('document.createElement("script").src = "data:text/javascript;base64,{p}";', None, "high"),
        ('const kept = "data:text/javascript;base64,{p}";', ["decoded_payload_executed"], "medium"),
    ],
)
def test_proven_execution_lifts_the_confidence_cap(scan, statement, assumptions, confidence):
    """F04 §9.2: a payload the program provably runs is not capped at MEDIUM."""
    payload = _encode("fetch('/api/proven/run',{method:'PUT'});")
    found, _ = scan(statement.replace("{p}", payload))
    (request,) = [f for f in _decoded(found) if f.extracted_value == "/api/proven/run"]
    assert request.metadata["method"] == "PUT"
    assert request.metadata.get("analysis_assumptions") == assumptions
    assert request.confidence.value == confidence
