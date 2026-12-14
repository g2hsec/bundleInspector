import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.url_program import evaluate_url, resolve_document_url, variant_id
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter import poc
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.location_urls import member_path_table

SOURCE = r"""NX.direct.api.PROVIDER_BASE_URL =
window.location.protocol + '//' + window.location.host + '/' +
(window.location.pathname.split('/').length > 2 ?
window.location.pathname.replace(/^\/|\/$/g, '') + '/' : '') + 'service/extdirect';"""


def analyze(source, page, file="file:///dist/index.js"):
    analyzer = _build_analyzer(Config(parser={"local_base_url": page}))
    context = AnalysisContext(file, hashlib.sha256(source.encode()).hexdigest(), source)
    ir = analyzer.ir_builder.build(analyzer.parser.parse(source).ast, file, context.file_hash)
    return analyzer.analyze_prebuilt_ir(ir, context)


@pytest.mark.parametrize(
    ("page", "absolute", "condition"),
    [
        ("https://example.com/", "https://example.com/service/extdirect", "V2"),
        ("https://example.com/nexus/", "https://example.com/nexus/service/extdirect", "V1"),
        (
            "https://example.com/nexus/#browse/welcome",
            "https://example.com/nexus/service/extdirect",
            "V1",
        ),
        ("https://example.com/nexus", "https://example.com/service/extdirect", "V2"),
        ("https://example.com:8443/a/b/", "https://example.com:8443/a/b/service/extdirect", "V1"),
        (None, None, None),
    ],
)
def test_location_definition(page, absolute, condition):
    (finding,) = [f for f in analyze(SOURCE, page) if f.value_type == "base_url"]
    assert finding.metadata["definition_target"] == "NX.direct.api.PROVIDER_BASE_URL"
    assert finding.extracted_value == "${location.origin}/${contextPath}service/extdirect"
    resolution = finding.metadata["url_resolution"]
    assert finding.meaning.kind == "string_clue"
    assert finding.severity.value == "info" and len(resolution["variants"]) == 2
    if absolute:
        (entry,) = resolution["absolute"]
        assert (entry["url"], entry["condition"], entry["page_url"]) == (absolute, condition, page)
    else:
        assert resolution["absolute"] == []


def _listed_absolute(finding):
    """The absolute URLs of a finding's URL (README §4.2): the request reconstruction's URL when
    the finding carries one (F02-8 contract), otherwise ``url_resolution``."""
    reconstruction = finding.metadata.get("request_reconstruction")
    holder = reconstruction.get("url") if isinstance(reconstruction, dict) else None
    if not isinstance(holder, dict):
        holder = finding.metadata.get("url_resolution")
    return holder.get("absolute") or [] if isinstance(holder, dict) else []


def test_relative_url_uses_document_without_guessing_a_dynamic_path():
    source = 'fetch("./notes"); fetch("/notes/" + id);'
    found = analyze(source, "https://example.test/manual/index.html")
    assert [
        _listed_absolute(f)[0]["url"] for f in found if _listed_absolute(f)
    ] == ["https://example.test/manual/notes"]
    assert not any(_listed_absolute(f) for f in analyze(source, None))
    assert not any(
        _listed_absolute(f)
        for f in analyze(source, "https://example.test/", "https://cdn.test/a.js")
    )


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ('location.pathname.slice(0, -5) + ".txt"', "/manual/index.txt"),
        (
            'location.pathname.substring(0, location.pathname.lastIndexOf("/") + 1) + "guide"',
            "/manual/guide",
        ),
        ("location.pathname.slice(0, location.pathname.length - 5)", "/manual/index"),
        ('"/" + location.pathname.substr(-10, 5)', "/index"),
        ('location.pathname.substring(7, 0) + "/guide"', "/manual/guide"),
    ],
)
def test_local_path_string_indices(expr, expected):
    source = f"const baseUrl = location.origin + {expr};"
    (definition,) = [
        f
        for f in analyze(source, "https://example.test/manual/index.html")
        if f.value_type == "base_url"
    ]
    (absolute,) = definition.metadata["url_resolution"]["absolute"]
    assert absolute["url"] == "https://example.test" + expected


def test_unsupported_index_precision_is_reported_under_the_file_threshold():
    source = "const baseUrl = location.origin + location.pathname.slice(0, 9007199254740991 + 1);"
    analyzer = _build_analyzer(
        Config(parser={"local_base_url": "https://example.test/"}, rules={"min_confidence": "high"})
    )
    context = AnalysisContext(
        "file:///dist/manual.js", hashlib.sha256(source.encode()).hexdigest(), source
    )
    ir = analyzer.ir_builder.build(
        analyzer.parser.parse(source).ast, context.file_url, context.file_hash
    )
    findings = analyzer.analyze_prebuilt_ir(ir, context)
    assert not any(f.value_type == "base_url" for f in findings)
    (note,) = [
        e
        for e in context.metadata["analysis_incomplete"]
        if e["reason"] == "confidence_threshold_filtered"
    ]
    # F-03 §8.1: base URL definitions are the endpoint detector's findings (one rule id, one toggle).
    assert note["filtered_by_rule"]["endpoint-detector"] == 1
    assert note["filtered_by_lane"]["lane_c"] >= 1


@pytest.mark.parametrize(
    "source",
    [
        "function doc(window) { const base = window.location.origin + '/notes'; }",
        "import location from 'mock'; const base = location.origin + '/notes';",
    ],
)
def test_shadowed_or_unknown_code_is_never_materialized(source):
    assert not any(f.value_type == "base_url" for f in analyze(source, "https://example.test/"))


def test_unknown_operation_is_a_low_placeholder_that_is_never_materialized():
    # F-03 §6.1/§8.3: an operation the model does not reproduce stays a named placeholder; the
    # definition is reported at LOW confidence and no page URL is ever concretized from it.
    source = "const base = location.origin + location.pathname.unknown();"
    (finding,) = [f for f in analyze(source, "https://example.test/") if f.value_type == "base_url"]
    assert finding.confidence.value == "low"
    assert finding.extracted_value == "${location.origin}${expr#1}"
    resolution = finding.metadata["url_resolution"]
    assert resolution["absolute"] == [] and resolution["absolute_total"] == 0
    assert resolution["placeholders"][0]["expr"] == "location.pathname.unknown()"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("../a//b", "https://example.test/a//b"),
        ("%2e%2e/chapter?", "https://example.test/chapter?"),
        ("?p=1", "https://example.test/guide/page?p=1"),
        ("#n", "https://example.test/guide/page?q=1#n"),
        ("//[::1]:443/a", "https://[::1]/a"),
        ("javascript:void(0)", None),
        ("http://name:pass@example.test/", None),
    ],
)
def test_http_reference_semantics(value, expected):
    assert resolve_document_url(value, "https://example.test/guide/page?q=1#before") == expected


# ------------------------------------------------------------------------------------------------
# The rule-level lane (F-03 §5-§11) on every analysis path


B2 = r"""fetch(window.location.protocol + '//' + window.location.host + '/' +
  (window.location.pathname.split('/').length > 2
     ? window.location.pathname.replace(/^\/|\/$/g, '') + '/'
     : '') + 'service/extdirect', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(p)});"""

B3 = SOURCE + "\nfetch(NX.direct.api.PROVIDER_BASE_URL, {method: 'POST', body: JSON.stringify(p)});"

EXT_DIRECT = SOURCE + r"""
Ext.direct.Manager.addProvider({type: 'remoting', url: NX.direct.api.PROVIDER_BASE_URL, namespace: 'NX.direct',
  actions: {rapture_Security: [{name: 'getUser', len: 0}, {name: 'authenticate', len: 2}], coreui_Repository: [{name: 'read', len: 1}]}});
Ext.direct.Manager.addProvider({type: 'polling', url: location.origin + '/service/poll', interval: 5000});"""

TEMPLATE = "${location.origin}/${contextPath}service/extdirect"
V1 = {
    "id": "V1",
    "condition": 'location.pathname.split("/").length > 2',
    "template": '{{location.origin}}/{{location.pathname|trim("/")}}/service/extdirect',
}
V2 = {
    "id": "V2",
    "condition": '!(location.pathname.split("/").length > 2)',
    "template": "{{location.origin}}/service/extdirect",
}


def engine_findings(source, *, rules=None, file_url="https://cdn.test/static/app.js"):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    file_hash = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, file_url, file_hash)
    context = AnalysisContext(file_url, file_hash, source)
    engine = RuleEngine(Config(rules=rules or {}).rules)
    engine.register_defaults()
    return engine.analyze(ir, context), context


def only(findings, value_type):
    (finding,) = [f for f in findings if f.value_type == value_type]
    return finding


def test_b1_is_one_base_url_definition_with_the_section_6_2_variants():
    findings, _ = engine_findings(SOURCE)
    finding = only(findings, "base_url")
    assert (finding.rule_id, finding.category.value, finding.severity.value) == (
        "endpoint-detector", "endpoint", "info",
    )
    assert finding.confidence.value == "high"
    assert finding.extracted_value == TEMPLATE
    assert finding.metadata["definition_target"] == "NX.direct.api.PROVIDER_BASE_URL"
    resolution = finding.metadata["url_resolution"]
    assert resolution["template"] == "{{location.origin}}/{{contextPath}}service/extdirect"
    assert resolution["resolution"] == "location"
    assert resolution["variants"] == [V1, V2] and resolution["variants_truncated"] is False
    # Without a page URL nothing is concretized (README §4.2 C3).
    assert resolution["absolute"] == [] and resolution["absolute_total"] == 0
    assert resolution["parts"] == [
        {"kind": "location", "part": "origin"},
        {"kind": "literal", "text": "/"},
        {"kind": "placeholder", "token": "{{contextPath}}", "expr": resolution["parts"][2]["expr"]},
        {"kind": "literal", "text": "service/extdirect"},
    ]
    (placeholder,) = resolution["placeholders"]
    assert placeholder["token"] == "{{contextPath}}"
    assert placeholder["candidates"] == ['{{location.pathname|trim("/")}}/', ""]
    # F03-6: 'service/extdirect' is a piece of the URL, not a standalone clue.
    assert [f.value_type for f in findings] == ["base_url"]


@pytest.mark.parametrize(
    ("page", "expected", "condition"),
    [
        ("https://example.com/", "https://example.com/service/extdirect", "V2"),
        ("https://example.com/nexus/", "https://example.com/nexus/service/extdirect", "V1"),
        ("https://example.com/nexus/#browse/welcome", "https://example.com/nexus/service/extdirect", "V1"),
        ("https://example.com/nexus", "https://example.com/service/extdirect", "V2"),
        ("https://example.com:8443/a/b/", "https://example.com:8443/a/b/service/extdirect", "V1"),
    ],
)
def test_b1_program_reproduces_the_section_7_4_table(page, expected, condition):
    findings, _ = engine_findings(SOURCE)
    program = only(findings, "base_url").metadata["url_resolution"]["program"]
    branches = []
    assert evaluate_url(program, page, branches=branches) == expected
    assert variant_id(program, branches) == condition


def test_b2_is_a_location_composed_post_request():
    findings, _ = engine_findings(B2)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == TEMPLATE
    assert request.metadata["method"] == "POST"
    assert request.metadata["request_contract"]["url"] == TEMPLATE
    assert request.title == "API Endpoint: POST " + TEMPLATE
    resolution = request.metadata["url_resolution"]
    assert resolution["variants"] == [V1, V2] and resolution["absolute"] == []
    # The location tokens are no longer reported as path parameters.
    assert "path_params" not in request.metadata and "path_parameter" not in request.tags
    concrete = analyze(B2, "https://example.com/nexus/")
    (entry,) = only(concrete, "api_endpoint").metadata["url_resolution"]["absolute"]
    # README §4.3: a local `analyze --base-url` page is basis `user_base_url`, confidence medium.
    assert entry == {
        "url": "https://example.com/nexus/service/extdirect", "basis": "user_base_url",
        "page_url": "https://example.com/nexus/", "confidence": "medium", "target_ids": [],
        "condition": "V1",
    }


def test_b3_resolves_through_the_member_path_table():
    findings, _ = engine_findings(B3)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == TEMPLATE
    assert request.metadata["url_resolution"]["variants"] == [V1, V2]
    # Read through the member path, the URL is rated like the directly composed b2 request.
    assert request.confidence == only(engine_findings(B2)[0], "api_endpoint").confidence
    assert request.confidence.value == "medium"
    definition = only(findings, "base_url")
    assert definition.metadata["readers"] == [{"line": 5, "column": 6, "kind": "fetch"}]


def test_ext_direct_providers_are_request_sites():
    findings, _ = engine_findings(EXT_DIRECT)
    remoting, polling = sorted(
        (f for f in findings if f.value_type == "api_endpoint"), key=lambda f: f.evidence.line,
    )
    assert remoting.extracted_value == TEMPLATE and remoting.metadata["method"] == "POST"
    contract = remoting.metadata["request_contract"]
    assert contract["headers"] == {"Content-Type": "application/json"}
    assert contract["body"]["raw_preview"] == (
        '{"action":"{{action}}","method":"{{method}}","data":[],"type":"rpc","tid":1}'
    )
    assert remoting.metadata["rpc_actions"] == [
        {"action": "rapture_Security", "method": "getUser"},
        {"action": "rapture_Security", "method": "authenticate"},
        {"action": "coreui_Repository", "method": "read"},
    ]
    reconstruction = remoting.metadata["request_reconstruction"]
    assert reconstruction["version"] == 1
    assert reconstruction["url"]["template"] == "{{location.origin}}/{{contextPath}}service/extdirect"
    assert [p["token"] for p in reconstruction["placeholders"][:2]] == ["{{action}}", "{{method}}"]
    assert remoting.metadata["url_resolution"]["variants"] == [V1, V2]
    assert polling.extracted_value == "${location.origin}/service/poll"
    assert polling.metadata["method"] == "GET"
    assert polling.metadata["request_contract"]["body"]["kind"] == "none"
    definition = only(findings, "base_url")
    assert definition.metadata["readers"] == [{"line": 5, "column": 55, "kind": "config"}]
    # With the page, the asset stage concretizes the provider URL in both structures.
    local = analyze(EXT_DIRECT, "https://example.com/nexus/")
    provider = [f for f in local if f.value_type == "api_endpoint" and f.metadata.get("rpc_actions")][0]
    absolute = provider.metadata["url_resolution"]["absolute"]
    assert [e["url"] for e in absolute] == ["https://example.com/nexus/service/extdirect"]
    assert provider.metadata["request_reconstruction"]["url"]["absolute"] == absolute


@pytest.mark.parametrize(
    ("expression", "page", "expected"),
    [
        ('location.origin + "/api/v1"', "https://example.test:8443/app/index.html?x=1#h", "https://example.test:8443/api/v1"),
        ("`${location.protocol}//${location.hostname}:${location.port}/x`", "https://example.test:8443/app/", "https://example.test:8443/x"),
        ("`${location.protocol}//${location.hostname}:${location.port}/x`", "https://example.test/app/", "https://example.test/x"),
        ('location.href.split("#")[0] + "?a=1"', "https://example.test:8443/app/index.html?x=1#h", "https://example.test:8443/app/index.html?x=1?a=1"),
        ('location.pathname.substring(0, location.pathname.lastIndexOf("/") + 1) + "rest"', "https://example.test:8443/app/index.html?x=1#h", "https://example.test:8443/app/rest"),
        ('new URL("api/x", document.baseURI)', "https://example.test:8443/app/index.html?x=1#h", "https://example.test:8443/app/api/x"),
    ],
)
def test_section_13_item_5_expressions_are_concretized_exactly(expression, page, expected):
    (definition,) = [
        f for f in analyze(f"var apiBase = {expression};", page) if f.value_type == "base_url"
    ]
    (entry,) = definition.metadata["url_resolution"]["absolute"]
    # README §4.3: evaluated in the local `--base-url` page, the basis is `user_base_url`.
    assert (entry["url"], entry["basis"], entry["page_url"]) == (expected, "user_base_url", page)


@pytest.mark.parametrize(
    "source",
    [
        'function f(location){ return location.origin + "/x"; }',
        'function f(location){ var base = location.origin + "/x"; fetch(base); }',
        'function f(document){ var base = document.baseURI + "x"; fetch(base); }',
        'var location = {origin: "https://other.test"}; var base = location.origin + "/x";',
    ],
)
def test_shadowed_location_is_not_the_page_location(source):
    findings, _ = engine_findings(source)
    assert not any(f.value_type == "base_url" for f in findings)
    assert not any("location." in f.extracted_value for f in findings)


def test_unsupported_regex_keeps_only_the_template():
    source = 'var baseUrl = location.origin + location.pathname.replace(/(?<=a)b/, "") + "/x";'
    findings, _ = engine_findings(source)
    definition = only(findings, "base_url")
    assert definition.confidence.value == "low"
    assert definition.extracted_value == "${location.origin}${expr#1}/x"
    (definition,) = [f for f in analyze(source, "https://example.test/ab/") if f.value_type == "base_url"]
    assert definition.metadata["url_resolution"]["absolute"] == []


def test_sixteen_variants_are_truncated_to_eight_with_an_event():
    def nested(depth, path):
        if depth == 0:
            return f'"/{path}"'
        name = "abcd"[4 - depth]
        return f"({name} ? {nested(depth - 1, path + '1')} : {nested(depth - 1, path + '2')})"

    findings, context = engine_findings(f"var baseUrl = location.origin + {nested(4, '')};")
    resolution = only(findings, "base_url").metadata["url_resolution"]
    assert len(resolution["variants"]) == 8 and resolution["variants_truncated"] is True
    assert [v["id"] for v in resolution["variants"]] == [f"V{i}" for i in range(1, 9)]
    assert resolution["variants"][0]["template"] == "{{location.origin}}/1111"
    assert {
        "component": "location_urls", "phase": "location_variants",
        "reason": "location_variants_truncated", "partial_results": True,
        "coverage_preserved": True, "limit": 8,
    } in context.metadata["analysis_incomplete"]


@pytest.mark.parametrize(
    "source",
    [
        'var name = "service"; console.log(name);',
        'var kind = "service"; if (kind === "service") { render(kind); }',
    ],
)
def test_standalone_service_literal_is_not_a_finding(source):
    findings, _ = engine_findings(source)
    assert findings == []


def test_composed_path_literal_is_never_a_standalone_clue(monkeypatch):
    source = 'var url = location.origin + "/api/v2/users";'
    findings, _ = engine_findings(source)
    assert [(f.value_type, f.extracted_value) for f in findings] == [
        ("base_url", "${location.origin}/api/v2/users"),
    ]
    import bundleInspector.rules.location_urls as lane

    monkeypatch.setattr(lane, "apply_location_lane", lambda ir, context, found, engine: found)
    without_lane, _ = engine_findings(source)
    assert [(f.value_type, f.extracted_value) for f in without_lane] == [("api_path", "/api/v2/users")]


def test_member_path_with_several_values_keeps_every_value_as_a_variant():
    source = (
        'NX.base = location.origin + "/a"; NX.base = location.origin + "/b";\n'
        'fetch(NX.base + "/x");'
    )
    findings, _ = engine_findings(source)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == "${location.origin}/${expr#1}/x"
    assert request.metadata["analysis_assumptions"] == ["member_path_last_write_unknown"]
    variants = request.metadata["url_resolution"]["variants"]
    assert [v["template"] for v in variants] == [
        "{{location.origin}}/b/x", "{{location.origin}}/a/x",
    ]
    assert variants[0]["condition"] == "last write of NX.base is at 1:34"


def test_member_path_reachable_through_an_alias_is_capped_at_medium():
    source = (
        "NX.cfg = {}; var alias = NX.cfg;\n"
        'NX.cfg.url = location.origin + "/c";\n'
        "Ext.direct.Manager.addProvider({type: 'remoting', url: NX.cfg.url});"
    )
    findings, _ = engine_findings(source)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == "${location.origin}/c"
    assert request.confidence.value == "medium"
    assert request.metadata["analysis_assumptions"] == ["member_path_not_aliased"]


@pytest.mark.parametrize(
    "touch",
    [
        'Object.defineProperty(NX, "u", {get: function () { return "/z"; }});',
        "delete NX.u;",
        "with (scope) { u = 1; }",
        "NX.u += '/more';",
    ],
)
def test_member_path_that_can_change_unseen_is_not_resolved(touch):
    source = f'NX.u = location.origin + "/d"; {touch} fetch(NX.u);'
    findings, _ = engine_findings(source)
    assert not any(
        f.value_type in {"api_endpoint", "request_site_candidate"} and "location." in f.extracted_value
        for f in findings
    )


def test_member_path_write_budget_is_disclosed():
    source = "".join(f'NX.u = location.origin + "/p{i}";' for i in range(9)) + "fetch(NX.u);"
    findings, context = engine_findings(source)
    assert not any(f.value_type == "api_endpoint" and "location." in f.extracted_value for f in findings)
    assert {
        "component": "location_urls", "phase": "member_paths",
        "reason": "member_path_budget_exhausted", "partial_results": True,
        "coverage_preserved": True, "limit": 8,
    } in context.metadata["analysis_incomplete"]


@pytest.mark.parametrize(
    ("phase", "reason", "public"),
    [
        ("location_variants", "location_variants_truncated", True),
        ("member_paths", "member_path_budget_exhausted", True),
        ("member_paths", "location_variants_truncated", False),
    ],
)
def test_lane_events_project_only_their_reviewed_reasons(phase, reason, public):
    from bundleInspector.reporter.public_view import PublicReportProjector
    from bundleInspector.storage.models import CompletenessIssue

    private = "https://intranet.example.test/secret-path"
    event = {
        "component": "location_urls", "rule_id": "location-urls", "phase": phase,
        "reason": reason, "partial_results": True, "coverage_preserved": True, "limit": 8,
    }
    issue = CompletenessIssue(
        code="rule_analysis_incomplete", stage="analyze", message=private,
        details={**event, "source": private},
    )
    view = PublicReportProjector._public_issue_payload(issue)
    assert private not in json.dumps(view)
    if public:
        assert view["details"] == {"component": "location_urls", "phase": phase, "reason": reason}
    else:
        assert "reason" not in view["details"]


def test_member_path_table_is_exposed_per_asset():
    parsed = parse_js(SOURCE)
    file_hash = hashlib.sha256(SOURCE.encode()).hexdigest()
    ir = build_ir(parsed.ast, "https://cdn.test/a.js", file_hash)
    context = AnalysisContext("https://cdn.test/a.js", file_hash, SOURCE)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    table = member_path_table(ir, context, engine)
    (entry,) = table["NX.direct.api.PROVIDER_BASE_URL"]
    assert entry["template"] == "{{location.origin}}/{{contextPath}}service/extdirect"
    assert (entry["line"], entry["column"]) == (1, 0)
    assert evaluate_url(entry["program"], "https://example.com/nexus/") == "https://example.com/nexus/service/extdirect"
    json.dumps(table)


def test_other_frames_are_assumed_to_share_the_document():
    findings, _ = engine_findings('var apiRoot = top.location.origin + "/api";')
    definition = only(findings, "base_url")
    assert definition.extracted_value == "${location.origin}/api"
    assert definition.confidence.value == "medium"
    assert definition.metadata["analysis_assumptions"] == ["same_document_location"]


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        ("var apiHost = location.protocol + '//' + location.host;", True),
        ("var serverOrigin = window.origin;", True),
        ("var title = location.origin;", False),
        ("var query = location.search + location.hash;", False),
        ("var here = location.href;", False),
        ("var apiBase = document.URL;", True),
        ("var apiBase = location.pathname;", True),
        # A piece cut from a location part is not a base URL on its own.
        ("var apiUrl = location.pathname.split('/')[1];", False),
        # Text with white space is a message about the page, not a URL.
        ("var apiUrl = location.origin + ' is not allowed';", False),
    ],
)
def test_location_only_definitions_need_a_base_like_name(source, reported):
    findings, _ = engine_findings(source)
    assert any(f.value_type == "base_url" for f in findings) is reported


def test_absolute_literal_definition_is_merged_into_the_lane_c_clue():
    findings, _ = engine_findings('cfg.apiRoot = "https://api.example.com/v2";')
    (clue,) = findings
    assert (clue.value_type, clue.extracted_value) == ("full_url", "https://api.example.com/v2")
    assert clue.metadata["definition_target"] == "cfg.apiRoot"
    resolution = clue.metadata["url_resolution"]
    assert resolution["resolution"] == "exact"
    assert resolution["absolute"] == [
        {"url": "https://api.example.com/v2", "basis": "literal", "confidence": "high", "target_ids": []}
    ]


def test_if_else_single_assignments_are_variants():
    source = (
        'var base; if (location.pathname.indexOf("/admin") === 0) { base = location.origin + "/admin/api"; }\n'
        'else { base = location.origin + "/api"; }\nfetch(base + "/users");'
    )
    findings, _ = engine_findings(source)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == "${location.origin}/${expr#1}api/users"
    assert [v["template"] for v in request.metadata["url_resolution"]["variants"]] == [
        "{{location.origin}}/admin/api/users", "{{location.origin}}/api/users",
    ]
    definition = only(findings, "base_url")
    assert definition.metadata["readers"] == [{"line": 3, "column": 6, "kind": "fetch"}]


def test_axios_instance_base_url_is_joined_to_relative_requests():
    source = 'var api = axios.create({baseURL: location.origin + "/rest/"}); api.get("/items");'
    findings, _ = engine_findings(source)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == "${location.origin}/rest/items"
    assert request.metadata["request_contract"]["url"] == "${location.origin}/rest/items"


def test_framework_configuration_url_reads_the_member_path():
    source = 'NX.base = location.origin + "/ext"; Ext.Ajax.request({url: NX.base + "/q", method: "POST"});'
    findings, _ = engine_findings(source)
    request = only(findings, "api_endpoint")
    assert request.extracted_value == "${location.origin}/ext/q"
    assert request.metadata["method"] == "POST"
    assert request.metadata["function"] == "Ext.Ajax.request"


@pytest.mark.parametrize(
    ("source", "disclosed"),
    [
        ('var apiBase = location.origin + "/api";', True),
        # Nothing for the lane to describe: a passed deadline costs this file nothing.
        ('fetch("/api/items");', False),
    ],
)
def test_lane_after_the_deadline_discloses_only_work_it_skipped(monkeypatch, source, disclosed):
    from bundleInspector.rules import engine as engine_module

    parsed = parse_js(source)
    file_hash = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, "https://cdn.test/static/app.js", file_hash)
    context = AnalysisContext("https://cdn.test/static/app.js", file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    monkeypatch.setattr(engine_module, "soft_deadline_passed", lambda: True)
    assert engine._apply_location_urls(ir, context, []) == []
    events = [
        event for event in context.metadata.get("analysis_incomplete", [])
        if event.get("component") == "location-urls"
    ]
    assert events == ([{
        "component": "location-urls", "reason": "analysis_deadline", "phase": "not_started",
        "partial_results": True,
    }] if disclosed else [])


def test_lane_follows_the_endpoint_toggles():
    disabled, _ = engine_findings(SOURCE, rules={"enabled_categories": ["secret"]})
    assert disabled == []
    filtered, context = engine_findings(
        'var baseUrl = location.origin + location.pathname.unknown() + "/x";',
        rules={"min_confidence": "medium"},
    )
    assert not any(f.value_type == "base_url" for f in filtered)
    (note,) = [e for e in context.metadata["analysis_incomplete"] if e["reason"] == "confidence_threshold_filtered"]
    assert note["filtered_by_rule"]["endpoint-detector"] >= 1


def test_location_composed_request_poc_uses_the_full_url_without_fuzz():
    # F03 §13 item 3 / §14: the request reading the composed base renders its PoC from the page's
    # full URL in every format, and no location token becomes a `FUZZ` path.
    request = only(analyze(B2, "https://example.com/nexus/"), "api_endpoint")
    model = poc.request_model(request)
    assert model is not None
    selected = model.urls[poc.select_url_index(model.urls)].url
    assert selected == "https://example.com/nexus/service/extdirect"
    for text in (*poc.render_formats(model, url=selected).values(), *poc.render_formats(model).values()):
        assert "FUZZ" not in text
    rendered = poc.render_formats(model, url=selected)
    assert all(selected in rendered[fmt] for fmt in ("curl", "fetch", "powershell"))
    assert rendered["http"].splitlines()[:2] == ["POST /nexus/service/extdirect HTTP/1.1", "Host: example.com"]


# ------------------------------------------------------------------------------------------------
# F03 §5 at the endpoint-detector level: a page-location read is a known value in all three
# request resolvers, renders the lane's template and discloses no coverage loss.


def _detector_only(source):
    """The endpoint detector alone (no location lane), and its analysis context."""
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    context = AnalysisContext("https://cdn.test/static/app.js", hashlib.sha256(source.encode()).hexdigest(), source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    detector = EndpointDetector()
    results = list(detector.match(ir, context))
    return detector, ir, context, parsed.ast, results


def _endpoint_notes(context):
    return {
        event["reason"] for event in context.metadata.get("analysis_incomplete", [])
        if event.get("component") == "endpoint_detector"
    }


def _fetch_target(ast):
    stack = [ast]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get("type") == "CallExpression" and (node.get("callee") or {}).get("name") == "fetch":
                return node["arguments"][0]
            stack.extend(value for key, value in node.items() if key not in {"loc", "range"})
        elif isinstance(node, list):
            stack.extend(node)
    raise AssertionError("no fetch call")


_PAGE_LOCATION_TARGETS = [
    ('location.origin + "/api/v1"', "${location.origin}/api/v1", ()),
    ('window.location.protocol + "//" + window.location.host + "/rest/x"', "${location.origin}/rest/x", ()),
    ("`${location.protocol}//${location.hostname}:${location.port}/x`", "${location.origin}/x", ()),
    ('location.href.split("#")[0] + "?a=1"', "${location.documentUrl}?a=1", ()),
    ("location.href.split('?')[0] + '/api/q'", "${location.documentUrl}/api/q", ()),
    ('location.href.replace(/[?#].*$/, "") + "/api/d"', "${location.documentUrl}/api/d", ()),
    ('self.location.pathname + "/api/p"', "${location.pathname}/api/p", ()),
    ('document.location.origin + "/api/dl"', "${location.origin}/api/dl", ()),
    ('globalThis.location["origin"] + "/api/g"', "${location.origin}/api/g", ()),
    ('document.URL + "/api/u"', "${location.href}/api/u", ()),
    ('document.documentURI + "/api/du"', "${location.href}/api/du", ()),
    ('document.baseURI + "api/x"', "${document.baseURI}api/x", ()),
    ('window.origin + "/api/wo"', "${location.origin}/api/wo", ()),
    ('self.origin + "/api/so"', "${location.origin}/api/so", ()),
    ('new URL(location.href).origin + "/api/n"', "${location.origin}/api/n", ()),
    ('location.origin.concat("/api/cc")', "${location.origin}/api/cc", ()),
    ('location.origin + "/api/s" + location.search', "${location.origin}/api/s${location.search}", ()),
    ('top.location.origin + "/api/t"', "${location.origin}/api/t", ("same_document_location",)),
    ('parent.location.href + "/api/pa"', "${location.href}/api/pa", ("same_document_location",)),
]


@pytest.mark.parametrize(
    ("expression", "expected", "assumptions"), _PAGE_LOCATION_TARGETS,
    ids=[row[0] for row in _PAGE_LOCATION_TARGETS],
)
def test_detector_reads_the_page_location_as_a_known_value(expression, expected, assumptions):
    _detector, _ir, context, _ast, results = _detector_only(f"fetch({expression});")
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.extracted_value == expected
    assert row.confidence.value == "medium"
    assert tuple(row.metadata.get("analysis_assumptions") or ()) == assumptions
    # F03 §5: an unshadowed page-location read is not an unresolved ambient read.
    assert _endpoint_notes(context) == set()


@pytest.mark.parametrize(
    ("expression", "expected", "assumptions"), _PAGE_LOCATION_TARGETS,
    ids=[row[0] for row in _PAGE_LOCATION_TARGETS],
)
def test_the_three_resolvers_agree_on_page_location_reads(expression, expected, assumptions):
    from types import SimpleNamespace

    from bundleInspector.rules.detectors.public_config import public_static_analysis
    from bundleInspector.rules.source_syntax import source_syntax
    from bundleInspector.rules.string_ops import normalize_location_text

    detector, ir, context, ast, results = _detector_only(f"fetch({expression});")
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    target = _fetch_target(ast)
    facts = source_syntax(ir, context)
    assert facts is not None
    with facts.request_allowance():
        projection = facts.request_shape(target)
    # The name-only resolver as `_process_http_call` runs it: after the walk (lexical names)
    # and with the file's syntax index, which `match` detaches when it finishes.
    detector._match_site_inventory = SimpleNamespace(facts=facts)
    detector._string_builtin_source = (ir, context, public_static_analysis(ir, context))
    detector._string_builtin_states = {}
    name_only = detector._resolve_string_expr(target, {}, {}, {}, allow_placeholders=True)
    assert row.extracted_value == projection.value == normalize_location_text(name_only) == expected
    assert projection.shape_kind == "template"
    assert set(assumptions) <= projection.assumptions


@pytest.mark.parametrize(
    ("expression", "expected", "assumptions"), _PAGE_LOCATION_TARGETS,
    ids=[row[0] for row in _PAGE_LOCATION_TARGETS],
)
def test_location_lane_is_idempotent_over_detector_templates(expression, expected, assumptions):
    findings, context = engine_findings(f"fetch({expression});")
    (row,) = [item for item in findings if item.value_type == "api_endpoint"]
    _detector, _ir, _context, _ast, results = _detector_only(f"fetch({expression});")
    (detected,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.extracted_value == detected.extracted_value == expected
    # The detector reads the path after a page-location URL as the lane does.
    assert ("path_parameter" in row.tags) == ("path_parameter" in detected.tags)
    assert sorted(row.metadata.get("analysis_assumptions") or ()) == sorted(assumptions)
    assert not any(
        item.value_type == "api_endpoint" and item is not row and "location" in item.extracted_value
        for item in findings
    )
    assert _endpoint_notes(context) == set()


@pytest.mark.parametrize(
    "source",
    [
        'function f(location){ return fetch(location.origin + "/x"); }',
        'function f(window){ return fetch(window.location.origin + "/x"); }',
        'function f(document){ return fetch(document.URL + "/x"); }',
        'function f(top){ return fetch(top.location.origin + "/x"); }',
        'function f(origin){ return fetch(origin + "/x"); }',
        'function f(URL){ return fetch(new URL(location.href).origin + "/x"); }',
        'with (scope) { fetch(location.origin + "/x"); }',
        'fetch(config.origin + "/x");',
    ],
)
def test_shadowed_or_unknown_location_stays_an_unresolved_read(source):
    _detector, _ir, context, _ast, results = _detector_only(source)
    rows = [item for item in results if item.category.value == "endpoint"]
    assert rows and not any(
        "location." in item.extracted_value or "document.baseURI" in item.extracted_value
        for item in rows
    )
    # A value that is genuinely unknown keeps its coverage note.
    assert _endpoint_notes(context)


def test_composed_location_text_never_decides_a_branch():
    source = (
        'if (location.origin + "/x" === "https://a.test/x") { fetch("/api/equal"); }\n'
        'var query = "" + location.search; if (!query) { fetch("/api/empty"); }\n'
        'if (location.pathname + "" < "/m") { fetch("/api/less"); }'
    )
    _detector, _ir, _context, _ast, results = _detector_only(source)
    assert {item.extracted_value for item in results if item.value_type == "api_endpoint"} >= {
        "/api/equal", "/api/empty", "/api/less",
    }


def test_replaced_string_builtin_leaves_the_document_url_unresolved():
    source = 'String.prototype.split = function(){ return ["/evil"]; };\nfetch(location.href.split("#")[0] + "?a=1");'
    _detector, _ir, _context, _ast, results = _detector_only(source)
    rows = [item for item in results if item.value_type == "api_endpoint"]
    assert rows and not any("documentUrl" in item.extracted_value for item in rows)


# ------------------------------------------------------------------------------------------------
# A `URL` object can change after it is built; the lane composes it from its initializer only
# while no use of it in the file can change it.

_SEARCH = (
    'function go(term){ const u = new URL("/api/v3/search", location.origin); '
    'u.searchParams.set("q", term); return fetch(u); }'
)


def test_a_url_object_changed_after_construction_keeps_the_detector_url():
    request = only(analyze(_SEARCH, "https://app.test/home/"), "api_endpoint")
    assert request.extracted_value == "/api/v3/search?q=${...}"
    url = request.metadata["request_reconstruction"]["url"]
    assert url["template"] == "/api/v3/search?q={{expr#1}}"
    assert url["resolution"] == "page_relative"
    # Never an absolute URL without the query the request sends.
    assert not url.get("absolute")


@pytest.mark.parametrize(
    "change",
    [
        'window.api.searchParams.set("k", "v");',
        'window.api.search = "?k=v";',
        'var alias = window.api; alias.pathname = "/other/";',
    ],
)
def test_a_global_url_object_the_file_changes_is_not_composed_from_its_write(change):
    source = (
        'window.api = new URL("/api/g/", location.origin); ' + change
        + ' function go(id){ return fetch(window.api + id); }'
    )
    request = only(analyze(source, "https://app.test/home/"), "api_endpoint")
    assert "location" not in request.extracted_value
    assert not _listed_absolute(request)


@pytest.mark.parametrize(
    "read", ["window.api + id", "window.api.href + id", "String(window.api) + id"],
)
def test_an_unchanged_global_url_object_is_still_composed(read):
    source = 'window.api = new URL("/api/g/", location.origin); function go(id){ return fetch(' + read + '); }'
    request = only(analyze(source, "https://app.test/home/"), "api_endpoint")
    assert request.extracted_value == "${location.origin}/api/g/${id}"
    assert request.metadata["request_reconstruction"]["url"]["template"] == "{{location.origin}}/api/g/{{id}}"


def test_an_unchanged_url_object_resolves_in_its_page():
    source = 'function go(){ const u = new URL("/api/v3/items", location.origin); return fetch(u); }'
    request = only(analyze(source, "https://app.test/home/"), "api_endpoint")
    assert request.extracted_value == "/api/v3/items"
    assert [entry["url"] for entry in _listed_absolute(request)] == ["https://app.test/api/v3/items"]

