"""enh3: per-endpoint request contract + replayable PoC. Additive (endpoints unchanged),
original header/body values retained (raw-value retention, 2026-11-20)."""

import json
from pathlib import Path

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.poc import build_curl, build_fetch
from bundleInspector.rules import request_reconstruction
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine


def _contracts(source: str):
    result = parse_js(source)
    assert result.success
    ir = build_ir(result.ast, "f.js", "h")
    ctx = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return [
        f
        for f in engine.analyze(ir, ctx)
        if f.value_type == "api_endpoint" and "request_contract" in f.metadata
    ]


_RECONSTRUCTION_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"


def _reconstructions(source: str) -> dict[str, list[dict]]:
    """`metadata.request_reconstruction` of every request-contract finding, by URL template."""
    found: dict[str, list[dict]] = {}
    for finding in _contracts(source):
        reconstruction = finding.metadata["request_reconstruction"]
        assert reconstruction["version"] == 1
        found.setdefault(reconstruction["url"]["template"], []).append(reconstruction)
    return found


def _fixture_reconstructions(name: str) -> dict[str, list[dict]]:
    return _reconstructions((_RECONSTRUCTION_FIXTURES / name).read_text(encoding="utf-8"))


def test_contract_fetch_bearer_json():
    c = _contracts(
        'const t=getToken(); fetch("https://api.acme.io/v1/users",{method:"POST",'
        'headers:{"Authorization":`Bearer ${t}`,"Content-Type":"application/json"},'
        'body:JSON.stringify({name:"x",age:30,active:true})});'
    )[0].metadata["request_contract"]
    assert c["method"] == "POST"
    assert c["auth"] == {"scheme": "bearer", "in": "header", "header": "Authorization"}
    assert c["body"]["kind"] == "json"
    assert c["body"]["shape"] == {"name": "string", "age": "number", "active": "boolean"}
    assert c["content_type"] == "application/json"


def test_contract_axios_create_default_header_merge():
    c = _contracts(
        'const api=axios.create({baseURL:"https://api.acme.io",headers:{"x-api-key":"KEY"}}); '
        'api.get("/orders",{params:{page:1,q:"a"}});'
    )[0].metadata["request_contract"]
    assert c["auth"]["scheme"] == "apikey"
    assert "x-api-key" in c["headers"]
    assert set(c["query_params"]) == {"page", "q"}


def test_contract_axios_post_arg_positions():
    c = _contracts(
        'axios.post("https://api.acme.io/v2/items",{sku:"S1",qty:2},'
        '{headers:{"X-Auth-Token":"T"},params:{dryRun:true}});'
    )[0].metadata["request_contract"]
    assert c["body"]["shape"] == {"sku": "string", "qty": "number"}
    assert c["auth"]["scheme"] == "apikey"
    assert c["query_params"] == {"dryRun": "boolean"}


def test_contract_urlencoded_body():
    c = _contracts(
        'fetch("/api/login",{method:"POST",'
        'headers:{"Content-Type":"application/x-www-form-urlencoded"},'
        'body:"user=admin&pass=secret"});'
    )[0].metadata["request_contract"]
    assert c["body"]["kind"] == "urlencoded"
    assert set(c["body"]["shape"]) == {"user", "pass"}


def test_contract_keeps_original_header_value_and_auth_signal():
    # Raw-value retention (user decision 2026-11-20, PROGRESS.md checkpoint 38; CONFIG_REFERENCE
    # "Masking has been removed"; kept by the 2026-11-29 program, 00_WORKPLAN section 2 / OUT-01).
    c = _contracts(
        'fetch("https://api.acme.io/admin",{headers:{"Authorization":"Bearer AKIAIOSFODNN7EXAMPLE"}});'
    )[0].metadata["request_contract"]
    assert c["headers"] == {"Authorization": "Bearer AKIAIOSFODNN7EXAMPLE"}
    assert c["auth"] == {"scheme": "bearer", "in": "header", "header": "Authorization"}


def test_no_contract_on_non_call_endpoints():
    result = parse_js('const p="/api/v1/orders"; new WebSocket("wss://h/socket");')
    ir = build_ir(result.ast, "f", "h")
    ctx = AnalysisContext(
        file_url="f",
        file_hash="h",
        source_content='const p="/api/v1/orders"; new WebSocket("wss://h/socket");',
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    for f in engine.analyze(ir, ctx):
        if f.value_type in ("api_path", "websocket_url"):
            assert "request_contract" not in f.metadata


def test_poc_build_curl_and_fetch():
    c = _contracts(
        'fetch("https://api.acme.io/v1/users",{method:"POST",'
        'headers:{"Content-Type":"application/json"},body:JSON.stringify({name:"x"})});'
    )[0].metadata["request_contract"]
    curl = build_curl(c)
    assert curl.startswith("curl -X POST")
    # F02 §12.2 / §14.3: the inline object body is restored with its literal values and sent verbatim.
    assert "Content-Type: application/json" in curl and """--data-raw '{"name":"x"}'""" in curl
    fetch = build_fetch(c)
    # F02 §14.3: fetch keeps the JSON body as a string literal instead of rebuilding it.
    assert 'method: "POST"' in fetch and 'body: "{\\"name\\":\\"x\\"}"' in fetch
    assert "JSON.stringify" not in fetch


def test_poc_get_omits_method_and_body():
    c = _contracts('fetch("https://api.acme.io/v1/ping");')[0].metadata["request_contract"]
    assert build_fetch(c) == 'fetch("https://api.acme.io/v1/ping")'
    assert build_curl(c).startswith("curl '")  # no -X for GET


def test_poc_body_reproduces_the_resolved_literal_body():
    """Generated request examples keep the resolved literal body (raw_preview) verbatim and
    correctly quoted (CONFIG_REFERENCE: masking removed from generated request examples)."""
    secret_body = '{"username":"admin","password":"hunter2"}'
    # F02 §14.3: curl sends the body with --data-raw; a urlencoded body names its Content-Type.
    for kind, content_type in (("raw", None), ("urlencoded", "application/x-www-form-urlencoded")):
        c = {
            "method": "POST", "url": "https://api.acme.io/login",
            "headers": {}, "body": {"kind": kind, "raw_preview": secret_body},
        }
        header = f" -H 'Content-Type: {content_type}'" if content_type else ""
        assert build_curl(c) == (
            "curl -X POST" + header + " --data-raw '" + secret_body + "' 'https://api.acme.io/login'"
        )
        headers = f'headers: {{"Content-Type": "{content_type}"}}, ' if content_type else ""
        assert build_fetch(c) == (
            'fetch("https://api.acme.io/login", { method: "POST", ' + headers + "body: "
            + json.dumps(secret_body) + " })"
        )


def test_detector_stores_resolved_literal_bodies_in_the_contract():
    canary = "BI_CANARY_BODY_SECRET_7f9a2d91"
    findings = _contracts(
        f"""
        fetch("/api/raw", {{method:"POST", body:"{canary}"}});
        fetch("/api/form", {{method:"POST", body:"token={canary}&mode=test"}});
        """
    )
    contracts = [finding.metadata["request_contract"] for finding in findings]

    assert len(contracts) == 2
    assert {contract["body"]["kind"]: contract["body"] for contract in contracts} == {
        "raw": {"kind": "raw", "shape": {}, "raw_preview": canary},
        "urlencoded": {
            "kind": "urlencoded",
            "shape": {"token": "string", "mode": "string"},
            "raw_preview": f"token={canary}&mode=test",
        },
    }


# --- F02-7 (modify_plan F02 §12.2/§12.4): request contract completeness -----------------------


def test_reconstruction_keeps_known_init_members_beside_opaque_ones():
    (finding,) = _contracts(
        'function g(fd,s){return fetch("https://api.example.com/opaque",{method:"POST",'
        'headers:{"X-A":"1"},signal:s.signal,priority:pick(),body:fd.build()})}'
    )
    contract = finding.metadata["request_contract"]
    assert contract["method"] == "POST"
    assert contract["headers"] == {"X-A": "1"}
    assert contract["body"]["kind"] == "unknown"
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["method"] == {"value": "POST", "source": "literal"}
    assert reconstruction["headers"] == [{"name": "X-A", "value": "1", "source": "literal"}]
    assert reconstruction["body"]["kind"] == "unknown"
    assert reconstruction["body"]["text"] == "{{expr#1}}"
    assert reconstruction["placeholders"] == [
        {"token": "{{expr#1}}", "expr": "fd.build()", "reason": "call_result", "candidates": []},
    ]


def test_reconstruction_drops_init_members_an_unresolved_spread_may_replace():
    (finding,) = _contracts(
        'fetch("https://api.example.com/s",{method:"POST",headers:{"X-Stale":"no"},...dynamic});'
    )
    assert finding.metadata["request_contract"]["headers"] == {}
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["method"] == {"value": "UNKNOWN", "source": "unresolved"}
    assert reconstruction["headers"] == []
    assert reconstruction["body"]["kind"] == "unknown"


def test_reconstruction_restores_json_stringify_of_a_binding_value_exactly():
    (json_body,) = _fixture_reconstructions("bodies.js")["https://api.example.com/json"]
    # JSON.stringify drops undefined members and turns undefined/function array items into null.
    assert json_body["body"] == {
        "kind": "json",
        "text": '{"page":1,"size":2,"tags":["x",null,null],"nested":{"deep":true}}',
        "source": "binding",
        "expr": "A",
        "variants": [],
        "truncated": False,
    }
    assert json_body["headers"] == [
        {"name": "Content-Type", "value": "application/json", "source": "literal"},
    ]


def test_reconstruction_expands_spread_and_resolves_computed_keys():
    (spread,) = _fixture_reconstructions("bodies.js")["https://api.example.com/spread"]
    assert spread["body"]["kind"] == "json"
    assert spread["body"]["text"] == (
        '{"trace":"on","...{{unknownObj}}":"{{unknownObj}}","dyn":1,"{{other}}":2,"k":"v"}'
    )
    # A global's spread is a marker no value fills; a computed key is written in a JSON string.
    assert spread["placeholders"] == [
        {"token": "{{unknownObj}}", "expr": "unknownObj", "reason": "external_value", "candidates": [],
         "encodings": {"body": [["opaque"]]}},
        {"token": "{{other}}", "expr": "other", "reason": "external_value", "candidates": [],
         "encodings": {"body": [["json_string"]]}},
    ]


def test_reconstruction_restores_urlsearchparams_formdata_axios_and_xhr_requests():
    found = _fixture_reconstructions("bodies.js")
    (search,) = found["https://api.example.com/form-url"]
    assert search["body"]["kind"] == "urlencoded"
    assert search["body"]["text"] == "a=1&b={{window.userValue}}"
    (form,) = found["https://api.example.com/upload"]
    assert form["body"]["kind"] == "form"
    assert form["body"]["text"] == "file={{blob}}\nname=n"
    assert form["placeholders"][0]["reason"] == "external_value"
    (axios_post,) = found["https://api.example.com/axios"]
    assert axios_post["body"]["text"] == '{"sku":"S1","qty":2}'
    assert axios_post["headers"] == [
        {"name": "X-Auth-Token", "value": "t-1", "source": "binding", "expr": "token"},
    ]
    assert axios_post["query"] == [{"name": "dryRun", "value": "true", "source": "literal"}]
    (xhr,) = found["https://api.example.com/xhr"]
    assert xhr["method"] == {"value": "PUT", "source": "literal"}
    assert xhr["headers"] == [{"name": "X-Token", "value": "t-1", "source": "binding", "expr": "token"}]
    assert xhr["body"]["kind"] == "urlencoded" and xhr["body"]["text"] == "raw=t-1"


def test_reconstruction_resolves_a_minified_name_in_the_call_site_scope():
    found = _fixture_reconstructions("bodies.js")
    for template, value in (
        ("https://api.example.com/scope-a", "group-7"),
        ("https://api.example.com/scope-b", "other-9"),
    ):
        (reconstruction,) = found[template]
        assert reconstruction["headers"] == [
            {"name": "Group-Seq", "value": value, "source": "binding", "expr": "Ge"},
        ]


def test_reconstruction_traces_parameter_bodies_to_their_callers():
    found = _fixture_reconstructions("caller_param_body.js")
    submit = found["{{base}}/submit"]
    assert submit
    for reconstruction in submit:
        assert reconstruction["body"]["source"] == "caller_argument"
        assert reconstruction["body"]["variants"] == [
            {"text": '{"id":1}', "source": "caller_argument", "caller": {"line": 6, "column": 0},
             "truncated": False},
            {"text": "plain", "source": "caller_argument", "caller": {"line": 7, "column": 0},
             "truncated": False},
        ]
    (lonely,) = found["{{base}}/lonely"]
    assert lonely["body"]["variants"] == []
    assert lonely["body"]["text"] == "{{l}}"
    assert lonely["placeholders"] == [
        {"token": "{{l}}", "expr": "l", "reason": "parameter_of:lonely#0", "candidates": []},
    ]


def test_reconstruction_marks_a_body_over_the_property_limit_and_bounds_raw_preview():
    properties = ",".join(f"p{index}:{index}" for index in range(300))
    (finding,) = _contracts(
        f"const big={{{properties}}};"
        'fetch("https://api.example.com/big",{method:"POST",'
        'headers:{"Content-Type":"application/json"},body:JSON.stringify(big)});'
    )
    body = finding.metadata["request_reconstruction"]["body"]
    assert body["kind"] == "json" and body["truncated"] is True
    assert body["text"].startswith('{"p0":0,"p1":1,')
    assert '"p255":255' in body["text"] and '"p256"' not in body["text"]
    preview = finding.metadata["request_contract"]["body"]
    assert preview["raw_preview"] == body["text"][:2048]
    assert preview["raw_preview_truncated"] is True


def _analyzed(source: str):
    result = parse_js(source)
    assert result.success
    ir = build_ir(result.ast, "f.js", "h")
    ctx = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = [f for f in engine.analyze(ir, ctx) if f.value_type == "api_endpoint"]
    return findings, ctx.metadata.get("analysis_incomplete", [])


def test_reconstruction_allowance_keeps_findings_and_records_a_precision_note(monkeypatch):
    source = (_RECONSTRUCTION_FIXTURES / "user_snippet_a.js").read_text(encoding="utf-8")
    complete, complete_events = _analyzed(source)
    monkeypatch.setattr(request_reconstruction, "REQUEST_WORK_LIMIT", 3)
    bounded, events = _analyzed(source)

    def published(finding):
        contract = finding.metadata["request_contract"]
        return (
            finding.extracted_value, contract["method"], contract["url"], contract["headers"],
            contract["body"]["kind"], contract["body"]["shape"],
        )

    # Every finding and its contract facts survive; only restored values are withheld.
    assert [published(f) for f in bounded] == [published(f) for f in complete]
    assert not any(event["phase"] == "request_reconstruction" for event in complete_events)
    assert [event for event in events if event["phase"] == "request_reconstruction"] == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "request_reconstruction", "reason": "request_reconstruction_budget_exhausted",
        "partial_results": True, "limit": 3,
    }]
    bodies = {
        f.metadata["request_reconstruction"]["body"]["expr"]: f.metadata["request_reconstruction"]
        for f in bounded
    }
    assert bodies["JSON.stringify(A)"]["body"]["text"] == "{{expr#1}}"
    assert bodies["l"]["body"]["text"] == "{{l}}"
    for reconstruction in bodies.values():
        assert reconstruction["body"]["kind"] == "unknown"
        assert [item["reason"] for item in reconstruction["placeholders"]] == [
            "request_reconstruction_budget_exhausted",
        ]


# --- F02-6 (modify_plan F02 §11.2): base URL candidates ---------------------------------------


def test_unresolved_base_gets_a_named_base_candidate_absolute_url():
    (finding,) = _contracts(
        'const cfg={API_BASE_URL:"https://api.example.com/v1"};\n'
        'fetch(ue+"/lan001A05",{method:"POST"});'
    )
    url = finding.metadata["request_reconstruction"]["url"]
    assert url["template"] == "{{ue}}/lan001A05"
    assert url["resolution"] == "candidate"
    assert url["absolute"] == [{
        "url": "https://api.example.com/v1/lan001A05",
        "basis": "base_candidate",
        "page_url": None,
        "target_ids": [],
        "confidence": "low",
        "condition": None,
        "basis_detail": "named_binding",
        "basis_location": {"line": 1, "column": 24},
    }]
    assert url["absolute_total"] == 1
    assert finding.metadata["request_reconstruction"]["placeholders"][0]["candidates"] == [
        "https://api.example.com/v1",
    ]
    # The candidate never replaces the reported value.
    assert finding.extracted_value == "${...}/lan001A05"


def test_base_candidates_are_ordered_by_rank_then_location():
    (finding,) = _contracts(
        'window.__ENV__={SVC_URL:process.env.SVC_URL||"https://env.example.com"};\n'
        'const c=axios.create({baseURL:"https://cfg.example.com/api"});\n'
        'const apiHost="https://named.example.com";\n'
        'const docs="https://lit.example.com/v2/users";\n'
        'fetch(ue+"/lan001A05",{method:"POST"});'
    )
    absolute = finding.metadata["request_reconstruction"]["url"]["absolute"]
    assert [(item["basis_detail"], item["url"], item["basis_location"]["line"]) for item in absolute] == [
        ("named_binding", "https://named.example.com/lan001A05", 3),
        ("client_config", "https://cfg.example.com/api/lan001A05", 2),
        ("url_literal", "https://lit.example.com/v2/users/lan001A05", 4),
        ("env_default", "https://env.example.com/lan001A05", 1),
    ]
    assert {item["basis"] for item in absolute} == {"base_candidate"}
    assert {item["confidence"] for item in absolute} == {"low"}


def test_unresolved_base_without_evidence_keeps_only_the_template():
    (finding,) = _contracts('fetch(ue+"/lan001A05",{method:"POST"});')
    url = finding.metadata["request_reconstruction"]["url"]
    assert url["template"] == "{{ue}}/lan001A05"
    assert url["resolution"] == "unresolved"
    assert url["absolute"] == [] and url["absolute_total"] == 0
    assert finding.metadata["request_reconstruction"]["placeholders"] == [
        {"token": "{{ue}}", "expr": "ue", "reason": "external_value", "candidates": []},
    ]


# --- F02 §12.3 / §14.2: the user example ----------------------------------------------------------


def test_user_example_reconstructs_the_full_request():
    found = _fixture_reconstructions("user_snippet_a.js")
    (prompt,) = found["{{ue}}/prompt001A03"]
    assert prompt["method"] == {"value": "POST", "source": "literal"}
    assert prompt["url"]["parts"] == [
        {"kind": "placeholder", "token": "{{ue}}", "expr": "ue"},
        {"kind": "literal", "text": "/prompt001A03"},
    ]
    assert prompt["url"]["resolution"] == "resolved"
    assert [(item["url"], item["basis"]) for item in prompt["url"]["absolute"]] == [
        ("https://api.example.com/v1/prompt001A03", "static_binding"),
    ]
    assert prompt["headers"] == [
        {"name": "Content-Type", "value": "application/json", "source": "literal"},
        {"name": "Group-Seq", "value": "group-7", "source": "binding", "expr": "Ge"},
    ]
    assert prompt["body"] == {
        "kind": "json",
        "text": '{"page":1,"size":2,"prompt_title":["{{e}}"]}',
        "source": "binding",
        "expr": "A",
        "variants": [],
        "truncated": False,
    }
    assert prompt["placeholders"] == [
        {"token": "{{e}}", "expr": "e", "reason": "parameter_of:Oe#0", "candidates": []},
    ]
    (stream,) = found["{{ue}}/lan001A05"]
    assert stream["body"]["text"] == "{{l}}" and stream["body"]["kind"] == "unknown"
    assert stream["placeholders"] == [
        {"token": "{{l}}", "expr": "l", "reason": "parameter_of:Ee#0", "candidates": []},
    ]


def test_reconstruction_string_methods_follow_the_shared_string_semantics():
    # F02 §7.2: the reconstruction computes String.prototype methods with `rules.string_ops`,
    # like the endpoint resolvers: known operands are computed exactly (JS whitespace for trim,
    # regex and string patterns for replace, slice/substring indexes) ...
    found = _reconstructions(
        'const tag = "  Mixed Case \u3000";\n'
        'fetch("https://api.example.com/strings", {method: "POST", body: JSON.stringify({'
        't: tag.trim().toLowerCase(), r: "a-b-c".replace(/-/g, "_"), s: "abcdef".slice(1, -1),'
        ' u: "abcdef".substring(4, 1), v: "x".concat(1, true)})});'
    )
    (strings,) = found["https://api.example.com/strings"]
    assert strings["body"]["text"] == (
        '{"t":"mixed case","r":"a_b_c","s":"bcde","u":"bcd","v":"x1true"}'
    )
    # ... while a case mapping outside ASCII (locale-dependent in JavaScript) stays unresolved.
    found = _reconstructions(
        'fetch("https://api.example.com/case", {method: "POST", '
        'body: JSON.stringify({c: "İ".toLowerCase()})});'
    )
    (case,) = found["https://api.example.com/case"]
    assert "{{" in case["body"]["text"] and '"c":"' in case["body"]["text"]


# A placeholder token of a URL template is never URL syntax: the anonymous `{{expr#N}}` holds a
# `#`, and the query is read around it instead of being cut there as if a fragment began.


def _only_reconstruction(source: str) -> dict:
    (items,) = _reconstructions(source).values()
    (reconstruction,) = items
    return reconstruction


def _tokens_in_use(reconstruction: dict) -> set[str]:
    text = json.dumps({key: value for key, value in reconstruction.items() if key != "placeholders"})
    return {item["token"] for item in reconstruction["placeholders"] if item["token"] in text}


def test_query_keeps_an_anonymous_token_and_the_pairs_after_it():
    reconstruction = _only_reconstruction(
        'fetch("/api/orders?tenant=" + encodeURIComponent(t) + "&page=2");'
    )
    assert reconstruction["url"]["template"] == "/api/orders?tenant={{expr#1}}&page=2"
    assert reconstruction["query"] == [
        {"name": "tenant", "value": "{{expr#1}}", "source": "unresolved"},
        {"name": "page", "value": "2", "source": "literal"},
    ]


def test_a_token_in_the_path_does_not_hide_the_query():
    reconstruction = _only_reconstruction(
        'fetch("/api/items/" + encodeURIComponent(id) + "?v=" + encodeURIComponent(ver));'
    )
    assert reconstruction["url"]["template"] == "/api/items/{{expr#1}}?v={{expr#2}}"
    assert reconstruction["query"] == [{"name": "v", "value": "{{expr#2}}", "source": "unresolved"}]
    # Every anonymous placeholder is one the request uses: no second token for the same value.
    anonymous = {item["token"] for item in reconstruction["placeholders"] if item["token"].startswith("{{expr#")}
    assert anonymous == {"{{expr#1}}", "{{expr#2}}"}
    assert anonymous <= _tokens_in_use(reconstruction)


def test_a_real_fragment_is_still_not_part_of_the_query():
    plain = _only_reconstruction('fetch("/api/x?q=1&r=2#frag");')
    assert [(item["name"], item["value"]) for item in plain["query"]] == [("q", "1"), ("r", "2")]
    composed = _only_reconstruction('fetch("/api/x?q=" + encodeURIComponent(term) + "#frag");')
    assert [(item["name"], item["value"]) for item in composed["query"]] == [("q", "{{expr#1}}")]


def test_split_outside_tokens_reads_url_syntax_only_between_tokens():
    split = request_reconstruction._split_outside_tokens
    assert split("/a/{{expr#1}}?v={{expr#2}}#f", "#", 1) == ["/a/{{expr#1}}?v={{expr#2}}", "f"]
    assert split("/a?{{o.k=v&w?x#y}}=1&b={{expr#3}}", "&") == ["/a?{{o.k=v&w?x#y}}=1", "b={{expr#3}}"]
    assert split("{{o.k=v}}={{expr#1}}", "=", 1) == ["{{o.k=v}}", "{{expr#1}}"]
    assert split("a=b=c", "=", 1) == ["a", "b=c"]
    assert split("no-separator", "?", 1) == ["no-separator"]
    assert split("", "&") == [""]
    # An unclosed `{{` is not a token: its `#` is URL syntax.
    assert split("/a?x={{expr#1", "#", 1) == ["/a?x={{expr", "1"]
