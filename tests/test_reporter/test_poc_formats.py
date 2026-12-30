"""F02 §14.3/§14.4: the four request formats, placeholder styles, bounds and legacy fallback."""

from __future__ import annotations

import json
import shlex
from typing import Any

import pytest

from bundleInspector.reporter import poc
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_HEADER_VALUE = "it's\nnext 한국"
_ABSOLUTE = "https://api.example.test/v1/prompt001A03"


def _finding(metadata: dict[str, Any], value_type: str = "api_endpoint") -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        value_type=value_type,
        extracted_value="${ue}/prompt001A03",
        metadata=metadata,
        evidence=Evidence(
            file_url="https://app.example.test/main.js", file_hash="h", line=1, column=0,
        ),
    )


def _reconstruction(**overrides: Any) -> dict[str, Any]:
    """A README §4.2 request reconstruction, written out by hand."""
    value: dict[str, Any] = {
        "version": 1,
        "method": {"value": "POST", "source": "literal"},
        "url": {
            "template": "{{ue}}/prompt001A03",
            "parts": [
                {"kind": "placeholder", "token": "{{ue}}", "expr": "ue"},
                {"kind": "literal", "text": "/prompt001A03"},
            ],
            "resolution": "partial",
            "variants": [],
            "variants_truncated": False,
            "absolute": [
                {
                    "url": "https://guess.example.test/prompt001A03",
                    "basis": "base_candidate",
                    "target_ids": ["t1"],
                    "confidence": "low",
                },
                {
                    "url": _ABSOLUTE,
                    "basis": "static_binding",
                    "basis_detail": "ue = \"https://api.example.test/v1\"",
                    "target_ids": ["t1"],
                    "confidence": "high",
                },
            ],
            "absolute_total": 2,
        },
        "query": [{"name": "lang", "value": "ko", "source": "literal"}],
        "headers": [
            {"name": "Group-Seq", "value": _HEADER_VALUE, "source": "binding", "expr": "Ge"},
        ],
        "body": {
            "kind": "json",
            "text": '{"title":"{{e}}","n":1}',
            "source": "binding",
            "expr": "A",
            "variants": [],
            "truncated": False,
        },
        "placeholders": [
            {"token": "{{e}}", "expr": "e", "reason": "parameter_of:Oe#0", "candidates": []},
            {"token": "{{ue}}", "expr": "ue", "reason": "unresolved_binding"},
        ],
        "options": {"credentials": "include", "mode": None, "cache": None, "redirect": None},
        "confidence": {"method": "high", "url": "high", "headers": "high", "body": "medium"},
        "analysis_assumptions": [],
        "limits": {
            "query_truncated": False,
            "headers_truncated": False,
            "placeholders_truncated": False,
        },
    }
    value.update(overrides)
    return value


def _model(**overrides: Any) -> poc.RequestModel:
    model = poc.request_model(_finding({"request_reconstruction": _reconstruction(**overrides)}))
    assert model is not None
    return model


_HTTP = "\n".join([
    "POST /v1/prompt001A03?lang=ko HTTP/1.1",
    "Host: api.example.test",
    "Group-Seq: it's",
    "next 한국",
    "Content-Type: application/json",
    "",
    '{"title":"{{e}}","n":1}',
])
_CURL = (
    "curl -X POST -H 'Group-Seq: it'\\''s\nnext 한국' -H 'Content-Type: application/json'"
    " --data-raw '{\"title\":\"{{e}}\",\"n\":1}'"
    " 'https://api.example.test/v1/prompt001A03?lang=ko'"
)
_FETCH = (
    'fetch("https://api.example.test/v1/prompt001A03?lang=ko", { method: "POST",'
    ' headers: {"Group-Seq": "it\'s\\nnext 한국", "Content-Type": "application/json"},'
    ' body: "{\\"title\\":\\"{{e}}\\",\\"n\\":1}", credentials: "include" })'
)
_POWERSHELL = (
    "Invoke-WebRequest -Method POST -Uri 'https://api.example.test/v1/prompt001A03?lang=ko'"
    " -Headers @{'Group-Seq'='it''s\nnext 한국'} -Body '{\"title\":\"{{e}}\",\"n\":1}'"
    " -ContentType 'application/json'"
)


def test_four_formats_render_the_selected_absolute_url_exactly():
    model = _model()
    rendered = poc.render_formats(model, url=_ABSOLUTE)
    assert rendered == {
        "http": _HTTP, "curl": _CURL, "fetch": _FETCH, "powershell": _POWERSHELL,
    }


def test_template_rendering_keeps_the_unresolved_origin_as_a_placeholder():
    model = _model()
    assert poc.render_request(model, "http").splitlines()[0] == (
        "POST {{ue}}/prompt001A03?lang=ko HTTP/1.1"
    )
    assert "Host:" not in poc.render_request(model, "http")
    curl = poc.render_request(model, "curl")
    # curl's URL globbing would read the braces; the generator turns it off.
    assert curl.endswith(" --globoff '{{ue}}/prompt001A03?lang=ko'")
    assert poc.render_request(model, "fetch").startswith('fetch("{{ue}}/prompt001A03?lang=ko", {')
    assert " -Uri '{{ue}}/prompt001A03?lang=ko' " in poc.render_request(model, "powershell")


def test_curl_quoting_survives_a_posix_shell_split():
    argv = shlex.split(_CURL, posix=True)
    assert argv == [
        "curl", "-X", "POST", "-H", f"Group-Seq: {_HEADER_VALUE}",
        "-H", "Content-Type: application/json",
        "--data-raw", '{"title":"{{e}}","n":1}',
        "https://api.example.test/v1/prompt001A03?lang=ko",
    ]


def test_fetch_body_is_the_literal_json_text_not_a_reconstruction():
    fetch = poc.render_request(_model(), "fetch", url=_ABSOLUTE)
    assert "JSON.stringify" not in fetch
    body_literal = fetch.split(" body: ", 1)[1].split(", credentials:", 1)[0]
    assert json.loads(body_literal) == '{"title":"{{e}}","n":1}'


def test_absolute_urls_follow_the_basis_ranking_and_never_default_to_a_candidate():
    model = _model()
    assert [item.basis for item in model.urls] == ["static_binding", "base_candidate"]
    assert poc.select_url_index(model.urls) == 0
    assert poc.select_url_index(model.urls, ["t1"]) == 0
    only_candidate = poc.order_absolute_urls([model.urls[1]])
    assert poc.select_url_index(only_candidate) == -1
    ranked = poc.order_absolute_urls([
        poc.AbsoluteUrl("https://b.test/x", "page_location", "medium", ("t2",), "https://p2/"),
        poc.AbsoluteUrl("https://a.test/x", "page_location", "medium", ("t1",), "https://p1/"),
        poc.AbsoluteUrl("https://c.test/x", "literal", "high"),
    ])
    assert [item.url for item in ranked] == [
        "https://c.test/x", "https://a.test/x", "https://b.test/x",
    ]
    assert poc.select_url_index(ranked, ["t2"]) == 2
    assert poc.select_url_index(ranked, ["missing"]) == 0


@pytest.mark.parametrize("fmt", poc.FORMATS)
@pytest.mark.parametrize("style", ["fuzz", "angle"])
@pytest.mark.parametrize("url", [_ABSOLUTE, None])
def test_placeholder_styles_match_the_token_replacement_the_dashboard_runs(fmt, style, url):
    model = _model()
    braces = poc.render_request(model, fmt, url=url)
    styled = poc.render_request(model, fmt, url=url, style=style)
    assert "{{e}}" in braces
    assert "{{" not in styled
    assert poc.restyle_rendered(braces, fmt, model.tokens, style) == styled


def test_fuzz_and_angle_styles_are_opt_in_spellings_of_the_same_tokens():
    model = _model()
    assert poc.render_request(model, "curl", url=_ABSOLUTE, style="fuzz") == _CURL.replace(
        "{{e}}", "FUZZ",
    )
    assert poc.render_request(model, "http", style="angle").splitlines()[0] == (
        "POST <ue>/prompt001A03?lang=ko HTTP/1.1"
    )
    assert "FUZZ" not in poc.render_request(model, "curl")


def test_json_body_without_content_type_gets_one_marked_added_by_generator():
    model = _model()
    assert model.generated_headers == (
        poc.NamedValue("Content-Type", "application/json", "added_by_generator"),
    )
    named = _model(headers=[
        {"name": "content-type", "value": "application/json;charset=UTF-8", "source": "literal"},
    ])
    assert named.generated_headers == ()
    http = poc.render_request(named, "http", url=_ABSOLUTE)
    assert "content-type: application/json;charset=UTF-8" in http
    assert http.count("ontent-") == 1
    assert " -ContentType 'application/json;charset=UTF-8'" in poc.render_request(
        named, "powershell", url=_ABSOLUTE,
    )


def test_multipart_body_uses_string_fields_in_every_format():
    model = _model(headers=[], body={
        "kind": "form", "text": '{"file":"@/etc/passwd","note":"{{e}}"}', "source": "literal",
    })
    rendered = poc.render_formats(model, url=_ABSOLUTE)
    boundary = poc.MULTIPART_BOUNDARY
    assert rendered["http"] == "\n".join([
        "POST /v1/prompt001A03?lang=ko HTTP/1.1",
        "Host: api.example.test",
        f"Content-Type: multipart/form-data; boundary={boundary}",
        "",
        f"--{boundary}",
        'Content-Disposition: form-data; name="file"',
        "",
        "@/etc/passwd",
        f"--{boundary}",
        'Content-Disposition: form-data; name="note"',
        "",
        "{{e}}",
        f"--{boundary}--",
        "",
    ])
    # `--form-string`, never `-F`: `-F file=@/etc/passwd` would upload a local file.
    assert rendered["curl"] == (
        "curl -X POST --form-string 'file=@/etc/passwd' --form-string 'note={{e}}'"
        " 'https://api.example.test/v1/prompt001A03?lang=ko'"
    )
    assert " -F " not in rendered["curl"]
    assert rendered["fetch"] == (
        'fetch("https://api.example.test/v1/prompt001A03?lang=ko", { method: "POST",'
        ' body: (() => { const form = new FormData(); form.append("file", "@/etc/passwd");'
        ' form.append("note", "{{e}}"); return form; })(), credentials: "include" })'
    )
    assert rendered["powershell"] == (
        "Invoke-WebRequest -Method POST -Uri 'https://api.example.test/v1/prompt001A03?lang=ko'"
        " -Form @{'file'='@/etc/passwd'; 'note'='{{e}}'}"
    )


def test_repeated_header_names_keep_every_value():
    model = _model(headers=[
        {"name": "X-Trace", "value": "a", "source": "literal"},
        {"name": "x-trace", "value": "b", "source": "literal"},
    ])
    fetch = poc.render_request(model, "fetch", url=_ABSOLUTE)
    assert (
        'headers: [["X-Trace", "a"], ["x-trace", "b"], ["Content-Type", "application/json"]]'
    ) in fetch
    assert "-Headers @{'X-Trace'='a, b'}" in poc.render_request(model, "powershell", url=_ABSOLUTE)


def test_powershell_doubles_typographic_single_quotes():
    quote = "\N{RIGHT SINGLE QUOTATION MARK}"
    model = _model(headers=[{"name": "X-Note", "value": f"a{quote}b", "source": "literal"}])
    assert f"'X-Note'='a{quote}{quote}b'" in poc.render_request(model, "powershell", url=_ABSOLUTE)


def test_query_entries_are_appended_once_and_placeholders_stay_unencoded():
    model = _model(query=[
        {"name": "lang", "value": "ko", "source": "literal"},
        {"name": "q", "value": "a b&{{e}}", "source": "binding"},
    ])
    url = "https://api.example.test/v1/prompt001A03?lang=en#frag"
    assert poc.render_request(model, "fetch", url=url).startswith(
        'fetch("https://api.example.test/v1/prompt001A03?lang=en&q=a%20b%26{{e}}#frag", {'
    )


@pytest.mark.parametrize("fmt", poc.FORMATS)
def test_a_text_over_128_kib_cuts_its_body_and_marks_it(fmt):
    body = '{"blob":"' + ("x" * (200 * 1024)) + '"}'
    model = _model(body={"kind": "json", "text": body, "source": "literal"})
    text = poc.render_request(model, fmt, url=_ABSOLUTE)
    assert len(text.encode("utf-8")) <= poc.MAX_TEXT_BYTES
    assert poc.TRUNCATION_MARKER in text
    assert len(text.encode("utf-8")) > poc.MAX_TEXT_BYTES - 64
    if fmt == "http":
        sent_body = text.split("\n\n", 1)[1]
        assert sent_body == body[: len(sent_body) - len(poc.TRUNCATION_MARKER)] + (
            poc.TRUNCATION_MARKER
        )
    if fmt == "curl":
        assert text.endswith(
            poc.TRUNCATION_MARKER + "' 'https://api.example.test/v1/prompt001A03?lang=ko'"
        )


def test_a_multipart_body_over_the_bound_drops_the_fields_after_the_cut():
    fields = {"a": "x" * (100 * 1024), "b": "y" * (100 * 1024), "c": "z"}
    model = _model(
        headers=[], body={"kind": "form", "text": json.dumps(fields), "source": "literal"},
    )
    curl = poc.render_request(model, "curl", url=_ABSOLUTE)
    assert len(curl.encode("utf-8")) <= poc.MAX_TEXT_BYTES
    assert "--form-string 'a=" + "x" * 1024 in curl
    assert poc.TRUNCATION_MARKER + "'" in curl
    assert "'c=z'" not in curl


def test_legacy_contract_fallback_renders_named_placeholders():
    contract = {
        "method": "POST",
        "url": "https://api.acme.io/v1/users/${id}",
        "headers": {"Authorization": "Bearer ${token}"},
        "query_params": {"page": "number"},
        "body": {"kind": "json", "shape": {"name": "string", "age": "number"}},
        "confidence": "medium",
        "notes": ["URL remained dynamic after bounded static resolution"],
    }
    model = poc.request_model(_finding({"request_contract": contract}))
    assert model is not None and model.origin == "request_contract"
    assert [item.token for item in model.placeholders] == [
        "{{id}}", "{{token}}", "{{page}}", "{{name}}", "{{age}}",
    ]
    assert [item.url for item in model.urls] == ["https://api.acme.io/v1/users/{{id}}"]
    assert poc.render_request(model, "http", url=model.urls[0].url) == "\n".join([
        "POST /v1/users/{{id}}?page={{page}} HTTP/1.1",
        "Host: api.acme.io",
        "Authorization: Bearer {{token}}",
        "Content-Type: application/json",
        "",
        '{"name":"{{name}}","age":{{age}}}',
    ])
    assert poc.build_curl(contract) == (
        "curl -X POST -H 'Authorization: Bearer {{token}}' -H 'Content-Type: application/json'"
        " --data-raw '{\"name\":\"{{name}}\",\"age\":{{age}}}'"
        " --globoff 'https://api.acme.io/v1/users/{{id}}?page={{page}}'"
    )
    assert model.overall_confidence == "medium"
    assert model.notes == ("URL remained dynamic after bounded static resolution",)


def test_reconstruction_wins_over_the_legacy_contract():
    model = poc.request_model(_finding({
        "request_reconstruction": _reconstruction(),
        "request_contract": {"method": "GET", "url": "https://legacy.example.test/"},
    }))
    assert model is not None and model.origin == "request_reconstruction"
    assert model.method == "POST"


def test_legacy_complex_and_dynamic_segments_become_numbered_or_named_tokens():
    model = poc.model_from_contract({"method": "GET", "url": "/a/${x + 1}/${user.id}/${}"})
    assert model.template == "/a/{{expr#1}}/{{user.id}}/{{expr#2}}"
    assert model.template_target == "{{origin}}/a/{{expr#1}}/{{user.id}}/{{expr#2}}"
    assert model.urls == ()
    assert poc.build_fetch({"method": "GET", "url": "${dynamic}"}) == 'fetch("{{dynamic}}")'


def test_legacy_segments_without_a_name_are_values_of_their_own():
    model = poc.model_from_contract({
        "method": "GET", "url": "https://h.example/a/${...}/b/${...}?x=${dynamic}&y=${id}&z=${id}&w=${dynamic}",
        "headers": {"X-A": "${...}", "X-B": "${id}"},
    })
    assert model.template == (
        "https://h.example/a/{{expr#1}}/b/{{expr#2}}?x={{dynamic}}&y={{id}}&z={{id}}&w={{expr#3}}"
    )
    assert [(item.name, item.value) for item in model.headers] == [("X-A", "{{expr#4}}"), ("X-B", "{{id}}")]
    assert [(item.token, item.expr) for item in model.placeholders] == [
        ("{{expr#1}}", "..."), ("{{expr#2}}", "..."), ("{{dynamic}}", "dynamic"), ("{{id}}", "id"),
        ("{{expr#3}}", "dynamic"), ("{{expr#4}}", "..."),
    ]


@pytest.mark.parametrize(("template", "url", "expected"), [
    ("/a/${...}/b/${...}", "https://h.example/a/${...}/b/${...}", "https://h.example/a/{{expr#1}}/b/{{expr#2}}"),
    # An unknown value in the base is another one than the template's.
    ("/a/${...}", "https://${...}/v1/a/${...}", "https://{{expr#2}}/v1/a/{{expr#1}}"),
    ("/${dynamic}/a", "https://${dynamic}.h.example/${dynamic}/a", "https://{{expr#1}}.h.example/{{dynamic}}/a"),
    ("${...}/a", "https://h.example/v1/a", "https://h.example/v1/a"),
    ("/a/${...}?q=1", "https://h.example/a/${...}?q=2", "https://h.example/a/{{expr#2}}?q=2"),
])
def test_legacy_absolute_urls_share_the_segments_of_their_template(template: str, url: str, expected: str):
    model = poc.model_from_contract({"method": "GET", "url": template}, {
        "url_resolution": {"absolute": [{"url": url, "basis": "static_binding", "confidence": "high"}]},
    })
    assert [item.url for item in model.urls] == [expected]


def test_what_a_client_does_with_an_unknown_value_reaches_the_fragment():
    model = _model(
        query=[
            {"name": "id", "value": "{{e}}", "source": "unresolved", "expr": "e",
             "omitted_if": ["undefined", "null", "<b>"], "params_serializer": "axios"},
            {"name": "q", "value": "{{e}}", "source": "unresolved", "params_serializer": "opaque"},
            {"name": "r", "value": "1", "source": "literal", "omitted_if": "null", "params_serializer": "other"},
        ],
        headers=[{"name": "X-A", "value": "{{e}}", "source": "unresolved", "omitted_if": ["null", "undefined", "false"]}],
    )
    fragment = poc.build_request_fragment(model)
    assert fragment["query"] == [
        {"name": "id", "value": "{{e}}", "source": "unresolved", "expr": "e",
         "omitted_if": ["null", "undefined"], "params_serializer": "axios"},
        {"name": "q", "value": "{{e}}", "source": "unresolved", "params_serializer": "opaque"},
        {"name": "r", "value": "1", "source": "literal"},
    ]
    assert fragment["headers"][0]["omitted_if"] == ["null", "undefined", "false"]


def test_non_replayable_findings_have_no_request_model():
    forged = {"request_reconstruction": _reconstruction()}
    assert poc.request_model(_finding(forged, value_type="client_route")) is None
    assert poc.request_model(_finding(forged, value_type="base_url")) is None
    decoded = dict(forged, decoded_payload={"encoding": "base64"})
    assert poc.request_model(_finding(decoded)) is None
    report = Report(findings=[_finding(forged), _finding(forged, value_type="websocket_url")])
    assert [model.method for _, model in poc.iter_endpoint_requests(report)] == ["POST"]


def test_unknown_method_and_dynamic_url_stay_visibly_unresolved():
    model = _model(
        method={"value": "UNKNOWN", "source": "unresolved"},
        url={"template": "{{dynamic}}", "absolute": [], "absolute_total": 0},
    )
    assert model.urls == ()
    assert poc.render_request(model, "curl") == (
        "curl -X UNKNOWN -H 'Group-Seq: it'\\''s\nnext 한국' -H 'Content-Type: application/json'"
        " --data-raw '{\"title\":\"{{e}}\",\"n\":1}' --globoff '{{dynamic}}?lang=ko'"
    )


def test_malformed_reconstruction_falls_back_without_raising():
    contract = {"method": "GET", "url": "https://legacy.example.test/ping"}
    model = poc.request_model(_finding({
        "request_reconstruction": {"version": 1, "url": "not-an-object"},
        "request_contract": contract,
    }))
    assert model is not None and model.origin == "request_contract"
    broken = poc.request_model(_finding({"request_reconstruction": _reconstruction(
        query=[{"name": 3}, "x"], headers=None, body={"kind": "bogus"},
        placeholders=[{"token": "x"}],
    )}))
    assert broken is not None
    assert broken.query == () and broken.headers == ()
    assert broken.body.kind == "unknown" and broken.body.text == "{{body}}"


def test_request_fragment_carries_every_format_per_url_and_for_the_template():
    fragment = poc.build_request_fragment(_model())
    assert fragment["source"] == "request_reconstruction"
    assert [entry["url"] for entry in fragment["urls"]] == [
        _ABSOLUTE, "https://guess.example.test/prompt001A03",
    ]
    assert fragment["urls"][0]["target_ids"] == ["t1"]
    assert fragment["urls"][0]["formats"] == {
        "http": _HTTP, "curl": _CURL, "fetch": _FETCH, "powershell": _POWERSHELL,
    }
    assert set(fragment["formats_template"]) == set(poc.FORMATS)
    # The URL each text sends to, query included, so the dashboard copies the same URL.
    assert fragment["urls"][0]["request_url"] == _ABSOLUTE + "?lang=ko"
    assert fragment["template_request_url"] == "{{ue}}/prompt001A03?lang=ko"
    assert fragment["placeholders"] == [
        {"token": "{{e}}", "expr": "e", "reason": "parameter_of:Oe#0"},
        {"token": "{{ue}}", "expr": "ue", "reason": "unresolved_binding"},
    ]
    assert fragment["added_by_generator"] == [
        {"name": "Content-Type", "value": "application/json", "source": "added_by_generator"},
    ]
    assert fragment["confidence"] == {
        "method": "high", "url": "high", "headers": "high", "body": "medium",
    }
    assert "formats_omitted" not in fragment


def test_request_fragment_over_64_kib_omits_its_formats():
    body = '{"blob":"' + ("x" * (20 * 1024)) + '"}'
    fragment = poc.build_request_fragment(
        _model(body={"kind": "json", "text": body, "source": "literal"}),
    )
    encoded = json.dumps(fragment, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= poc.MAX_FRAGMENT_BYTES
    assert fragment["formats_omitted"] is True
    assert "formats_template" not in fragment
    assert all("formats" not in entry for entry in fragment["urls"])
    assert fragment["body"]["text"] == body
    assert "display_truncated" not in fragment


def test_request_fragment_shortens_display_values_as_a_last_resort():
    body = '{"blob":"' + ("x" * (90 * 1024)) + '"}'
    fragment = poc.build_request_fragment(
        _model(body={"kind": "json", "text": body, "source": "literal"}),
    )
    encoded = json.dumps(fragment, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= poc.MAX_FRAGMENT_BYTES
    assert fragment["formats_omitted"] is True and fragment["display_truncated"] is True
    assert fragment["body"]["text"].endswith(poc.TRUNCATION_MARKER)


def test_request_fragment_names_an_unestablished_origin_in_the_template_url():
    fragment = poc.build_request_fragment(_model(
        url={"template": "/api/items", "parts": [], "resolution": "page_relative", "variants": [],
             "variants_truncated": False, "absolute": [], "absolute_total": 0},
        query=[],
    ))
    assert fragment["urls"] == []
    assert fragment["template"] == "/api/items"
    assert fragment["template_request_url"] == "{{origin}}/api/items"
    assert {"token": "{{origin}}", "expr": "location.origin", "reason": "page_origin_unknown"} in (
        fragment["placeholders"]
    )
    without_query = poc.build_request_fragment(_model(query=[]))
    assert "template_request_url" not in without_query
    assert all("request_url" not in entry for entry in without_query["urls"])
