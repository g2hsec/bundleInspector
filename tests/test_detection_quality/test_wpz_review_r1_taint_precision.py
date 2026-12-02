"""WP-Z Z-6..Z-8: taint precision defects confirmed by the independent review (R1-04, R1-09, R1-19).

Z-6 (R1-04): only the MessageEvent's own `origin` (the handler's event parameter or an exact alias,
or a destructuring of the event) compared with a trusted origin marks a flow `origin_checked`; an
`origin` field of the payload is sender-chosen data.
Z-7 (R1-09): a URL-valued sink (`a.href`, `form.action`, `iframe.src`, `link.href`, and the same
attributes through `setAttribute` / `.attr`) is a script-injection sink only when the attacker
controls the start of the URL. The current document URL as read is reported like a navigation to
it (informational, impact not established); a value whose scheme and origin the page fixes (a
fragment/query reference, a literal path or absolute-URL prefix, the page's own URL or origin
followed by a path) is not a DOM-XSS flow.
Z-8 (R1-19): `$(location)` wraps the Location object; jQuery parses only strings.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.taint import TaintFlowDetector

_TRUSTED = '"https://trusted.example.test"'
_HANDLER = 'window.addEventListener("message", function (e) { %s });\n'
_ANCHOR = 'var a = document.createElement("a");\n'


def _flows(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None, parsed.errors
    ir = build_ir(parsed.ast, "wpz-r1.js", "wpz-r1-hash")
    context = AnalysisContext(file_url="wpz-r1.js", file_hash="wpz-r1-hash", source_content=source)
    return list(TaintFlowDetector().match(ir, context))


def _origin_view(flow: RuleResult) -> tuple[Any, ...]:
    return (
        flow.metadata["source_kind"],
        flow.severity.value,
        flow.confidence.value,
        bool(flow.metadata.get("origin_checked")),
        "compares event.origin" in flow.description,
    )


# ----------------------------------------------------------------------------- Z-6 (R1-04)


@pytest.mark.parametrize(
    "body",
    [
        # the review repro: a payload field named `origin`
        f"var msg = e.data; if (msg.origin !== {_TRUSTED}) return; document.body.innerHTML = msg.html;",
        f"if (e.data.origin !== {_TRUSTED}) return; document.body.innerHTML = e.data.html;",
        f"var origin = e.data.origin; if (origin !== {_TRUSTED}) return; document.body.innerHTML = e.data.html;",
        f"var o = e.data.origin; if (o !== {_TRUSTED}) return; document.body.innerHTML = e.data.html;",
        f"const {{ origin, html }} = e.data; if (origin !== {_TRUSTED}) return; document.body.innerHTML = html;",
        f"var m = JSON.parse(e.data); var origin = m.origin; if (origin !== {_TRUSTED}) return; document.body.innerHTML = m.html;",
        f"const origin = e.data.origin || e.origin; if (origin !== {_TRUSTED}) return; document.body.innerHTML = e.data.html;",
        f"let origin = e.data.o ? e.data.o : e.origin; if (origin !== {_TRUSTED}) return; document.body.innerHTML = e.data.html;",
        f"var origin = e.origin; origin = e.data.o; if (origin !== {_TRUSTED}) return; document.body.innerHTML = e.data.html;",
        # a field of the event that is not its origin, bound under the name `origin`
        f"const {{ data: origin }} = e; if (origin !== {_TRUSTED}) return; document.body.innerHTML = e.data;",
        f"if (e.source.origin !== {_TRUSTED}) return; document.body.innerHTML = e.data;",
        f"if (config.origin !== {_TRUSTED}) return; document.body.innerHTML = e.data;",
    ],
)
def test_payload_origin_field_is_not_an_origin_check(body: str) -> None:
    flows = _flows(_HANDLER % body)

    assert [_origin_view(flow) for flow in flows] == [
        ("postmessage", "high", "high", False, False)
    ]


def test_origin_check_inside_a_helper_on_payload_fields_is_not_an_origin_check() -> None:
    source = (
        f"function handle(origin, html) {{ if (origin !== {_TRUSTED}) return; "
        "document.body.innerHTML = html; }\n"
        'window.addEventListener("message", function (e) { handle(e.data.origin, e.data.html); });\n'
    )

    assert [_origin_view(flow) for flow in _flows(source)] == [
        ("postmessage", "high", "high", False, False)
    ]


@pytest.mark.parametrize(
    "source",
    [
        _HANDLER % f"if (e.origin !== {_TRUSTED}) return; document.body.innerHTML = e.data;",
        _HANDLER % f"if ({_TRUSTED} !== e.origin) return; document.body.innerHTML = e.data;",
        _HANDLER % f"var evt = e; if (evt.origin !== {_TRUSTED}) return; document.body.innerHTML = evt.data;",
        _HANDLER % f"var origin = e.origin; if (origin !== {_TRUSTED}) return; document.body.innerHTML = e.data;",
        _HANDLER % f"const {{ origin: o }} = e; if (o !== {_TRUSTED}) return; document.body.innerHTML = e.data;",
        _HANDLER % f"var msg = e.data; if (e.origin !== {_TRUSTED}) return; document.body.innerHTML = msg.html;",
        'window.addEventListener("message", function ({ origin, data }) { '
        f"if (origin !== {_TRUSTED}) return; document.body.innerHTML = data; }});\n",
        f"window.onmessage = function (e) {{ if (e.origin !== {_TRUSTED}) return; "
        "document.body.innerHTML = e.data; };\n",
        _HANDLER % f"if (![{_TRUSTED}].includes(e.origin)) return; document.body.innerHTML = e.data;",
    ],
)
def test_event_origin_checks_keep_their_verdict(source: str) -> None:
    assert [_origin_view(flow) for flow in _flows(source)] == [
        ("postmessage", "high", "low", True, True)
    ]


# ----------------------------------------------------------------------------- Z-7 (R1-09)


def _url_view(flow: RuleResult) -> tuple[Any, ...]:
    return (
        flow.line,
        flow.metadata["sink"],
        flow.severity.value,
        flow.metadata.get("navigation_target"),
        flow.metadata.get("security_impact"),
    )


def test_review_repro_self_urls_are_informational_and_fixed_prefixes_silent() -> None:
    source = (
        'var share = document.createElement("a");\n'
        "share.href = location.href;\n"
        'var canonical = document.querySelector("link[rel=canonical]");\n'
        'canonical.href = window.location.href.split("#")[0];\n'
        'var top = document.createElement("a");\n'
        'top.href = location.href + "#top";\n'
        "var f = document.forms[0];\n"
        "f.action = document.URL;\n"
        'var css = document.createElement("link");\n'
        'css.href = new URL(location.href).origin + "/style.css";\n'
    )

    assert [_url_view(flow) for flow in _flows(source)] == [
        (2, "a.href=", "info", "current_document_url", "not_established"),
        (8, "form.action=", "info", "current_document_url", "not_established"),
    ]


@pytest.mark.parametrize(
    "assignment",
    [
        "a.href = location.href;",
        "a.href = window.location;",
        "a.href = location;",
        "a.href = document.location.href;",
        "a.href = document.URL;",
        "a.href = document.baseURI;",
        "a.href = location.toString();",
        "a.href = String(location);",
        "var u = location.href; a.href = u;",
        'a.setAttribute("href", location.href);',
    ],
)
def test_current_document_url_is_reported_like_a_navigation_to_it(assignment: str) -> None:
    flows = _flows(_ANCHOR + assignment + "\n")

    assert [(flow.severity.value, flow.metadata.get("navigation_target")) for flow in flows] == [
        ("info", "current_document_url")
    ]
    assert "unmodified current document URL" in flows[0].description


def test_iframe_and_jquery_attr_self_url_are_informational() -> None:
    flows = _flows(
        'var i = document.createElement("iframe");\ni.src = location.href;\n'
        '$("a.permalink").attr("href", location.href);\n'
    )

    assert [(flow.metadata["sink"], flow.severity.value) for flow in flows] == [
        ("iframe.src=", "info"),
        (".attr(href)", "info"),
    ]


@pytest.mark.parametrize(
    "assignment",
    [
        # fragment / query references and the same-origin components
        "a.href = location.hash;",
        "a.href = location.search;",
        "a.href = location.pathname + location.search;",
        "a.href = location.search + location.hash;",
        'a.href = location.pathname + "?tab=2";',
        'a.href = location.origin + "/account";',
        'a.href = location.protocol + "//" + location.host + "/x";',
        # literal prefixes that fix scheme and origin
        'a.href = "/items/" + new URLSearchParams(location.search).get("id");',
        'a.href = "https://example.test/?q=" + location.hash.slice(1);',
        'a.href = "#" + location.hash.slice(1);',
        'a.href = "?next=" + location.hash.slice(1);',
        'a.href = "./view/" + location.hash.slice(1);',
        "a.href = `/items/${location.hash.slice(1)}`;",
        # the current URL (or its part before "#" / "?") followed by anything
        'a.href = location.href + "#top";',
        'a.href = location.href.split("?")[0] + "?lang=" + location.hash.slice(1);',
        'a.href = new URL(location.href).origin + "/style.css";',
        'a.setAttribute("href", "#" + location.hash.slice(1));',
        'a.href += location.href;',
    ],
)
def test_url_whose_scheme_and_origin_the_page_fixes_is_not_a_dom_xss_flow(assignment: str) -> None:
    assert _flows(_ANCHOR + assignment + "\n") == []


@pytest.mark.parametrize(
    "assignment",
    [
        # the attacker controls the start of the URL (javascript: possible)
        "a.href = location.hash.slice(1);",
        "a.href = decodeURIComponent(location.hash.slice(1));",
        'a.href = new URLSearchParams(location.search).get("next");',
        "a.href = window.name;",
        "a.href = document.referrer;",
        # a prefix that leaves the scheme or the authority open
        'a.href = "/" + location.hash.slice(1);',
        'a.href = "//" + location.hash.slice(1);',
        'a.href = "https://" + location.hash.slice(1);',
        'a.href = "https://example.test" + location.hash.slice(1);',
        'a.href = "java" + location.hash.slice(1);',
        'a.href = " " + location.hash.slice(1);',
        "a.href = `${location.hash.slice(1)}/x`;",
        # a possibly empty fragment/query, an open origin or path, or a rewritten URL in front
        "a.href = location.hash + location.search.slice(1);",
        "a.href = location.origin + location.hash.slice(1);",
        "a.href = location.pathname + location.hash.slice(1);",
        'a.href = location.href.replace(/^.*#/, "");',
        'a.setAttribute("href", location.hash.slice(1));',
    ],
)
def test_attacker_controlled_url_start_stays_a_dom_xss_flow(assignment: str) -> None:
    flows = _flows(_ANCHOR + assignment + "\n")

    assert len(flows) == 1
    assert flows[0].severity.value == "high"
    assert flows[0].metadata.get("navigation_target") is None


@pytest.mark.parametrize(
    ("element", "assignment", "sink"),
    [
        ("script", "e.src = location.hash.slice(1);", "script.src="),
        ("iframe", "e.src = location.hash.slice(1);", "iframe.src="),
        ("form", "e.action = location.hash.slice(1);", "form.action="),
    ],
)
def test_other_url_properties_follow_the_same_rule(element: str, assignment: str, sink: str) -> None:
    prefix = f'var e = document.createElement("{element}");\n'
    attacker = _flows(prefix + assignment + "\n")
    fixed = _flows(prefix + assignment.replace("= ", '= "/x/" + ', 1) + "\n")

    assert [flow.metadata["sink"] for flow in attacker] == [sink]
    assert fixed == []


# ----------------------------------------------------------------------------- Z-8 (R1-19)


@pytest.mark.parametrize(
    "source",
    [
        'var url = $(location).attr("href");\n',
        'var path = $(window.location).attr("pathname");\n',
        'var path = $(document.location).attr("pathname");\n',
        'var l = location; $(l).attr("href");\n',
        'jQuery(location).attr("href");\n',
    ],
)
def test_jquery_wrapping_the_location_object_is_not_a_selector_sink(source: str) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "$(location.hash).addClass('active');\n",
        "$(location.href);\n",
        "$(decodeURIComponent(location.hash.slice(1)));\n",
        "var h = location.hash; $(h).show();\n",
    ],
)
def test_jquery_on_location_strings_stays_a_selector_sink(source: str) -> None:
    flows = _flows(source)

    assert [(flow.metadata["sink"], flow.metadata["evidence"]) for flow in flows] == [
        ("$() selector", "probable")
    ]
