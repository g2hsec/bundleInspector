"""WP-B: intra-file taint flows for production bundles (TNT-01..07, TNT-09, CMP-01, SHARED-02).

Each positive shape is paired with the benign look-alike that must stay silent (or keep its
previous verdict), so recall gains never trade away precision.
"""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import public_config as public_config_module
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from bundleInspector.rules.engine import RuleEngine


def _analyze(source: str) -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "wpb-taint.js", "wpb-hash")
    context = AnalysisContext(file_url="wpb-taint.js", file_hash="wpb-hash", source_content=source)
    return list(TaintFlowDetector().match(ir, context)), context


def _flows(source: str) -> list[RuleResult]:
    return _analyze(source)[0]


def _engine_findings(source: str) -> tuple[list, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "wpb-engine.js", "wpb-engine-hash")
    context = AnalysisContext(
        file_url="wpb-engine.js",
        file_hash="wpb-engine-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context), context


def _taint_events(context: AnalysisContext) -> list[dict]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "taint_detector"
    ]


# ----------------------------------------------------------------- TNT-03 / TNT-07 sources


@pytest.mark.parametrize(
    ("source", "kind", "severity"),
    [
        ("el.innerHTML=window.name", "window_name", "high"),
        ("el.innerHTML=self.name", "window_name", "high"),
        ("el.innerHTML=top.name", "window_name", "high"),
        ("el.innerHTML=parent.name", "window_name", "high"),
        ('el.innerHTML=window["name"]', "window_name", "high"),
        ("var w=window;el.innerHTML=w.name", "window_name", "high"),
        ("const {name}=window;el.innerHTML=name", "window_name", "high"),
        ('let name="x";el.innerHTML=window.name', "window_name", "high"),
        ("el.innerHTML=document.referrer", "referrer", "high"),
        ("const {referrer}=document;el.innerHTML=referrer", "referrer", "high"),
        ("el.innerHTML=String(document.referrer)", "referrer", "high"),
        ("el.innerHTML=document.cookie", "cookie", "medium"),
        ("el.innerHTML=window.document.cookie.toString()", "cookie", "medium"),
        ("el.innerHTML=document.baseURI", "location", "high"),
        ("el.innerHTML=document.URL", "location", "high"),
        ("el.innerHTML=document.documentURI", "location", "high"),
        ("el.innerHTML=history.state.msg", "history_state", "low"),
        ("el.innerHTML=window.history.state", "history_state", "low"),
    ],
)
def test_browser_sources_have_their_own_kinds(source: str, kind: str, severity: str) -> None:
    flows = _flows(source)

    assert [flow.metadata["source_kind"] for flow in flows] == [kind]
    assert flows[0].severity.value == severity
    assert flows[0].metadata["confirmed"] is True
    assert f"source:{kind}" in flows[0].tags


def test_location_label_stays_unchanged_for_url_sources() -> None:
    flows = _flows("el.innerHTML=location.hash")

    assert [flow.extracted_value for flow in flows] == ["URL/location -> innerhtml="]


@pytest.mark.parametrize(
    "source",
    [
        "function f(window){el.innerHTML=window.name}",
        "function f(top){el.innerHTML=top.name}",
        'window.name="safe";el.innerHTML=window.name',
        'self.name="safe";el.innerHTML=window.name',
        'name="safe";el.innerHTML=window.name',
        'var name="safe";el.innerHTML=window.name',
        'var w=window;w.name="safe";el.innerHTML=window.name',
        "el.innerHTML=obj.name",
        "el.innerHTML=window[key]",
        "el.innerHTML=window.parent.name",
        "function f(history){el.innerHTML=history.state}",
        "el.innerHTML=router.history.state",
        "el.innerHTML=document.Cookie",
        "function f(document){el.innerHTML=document.referrer}",
    ],
)
def test_source_look_alikes_stay_silent(source: str) -> None:
    assert _flows(source) == []


# ----------------------------------------------------------------- TNT-04 sinks


@pytest.mark.parametrize(
    ("source", "sink", "confirmed"),
    [
        (
            "var q=new URLSearchParams(location.search);var s=document.createElement(\"script\");"
            's.src=q.get("cb");document.head.appendChild(s)',
            "script.src=",
            True,
        ),
        ('document.getElementById("f").src=location.hash.slice(1)', "element.src=", False),
        ('document.getElementById("a").href=location.hash.slice(1)', "element.href=", False),
        ('var f=document.createElement("iframe");f.src=location.hash.slice(1)', "iframe.src=", True),
        ('var a=document.createElement("a");a.href=location.hash.slice(1)', "a.href=", True),
        ('document.querySelector("a.cta").href=location.hash.slice(1)', "a.href=", True),
        ("document.forms[0].action=location.hash.slice(1)", "form.action=", True),
        ("document.forms.login.action=location.hash.slice(1)", "form.action=", True),
        (
            'document.getElementsByTagName("script")[0].src=location.hash.slice(1)',
            "script.src=",
            True,
        ),
        ("document.scripts[0].src=location.hash.slice(1)", "script.src=", True),
        ('document.body.querySelector("iframe").src=location.hash.slice(1)', "iframe.src=", True),
        ('var o=document.createElement("object");o.data=location.hash.slice(1)', "object.data=", True),
        ("$(location.hash)", "$() selector", False),
        ("jQuery(location.hash)", "$() selector", False),
        ("(function($){$(location.hash)})(jQuery)", "$() selector", False),
        ("$.globalEval(location.hash.slice(1))", "$.globalEval()", True),
        ("var f=new Function(location.hash.slice(1));f()", "new Function()", True),
        ("window.open(location.hash.slice(1))", "window.open()", True),
        ("location.assign(location.hash.slice(1))", "location.assign()", True),
        (
            'document.getElementById("x").setAttribute("onmouseover",location.hash.slice(1))',
            ".setattribute(onmouseover)",
            True,
        ),
        ('$("#x").attr("onmouseover",location.hash.slice(1))', ".attr(onmouseover)", True),
    ],
)
def test_url_code_and_jquery_sinks_produce_flows(
    source: str,
    sink: str,
    confirmed: bool,
) -> None:
    flows = _flows(source)

    assert [flow.metadata["sink"] for flow in flows] == [sink]
    assert flows[0].metadata["confirmed"] is confirmed


@pytest.mark.parametrize(
    "source",
    [
        'document.getElementById("f").src=location.hash.slice(1)',
        "$(location.hash)",
    ],
)
def test_conditionally_dangerous_sinks_are_capped(source: str) -> None:
    flow = _flows(source)[0]

    assert flow.severity.value == "medium"
    assert flow.confidence.value == "low"
    assert flow.metadata["evidence"] == "probable"
    assert flow.metadata["sink_semantics"] in {"element_url_property", "jquery_selector_or_html"}


def test_link_href_is_capped_at_medium() -> None:
    flow = _flows('var l=document.createElement("link");l.href=location.hash.slice(1)')[0]

    assert flow.metadata["sink"] == "link.href="
    assert flow.severity.value == "medium"


@pytest.mark.parametrize(
    "source",
    [
        'var i=document.createElement("img");i.src=location.hash.slice(1)',
        "document.images[0].src=location.hash.slice(1)",
        # `new Image()` is an <img> (real-bundle regression: trace viewer screenshot loader)
        "var t=new Image();t.onerror=()=>{};t.src=location.href.replace(`/a`,`/b`)",
        '$("#"+location.hash.slice(1))',
        '$(".item-"+location.hash)',
        "$(`#${location.hash}`)",
        "function $(id){return document.getElementById(id)}$(location.hash)",
        "var $=document.querySelector.bind(document);$(location.hash)",
        "$(this)",
        'var s=document.createElement("script");s.src="/static/app.js"',
        'var s=document.createElement("script");s.src=location.origin+"/app.js"',
        "var s=document.createElement(\"script\");s.src=encodeURIComponent(location.hash)",
        "a.href=location.hash",
        "model.src=location.hash",
        'document.getElementById("x").title=location.hash',
        'document.getElementById("x").setAttribute("data-x",location.hash)',
        '$("#x").prop("onmouseover",location.hash.slice(1))',
        '$.globalEval("static()")',
        "custom.globalEval(location.hash)",
        'document.getElementsByTagName("script").length=location.hash',
    ],
)
def test_sink_look_alikes_stay_silent(source: str) -> None:
    assert _flows(source) == []


# ----------------------------------------------------------------- TNT-05 eval / CMP-01


_J_DOM_XSS = (
    "(function(){var q=new URLSearchParams(window.location.search);"
    'document.getElementById("search-term").innerHTML=q.get("q");'
    "var h=decodeURIComponent(location.hash.slice(1));"
    'document.querySelector(".msg").insertAdjacentHTML("beforeend",h);'
    'window.addEventListener("message",function(e){document.getElementById("w").innerHTML=e.data.html});'
    'var n=q.get("next");if(n){window.location.href=n}'
    'var c=localStorage.getItem("cfg");eval(c);'
    'var s=document.createElement("script");s.src=q.get("cb");document.head.appendChild(s);'
    "document.write(\"<img src='\"+document.referrer+\"'>\");"
    'setTimeout("run("+q.get("t")+")",10)})();'
)


def test_flows_after_an_unresolved_eval_are_surfaced_as_probable() -> None:
    flows, context = _analyze(_J_DOM_XSS)
    by_sink = {flow.metadata["sink"]: flow for flow in flows}

    assert set(by_sink) == {
        "innerhtml=",
        "insertAdjacentHTML()",
        "location.href=",
        "eval()",
        "script.src=",
        "document.write()",
        "settimeout()",
    }
    # Before the eval: unaffected.
    assert by_sink["innerhtml="].metadata["confirmed"] is True
    assert by_sink["eval()"].metadata["confirmed"] is True
    assert "provenance_assumptions" not in by_sink["eval()"].metadata
    # After the eval: never confirmed, explicit assumption, confidence capped.
    for sink in ("script.src=", "document.write()", "settimeout()"):
        flow = by_sink[sink]
        assert flow.metadata["confirmed"] is False
        assert flow.metadata["provenance_assumptions"] == ["eval_preserves_bindings"]
        assert "provenance-assumed" in flow.tags
        assert flow.confidence.value in {"medium", "low"}
    assert by_sink["document.write()"].metadata["source_kind"] == "referrer"
    events = _taint_events(context)
    assert [event["reason"] for event in events] == ["eval_source_unresolved"]
    assert events[0]["coverage_preserved"] is True


def test_eval_in_another_function_leaves_flows_confirmed() -> None:
    flows, context = _analyze(
        "function f(code){eval(code)}function g(){el.innerHTML=location.hash}f(x);g();"
    )

    assert [flow.metadata["confirmed"] for flow in flows] == [True]
    assert _taint_events(context) == []


def test_eval_free_derivation_supersedes_the_ambiguous_record() -> None:
    flows = _flows("function g(){el.innerHTML=location.hash}eval(x);g();")

    assert [flow.metadata["confirmed"] for flow in flows] == [True]
    assert "provenance_assumptions" not in flows[0].metadata


def test_eval_ambiguity_survives_a_branch_join() -> None:
    flows = _flows("if(c){eval(x)}el.innerHTML=location.hash")

    assert [flow.metadata["confirmed"] for flow in flows] == [False]
    assert flows[0].metadata["provenance_assumptions"] == ["eval_preserves_bindings"]


@pytest.mark.parametrize(
    "source",
    [
        'eval("throw 0");el.innerHTML=location.hash',
        'eval("while(true){}");el.innerHTML=location.hash',
        # a sloppy direct eval's `var` shadows `location` in the enclosing FUNCTION scope (at
        # global scope `location` is non-replaceable, so only the function form is a proof)
        'function f(){eval("var location={hash:1}");el.innerHTML=location.hash}',
    ],
)
def test_proven_eval_effects_still_remove_flows(source: str) -> None:
    assert _flows(source) == []


def test_budget_exhaustion_events_are_not_coverage_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(taint_module, "_MAX_WORK", 5)
    _, context = _analyze(";".join(f"var x{i}=location.hash" for i in range(20)))

    events = _taint_events(context)
    assert [event["reason"] for event in events] == [
        "taint_analysis_budget_exhausted",
        "taint_budget_degraded_entry_analysis",
    ]
    assert "coverage_preserved" not in events[0]
    # A 5-step budget cannot finish the degraded entries either: that loss is disclosed.
    assert events[1]["coverage_preserved"] is False
    assert events[1]["entries_truncated"] + events[1]["entries_skipped"] > 0


# ----------------------------------------------------------------- TNT-06 origin checks

_HANDLER = 'window.addEventListener("message",function(e){%s})'


@pytest.mark.parametrize(
    "body",
    [
        'if(e.origin!=="https://a.example")return;document.getElementById("w").innerHTML=e.data',
        'if("https://a.example"!==e.origin)return;el.innerHTML=e.data',
        'if(e.origin==="https://a.example"){el.innerHTML=e.data}',
        'e.origin==="https://a.example"&&(el.innerHTML=e.data)',
        'e.origin!=="https://a.example"||(el.innerHTML=e.data)',
        'e.origin==="https://a.example"?el.innerHTML=e.data:0',
        'if(e.origin!=="https://a.example"&&e.origin!=="https://b.example")return;'
        "el.innerHTML=e.data",
        'if(e.origin!=="https://a.example"||x)return;el.innerHTML=e.data',
        'if(!["https://a.example"].includes(e.origin))return;el.innerHTML=e.data',
        'var ok=["https://a.example"];if(ok.indexOf(e.origin)===-1)return;el.innerHTML=e.data',
        'if(-1===["https://a.example"].indexOf(e.origin))return;el.innerHTML=e.data',
        'const T="https://a.example:8443";if(e.origin!==T)return;el.innerHTML=e.data',
        "if(e.origin!==window.location.origin)return;el.innerHTML=e.data",
    ],
)
def test_exact_origin_guard_lowers_confidence(body: str) -> None:
    flows = _flows(_HANDLER % body)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "postmessage"
    assert flows[0].metadata["origin_checked"] is True
    assert flows[0].confidence.value == "low"
    assert flows[0].severity.value == "high"


def test_destructured_and_onmessage_handlers_recognize_guards() -> None:
    destructured = _flows(
        'window.addEventListener("message",({origin,data})=>{'
        'if(origin!=="https://a.example")return;el.innerHTML=data})'
    )
    assigned = _flows(
        'window.onmessage=function(e){if(e.origin!=="https://a.example")return;'
        "el.innerHTML=e.data}"
    )

    for flows in (destructured, assigned):
        assert [flow.metadata.get("origin_checked") for flow in flows] == [True]


@pytest.mark.parametrize(
    "body",
    [
        'document.getElementById("w").innerHTML=e.data',
        'if(e.origin.indexOf("a.example")===-1)return;el.innerHTML=e.data',
        'if(!e.origin.endsWith(".a.example"))return;el.innerHTML=e.data',
        'if(e.origin.slice(0,17)!=="https://a.example")return;el.innerHTML=e.data',
        'if(/^https:\\/\\/a\\.example$/.test(e.origin))el.innerHTML=e.data',
        'if(e.origin!=="null")return;el.innerHTML=e.data',
        'if(e.origin!=="https://a.example/path")return;el.innerHTML=e.data',
        'if(e.origin!=="https://a.example"){console.log(1)}el.innerHTML=e.data',
        'el.innerHTML=e.data;if(e.origin!=="https://a.example")return;',
        'if(e.origin!=="https://a.example"&&x)return;el.innerHTML=e.data',
        "if(isTrusted(e.origin))el.innerHTML=e.data",
        "if(e.origin===e.data.origin)el.innerHTML=e.data",
    ],
)
def test_weak_or_non_dominating_origin_checks_keep_high_confidence(body: str) -> None:
    flows = _flows(_HANDLER % body)

    assert len(flows) == 1
    assert "origin_checked" not in flows[0].metadata
    assert flows[0].confidence.value == "high"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('window.addEventListener("message",({data})=>{el.innerHTML=data})', 1),
        (_HANDLER % "var d=JSON.parse(e.data);el.innerHTML=d.html", 1),
        ('window.onmessage=function(e){el.innerHTML=e.data}', 1),
        ('fetch("/x").then(r=>r.json()).then(({html})=>{el.innerHTML=html})', 1),
        (_HANDLER % "el.innerHTML=e.data.length", 0),
        ('window.addEventListener("message",({data:{length}})=>{el.innerHTML=length})', 0),
        ("function f(JSON){el.innerHTML=JSON.parse(location.hash)}", 0),
        ('worker.onmessage=function(e){el.innerHTML=e.data}', 0),
    ],
)
def test_message_handler_shapes(source: str, expected: int) -> None:
    assert len(_flows(source)) == expected


# ----------------------------------------------------------------- TNT-01 / TNT-02 / TNT-09


@pytest.mark.parametrize(
    ("source", "assumptions"),
    [
        (
            "function Qe(){var e=(0,o.useLocation)(),t=new URLSearchParams(e.search).get(\"msg\");"
            'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:t}})}',
            ["router_hook_shape", "jsx_factory_shape_is_react"],
        ),
        (
            'function Q(){var e=(0,o.useSearchParams)(),t=e[0].get("m");'
            'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:t}})}',
            ["router_hook_shape", "jsx_factory_shape_is_react"],
        ),
        (
            "function Q(){const [sp]=(0,o.useSearchParams)();"
            'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:sp.get("m")}})}',
            ["router_hook_shape", "jsx_factory_shape_is_react"],
        ),
        (
            'import {useSearchParams} from "next/navigation";'
            'function Q(){const sp=useSearchParams();return(0,r.jsx)("div",'
            '{dangerouslySetInnerHTML:{__html:sp.get("m")}})}',
            ["jsx_factory_shape_is_react"],
        ),
        (
            'import {useLocation as ul} from "react-router-dom";'
            'function Q(){return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:ul().hash}})}',
            ["jsx_factory_shape_is_react"],
        ),
        (
            '(function(e,t,n){var r=n(85893),o=n(89250);function Q(){var e=(0,o.useLocation)();'
            'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:e.search}})}})',
            ["router_hook_shape", "jsx_factory_shape_is_react"],
        ),
        (
            "function render(_ctx){var q=new URLSearchParams(location.search).get(\"x\");"
            'return _createElementVNode("div",{innerHTML:q},null,8,["innerHTML"])}',
            ["vnode_factory_shape_is_vue"],
        ),
        (
            'const _hoisted_1=["innerHTML"];'
            'function render(_ctx){return l("div",{innerHTML:location.hash},null,8,_hoisted_1)}',
            ["vnode_factory_shape_is_vue"],
        ),
        (
            "var render=function(){var _vm=this,_c=_vm._self._c;"
            'return _c("div",{domProps:{innerHTML:_vm._s(location.hash)}})}',
            ["vue2_render_data_shape"],
        ),
    ],
)
def test_compiled_framework_flows_are_probable_with_assumptions(
    source: str,
    assumptions: list[str],
) -> None:
    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "location"
    assert flows[0].metadata["confirmed"] is False
    assert flows[0].metadata["provenance_assumptions"] == assumptions
    assert "provenance-assumed" in flows[0].tags


def test_exact_vue_import_flow_is_confirmed() -> None:
    flows = _flows('import {h} from "vue";function r(){return h("div",{innerHTML:location.hash})}')

    assert [flow.metadata["sink"] for flow in flows] == ["vnode innerHTML"]
    assert flows[0].metadata["confirmed"] is True


@pytest.mark.parametrize(
    "source",
    [
        # props, not a source
        'function Ze(e){var t=e.post;return(0,r.jsx)("div",{dangerouslySetInnerHTML:'
        "{__html:t.bodyHtml}})}",
        # local hook definition shadows the router hook
        'function useLocation(){return {search:"safe"}}function Q(){var e=useLocation();'
        'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:e.search}})}',
        # same-named hook from an unrelated module
        'import {useLocation} from "./geo";function Q(){var e=useLocation();'
        'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:e.search}})}',
        # a router location is URL data, not a navigable Location object
        "function Q(){var e=(0,o.useLocation)();e.href=location.hash}",
        # app-controlled router state is not URL data
        "function Q(){var e=(0,o.useLocation)();el.innerHTML=e.state}",
        'import {h} from "./custom";function r(){return h("div",{innerHTML:location.hash})}',
        'function r(h){return h("div",{innerHTML:location.hash})}',
        'var _c=function(t,d){};_c("div",{domProps:{innerHTML:location.hash}})',
        'var render=function(){var t=other;return e("div",{domProps:{innerHTML:t._s(location.hash)}})}',
        'const _hoisted_1=["textContent"];function render(_ctx){return l("div",{innerHTML:location.hash},null,8,_hoisted_1)}',
        'function Q(){return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:"<b>x</b>"}})}',
        'function shadow(React){React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}})}',
        # a DOM API call on a browser host object is not a JSX factory
        'document.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
    ],
)
def test_framework_look_alikes_stay_silent(source: str) -> None:
    assert _flows(source) == []


# ----------------------------------------------------------------- end-to-end (RuleEngine)


def test_compiled_react_bundle_reports_both_sinks_and_the_router_flow() -> None:
    source = (
        'function Ze(e){var t=e.post;return(0,r.jsx)("div",{className:"post-body",'
        "dangerouslySetInnerHTML:{__html:t.bodyHtml}})}"
        "function Qe(){var e=(0,o.useLocation)(),t=new URLSearchParams(e.search).get(\"msg\");"
        'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:t}})}'
    )
    findings, _context = _engine_findings(source)
    sinks = [f for f in findings if f.value_type == "dom_html_sink"]
    flows = [f for f in findings if f.value_type == "taint_flow"]

    assert [f.extracted_value for f in sinks] == ["dangerouslySetInnerHTML"] * 2
    assert [f.extracted_value for f in flows] == ["URL/location -> dangerouslySetInnerHTML"]


def test_dom_negative_bundle_has_no_flows() -> None:
    source = (
        "(function(){var q=new URLSearchParams(location.search);"
        'document.getElementById("a").textContent=q.get("q");'
        'document.getElementById("b").innerHTML="<b>Welcome</b>";'
        'document.getElementById("c").innerHTML=DOMPurify.sanitize(q.get("q"));'
        'var n=encodeURIComponent(q.get("x"));document.getElementById("d").setAttribute("data-x",n);'
        'var safe=parseInt(q.get("p"),10);document.getElementById("e").innerHTML=safe;'
        'window.addEventListener("message",function(e){if(e.origin!=="https://trusted.example.com")'
        'return;document.getElementById("f").textContent=e.data})})();'
    )
    findings, _context = _engine_findings(source)

    assert [f for f in findings if f.value_type == "taint_flow"] == []


# ----------------------------------------------------------------- SHARED-02 large files

# One top-level statement whose evaluation alone exceeds the (patched) step budget.
_BUDGET_HOG = "var hog=(" + ",".join("0" for _ in range(600)) + ");\n"


def _degraded_event(context: AnalysisContext) -> dict:
    events = [
        event
        for event in _taint_events(context)
        if event["reason"] == "taint_budget_degraded_entry_analysis"
    ]
    assert len(events) == 1
    return events[0]


def _small_budget(patch: pytest.MonkeyPatch) -> None:
    patch.setattr(taint_module, "_MAX_WORK", 400)
    patch.setattr(taint_module, "_DEGRADED_ENTRY_BUDGET_DIVISOR", 4)


def test_exhausted_budget_degrades_unreached_entries_instead_of_erasing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        _BUDGET_HOG
        + "var h=location.hash;\n"
        + 'document.getElementById("a").innerHTML=h;\n'
        + 'function dormant(){document.getElementById("b").innerHTML=location.search}\n'
    )
    unbounded = _flows(source)
    with monkeypatch.context() as patch:
        _small_budget(patch)
        flows, context = _analyze(source)

    expected = [(3, "URL/location -> innerhtml="), (4, "URL/location -> innerhtml=")]
    assert sorted((flow.line, flow.extracted_value) for flow in unbounded) == expected
    assert all(flow.metadata["confirmed"] is True for flow in unbounded)
    # The same flows survive the exhausted budget, but only as probable.
    assert sorted((flow.line, flow.extracted_value) for flow in flows) == expected
    assert all(flow.metadata["confirmed"] is False for flow in flows)
    assert all(flow.metadata["evidence"] == "probable" for flow in flows)
    assert all(flow.metadata["analysis_incomplete"] is True for flow in flows)
    reasons = [event["reason"] for event in _taint_events(context)]
    assert reasons == ["taint_analysis_budget_exhausted", "taint_budget_degraded_entry_analysis"]
    degraded = _degraded_event(context)
    # three unstarted top-level statements plus the never-analyzed dormant function
    assert degraded["entries_pending"] == 4
    assert degraded["entries_analyzed"] == 4
    assert degraded["entries_truncated"] == 0
    assert degraded["entries_skipped"] == 0
    assert degraded["coverage_preserved"] is True


def test_degraded_entries_keep_benign_negatives_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    _small_budget(monkeypatch)
    source = (
        _BUDGET_HOG
        + "var t=location.hash;document.body.textContent=t;\n"
        + 'document.getElementById("c").innerHTML=DOMPurify.sanitize(location.hash);\n'
        + 'function quiet(){document.getElementById("d").textContent=location.search}\n'
        + 'function clean(){document.getElementById("e").innerHTML="<b>static</b>"}\n'
    )
    flows, context = _analyze(source)

    assert flows == []
    degraded = _degraded_event(context)
    assert degraded["entries_truncated"] == 0
    assert degraded["entries_skipped"] == 0


def test_degraded_top_level_never_reaches_proven_unreachable_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _small_budget(monkeypatch)
    source = (
        _BUDGET_HOG
        + 'document.getElementById("r").innerHTML=location.hash;\n'
        + 'throw new Error("stop");\n'
        + 'document.getElementById("u").innerHTML=location.hash;\n'
    )
    flows, context = _analyze(source)

    assert [flow.line for flow in flows] == [2]
    # the sink statement and the throw are degraded entries; the statement after it is not
    assert _degraded_event(context)["entries_pending"] == 2


def test_degraded_total_budget_exhaustion_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(taint_module, "_MAX_WORK", 60)
    monkeypatch.setattr(taint_module, "_DEGRADED_ENTRY_BUDGET_DIVISOR", 2)
    source = _BUDGET_HOG + "".join(
        f'function d{index}(){{document.getElementById("x{index}").innerHTML=location.hash}}\n'
        for index in range(12)
    )
    flows, context = _analyze(source)

    degraded = _degraded_event(context)
    assert degraded["entries_skipped"] > 0
    assert degraded["coverage_preserved"] is False
    assert degraded["entries_analyzed"] + degraded["entries_skipped"] == degraded["entries_pending"]
    # the entries that fit the bounded budget are still surfaced
    assert flows
    assert all(flow.metadata["evidence"] == "probable" for flow in flows)


def test_recursion_in_one_degraded_entry_never_erases_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _small_budget(monkeypatch)
    original = TaintFlowDetector._run_dormant_entry

    def exploding_entry(self: TaintFlowDetector, fnode: dict, stable_event_env: dict) -> None:
        if (fnode.get("id") or {}).get("name") == "explodes":
            raise RecursionError("simulated pathological entry")
        original(self, fnode, stable_event_env)

    monkeypatch.setattr(TaintFlowDetector, "_run_dormant_entry", exploding_entry)
    source = (
        'document.getElementById("first").innerHTML=location.hash;\n'
        + _BUDGET_HOG
        + 'function explodes(){document.getElementById("e").innerHTML=location.hash}\n'
        + 'function survives(){document.getElementById("s").innerHTML=location.search}\n'
    )
    flows, context = _analyze(source)

    # the primary-pass flow (line 1) and the other degraded entry survive
    assert sorted(flow.line for flow in flows) == [1, 4]
    assert "taint_analysis_recursion_error" not in [event["reason"] for event in _taint_events(context)]
    degraded = _degraded_event(context)
    assert degraded["entries_recursion_limited"] == 1
    assert degraded["entries_truncated"] >= 1
    assert degraded["coverage_preserved"] is False


def test_env_budget_stops_the_primary_pass_and_degrades(monkeypatch: pytest.MonkeyPatch) -> None:
    branches = "".join(f'if(x==="v{index}"){{x="w{index}"}}' for index in range(30))
    source = (
        f"(function(){{var x=location.hash;{branches}}})();\n"
        + 'function late(){document.getElementById("d").innerHTML=location.search}\n'
    )
    unbounded = _flows(source)
    with monkeypatch.context() as patch:
        patch.setattr(taint_module, "_MAX_ENV_WORK", 40)
        flows, context = _analyze(source)

    assert [(flow.line, flow.metadata["evidence"]) for flow in unbounded] == [(2, "confirmed")]
    assert [(flow.line, flow.metadata["evidence"]) for flow in flows] == [(2, "probable")]
    budget = next(
        event
        for event in _taint_events(context)
        if event["reason"] == "taint_analysis_budget_exhausted"
    )
    assert budget["env_work_cap_hit"] is True
    assert budget["max_env_work"] == 40
    assert _degraded_event(context)["entries_analyzed"] >= 1


def test_budget_limited_source_binding_keeps_flows_confirmable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)
    flows, context = _analyze("let value=location.hash;el.innerHTML=value;")

    # The public verifier keeps the parser-sealed binding valid (degraded). The taint analysis
    # itself is complete, so the straight-line flow is confirmed; the only disclosure is the
    # verifier's own coverage-preserving cap event.
    assert [(flow.extracted_value, flow.metadata["confirmed"]) for flow in flows] == [
        ("URL/location -> innerhtml=", True)
    ]
    assert flows[0].metadata["evidence"] == "confirmed"
    assert "analysis_incomplete" not in flows[0].metadata
    assert _taint_events(context) == []
    binding_events = [
        (event["component"], event["reason"], event.get("coverage_preserved"))
        for event in context.metadata.get("analysis_incomplete", [])
    ]
    assert binding_events == [("public_config_detector", "ast_node_cap", True)]


def test_budget_limited_binding_without_flows_records_no_taint_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)
    flows, context = _analyze("let value=location.hash;console.log(value);")

    assert flows == []
    assert _taint_events(context) == []


def test_disproven_source_binding_stays_silent_even_on_a_tiny_verifier_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)
    source = "let value=location.hash;el.innerHTML=value;"
    stale = source.replace("hash", "path")
    assert len(stale) == len(source)
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "wpb-taint.js", "wpb-hash")
    context = AnalysisContext(file_url="wpb-taint.js", file_hash="wpb-hash", source_content=stale)

    assert list(TaintFlowDetector().match(ir, context)) == []
    assert _taint_events(context) == []
