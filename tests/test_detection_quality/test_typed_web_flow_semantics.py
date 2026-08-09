"""Typed Web-API source/sink and exact container-state regressions."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector


def _context(source: str) -> AnalysisContext:
    return AnalysisContext(file_url="f.js", file_hash="h", source_content=source)


def _ir(source: str, *, language_hint: str | None = None):
    parsed = parse_js(source, language_hint=language_hint)
    return parsed, build_ir(parsed.ast, "f.js", "h")


def _flows(source: str, *, language_hint: str | None = None):
    _, ir = _ir(source, language_hint=language_hint)
    return list(TaintFlowDetector().match(ir, _context(source)))


def _sink_values(source: str) -> set[str]:
    _, ir = _ir(source)
    return {
        finding.extracted_value
        for finding in DomSinkDetector().match(ir, _context(source))
    }


@pytest.mark.parametrize(
    ("source", "sink", "source_kind"),
    [
        ("frame.srcdoc=location.hash", "srcdoc=", "location"),
        (
            'document.querySelector("#out").setHTMLUnsafe(location.hash)',
            "setHTMLUnsafe()",
            "location",
        ),
        (
            "document.createRange().createContextualFragment(location.hash)",
            "createContextualFragment()",
            "location",
        ),
        ("execScript(location.hash)", "execscript()", "location"),
        (
            'React.createElement("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
            "dangerouslySetInnerHTML",
            "location",
        ),
        (
            'jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
            "dangerouslySetInnerHTML",
            "location",
        ),
        (
            'import {jsx as _jsx} from "react/jsx-runtime";'
            '_jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
            "dangerouslySetInnerHTML",
            "location",
        ),
        (
            'const runtime=require("react/jsx-runtime");'
            'runtime.jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
            "dangerouslySetInnerHTML",
            "location",
        ),
        (
            'import {createElement as h} from "react";'
            'h("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
            "dangerouslySetInnerHTML",
            "location",
        ),
        (
            'const h=require("react").createElement;'
            'h("div",{dangerouslySetInnerHTML:{__html:location.hash}})',
            "dangerouslySetInnerHTML",
            "location",
        ),
        (
            'el.innerHTML=document.querySelector("#name").value',
            "innerhtml=",
            "dom_input",
        ),
        (
            'el.innerHTML=document.getElementById("name").value',
            "innerhtml=",
            "dom_input",
        ),
        (
            "function handle(e){el.innerHTML=e.currentTarget.value}",
            "innerhtml=",
            "dom_input",
        ),
        (
            'el.innerHTML=new URLSearchParams(location.search).get("q")',
            "innerhtml=",
            "location",
        ),
        (
            'el.innerHTML=new URL(location.href).searchParams.get("q")',
            "innerhtml=",
            "location",
        ),
        (
            'window.fetch("/api").then(r=>r.text()).then(x=>el.innerHTML=x)',
            "innerhtml=",
            "ajax_response",
        ),
        (
            'const x=new XMLHttpRequest();x.open("GET","/api",false);'
            "x.send();el.innerHTML=x.responseText",
            "innerhtml=",
            "ajax_response",
        ),
        (
            'axios.request({url:"/api"}).then(r=>el.innerHTML=r.data)',
            "innerhtml=",
            "ajax_response",
        ),
        (
            'axios.put("/api",{}).then(r=>el.innerHTML=r.data)',
            "innerhtml=",
            "ajax_response",
        ),
        (
            'import client from "axios";'
            'client.request({url:"/api"}).then(r=>el.innerHTML=r.data)',
            "innerhtml=",
            "ajax_response",
        ),
        (
            'const client=require("axios");'
            'client.put("/api",{}).then(r=>el.innerHTML=r.data)',
            "innerhtml=",
            "ajax_response",
        ),
        (
            "el.innerHTML=decodeURIComponent(location.hash)",
            "innerhtml=",
            "location",
        ),
        ("el.innerHTML=atob(location.hash)", "innerhtml=", "location"),
        (
            'const key="innerHTML";el[key]=location.hash',
            "innerhtml=",
            "location",
        ),
        (
            'Reflect.set(el,"innerHTML",location.hash)',
            "innerhtml=",
            "location",
        ),
        (
            "Object.assign(el,{innerHTML:location.hash})",
            "innerhtml=",
            "location",
        ),
        (
            "const props={innerHTML:location.hash};Object.assign(el,props)",
            "innerhtml=",
            "location",
        ),
        (
            'const m=new Map();m.set("html",location.hash);'
            'el.innerHTML=m.get("html")',
            "innerhtml=",
            "location",
        ),
        (
            'const m=new Map([["html",location.hash]]);'
            'el.innerHTML=m.get("html")',
            "innerhtml=",
            "location",
        ),
    ],
)
def test_typed_web_api_recall(source: str, sink: str, source_kind: str) -> None:
    flows = _flows(source)

    assert flows
    assert any(
        flow.metadata["sink"] == sink
        and flow.metadata["source_kind"] == source_kind
        and flow.metadata["confirmed"] is True
        for flow in flows
    )


def test_xhr_event_callback_is_typed_but_not_overclaimed_as_confirmed() -> None:
    source = (
        "const x=new XMLHttpRequest();"
        "x.onload=()=>el.innerHTML=x.responseText;"
        'x.open("GET","/api");x.send()'
    )

    flows = _flows(source)

    assert flows
    assert all(flow.metadata["source_kind"] == "ajax_response" for flow in flows)
    assert all(flow.metadata["evidence"] == "probable" for flow in flows)


@pytest.mark.parametrize(
    "source",
    [
        "renderer.setHTMLUnsafe(location.hash)",
        "parser.createContextualFragment(location.hash)",
        "engine.execScript(location.hash)",
        "expression.eval(location.hash)",
        "scheduler.setTimeout(location.hash,10)",
        (
            'import setTimeout from "./scheduler";'
            "let value=location.hash;"
            "setTimeout(()=>el.innerHTML=value,10)"
        ),
        (
            "const setTimeout=scheduler.setTimeout;"
            "let value=location.hash;"
            "setTimeout(()=>el.innerHTML=value,10)"
        ),
        "$.put('/api',{}).then(r=>el.innerHTML=r.data)",
        "axios.ajax({url:'/api'}).then(r=>el.innerHTML=r.data)",
        'model.attr("src",location.hash)',
        'model.setAttribute("src",location.hash)',
        "function f(document){document.write(location.hash)}",
        "el.innerHTML=model.currentTarget.value",
        "const x=new XMLHttpRequest();el.innerHTML=x.responseText",
        (
            "function f(document){"
            'el.innerHTML=document.querySelector("#name").value}'
        ),
        (
            "class URLSearchParams{get(){return \"safe\"}}"
            "el.innerHTML=new URLSearchParams(location.hash).get('q')"
        ),
        (
            "class Map{set(){}get(){return \"safe\"}}"
            "const m=new Map();m.set('x',location.hash);el.innerHTML=m.get('x')"
        ),
        (
            "function fetch(){return Promise.resolve('safe')}"
            "fetch().then(x=>el.innerHTML=x)"
        ),
        (
            "const window={fetch(){return Promise.resolve('safe')}};"
            "window.fetch().then(x=>el.innerHTML=x)"
        ),
        (
            "const axios={put(){return Promise.resolve('safe')}};"
            "axios.put().then(x=>el.innerHTML=x)"
        ),
        (
            'import client from "./client";'
            "client.request().then(r=>el.innerHTML=r.data)"
        ),
        (
            'import {foo as client} from "axios";'
            "client.request().then(r=>el.innerHTML=r.data)"
        ),
        (
            'const client=require("axios").foo;'
            "client.request().then(r=>el.innerHTML=r.data)"
        ),
        (
            "const require=customRequire;"
            'const client=require("axios");'
            "client.request().then(r=>el.innerHTML=r.data)"
        ),
        (
            'let client=require("axios");client=custom;'
            "client.request().then(r=>el.innerHTML=r.data)"
        ),
        (
            "function decodeURIComponent(){return 'safe'}"
            "el.innerHTML=decodeURIComponent(location.hash)"
        ),
        (
            "const Reflect={set(){}};"
            'Reflect.set(el,"innerHTML",location.hash)'
        ),
        (
            "const Object={assign(){}};"
            "Object.assign(el,{innerHTML:location.hash})"
        ),
        'Reflect.set(config,"innerHTML",location.hash)',
        "Object.assign(config,{innerHTML:location.hash})",
        "{using value=location.hash;}el.innerHTML=value",
        (
            "const React={createElement(){}};"
            'React.createElement("div",{dangerouslySetInnerHTML:{'
            "__html:location.hash}})"
        ),
        (
            "function jsx(){return null}"
            'jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
        (
            'import {jsx} from "./custom";'
            'jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
        (
            'import {useMemo as jsx} from "react";'
            'jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
        (
            'const jsx=require("react").useMemo;'
            'jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
        (
            'const runtime=require("react/jsx-runtime");'
            "const require=customRequire;"
            'runtime.jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
        (
            'const jsx=require("./custom").jsx;'
            'jsx("div",{dangerouslySetInnerHTML:{__html:location.hash}})'
        ),
        (
            'import React from "react";function f(){'
            "const React={createElement(){}};"
            'React.createElement("div",{dangerouslySetInnerHTML:{'
            "__html:location.hash}})}"
        ),
        "function f(Function){new Function(location.hash)}",
    ],
)
def test_unknown_receivers_and_shadowed_intrinsics_abstain(source: str) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'const m=new Map();m.set("html",location.hash);'
            'm.set("html","safe");el.innerHTML=m.get("html")'
        ),
        (
            'const m=new Map([["html","safe"]]);'
            'el.innerHTML=m.get("html")'
        ),
        (
            'const m=new Map();m.set("html",location.hash);'
            'm.delete("html");el.innerHTML=m.get("html")'
        ),
        (
            'const m=new Map();m.set("html",location.hash);'
            'm.clear();el.innerHTML=m.get("html")'
        ),
        (
            'const m=new Map();m.set(dynamicKey,location.hash);'
            'el.innerHTML=m.get("html")'
        ),
    ],
)
def test_map_state_clean_and_unknown_key_negatives(source: str) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'import DOMPurify from "dompurify";'
            "el.innerHTML=DOMPurify.sanitize(location.hash)"
        ),
        (
            'import {sanitize} from "dompurify";'
            "el.innerHTML=sanitize(location.hash)"
        ),
        (
            'import {sanitize as clean} from "dompurify";'
            "el.innerHTML=clean(location.hash)"
        ),
        (
            'const DOMPurify=require("dompurify");'
            "el.innerHTML=DOMPurify.sanitize(location.hash)"
        ),
        (
            'const clean=require("dompurify").sanitize;'
            "el.innerHTML=clean(location.hash)"
        ),
    ],
)
def test_exact_dompurify_imports_remain_verified_sanitizers(source: str) -> None:
    assert _flows(source) == []


def test_unrelated_dompurify_export_is_not_trusted_as_a_sanitizer() -> None:
    source = (
        'import {foo as sanitize} from "dompurify";'
        "el.innerHTML=sanitize(location.hash)"
    )

    assert _flows(source)


def test_shadowed_require_does_not_create_dompurify_provenance() -> None:
    source = (
        "const require=customRequire;"
        'const DOMPurify=require("dompurify");'
        "el.innerHTML=DOMPurify.sanitize(location.hash)"
    )

    assert _flows(source)


def test_standalone_sink_projection_matches_typed_receiver_boundaries() -> None:
    positives = {
        'document.querySelector("#x").setHTMLUnsafe(payload)': "setHTMLUnsafe()",
        "document.createRange().createContextualFragment(payload)": (
            "createContextualFragment()"
        ),
        "execScript(payload)": "execScript(string)",
        'Reflect.set(el,"innerHTML",payload)': "innerHTML=",
        "Object.assign(el,{innerHTML:payload})": "innerHTML=",
        'const key="innerHTML";el[key]=payload': "innerHTML=",
        (
            'import {jsx as _jsx} from "react/jsx-runtime";'
            '_jsx("div",{dangerouslySetInnerHTML:{__html:payload}})'
        ): "dangerouslySetInnerHTML",
        (
            'const runtime=require("react/jsx-runtime");'
            'runtime.jsx("div",{dangerouslySetInnerHTML:{__html:payload}})'
        ): "dangerouslySetInnerHTML",
        (
            'import {createElement as h} from "react";'
            'h("div",{dangerouslySetInnerHTML:{__html:payload}})'
        ): "dangerouslySetInnerHTML",
    }
    for source, expected in positives.items():
        assert expected in _sink_values(source)

    negatives = [
        "renderer.setHTMLUnsafe(payload)",
        "parser.createContextualFragment(payload)",
        "engine.execScript(payload)",
        "expression.eval(payload)",
        "scheduler.setTimeout(payload,10)",
        'import setTimeout from "./scheduler";setTimeout(payload,10)',
        "setTimeout(handler.bind(this),10)",
        "function f(document){document.write(payload)}",
        'model.attr("src",payload)',
        'model.setAttribute("src",payload)',
        'const Reflect={set(){}};Reflect.set(el,"innerHTML",payload)',
        'const Object={assign(){}};Object.assign(el,{innerHTML:payload})',
        'Reflect.set(config,"innerHTML",payload)',
        "Object.assign(config,{innerHTML:payload})",
        (
            'import {jsx} from "./custom";'
            'jsx("div",{dangerouslySetInnerHTML:{__html:payload}})'
        ),
        (
            'import {useMemo as jsx} from "react";'
            'jsx("div",{dangerouslySetInnerHTML:{__html:payload}})'
        ),
        (
            "const require=customRequire;"
            'const runtime=require("react/jsx-runtime");'
            'runtime.jsx("div",{dangerouslySetInnerHTML:{__html:payload}})'
        ),
        (
            "const panel=document.querySelector('#out');"
            "function f(){const panel=renderer;panel.setHTMLUnsafe(payload)}"
        ),
        (
            "const fragmentRange=document.createRange();"
            "function f(){const fragmentRange=parser;"
            "fragmentRange.createContextualFragment(payload)}"
        ),
        "function f(Function){new Function(payload)}",
    ]
    for source in negatives:
        assert _sink_values(source) == set()


@pytest.mark.parametrize(
    ("source", "awaited"),
    [
        ("using value=location.hash;el.innerHTML=value", False),
        ("await using value=location.hash;el.innerHTML=value", True),
    ],
)
def test_using_declarations_project_and_reach_runtime_analysis(
    source: str,
    awaited: bool,
) -> None:
    parsed, _ = _ir(source, language_hint="javascript")

    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.ast is not None
    declaration = parsed.ast["body"][0]
    assert declaration["type"] == "VariableDeclaration"
    assert declaration["kind"] == "using"
    assert declaration["await"] is awaited
    assert _flows(source, language_hint="javascript")


@pytest.mark.parametrize(
    "request_expr",
    [
        'axios({url:"/api/callable"})',
        'axios.request({url:"/api/request"})',
        'axios.get("/api/get")',
        'axios.delete("/api/delete")',
        'axios.head("/api/head")',
        'axios.options("/api/options")',
        'axios.post("/api/post",{})',
        'axios.put("/api/put",{})',
        'axios.patch("/api/patch",{})',
        'axios.postForm("/api/post-form",{})',
        'axios.putForm("/api/put-form",{})',
        'axios.patchForm("/api/patch-form",{})',
    ],
)
def test_axios_callable_all_methods_and_form_aliases_are_ajax_sources(
    request_expr: str,
) -> None:
    flows = _flows(f"{request_expr}.then(response=>out.innerHTML=response.data)")

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"
    assert flows[0].metadata["confirmed"] is True


@pytest.mark.parametrize(
    "source",
    [
        (
            'import axios from "axios";'
            'axios({url:"/api/import-callable"})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            'const axiosClient=require("axios");'
            'axiosClient({url:"/api/require-callable"})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const client=axios.create();"
            'client({url:"/api/client-callable"})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const client=axios.create();"
            'client.get("/api/client-method")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            'window.axios.get("/api/host-member")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const {axios:client}=globalThis;"
            'client.post("/api/host-destructured",{})'
            ".then(response=>out.innerHTML=response.data)"
        ),
    ],
)
def test_axios_import_require_and_created_client_calls_are_ajax_sources(
    source: str,
) -> None:
    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"


@pytest.mark.parametrize(
    "source",
    [
        (
            "const request=fetch;"
            'request("/api/saved-fetch")'
            ".then(response=>response.text())"
            ".then(value=>out.innerHTML=value)"
        ),
        (
            "const request=window.fetch.bind(window);"
            'request("/api/bound-fetch")'
            ".then(response=>response.text())"
            ".then(value=>out.innerHTML=value)"
        ),
        (
            "const {fetch:request}=globalThis;"
            'request("/api/destructured-fetch")'
            ".then(response=>response.text())"
            ".then(value=>out.innerHTML=value)"
        ),
        (
            "const request=axios.get;"
            'request("/api/saved-axios")'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const request=axios.post.bind(axios);"
            'request("/api/bound-axios",{})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const {patch:request}=axios;"
            'request("/api/destructured-axios",{})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const client=axios.create();"
            "const {postForm:request}=client;"
            'request("/api/destructured-client-form",{})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const request=axios.bind(null);"
            'request({url:"/api/bound-callable"})'
            ".then(response=>out.innerHTML=response.data)"
        ),
        (
            "const client=axios.create();const request=client.bind(null);"
            'request({url:"/api/bound-client-callable"})'
            ".then(response=>out.innerHTML=response.data)"
        ),
    ],
)
def test_saved_bound_and_destructured_fetch_axios_aliases_keep_taint(
    source: str,
) -> None:
    flows = _flows(source)

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"


@pytest.mark.parametrize("member", ["response", "responseJSON", "responseText", "responseXML"])
def test_xhr_sync_direct_read_requires_native_open_then_send(member: str) -> None:
    flows = _flows(
        'const x=new XMLHttpRequest();x.open("GET","/api",false);'
        f"x.send();out.innerHTML=x.{member}"
    )

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"
    assert flows[0].metadata["confirmed"] is True


@pytest.mark.parametrize(
    "source",
    [
        "const x=new XMLHttpRequest();x.send();out.innerHTML=x.responseText",
        (
            "const x=new XMLHttpRequest();x.send();"
            'x.open("GET","/api",false);out.innerHTML=x.responseText'
        ),
        (
            'const x=new XMLHttpRequest();x.open("GET","/api");'
            "x.send();out.innerHTML=x.responseText"
        ),
        (
            'const x=new XMLHttpRequest();x.open("GET","/api",true);'
            "x.send();out.innerHTML=x.responseText"
        ),
        (
            "const x=new XMLHttpRequest();x.open=customOpen;"
            'x.open("GET","/api",false);x.send();out.innerHTML=x.responseText'
        ),
        (
            'const x=new XMLHttpRequest();x.open("GET","/api",false);'
            "x.send=customSend;x.send();out.innerHTML=x.responseText"
        ),
        (
            "window.XMLHttpRequest=CustomXHR;const x=new XMLHttpRequest();"
            'x.open("GET","/api",false);x.send();out.innerHTML=x.responseText'
        ),
        (
            "XMLHttpRequest=CustomXHR;const x=new XMLHttpRequest();"
            'x.open("GET","/api",false);x.send();out.innerHTML=x.responseText'
        ),
        (
            'const x=new XMLHttpRequest();x.open("GET","/first",false);x.send();'
            'x.open("GET","/second",false);out.innerHTML=x.responseText'
        ),
    ],
)
def test_xhr_invalid_order_async_direct_reads_and_native_kills_abstain(
    source: str,
) -> None:
    assert _flows(source) == []


@pytest.mark.parametrize(
    "handler",
    [
        'event=>out.innerHTML=event.target.responseText',
        'function(){out.innerHTML=this.responseText}',
        '()=>out.innerHTML=x.responseText',
    ],
)
def test_xhr_load_listener_seeds_exact_response_root_as_probable(handler: str) -> None:
    source = (
        "const x=new XMLHttpRequest();"
        f'x.addEventListener("load",{handler});'
        'x.open("GET","/api");x.send()'
    )

    flows = _flows(source)

    assert flows
    assert all(flow.metadata["source_kind"] == "ajax_response" for flow in flows)
    assert all(flow.metadata["evidence"] == "probable" for flow in flows)


@pytest.mark.parametrize("event_type", ["load", "loadend", "readystatechange"])
def test_xhr_supported_listener_events_expose_generic_response_as_probable(
    event_type: str,
) -> None:
    flows = _flows(
        "const x=new XMLHttpRequest();"
        f'x.addEventListener("{event_type}",()=>out.innerHTML=x.response);'
        'x.open("GET","/api");x.send()'
    )

    assert flows
    assert all(flow.metadata["source_kind"] == "ajax_response" for flow in flows)
    assert all(flow.metadata["evidence"] == "probable" for flow in flows)


def test_saved_native_xhr_constructor_retains_exact_sync_semantics() -> None:
    flows = _flows(
        "const NativeXHR=window.XMLHttpRequest;"
        "const x=new NativeXHR();"
        'x.open("GET","/api",false);x.send();'
        "out.innerHTML=x.responseText"
    )

    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "ajax_response"
    assert flows[0].metadata["confirmed"] is True


def test_xhr_removed_or_late_listener_is_not_replayed() -> None:
    assert _flows(
        "const x=new XMLHttpRequest();"
        "function render(){out.innerHTML=x.responseText}"
        'x.addEventListener("load",render);'
        'x.removeEventListener("load",render);'
        'x.open("GET","/api");x.send()'
    ) == []
    assert _flows(
        'const x=new XMLHttpRequest();x.open("GET","/api");x.send();'
        'x.addEventListener("load",()=>out.innerHTML=x.responseText)'
    ) == []
