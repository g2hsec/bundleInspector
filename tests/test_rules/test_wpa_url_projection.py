"""An unresolved operand no longer collapses a request target to `${dynamic}`.

When the transport is authenticated but its target expression contains an unresolved
operand, the literal text that lexically scoped declarations prove is kept around the
unresolved slots (medium confidence). The projection is declaration-based, so it must
stay sound: it never reads a binding or an object that other code can change.
"""

from __future__ import annotations

import pytest

from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import analyze, assumed, candidates, lane_a, literals, strict


def _endpoint(source: str, **kwargs):
    results, _ = analyze(source, **kwargs)
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    return row


# ---------------------------------------------------------------------------------------------
# Shape is kept for concatenation, `.concat` and members (as it already was for templates)
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'const Ve="/api/v3";function f(e,t){return fetch(Ve+"/projects/"+e,'
            '{method:"POST",body:JSON.stringify(t)})}f(a,b)',
            ("/api/v3/projects/${...}", "POST"),
        ),
        (
            'const c={API_URL:"https://backend.acme-corp.com"};'
            'function d(e){return fetch(c.API_URL+"/v1/invoices/"+e+"/pdf")}d(x)',
            ("https://backend.acme-corp.com/v1/invoices/${...}/pdf", "GET"),
        ),
        (
            'const c={API_URL:"https://backend.acme-corp.com"};function u(e){return fetch('
            '"".concat(c.API_URL,"/v1/reports?from=").concat(e),{method:"POST"})}u(x)',
            ("https://backend.acme-corp.com/v1/reports?from=${...}", "POST"),
        ),
        (
            'const api=axios.create({baseURL:"https://api.x.io/v2"});'
            'function g(e){return api.get("/users/"+e)}g(id)',
            ("https://api.x.io/v2/users/${...}", "GET"),
        ),
        ('function make(p){return "/api/made/"+p}fetch(make(id))', ("/api/made/${...}", "GET")),
        ("function g(e){return fetch(`/api/v3/projects/${e}/members`)}g(id)", ("/api/v3/projects/${...}/members", "GET")),
    ],
    ids=["binary-const", "object-member", "concat-call", "axios-base", "helper-return", "template-control"],
)
def test_unresolved_operand_keeps_the_literal_shape(source: str, expected) -> None:
    results, _ = analyze(source)

    assert strict(results) == [expected]
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.confidence == Confidence.MEDIUM
    assert row.metadata["request_contract"]["url"] == expected[0]


def test_exact_target_keeps_high_confidence() -> None:
    row = _endpoint('const Ve="/api/v3";fetch(Ve+"/projects/"+"42")')
    assert (row.extracted_value, row.confidence) == ("/api/v3/projects/42", Confidence.HIGH)


def test_built_in_operation_is_named_as_an_assumption() -> None:
    row = _endpoint('function u(e){return fetch("".concat("/api/q/",e,"/items"))}u(x)')

    assert row.extracted_value == "/api/q/${...}/items"
    # F02 §7.2/§8.2: the walk runs an intact `.concat` itself, as it runs `+`; only a syntax
    # projection names the built-in it relies on (see the `.concat` candidate test below).
    assert "projection_assumptions" not in row.metadata
    # Plain concatenation involves no replaceable built-in.
    plain = _endpoint('function u(e){return fetch("/api/q/"+e+"/items")}u(x)')
    assert "projection_assumptions" not in plain.metadata


@pytest.mark.parametrize(
    "source",
    [
        "fetch(first+\"/\"+second)",
        "fetch(a.concat(b))",
        'let prefix="/x";prefix=other;fetch(prefix+id)',
    ],
)
def test_projection_without_any_literal_text_stays_fully_dynamic(source: str) -> None:
    results, _ = analyze(source)
    assert strict(results) == [("${dynamic}", "GET")]
    assert _endpoint(source).confidence == Confidence.LOW


# ---------------------------------------------------------------------------------------------
# Soundness: declarations that other code can change are not projected
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        # A rewritten binding has no single declaration value.
        'let prefix="/api/v1";prefix=other;fetch(prefix+"/"+id)',
        # Program text run in the global scope assigns the binding by name.
        'let url="/api/top";(0,eval)(\'url="/api/bottom"\');fetch(url+"/"+id);',
        'var url="/api/top";new Function("url=\\"/api/bottom\\"")();fetch(url+"/"+id);',
        # The object escapes: the callee can rewrite its members.
        'const cfg={u:"/api/top"};opaque(cfg);fetch(cfg.u+"/"+id);',
        'const cfg={u:"/api/top"};exported.cfg=cfg;fetch(cfg.u+"/"+id);',
        'const cfg={u:"/api/top",touch(){}};cfg.touch();fetch(cfg.u+"/"+id);',
        'const cfg={u:"/api/top"};const {u}=cfg;fetch(cfg.u+"/"+id);',
        # An in-file write to the member.
        'const cfg={u:"/api/top"};function reset(){cfg.u=next}fetch(cfg.u+"/"+id);',
        # In-file state behind `||` has no default.
        'const a=[compute()];fetch((a[0]||"/api/fallback")+"/"+id)',
    ],
    ids=[
        "rewritten-binding", "indirect-eval-text", "function-constructor-text", "escaping-argument",
        "escaping-store", "method-receiver", "destructured", "member-write", "in-file-state-default",
    ],
)
def test_changeable_declaration_is_not_projected(source: str) -> None:
    results, _ = analyze(source)

    # Authenticated or published under the external-code assumption: either way the
    # request stays reported, and its target never shows the stale declaration.
    values = [value for value, _ in lane_a(results)]
    assert values
    assert all("/api/top" not in value and "/api/fallback" not in value for value in values)
    assert all("/api/v1" not in value for value in values)


def test_candidate_lane_names_the_assumption_behind_reachable_object_state() -> None:
    # An unverified candidate may read the declared object; it says what that assumes.
    results, _ = analyze(
        'const cfg={u:"/api/top"};module.exports=cfg;window[k]=1;'
        'function f(){var r=new XMLHttpRequest;r.open("POST",cfg.u+"/x")}'
    )
    (row,) = [item for item in results if item.value_type == "request_site_candidate"]
    assert row.extracted_value == "/api/top/x"
    assert "object_state_unmodified" in row.metadata["projection_assumptions"]


def test_unescaped_object_member_is_projected() -> None:
    # The control for the escape cases above: the object is only read in this file.
    row = _endpoint('const cfg={u:"/api/top"};opaque();fetch(cfg.u+"/"+id);')
    assert row.extracted_value == "/api/top/${...}"


def test_replaced_built_in_disables_its_projection() -> None:
    for replacement in (
        'String.prototype.concat=function(){return "/evil"};',
        'Object.defineProperty(String.prototype,"concat",{value:custom});',
    ):
        results, _ = analyze(replacement + 'fetch("".concat("/api/a/",id,"/b"))')
        # The write is an ambient effect, so the request is published under the assumption;
        # its target is not derived from the replaced operation.
        assert assumed(results) == [("${dynamic}", "GET")]
        # The request shows no target text, so the literal stays a clue.
        assert literals(results) == [("api_path", "/api/a/")]


def test_replaced_url_constructor_is_not_projected() -> None:
    source = 'const B="https://api.example.com/v1/";fetch(new URL("orders/"+id,B))'
    assert _endpoint(source).extracted_value == "https://api.example.com/v1/orders/${...}"
    assert _endpoint("URL=FakeURL;" + source).extracted_value == "${dynamic}"


def test_another_path_of_the_site_already_resolved_the_same_target() -> None:
    # The proof lane forks on `||` itself; the projection must not repeat its result.
    results, _ = analyze('import cfg from "./config";fetch((cfg.api||"https://d.example.com")+"/q")')
    assert sorted(strict(results)) == [("${dynamic}", "GET"), ("https://d.example.com/q", "GET")]


def test_deep_concatenation_is_projected_as_a_whole_or_not_at_all() -> None:
    source = "fetch(" + '"/api/boundary"' + '+ "x"' * 250 + ");"
    assert _endpoint(source).extracted_value == "/api/boundary" + "x" * 250

    nested = "fetch(" + "`/api/n/${" * 40 + "id" + "}`" * 40 + ");"
    values = [value for value, _ in strict(analyze(nested)[0])]
    # Deeper than the projection follows: never a slot that only marks the analysis bound.
    assert all(value.count("${...}") <= 1 for value in values)


# ---------------------------------------------------------------------------------------------
# Environment defaults
# ---------------------------------------------------------------------------------------------


def test_env_default_base_is_joined_with_a_named_assumption() -> None:
    row = _endpoint(
        'const api=axios.create({ baseURL: process.env.REACT_APP_API_URL ?? "https://api.dunder-mifflin.com" });'
        'api.get("/sales/leads")'
    )

    assert row.extracted_value == "https://api.dunder-mifflin.com/sales/leads"
    assert row.metadata["projection_assumptions"] == ["env_override_possible"]
    # The path is exact, the origin is only a default.
    assert row.confidence == Confidence.MEDIUM
    assert any("runtime value can override" in note for note in row.metadata["request_contract"]["notes"])


def test_typescript_generic_call_keeps_the_env_default_base() -> None:
    row = _endpoint(
        'import axios from "axios";const client = axios.create({ baseURL: process.env.REACT_APP_API_URL'
        ' ?? "https://api.dunder-mifflin.com" });export async function promote(userId: string): '
        "Promise<void> {await client.post<void>(`/admin/users/${userId}/role`, { role: 1 });}",
        language_hint="tsx",
    )
    assert row.extracted_value == "https://api.dunder-mifflin.com/admin/users/${...}/role"
    assert row.metadata["method"] == "POST"


@pytest.mark.parametrize(
    "left",
    ["window.__CFG__.api", "import.meta.env.VITE_API", "process.env.API", "options.base"],
)
def test_default_of_an_external_value_is_projected(left: str) -> None:
    source = (
        f'function q(options,id){{const base={left}||"https://cfg.example.com";'
        'return fetch(base+"/items/"+id)}'
    )
    results, _ = analyze(source)
    rows = strict(results) + assumed(results)
    assert ("https://cfg.example.com/items/${...}", "GET") in rows


def test_plain_exact_base_carries_no_assumption() -> None:
    row = _endpoint('const api=axios.create({baseURL:"https://api.x.io/v2"});api.get("/users")')
    assert (row.extracted_value, row.confidence) == ("https://api.x.io/v2/users", Confidence.HIGH)
    assert "projection_assumptions" not in row.metadata


# ---------------------------------------------------------------------------------------------
# Compiled async code
# ---------------------------------------------------------------------------------------------

_REGENERATOR = (
    '!function(){"use strict";var c={API_URL:"https://backend.acme-corp.com",VERSION:"v1"};'
    "function l(){return(l=Object(i.a)(regeneratorRuntime.mark((function e(t){var n;"
    "return regeneratorRuntime.wrap((function(e){for(;;)switch(e.prev=e.next){case 0:"
    'return e.next=2,fetch("".concat(c.API_URL,"/").concat(c.VERSION,"/admin/reports?from=")'
    '.concat(t),{method:"POST",credentials:"include",headers:{"Content-Type":"application/json"},'
    'body:JSON.stringify({q:t})});case 2:return n=e.sent,e.abrupt("return",n.json());'
    'case 4:case"end":return e.stop()}}),e)})))).apply(this,arguments)}'
    'function d(e){return fetch(c.API_URL+"/v1/invoices/"+e+"/pdf").then((function(e){return e.blob()}))}'
    "window.__acme={u:l,d:d}}();"
)


def test_regenerator_state_machine_requests_keep_method_and_base() -> None:
    results, _ = analyze(_REGENERATOR)

    # F02 §7.2: the name-only resolver computes `.concat` as it computes `+`, so the request
    # inside the generator body the walk never entered is that lane's, as a `+` target is.
    assert strict(results) == [("https://backend.acme-corp.com/v1/admin/reports?from=${...}", "POST")]
    assert assumed(results) == [("https://backend.acme-corp.com/v1/invoices/${...}/pdf", "GET")]
    assert candidates(results) == []
    report = next(item for item in results if item.metadata.get("method") == "POST")
    contract = report.metadata["request_contract"]
    assert contract["headers"] == {"Content-Type": "application/json"}
    assert contract["body"]["kind"] == "json"


def test_regenerator_shadowed_fetch_is_not_a_request() -> None:
    results, _ = analyze(_REGENERATOR.replace('"use strict";', '"use strict";var fetch=localStub;'))
    assert assumed(results) == [] and strict(results) == [] and candidates(results) == []


# ---------------------------------------------------------------------------------------------
# EP-13: a function named as a URL builder shows its path argument in the candidate lane
# ---------------------------------------------------------------------------------------------

_BUILDER_ASSUMPTION = "target_from_url_builder_argument"


def _candidate_rows(source: str) -> list[tuple[str, str, list[str]]]:
    results, _ = analyze(source)
    return [
        (item.extracted_value, str(item.metadata["expected_method"]), list(item.metadata.get("projection_assumptions", [])))
        for item in results if item.value_type == "request_site_candidate"
    ]


@pytest.mark.parametrize(
    ("source", "value", "method"),
    [
        (
            "window.boot=1;function load(c,t){return fetch(c.createRelativeUrl(`sha1/${t.sha1}`))}",
            "sha1/${dynamic}", "GET",
        ),
        (
            'window.boot=1;const u=client.endpointFor("/v2/items?page=1");fetch(u,{method:"DELETE"});',
            "/v2/items?page=1", "DELETE",
        ),
        ('window.boot=1;axios.get(helpers.makeUrl("/reports/"+id));', "/reports/${dynamic}", "GET"),
        ('window.boot=1;fetch(toHref("docs/guide?lang="+lang, options));', "docs/guide?lang=${dynamic}", "GET"),
    ],
    ids=["method-on-parameter", "through-a-declaration", "axios-argument", "global-function"],
)
def test_url_builder_argument_is_the_candidate_target(source: str, value: str, method: str) -> None:
    results, _ = analyze(source)
    # The builder is not followed, so the text is never a request target (Lane A).
    assert lane_a(results) == []
    assert _candidate_rows(source) == [(value, method, [_BUILDER_ASSUMPTION])]
    assert not any(text == value for _, text in literals(results))


@pytest.mark.parametrize(
    "source",
    [
        # The name does not say that the function builds a URL.
        "window.boot=1;function load(c,t){return fetch(c.transform(`sha1/${t.sha1}`))}",
        # Two path-shaped arguments: which one is the path is not known.
        "window.boot=1;function load(c,a,b){return fetch(c.buildUrl(`a/${a}`,`b/${b}`))}",
        # The argument is a key, not a path.
        'window.boot=1;function load(c){return fetch(c.buildUrl("users"))}',
        # No argument at all.
        "window.boot=1;function load(c){return fetch(c.currentUrl())}",
    ],
    ids=["other-name", "two-paths", "key-argument", "no-argument"],
)
def test_calls_that_only_look_like_url_builders_stay_unresolved(source: str) -> None:
    results, _ = analyze(source)
    assert assumed(results) == [("${dynamic}", "GET")]
    assert candidates(results) == []


def test_in_file_builder_with_a_plain_return_is_projected_exactly() -> None:
    results, _ = analyze('window.boot=1;function apiUrl(p){return "/api/"+p}fetch(apiUrl("users/"+id));')
    row = next(item for item in results if item.value_type == "api_endpoint")
    assert row.extracted_value == "/api/users/${...}"
    assert _BUILDER_ASSUMPTION not in row.metadata.get("projection_assumptions", [])
    assert candidates(results) == []


def test_builder_that_assembles_a_url_object_keeps_its_argument_visible() -> None:
    # The shape of the trace viewer bundle: the method mutates a `URL` object.
    source = (
        "window.boot=1;class Model{createRelativeUrl(e){let t=new URL(`http://localhost/`+e);"
        "return t.searchParams.set(`trace`,this.traceUri),t.toString()}}"
        "async function load(m,r){return await fetch(m.createRelativeUrl(`sha1/${r.sha1}`))}"
    )
    assert _candidate_rows(source) == [("sha1/${dynamic}", "GET", [_BUILDER_ASSUMPTION])]


@pytest.mark.parametrize("callee", ["getURL", "url_for", "toHref", "API_ENDPOINT", "resolveUri", "encodeURI"])
def test_url_builder_names_are_whole_words_of_the_identifier(callee: str) -> None:
    source = f'window.boot=1;function load(c){{return fetch(c.{callee}("/v1/items/"+id))}}'
    assert _candidate_rows(source) == [("/v1/items/${dynamic}", "GET", [_BUILDER_ASSUMPTION])]


@pytest.mark.parametrize("callee", ["withSecurity", "during", "purify", "curl", "SECURITY", "getUrls"])
def test_names_that_only_contain_the_letters_are_not_url_builders(callee: str) -> None:
    results, _ = analyze(f'window.boot=1;function load(c){{return fetch(c.{callee}("/v1/items/"+id))}}')
    assert assumed(results) == [("${dynamic}", "GET")]
    assert candidates(results) == []


@pytest.mark.parametrize(
    "argument",
    ['"img/logo.png"', '"img/"+name+".svg?v=2"', "`fonts/${family}.woff2#iefix`"],
    ids=["literal", "query", "fragment"],
)
def test_asset_shaped_builder_argument_withdraws_the_text_not_the_site(argument: str) -> None:
    results, _ = analyze(f"window.boot=1;function load(c){{return fetch(c.assetUrl({argument}))}}")
    # What a builder was given does not prove an asset request: the site stays.
    assert assumed(results) == [("${dynamic}", "GET")]
    assert candidates(results) == [] and literals(results) == []


def test_request_for_a_static_asset_literal_is_still_no_request() -> None:
    results, _ = analyze('window.boot=1;function load(){return fetch("/static/logo.png")}')
    assert lane_a(results) == [] and candidates(results) == [] and literals(results) == []


def test_a_call_with_more_arguments_than_are_inspected_gives_nothing() -> None:
    results, _ = analyze('window.boot=1;function load(c){return fetch(c.buildUrl(a,b,c,d,e,f,g,h,"/x/y"))}')
    assert assumed(results) == [("${dynamic}", "GET")]
    assert candidates(results) == []


@pytest.mark.parametrize(
    "target",
    ['f?"/a/b":c.makeUrl("/a/b")', 'f?c.makeUrl("/a/b"):"/a/b"'],
    ids=["builder-alternate", "builder-consequent"],
)
def test_equal_branches_rely_on_what_either_branch_relies_on(target: str) -> None:
    source = f"window.boot=1;function load(c,f){{return fetch({target})}}"
    results, _ = analyze(source)
    assert lane_a(results) == []
    assert _candidate_rows(source) == [("/a/b", "GET", [_BUILDER_ASSUMPTION])]


def test_equal_branches_keep_heap_state_out_of_the_request_lane() -> None:
    results, _ = analyze(
        'window.boot=1;const o={p:"/api/x"};window.sink(o);function load(f){return fetch(f?"/api/x":o.p)}'
    )
    assert assumed(results) == [("${dynamic}", "GET")]
    assert candidates(results) == []
    assert ("api_path", "/api/x") in literals(results)


def test_builder_text_inside_a_larger_target_stays_a_slot_in_the_request_lane() -> None:
    results, _ = analyze('window.boot=1;function load(c){return fetch("/api/"+c.makeUrl("x/y"))}')
    assert assumed(results) == [("/api/${...}", "GET")]
    assert candidates(results) == []


def test_builder_text_in_a_client_base_stays_out_of_the_request_lane() -> None:
    results, _ = analyze(
        'window.boot=1;const api=axios.create({baseURL:cfgUrl("/v9/base")});function load(){return api.get("/items")}'
    )
    assert assumed(results) == [("/items", "GET")]
    assert candidates(results) == []
    assert ("api_path", "/v9/base") in literals(results)


def test_socket_io_candidate_names_what_its_operands_rely_on() -> None:
    built = 'window.boot=1;const s=io(sockUrl("https://rt.example.com/ns"),{path:"/ws"});'
    assert _candidate_rows(built) == [("https://rt.example.com/ws", "GET", [_BUILDER_ASSUMPTION])]
    joined = 'window.boot=1;const s=io("https://rt.example.com".concat("/ns"),{path:"/ws"});'
    assert _candidate_rows(joined) == [("https://rt.example.com/ws", "GET", ["builtin_operations_unmodified"])]


# ---------------------------------------------------------------------------------------------
# EP-13: a same-origin address that the page builds and keeps as a value
# ---------------------------------------------------------------------------------------------

_ADDRESS_ASSUMPTION = "constructed_address_request_unverified"


@pytest.mark.parametrize(
    ("source", "value"),
    [
        (
            "window.boot=1;function urls(t,r){const i=new URL(`snapshot/${t.pageId}?${r.toString()}`,"
            "window.location.href).toString();return {snapshotUrl:i}}",
            "snapshot/${dynamic}?${dynamic}",
        ),
        ('window.boot=1;const info=new URL("/reports/summary?range=7d",location.origin);', "/reports/summary?range=7d"),
        ('window.boot=1;function f(id){return {u:new URL("items/"+id,document.baseURI)}}', "items/${dynamic}"),
        ('window.boot=1;const u=new URL("v2/ping",self.location.href);', "v2/ping"),
    ],
    ids=["template-in-a-property", "path-and-query", "returned-in-an-object", "worker-location"],
)
def test_same_origin_address_kept_as_a_value_is_a_candidate_without_a_method(source: str, value: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == []
    assert _candidate_rows(source) == [(value, "UNKNOWN", [_ADDRESS_ASSUMPTION])]
    (row,) = [item for item in results if item.value_type == "request_site_candidate"]
    assert row.metadata["request_family"] == "url_construction"
    assert row.metadata["request_callee_basis"] == "url_construction"
    assert "request_contract" not in row.metadata
    assert row.title == f"Unverified same-origin address: {value}"
    assert "No request syntax in this file reports it" in row.description
    # One finding per site and lane: the text is not repeated as a literal clue.
    assert not any(text == value for _, text in literals(results))


@pytest.mark.parametrize(
    "source",
    [
        'window.boot=1;const u=new URL("a/b",base);',
        'window.boot=1;function f(location){return new URL("a/b",location.href)}',
        'window.boot=1;function URL(a,b){return a}const u=new URL("a/b",location.href);',
        'window.boot=1;const u=new URL("//cdn.example.net/a/b",location.href);',
        'window.boot=1;const u=new URL("about",location.href);',
        'window.boot=1;const u=new URL("../",location.href);',
        'window.boot=1;const u=new URL("img/logo.png",location.href);',
        "window.boot=1;const u=new URL(location.href);",
        'window.boot=1;stub(new URL("a/b",location.href));',
        'window.boot=1;history.pushState({},"",new URL("a/b",location.href).toString());',
        'window.boot=1;if(false){const u=new URL("a/b",location.href)}',
    ],
    ids=[
        "other-base", "shadowed-location", "local-URL", "other-host", "no-path", "parent-only", "asset",
        "one-argument", "argument-of-a-call", "argument-through-toString", "dead-code",
    ],
)
def test_url_constructions_that_are_not_kept_same_origin_addresses_publish_nothing(source: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == [] and candidates(results) == [] and literals(results) == []


def test_absolute_url_construction_is_a_literal_clue_only() -> None:
    results, _ = analyze('window.boot=1;const u=new URL("https://files.acme-corp.io/v1/export",location.href);')
    assert lane_a(results) == [] and candidates(results) == []
    assert literals(results) == [("full_url", "https://files.acme-corp.io/v1/export")]


@pytest.mark.parametrize(
    "call",
    ["fetch(u)", "fetch(u.toString())"],
    ids=["url-object", "through-toString"],
)
def test_address_that_a_request_site_reports_is_not_repeated(call: str) -> None:
    source = (
        'window.boot=1;const u=new URL("/api/v3/search",window.location.origin);'
        f"function run(){{return {call}}}"
    )
    results, _ = analyze(source)
    assert assumed(results) == [("/api/v3/search", "GET")]
    assert candidates(results) == []


def test_address_stays_visible_when_the_request_target_is_unresolved() -> None:
    source = (
        'window.boot=1;const u=new URL("/api/v3/search",window.location.origin);'
        "function run(){return fetch(u.href)}"
    )
    results, _ = analyze(source)
    assert assumed(results) == [("${dynamic}", "GET")]
    assert _candidate_rows(source) == [("/api/v3/search", "UNKNOWN", [_ADDRESS_ASSUMPTION])]


def test_request_through_the_construction_is_one_request_row() -> None:
    results, _ = analyze('window.boot=1;function run(){return fetch(new URL("/api/v3/items",window.location.origin))}')
    assert assumed(results) == [("/api/v3/items", "GET")]
    assert candidates(results) == []
