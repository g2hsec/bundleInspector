"""Request syntax of the common browser client families surfaces with method and URL.

A client that is only identified by a naming or shape convention is an unverified
request-site candidate (Lane B): it carries the request shape but never a replayable
contract. A receiver that merely shares a method name with a client stays out of it.
"""

from __future__ import annotations

import pytest

from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import (
    analyze,
    assumed,
    candidates,
    lane_a,
    literals,
    strict,
)


def _candidate(source: str):
    results, _ = analyze(source)
    (row,) = [item for item in results if item.value_type == "request_site_candidate"]
    return row


# ---------------------------------------------------------------------------------------------
# Receivers named by framework convention (injected services)
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'class S{constructor(h){this.http=h}a(){return this.http.get("/accounts/list")}}',
            ("/accounts/list", "GET", "http_client"),
        ),
        (
            'class S{constructor(h){this.http=h}b(x){return this.http.post("/payments/refund",x)}}',
            ("/payments/refund", "POST", "http_client"),
        ),
        (
            'export default{methods:{load(){return this.$http.get("/api/vue/items")}}}',
            ("/api/vue/items", "GET", "http_client"),
        ),
        (
            'export default{methods:{save(d){return this.$axios.post("/api/nuxt/items",d)}}}',
            ("/api/nuxt/items", "POST", "http_client"),
        ),
        (
            'app.controller("C",function($http){$http.get("/api/ng1/users")})',
            ("/api/ng1/users", "GET", "http_client"),
        ),
        (
            'app.controller("C",function($http){$http({method:"DELETE",url:"/api/ng1/users/7"})})',
            ("/api/ng1/users/7", "DELETE", "http_client"),
        ),
        ('ky.post("users/register",{json:{}})', ("users/register", "POST", "ky")),
        ('jQuery.post("/api/comments",{text:t})', ("/api/comments", "POST", "jquery")),
        ('$.get("/api/config.json")', ("/api/config.json", "GET", "jquery")),
        ('$.getJSON("/internal/healthz",function(d){})', ("/internal/healthz", "GET", "jquery")),
        # The standard plugin wrapper passes jQuery as the `$` parameter.
        ('(function($){$.post("/api/plugin/save",{})})(jQuery)', ("/api/plugin/save", "POST", "jquery")),
        # jQuery resolves any text against the page, also one without a slash.
        ('$.post("getUserList",{a:1})', ("getUserList", "POST", "jquery")),
        ('$.get("list.do",{a:1})', ("list.do", "GET", "jquery")),
        ('window.jQuery.getJSON("a/b.json")', ("a/b.json", "GET", "jquery")),
        ('import $ from "jquery";$.ajax({url:"getUserList",type:"POST"})', ("getUserList", "POST", "jquery")),
        ('var $=require("jquery");$.getJSON("status?all=1")', ("status?all=1", "GET", "jquery")),
        ('!function(e){e.post("getUserList",{a:1})}(jQuery)', ("getUserList", "POST", "jquery")),
        ('jQuery(function($){$.post("getUserList",{a:1})})', ("getUserList", "POST", "jquery")),
        ('useSWR("/api/swr/profile",fetcher)', ("/api/swr/profile", "GET", "swr")),
        ('const {data}=useSWR(()=>"/api/swr/fn",fetcher)', ("/api/swr/fn", "GET", "swr")),
        ('useFetch("/api/nuxt/fetch",{method:"POST"})', ("/api/nuxt/fetch", "POST", "nuxt_fetch")),
    ],
)
def test_convention_client_request_is_an_unverified_candidate(source: str, expected) -> None:
    results, _ = analyze(source)

    assert candidates(results) == [expected]
    # A naming convention never authenticates a transport.
    assert lane_a(results) == []
    # The request owns its target literal: it is not repeated as a separate clue.
    assert literals(results) == []


@pytest.mark.parametrize(("source", "method"), [
    ('$.ajax({url:"getUserList"})', "GET"),
    ('$.ajax({url:"getUserList",type:"POST"})', "POST"),
    ('$.ajax("getUserList",{method:"PUT"})', "PUT"),
])
def test_jquery_ajax_requests_an_address_without_a_slash(source: str, method: str) -> None:
    results, _ = analyze(source)

    assert assumed(results) == [("getUserList", method)]
    assert candidates(results) == [] and literals(results) == []


@pytest.mark.parametrize(
    "source",
    [
        'const m=new Map();m.get("/api/not-http")',
        # `$` is also a name minifiers give to anything.
        'var $=new Map;$.get("theme")',
        'function g(){const $=new URLSearchParams(location.search);return $.get("theme")}',
        'export function f($){return $.get("theme")}',
        'cache.get("/api/cached")',
        'router.get("/api/route",handler)',
        'this.storage.get("/api/storage-key")',
        'localStorage.getItem("/api/ls")',
        'params.delete("/api/param")',
        'headers.set("/api/header","1")',
        'emitter.post("message")',
        'this.registry.get(cacheKey)',
        'api.get(cacheKey)',
        'this.http.get("not a url")',
    ],
)
def test_receiver_that_only_shares_a_method_name_is_not_a_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results) == []


@pytest.mark.parametrize(
    "source",
    [
        'function g(io){io("https://chat.example.com",{path:"/ws"})}',
        'function h(EventSource){new EventSource("/api/shadow/stream")}',
        'function k(WebSocket){new WebSocket("wss://shadow.example.test/s")}',
        'function f(fetch){return fetch("/api/shadow/fetch",{method:"POST"})}',
    ],
)
def test_lexically_shadowed_client_name_is_not_a_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results) == []


def test_strong_convention_client_keeps_a_site_with_an_unresolved_target() -> None:
    # The receiver convention alone identifies the request; only its target is unknown.
    results, _ = analyze("class S{constructor(h){this.http=h}a(url){return this.http.get(url)}}")
    assert candidates(results) == [("${dynamic}", "GET", "http_client")]


# ---------------------------------------------------------------------------------------------
# jQuery.ajax: an authenticated legacy client gains its method
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('$.ajax({url:"/admin/users/delete",type:"POST"})', ("/admin/users/delete", "POST")),
        ('$.ajax("/admin/users/9",{type:"PUT"})', ("/admin/users/9", "PUT")),
        ('$.ajax({url:"/admin/users/3",method:"DELETE"})', ("/admin/users/3", "DELETE")),
        ('jQuery.ajax({url:"/admin/users",type:"patch"})', ("/admin/users", "PATCH")),
        # jQuery documents GET as the default of both spellings.
        ('$.ajax({url:"/admin/users/list"})', ("/admin/users/list", "GET")),
    ],
)
def test_jquery_ajax_method_comes_from_type_or_method(source: str, expected) -> None:
    results, _ = analyze(source)
    assert strict(results) == [expected]


def test_ajax_on_another_receiver_keeps_an_unknown_method() -> None:
    # `type` is a jQuery spelling: another client's `ajax` does not default to GET.
    results, _ = analyze('api.ajax({url:"/admin/other"})')
    assert strict(results) == [("/admin/other", "UNKNOWN")]


# ---------------------------------------------------------------------------------------------
# axios through compiled module interop, shared defaults and created instances
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'var r=n(4569),o=n.n(r),a=o().create({baseURL:"https://api.x.io/v2"});'
            'function g(e){return a.get("/users/".concat(e))}',
            ("https://api.x.io/v2/users/${dynamic}", "GET", "axios"),
        ),
        (
            'var r=n(4569),a=r.a.create({baseURL:"https://api.x.io/v2"});a.put("/users/1",{})',
            ("https://api.x.io/v2/users/1", "PUT", "axios"),
        ),
        (
            'var r=n(4569),a=(0,r.default).create({baseURL:"https://api.x.io/v2"});'
            'a.delete("/orders/9/cancel")',
            ("https://api.x.io/v2/orders/9/cancel", "DELETE", "axios"),
        ),
    ],
)
def test_interop_axios_instance_keeps_base_and_method(source: str, expected) -> None:
    results, _ = analyze(source)

    assert candidates(results) == [expected]
    (row,) = [item for item in results if item.value_type == "request_site_candidate"]
    assert row.metadata["base_url"] == "https://api.x.io/v2"
    # The module identity is hidden by the interop helper: convention, not proof.
    assert row.metadata["request_callee_basis"] == "library_convention"
    assert lane_a(results) == []


def test_interop_shape_without_a_client_configuration_is_not_a_request() -> None:
    results, _ = analyze('var r=n(77),a=r.a.create({name:"store"});a.get("/api/store/item")')
    assert lane_a(results) == [] and candidates(results) == []


def test_axios_defaults_base_is_joined_for_the_imported_module() -> None:
    results, _ = analyze(
        'import axios from "axios";axios.defaults.baseURL="https://api.shop.io/v3";'
        'window.q.push(function(){axios.post("/cart/items",{})})'
    )
    assert assumed(results) == [("https://api.shop.io/v3/cart/items", "POST")]


def test_axios_defaults_base_assigned_twice_is_not_joined() -> None:
    results, _ = analyze(
        'import axios from "axios";axios.defaults.baseURL="https://a.shop.io";'
        'axios.defaults.baseURL=other;window.q.push(function(){axios.post("/cart/items",{})})'
    )
    assert assumed(results) == [("/cart/items", "POST")]


def test_rtk_query_endpoints_carry_base_and_method() -> None:
    results, _ = analyze(
        'const api=createApi({baseQuery:fetchBaseQuery({baseUrl:"/api"}),endpoints:b=>({'
        "getUser:b.query({query:id=>`users/${id}`}),"
        'del:b.mutation({query:id=>({url:`users/${id}`,method:"DELETE"})})})})'
    )
    assert candidates(results) == [
        ("/api/users/${dynamic}", "GET", "rtk_query"),
        ("/api/users/${dynamic}", "DELETE", "rtk_query"),
    ]


def test_builder_query_outside_create_api_is_not_a_request() -> None:
    results, _ = analyze('const q=b.query({query:id=>`users/${id}`})')
    assert candidates(results) == [] and lane_a(results) == []


# ---------------------------------------------------------------------------------------------
# Sockets and server-sent events
# ---------------------------------------------------------------------------------------------


def test_socket_io_endpoint_keeps_host_and_engine_path() -> None:
    row = _candidate('const s=io("https://chat.contoso.com",{path:"/ws/chat",transports:["websocket"]})')

    assert row.extracted_value == "https://chat.contoso.com/ws/chat"
    assert row.metadata["request_family"] == "socket.io"
    assert row.metadata["transport"] == "socket.io"


def test_socket_io_namespace_uses_the_default_engine_path() -> None:
    row = _candidate('import {io} from "socket.io-client";io("https://rt.example.test/admin")')
    assert row.extracted_value == "https://rt.example.test/socket.io/"


def test_bare_io_call_without_a_target_is_not_a_request() -> None:
    results, _ = analyze("io(config)")
    assert candidates(results) == [] and lane_a(results) == []


def test_event_source_is_a_get_request_over_sse() -> None:
    results, _ = analyze(
        'window.q.push(function(){new EventSource("/api/stream/notifications",{withCredentials:true})})'
    )

    assert assumed(results) == [("/api/stream/notifications", "GET")]
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.metadata["transport"] == "sse" and "sse" in row.tags
    assert row.ast_node_type == "NewExpression"
    assert row.confidence == Confidence.MEDIUM
    # EventSourceInit is not a fetch RequestInit: it contributes no method or body.
    assert row.metadata["request_contract"]["body"]["kind"] == "none"
    assert literals(results) == []


def test_graphql_client_construction_names_its_transport_endpoint() -> None:
    row = _candidate('const c=new ApolloClient({uri:"https://graph.initech.dev/graphql"})')

    assert row.extracted_value == "https://graph.initech.dev/graphql"
    assert row.metadata["transport"] == "graphql"
    assert row.metadata["expected_method"] == "POST"


# ---------------------------------------------------------------------------------------------
# Candidate presentation: method in the title, request shape without values
# ---------------------------------------------------------------------------------------------


def test_candidate_title_and_shape_reconstruct_the_request() -> None:
    row = _candidate(
        'class S{constructor(h){this.http=h}b(x){return this.http.post("/payments/refund",'
        '{amount:x,reason:"dup"},{headers:{"X-CSRF":t}})}}'
    )

    assert row.title == "Unverified request site: http_client POST /payments/refund"
    assert row.metadata["expected_method"] == "POST"
    assert row.metadata["request_shape"] == {
        "method": "POST",
        "url": "/payments/refund",
        "transport": "http",
        "headers": ["X-CSRF"],
        "body": {"kind": "json", "keys": ["amount", "reason"]},
    }
    # Field names only: a candidate is never a replay contract.
    assert "request_contract" not in row.metadata
    assert "dup" not in str(row.metadata["request_shape"])


def test_candidate_shape_keeps_sixty_four_names_per_list() -> None:
    # modify_plan F02 §12.2.5: the request_shape name lists hold 64 names (was 32).
    params = ",".join(f"q{index:02d}:1" for index in range(70))
    headers = ",".join(f'"X-H{index:02d}":t' for index in range(70))
    row = _candidate(
        'class S{constructor(h){this.http=h}a(){return this.http.get("/accounts/list",'
        f"{{params:{{{params}}},headers:{{{headers}}}}})}}}}"
    )

    shape = row.metadata["request_shape"]
    assert shape["query_params"] == [f"q{index:02d}" for index in range(64)]
    assert shape["headers"] == [f"X-H{index:02d}" for index in range(64)]


def test_candidate_title_omits_an_unknown_method() -> None:
    row = _candidate('const r=$resource("/api/ng1/users/:id")')
    assert row.title == "Unverified request site: angularjs_resource /api/ng1/users/:id"
    assert row.metadata["expected_method"] == "UNKNOWN"


def test_candidate_shape_lists_query_parameter_names() -> None:
    row = _candidate(
        'var r=n(4569),o=n.n(r),a=o().create({baseURL:"https://api.x.io/v2"});'
        'function g(e){return a.get("/users/".concat(e),{params:{expand:"roles"}})}'
    )

    assert row.metadata["request_shape"]["query_params"] == ["expand"]
    assert row.metadata["request_shape"]["base_url"] == "https://api.x.io/v2"
    assert row.metadata["projection_assumptions"] == ["builtin_operations_unmodified"]
