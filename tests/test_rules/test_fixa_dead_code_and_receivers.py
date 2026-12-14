"""FIX-A R1-08 / R1-15 / R1-21: proven negatives inside module factories, convention
receivers this file defines, and server route registrations."""

from __future__ import annotations

import pytest

from tests.fixtures.wpa_lane_support import analyze, assumed, candidates, lane_a, literals

_CHUNK = "(self.webpackChunkapp = self.webpackChunkapp || []).push([[179], { 4421: function (e, t, n) { %s } }]);\n"


@pytest.mark.parametrize(
    "body",
    [
        'const DEBUG = false; if (DEBUG) { fetch("/orders/debug-only", { method: "POST" }); }',
        'var DEBUG = false; if (DEBUG) { fetch("/orders/debug-var"); }',
        'let FLAG = 0; FLAG && fetch("/orders/zero-and");',
        'var on = !1; function go(){ if (on) { var x = new XMLHttpRequest(); x.open("POST", "/orders/xhr-dead"); x.send(); } } t.go = go;',
        'const MODE = "prod"; if (MODE === "dev") { fetch("/orders/dev-only"); }',
        'const A = null; A ?? 0; if (A !== null && A) { fetch("/orders/null-guard"); }',
    ],
    ids=["const-false", "var-false", "let-zero-and", "nested-function", "string-equality", "null-and"],
)
def test_constant_false_branch_in_a_module_factory_is_silent(body: str) -> None:
    results, _ = analyze(_CHUNK % body)
    assert lane_a(results) == [] and candidates(results) == [] and literals(results) == []


@pytest.mark.parametrize(
    "body",
    [
        # Written later: not a constant.
        'let DEBUG = false; t.enable = function(){ DEBUG = true; }; t.go = function(){ if (DEBUG) { fetch("/orders/toggle"); } };',
        # A parameter or an ambient value decides at run time.
        't.go = function(debug){ if (debug) { fetch("/orders/param-flag"); } };',
        'if (typeof window === "undefined") { fetch("/orders/ssr-only"); }',
        # A truthy constant keeps the branch live.
        'const LIVE = true; if (LIVE) { fetch("/orders/live-flag"); }',
    ],
    ids=["rewritten-flag", "parameter", "typeof-window", "constant-true"],
)
def test_branches_that_are_not_proven_dead_stay_visible(body: str) -> None:
    results, _ = analyze(_CHUNK % body)
    assert lane_a(results) + [row[:2] for row in candidates(results)], body


def test_live_sibling_of_a_dead_branch_is_kept() -> None:
    results, _ = analyze(_CHUNK % (
        'var DEBUG = false; if (DEBUG) { fetch("/orders/chunk-debug-only"); } '
        't.go = function(){ return fetch("/orders/chunk-live", { method: "POST" }); };'
    ))
    assert assumed(results) == [("/orders/chunk-live", "POST")]


@pytest.mark.parametrize(
    "source",
    [
        'const ky = new Map();\nky.set("theme", "dark");\nexport const theme = ky.get("theme");\nky.delete("session");\n',
        'function lookup() { var $ = new Map(); return $.get("/cache/entry"); }\n',
        'function $(s){ return document.querySelector(s); }\n$.get = function(k){ return k; };\n$.get("/x/y");\n',
        'const ky = { get(k){ return store[k]; } };\nky.get("/a/b");\n',
        'const jQuery = { post(u){ return queue.push(u); } };\njQuery.post("/a/queued");\n',
    ],
    ids=["ky-map", "dollar-map", "dollar-member-written", "ky-object", "jquery-object"],
)
def test_convention_receiver_defined_here_as_a_plain_value_is_no_request(source: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == [] and candidates(results) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('$.post("/api/comments", { text: t });\n', ("/api/comments", "POST", "jquery")),
        ('var $ = require("jquery");\n$.post("/api/comments2", {});\n', ("/api/comments2", "POST", "jquery")),
        ('ky.post("/api/ky-global", { json: {} });\n', ("/api/ky-global", "POST", "ky")),
        (
            'var jQuery = function(s, c){ return new jQuery.fn.init(s, c); };\njQuery.post("/api/inline-lib", {});\n',
            ("/api/inline-lib", "POST", "jquery"),
        ),
        ('export function f($){ return $.get("/api/param-dollar"); }\n', ("/api/param-dollar", "GET", "jquery")),
    ],
    ids=["global-jquery", "required-jquery", "global-ky", "inline-jquery-library", "parameter"],
)
def test_convention_clients_not_defined_as_plain_values_stay_candidates(source: str, expected: tuple) -> None:
    results, _ = analyze(source)
    assert expected in candidates(results)


def test_an_imported_ky_receiver_is_an_assumed_request() -> None:
    # The default import of `ky` is the library itself: an assumed Lane A request, not a plain value.
    results, _ = analyze('import ky from "ky";\nky.get("/api/ky-items");\n')
    assert lane_a(results) == [("/api/ky-items", "GET")]
    assert candidates(results) == []


@pytest.mark.parametrize(
    "source",
    [
        'const http = new Router();\nhttp.get("/users/list", (ctx) => { ctx.body = []; });\nhttp.post("/users/create", (ctx) => { ctx.status = 201; });\n',
        'const api = express.Router();\napi.get("/users/express", function(req, res){ res.json([]); });\napi.post("/users/express-post", handler);\n',
        'const api = new Hono();\napi.post("/users/hono", async (c) => c.json({}));\n',
        'import { http, HttpResponse } from "msw";\nexport const handlers = [http.get("/users/msw", () => HttpResponse.json({})), http.post("/users/msw-post", resolver)];\n',
        'import { rest } from "msw";\nexport const handlers = [rest.get("/users/msw-v1", (req, res, ctx) => res(ctx.json({})))];\n',
    ],
    ids=["koa-router", "express-router", "hono", "msw-v2", "msw-v1"],
)
def test_server_route_registration_is_not_a_request_site(source: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == [] and candidates(results) == []


def test_route_registration_keeps_an_api_shaped_path_as_a_clue() -> None:
    results, _ = analyze('const api = express.Router();\napi.get("/api/users", (req, res) => res.json([]));\n')
    assert candidates(results) == []
    assert ("api_path", "/api/users") in literals(results)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('export function f(api){ return api.get("/api/orders", { params: { a: 1 } }); }\n', ("/api/orders", "GET", "http_client")),
        ('export function f(http){ return http.post("/api/upload", data, function(){ done(); }); }\n', ("/api/upload", "POST", "http_client")),
    ],
    ids=["client-parameter", "client-with-callback"],
)
def test_client_calls_with_callbacks_on_unknown_receivers_stay_candidates(source: str, expected: tuple) -> None:
    results, _ = analyze(source)
    assert expected in candidates(results)
