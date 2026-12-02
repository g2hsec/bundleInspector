"""Closure effects, abrupt reachability, and typed endpoint provenance regressions."""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import assert_assumed_contract


def _analyze(
    source: str,
    *,
    detector: EndpointDetector | None = None,
) -> tuple[list[RuleResult], AnalysisContext, EndpointDetector]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    active = detector or EndpointDetector()
    findings = list(active.match(ir, context))
    return findings, context, active


def _endpoint_map(source: str) -> dict[str, RuleResult]:
    findings, _, _ = _analyze(source)
    return {
        finding.extracted_value: finding
        for finding in findings
        if finding.value_type in {"api_endpoint", "websocket_url"}
    }


def _contract(finding: RuleResult) -> dict[str, Any]:
    contract = finding.metadata.get("request_contract")
    assert isinstance(contract, dict)
    return contract


def test_direct_and_nested_helper_global_effects_reach_caller() -> None:
    endpoints = _endpoint_map(
        """
        const nativeFetch = window.fetch;
        function killInner() { window.fetch = customTransport; }
        function killOuter() { killInner(); }
        killOuter();
        fetch("/api/killed-by-helper");

        function restoreInner() { globalThis.fetch = nativeFetch; }
        function restoreOuter() { restoreInner(); }
        restoreOuter();
        self.fetch("/api/restored-by-helper", {method: "POST"});
        """
    )

    assert "/api/killed-by-helper" not in endpoints
    assert endpoints["/api/restored-by-helper"].metadata["method"] == "POST"


def test_helper_xhr_lifecycle_and_url_mutation_reach_caller() -> None:
    endpoints = _endpoint_map(
        """
        const xhr = new XMLHttpRequest();
        function openRequest() {
          xhr.open("PATCH", "/api/helper-xhr");
          xhr.setRequestHeader("X-Mode", "helper");
        }
        openRequest();
        xhr.send(JSON.stringify({active: true}));

        const target = new URL("/api/helper-url", "https://api.example");
        function addQuery() { target.searchParams.set("mode", "deep"); }
        addQuery();
        fetch(target);
        """
    )

    xhr_contract = _contract(endpoints["/api/helper-xhr"])
    assert xhr_contract["method"] == "PATCH"
    assert xhr_contract["headers"] == {"X-Mode": "helper"}
    assert xhr_contract["body"]["shape"] == {"active": "boolean"}
    assert "https://api.example/api/helper-url?mode=deep" in endpoints


def test_eager_function_definition_does_not_create_stale_global_findings() -> None:
    findings, _, _ = _analyze(
        """
        const nativeFetch = globalThis.fetch;
        function killedAtCall() { fetch("/api/stale-definition"); }
        window.fetch = customTransport;
        killedAtCall();

        window.fetch = customTransport;
        function restoredAtCall() { fetch("/api/live-definition"); }
        self.fetch = nativeFetch;
        restoredAtCall();
        """
    )
    by_value = {finding.extracted_value: finding for finding in findings}

    # FIX-A R1-11 (00_WORKPLAN 2.1 P2): the file also restores the native fetch, so the
    # replacement may be undone at this call: an unverified candidate, never a request.
    stale = by_value["/api/stale-definition"]
    assert stale.value_type == "request_site_candidate"
    assert "request_contract" not in stale.metadata
    live = by_value["/api/live-definition"]
    assert live.value_type == "api_endpoint"
    assert "http" in live.tags
    assert "request_contract" in live.metadata


def test_dormant_function_uses_stable_program_final_global_state() -> None:
    native = _endpoint_map(
        """
        function dormantNative() {
          fetch("/api/dormant-native");
        }
        """
    )
    killed = _endpoint_map(
        """
        function dormantKilled() {
          fetch("/api/dormant-killed");
        }
        window.fetch = customTransport;
        """
    )

    assert set(native) == {"/api/dormant-native"}
    assert "/api/dormant-killed" not in killed


def test_abrupt_completion_and_static_dead_regions_block_all_protocols() -> None:
    findings, _, _ = _analyze(
        """
        function afterReturn() {
          return;
          fetch("/api/dead-return");
          gql`query DeadReturn { viewer { id } }`;
          new WebSocket("wss://example.test/dead-return");
        }
        function afterThrow() {
          throw new Error("stop");
          fetch("/api/dead-throw");
        }
        while (false) {
          fetch("/api/dead-while");
          new WebSocket("wss://example.test/dead-while");
        }
        for (; false;) {
          gql`query DeadFor { viewer { id } }`;
        }
        for (;;) {
          break;
          fetch("/api/dead-break");
        }
        for (let i = 0; i < 1; i++) {
          continue;
          fetch("/api/dead-continue");
        }
        switch ("live") {
          case "dead":
            fetch("/api/dead-switch");
            break;
          case "live":
            fetch("/api/live-switch");
            break;
        }
        try {
          returnFromTry();
        } finally {
          fetch("/api/live-finally");
        }
        """
    )

    values = {finding.extracted_value for finding in findings}
    assert "/api/live-switch" in values
    assert "/api/live-finally" in values
    assert not any("dead-" in value for value in values)
    assert "query DeadReturn" not in values
    assert "query DeadFor" not in values


def test_all_path_return_blocks_following_function_statement() -> None:
    endpoints = _endpoint_map(
        """
        function stopped(flag) {
          if (flag) {
            return 1;
          } else {
            return 2;
          }
          fetch("/api/dead-all-path-return");
        }
        stopped(runtimeFlag);
        fetch("/api/live-after-call");
        """
    )

    assert set(endpoints) == {"/api/live-after-call"}


def test_try_completion_distinguishes_return_from_caught_throw() -> None:
    findings, _, _ = _analyze(
        """
        function returned() {
          try {
            return;
          } catch (error) {
            fetch("/api/dead-return-catch");
          }
          fetch("/api/dead-after-return-catch");
        }
        function thrown() {
          try {
            throw new Error("caught");
          } catch (error) {
            fetch("/api/live-catch");
          }
          fetch("/api/live-after-catch");
        }
        function literalOnly() {
          try {
            1;
          } catch (error) {
            fetch("/api/dead-literal-catch");
          }
          fetch("/api/live-after-literal");
        }
        function possibleMemberThrow() {
          try {
            external.value;
          } catch (error) {
            fetch("/api/live-possible-member-catch");
          }
        }
        function possibleCallThrow() {
          try {
            externalCall();
          } catch (error) {
            fetch("/api/live-possible-call-catch");
          }
        }
        returned();
        thrown();
        literalOnly();
        possibleMemberThrow();
        possibleCallThrow();
        """
    )

    values = {finding.extracted_value for finding in findings}
    assert values == {
        "/api/live-after-catch",
        "/api/live-after-literal",
        "/api/live-catch",
        "/api/live-possible-call-catch",
        "/api/live-possible-member-catch",
    }


def test_throwing_helper_effects_reach_catch_state() -> None:
    findings, _, _ = _analyze(
        """
        const nativeFetch = fetch;
        function killBeforeThrow() {
          window.fetch = customTransport;
          throw "killed";
        }
        function nestedKillBeforeThrow() {
          killBeforeThrow();
          fetch("/api/dead-inside-kill-wrapper");
        }
        try {
          nestedKillBeforeThrow();
        } catch (error) {}
        fetch("/api/killed-before-catch");

        globalThis.fetch = customTransport;
        function restoreBeforeThrow() {
          self.fetch = nativeFetch;
          throw "restored";
        }
        function nestedRestoreBeforeThrow() {
          restoreBeforeThrow();
          fetch("/api/dead-inside-restore-wrapper");
        }
        try {
          nestedRestoreBeforeThrow();
        } catch (error) {}
        fetch("/api/restored-before-catch");
        """
    )
    by_value = {finding.extracted_value: finding for finding in findings}

    # FIX-A R1-11 (00_WORKPLAN 2.1 P2): the file also restores the native fetch, so the
    # replacement may be undone at this call: an unverified candidate, never a request.
    assert by_value["/api/killed-before-catch"].value_type == "request_site_candidate"
    restored = by_value["/api/restored-before-catch"]
    assert restored.value_type == "api_endpoint"
    assert "request_contract" in restored.metadata


def test_throwing_helper_effect_reaches_finally_before_abrupt_exit() -> None:
    findings, _, _ = _analyze(
        """
        function killBeforeFinally() {
          window.fetch = customTransport;
          throw new Error("killed");
        }
        try {
          killBeforeFinally();
        } finally {
          fetch("/api/finally-after-kill");
        }
        fetch("/api/dead-after-uncaught-finally");
        """
    )
    by_value = {finding.extracted_value: finding for finding in findings}

    assert by_value["/api/finally-after-kill"].value_type == "api_path"
    assert "/api/dead-after-uncaught-finally" not in by_value


def test_early_possible_throw_does_not_overclaim_later_restore() -> None:
    catch_findings, _, _ = _analyze(
        """
        const nativeFetch = fetch;
        window.fetch = customTransport;
        try {
          external.value;
          self.fetch = nativeFetch;
          throw new Error("after restore");
        } catch (error) {}
        fetch("/api/possible-early-throw-catch");
        """
    )
    finally_findings, _, _ = _analyze(
        """
        const nativeFetch = fetch;
        window.fetch = customTransport;
        try {
          external.value;
          self.fetch = nativeFetch;
          throw new Error("after restore");
        } finally {
          fetch("/api/possible-early-throw-finally");
        }
        """
    )

    catch = {
        finding.extracted_value: finding
        for finding in catch_findings
    }["/api/possible-early-throw-catch"]
    finally_ = {
        finding.extracted_value: finding
        for finding in finally_findings
    }["/api/possible-early-throw-finally"]
    # FIX-A R1-11 (00_WORKPLAN 2.1 P2): the file also restores the native fetch, so the
    # replacement may be undone at this call: an unverified candidate, never a request.
    assert catch.value_type == "request_site_candidate"
    assert finally_.value_type == "request_site_candidate"
    assert "request_contract" not in catch.metadata
    assert "request_contract" not in finally_.metadata


def test_completion_helper_resolution_respects_parameter_shadow() -> None:
    findings, _, _ = _analyze(
        """
        function alwaysThrows() {
          throw new Error("global helper");
        }
        function wrapper(alwaysThrows) {
          alwaysThrows();
        }
        try {
          wrapper(() => {});
        } finally {}
        fetch("/api/live-after-shadowed-helper");
        """
    )

    values = {finding.extracted_value for finding in findings}
    assert values == {"/api/live-after-shadowed-helper"}


def test_typed_helper_returns_and_callable_aliases_preserve_http_identity() -> None:
    endpoints = _endpoint_map(
        """
        import axios from "axios";
        const nativeFetch=fetch, NativeRequest=Request;
        const invoke=Reflect.apply, nativeBind=Function.prototype.bind, nativeCall=Function.prototype.call;
        function giveFetch() { return nativeFetch; }
        const returnedFetch = giveFetch();
        returnedFetch("/api/returned-fetch", {method: "POST"});

        function giveClient() {
          return axios.create({baseURL: "https://api.example"});
        }
        const client = giveClient();
        const {post} = client;
        post("/returned-client", {name: "value"});
        const boundGet = invoke(nativeBind, client.get, [client]);
        invoke(nativeCall, boundGet, [null, "/bound-client"]);

        function giveRequest() { return NativeRequest; }
        nativeFetch(new (giveRequest())("/api/returned-request", {method: "DELETE"}));
        """
    )

    assert endpoints["/api/returned-fetch"].metadata["method"] == "POST"
    assert _contract(endpoints["https://api.example/returned-client"])["method"] == "POST"
    assert _contract(endpoints["https://api.example/bound-client"])["method"] == "GET"
    assert _contract(endpoints["/api/returned-request"])["method"] == "DELETE"


def test_arrow_return_and_direct_axios_method_aliases_preserve_identity() -> None:
    endpoints = _endpoint_map(
        """
        import axios from "axios";
        const invoke=Reflect.apply, nativeBind=Function.prototype.bind, nativeCall=Function.prototype.call;
        const make = () => fetch;
        make()("/api/arrow-return", {method: "PATCH"});

        const directGet = axios.get;
        directGet("/api/direct-get");
        const {post: directPost} = axios;
        directPost("/api/direct-post", {name: "value"});
        const boundDelete = invoke(nativeBind, axios.delete, [axios]);
        invoke(nativeCall, boundDelete, [null, "/api/bound-delete"]);
        """
    )

    assert _contract(endpoints["/api/arrow-return"])["method"] == "PATCH"
    assert _contract(endpoints["/api/direct-get"])["method"] == "GET"
    assert _contract(endpoints["/api/direct-post"])["method"] == "POST"
    assert _contract(endpoints["/api/bound-delete"])["method"] == "DELETE"


def test_direct_callee_projects_client_request_and_fetch_config_state() -> None:
    endpoints = _endpoint_map(
        """
        import axios from "axios";
        const nativeFetch=fetch, NativeRequest=Request, stringify=JSON.stringify;
        let client;
        function configureClient() {
          client = axios.create({
            baseURL: "https://api.example",
            headers: {"X-Client": "helper"}
          });
        }
        configureClient();
        client.post("/helper-client", {name: "value"});

        let request;
        function configureRequest() {
          request = new NativeRequest("/api/helper-request", {
            method: "POST",
            headers: {"X-Request": "helper"},
            body: stringify({before: true})
          });
        }
        configureRequest();
        nativeFetch(request, {
          method: "PATCH",
          body: stringify({after: true})
        });

        const init = {};
        function configureFetch() {
          init.method = "PUT";
          init.headers = {"X-Fetch": "helper"};
          init.body = stringify({active: true});
        }
        configureFetch();
        nativeFetch("/api/helper-fetch-config", init);
        """
    )

    client = _contract(endpoints["https://api.example/helper-client"])
    assert client["method"] == "POST"
    assert client["headers"] == {"X-Client": "helper"}
    request = _contract(endpoints["/api/helper-request"])
    assert request["method"] == "PATCH"
    assert request["headers"] == {"X-Request": "helper"}
    assert request["body"]["shape"] == {"after": "boolean"}
    fetch = _contract(endpoints["/api/helper-fetch-config"])
    assert fetch["method"] == "PUT"
    assert fetch["headers"] == {"X-Fetch": "helper"}
    assert fetch["body"]["shape"] == {"active": "boolean"}


def test_direct_callee_projects_graphql_client_and_tag_state() -> None:
    findings, _, _ = _analyze(
        """
        const {ApolloClient, gql} = require("@apollo/client");
        let client;
        let tag;
        function configureGraphql() {
          client = new ApolloClient({uri: "/graphql"});
          tag = gql;
        }
        configureGraphql();
        client.query({query: tag`query HelperGraph { viewer { id } }`});
        """
    )

    operations = {
        finding.extracted_value
        for finding in findings
        if finding.value_type == "graphql_operation"
    }
    assert operations == {"query HelperGraph"}


def test_direct_callee_projects_separate_url_search_params_state() -> None:
    endpoints = _endpoint_map(
        """
        const target = new URL("/api/aliased-params", "https://api.example");
        const params = target.searchParams;
        function configureParams() {
          params.set("mode", "deep");
          params.append("page", "2");
        }
        configureParams();
        fetch(target);
        """
    )

    assert "https://api.example/api/aliased-params?mode=deep&page=2" in endpoints


def test_typed_graphql_return_and_callable_alias_preserve_client_identity() -> None:
    findings, _, _ = _analyze(
        """
        const {ApolloClient, gql} = require("@apollo/client");
        function giveClient() { return new ApolloClient({uri: "/graphql"}); }
        const client = giveClient();
        const {query} = client;
        const invoke = query.bind(client);
        invoke.call(null, {query: gql`query ReturnedFeed { feed { id } }`});
        """
    )

    operations = {
        finding.extracted_value
        for finding in findings
        if finding.value_type == "graphql_operation"
    }
    assert operations == {"query ReturnedFeed"}


def test_websocket_constructor_requires_live_exact_provenance() -> None:
    endpoints = _endpoint_map(
        """
        const NativeWebSocket = window.WebSocket;
        function shadowed(WebSocket) {
          new WebSocket("wss://example.test/shadowed");
        }
        window.WebSocket = CustomSocket;
        new WebSocket("wss://example.test/killed");
        if (false) {
          new NativeWebSocket("wss://example.test/dead");
        }
        globalThis.WebSocket = NativeWebSocket;
        new self.WebSocket("wss://example.test/restored");
        new SockJS("https://example.test/sockjs");
        new ReconnectingWebSocket("wss://example.test/reconnecting");
        """
    )

    assert set(endpoints) == {
        "wss://example.test/restored",
        "https://example.test/sockjs",
        "wss://example.test/reconnecting",
    }


@pytest.mark.parametrize(
    "path",
    (
        "/api/calendar/:eventId",
        "/api/calendar/550e8400-e29b-41d4-a716-446655440000",
        "/api/status/:accountId",
        "/api/search/:userId",
    ),
)
def test_strong_identifier_evidence_precedes_neutral_path_context(path: str) -> None:
    finding = _endpoint_map(f'fetch("{path}");')[path]

    assert "idor_candidate" in finding.tags
    assert finding.metadata["idor_params"]


@pytest.mark.parametrize(
    "path",
    (
        "/api/calendar/2024/07",
        "/api/reports/2024",
        "/api/reports/2024/07",
    ),
)
def test_calendar_and_report_year_paths_remain_neutral(path: str) -> None:
    finding = _endpoint_map(f'fetch("{path}");')[path]

    assert "path_parameter" in finding.tags
    assert "idor_candidate" not in finding.tags


def _helper_chain(length: int) -> str:
    definitions = ["function f0() { return fetch; }"]
    definitions.extend(
        f"function f{index}() {{ return f{index - 1}(); }}"
        for index in range(1, length)
    )
    return "\n".join(
        [
            *definitions,
            f'const transport = f{length - 1}();',
            'transport("/api/deep-helper");',
        ]
    )


def test_helper_cycle_terminates_conservatively_without_endpoint_invention() -> None:
    findings, context, _ = _analyze(
        """
        function left() { return right(); }
        function right() { return left(); }
        const transport = left();
        transport("/api/cycle-must-not-invent");
        fetch("/api/live-after-cycle");
        """
    )
    by_value = {finding.extracted_value: finding for finding in findings}

    cycle = by_value["/api/cycle-must-not-invent"]
    assert cycle.value_type == "api_path"
    assert "request_contract" not in cycle.metadata
    assert cycle.confidence.value == "medium"
    assert not any(finding.value_type == "api_endpoint" for finding in findings)
    assert context.metadata.get("analysis_incomplete")


def test_helper_summary_is_independent_of_declaration_order() -> None:
    ascending_source = _helper_chain(40)
    lines = ascending_source.splitlines()
    descending_source = "\n".join([*reversed(lines[:-2]), *lines[-2:]])

    first_findings, first_context, first_detector = _analyze(ascending_source)
    second_findings, second_context, second_detector = _analyze(descending_source)
    first_values = {finding.extracted_value for finding in first_findings}
    second_values = {finding.extracted_value for finding in second_findings}

    assert first_values == second_values == {"/api/deep-helper"}
    assert first_context.metadata.get("analysis_incomplete") == second_context.metadata.get(
        "analysis_incomplete"
    )
    assert first_detector._last_http_flow_stats == second_detector._last_http_flow_stats


def test_two_hundred_helper_chain_is_complete_and_work_is_linear() -> None:
    findings, context, detector = _analyze(_helper_chain(200))
    values = {finding.extracted_value for finding in findings}

    assert "/api/deep-helper" in values
    assert not context.metadata.get("analysis_incomplete")
    stats = detector._last_http_flow_stats
    assert stats["helper_evaluations"] <= 200
    assert stats["function_index_size"] == 200


@pytest.mark.parametrize(
    ("length", "exhausted"),
    ((249, False), (250, False), (260, True)),
)
def test_helper_depth_boundary_preserves_endpoint_and_exact_telemetry(
    length: int,
    exhausted: bool,
) -> None:
    findings, context, _ = _analyze(_helper_chain(length))
    values = {finding.extracted_value for finding in findings}
    events = context.metadata.get("analysis_incomplete", [])
    resolver_events = [
        event
        for event in events
        if event.get("reason") == "resolver_budget_exhausted"
    ]

    assert "/api/deep-helper" in values
    assert bool(resolver_events) is exhausted
    if resolver_events:
        assert {event["limit"] for event in resolver_events} == {250}


_ENDPOINT_LOOP_COMPLETION_CASES = (
    pytest.param(
        (
            'while(true){}fetch("/dead-e01");'
            "gql`query DeadE01 { viewer { id } }`;"
            'new WebSocket("wss://example.test/dead-e01");'
        ),
        frozenset(),
        id="E01-while-true-blocks-all-protocol-successors",
    ),
    pytest.param(
        'for(;;){continue}fetch("/dead-e02");',
        frozenset(),
        id="E02-for-continue-has-no-successor",
    ),
    pytest.param(
        'do{}while(true);fetch("/dead-e03");',
        frozenset(),
        id="E03-do-while-true-has-no-successor",
    ),
    pytest.param(
        'function stop(){while(true){}}stop();fetch("/dead-e04");',
        frozenset(),
        id="E04-ordinary-helper-noncompletion-reaches-caller",
    ),
    pytest.param(
        'function stop(){for(;;){return}fetch("/dead-e05")}stop();fetch("/live-e05");',
        frozenset({"/live-e05"}),
        id="E05-loop-return-blocks-only-helper-suffix",
    ),
    pytest.param(
        (
            'try{while(true){throw 0}fetch("/dead-e06")}'
            'catch(error){fetch("/caught-e06")}fetch("/live-e06");'
        ),
        frozenset({"/caught-e06", "/live-e06"}),
        id="E06-loop-throw-reaches-catch",
    ),
    pytest.param(
        'outer:{while(true){break outer}fetch("/dead-e07")}fetch("/live-e07");',
        frozenset({"/live-e07"}),
        id="E07-block-label-consumes-matching-break",
    ),
    pytest.param(
        ('outer:while(true){while(true){break outer}fetch("/dead-e08")}fetch("/live-e08");'),
        frozenset({"/live-e08"}),
        id="E08-nested-loop-propagates-outer-break",
    ),
    pytest.param(
        (
            "outer:while(true){while(true){continue outer}"
            'fetch("/dead-inner-e09")}fetch("/dead-after-e09");'
        ),
        frozenset(),
        id="E09-nested-loop-propagates-outer-continue",
    ),
    pytest.param(
        ('outer:while(true){switch(1){case 1:break outer}fetch("/dead-e10")}fetch("/live-e10");'),
        frozenset({"/live-e10"}),
        id="E10-switch-propagates-outer-break",
    ),
    pytest.param(
        (
            "function stop(){try{while(true){return}}"
            'finally{fetch("/finally-e11")}fetch("/dead-e11")}'
            'stop();fetch("/live-e11");'
        ),
        frozenset({"/finally-e11", "/live-e11"}),
        id="E11-finally-runs-before-loop-return",
    ),
    pytest.param(
        'while(false){fetch("/dead-c01")}fetch("/live-c01");',
        frozenset({"/live-c01"}),
        id="C01-known-false-loop-retains-successor",
    ),
    pytest.param(
        'while(globalThis.flag){break}fetch("/live-c02");',
        frozenset({"/live-c02"}),
        id="C02-unknown-loop-test-retains-successor",
    ),
    pytest.param(
        'while(true){break}fetch("/live-c03");',
        frozenset({"/live-c03"}),
        id="C03-own-break-retains-successor",
    ),
    pytest.param(
        'while(true){if(globalThis.flag)break}fetch("/live-c04");',
        frozenset({"/live-c04"}),
        id="C04-possible-break-retains-successor",
    ),
    pytest.param(
        'do{}while(false);fetch("/live-c05");',
        frozenset({"/live-c05"}),
        id="C05-do-while-false-retains-successor",
    ),
    pytest.param(
        'for(const value of globalThis.items){}fetch("/live-c06");',
        frozenset({"/live-c06"}),
        id="C06-for-of-exhaustion-retains-successor",
    ),
    pytest.param(
        'async function stop(){await 0;while(true){}}stop();fetch("/live-c07");',
        frozenset({"/live-c07"}),
        id="C07-async-call-suspends-before-infinite-suffix",
    ),
    pytest.param(
        'function* stop(){while(true){}}stop();fetch("/live-c08");',
        frozenset({"/live-c08"}),
        id="C08-generator-call-returns-iterator-synchronously",
    ),
    pytest.param(
        'async function* stop(){while(true){}}stop();fetch("/live-c09");',
        frozenset({"/live-c09"}),
        id="C09-async-generator-call-returns-iterator-synchronously",
    ),
)


@pytest.mark.parametrize(
    ("source", "expected_values"),
    _ENDPOINT_LOOP_COMPLETION_CASES,
)
def test_endpoint_loop_completion_semantics(
    source: str,
    expected_values: frozenset[str],
) -> None:
    if "globalThis." in source:
        original, context, _ = _analyze(source)
        # The ambient read can replace the global transport: the successor call is not
        # authenticated. It is published only under the external-code assumption.
        requests = [finding for finding in original if finding.value_type == "api_endpoint"]
        assert frozenset(finding.extracted_value for finding in requests) == expected_values
        for finding in requests:
            assert_assumed_contract(finding, source)
        assert any(
            event["reason"] == "ambient_property_read_unresolved"
            for event in context.metadata.get("analysis_incomplete", [])
        )
        source = "const loopSend=fetch;" + source.replace("fetch(", "loopSend(")
    findings, _, _ = _analyze(source)
    values = frozenset(
        finding.extracted_value
        for finding in findings
        if finding.value_type
        in {
            "api_endpoint",
            "api_path",
            "graphql_operation",
            "websocket_url",
        }
    )

    assert values == expected_values
