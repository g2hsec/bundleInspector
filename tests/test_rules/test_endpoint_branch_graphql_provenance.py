"""Branch joins and explicit GraphQL-client provenance regressions."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated


def _findings(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    return list(authenticated(EndpointDetector().match(ir, context), context.source_content))


def _endpoint_values(source: str) -> set[str]:
    return {
        finding.extracted_value
        for finding in _findings(source)
        if finding.value_type == "api_endpoint"
    }


def _endpoints_by_value(source: str) -> dict[str, RuleResult]:
    return {
        finding.extracted_value: finding
        for finding in _findings(source)
        if finding.value_type == "api_endpoint"
    }


def _graphql_values(source: str) -> set[str]:
    return {
        finding.extracted_value
        for finding in _findings(source)
        if finding.value_type == "graphql_operation"
    }


def test_fetch_branch_meet_retains_only_guaranteed_provenance() -> None:
    endpoints = _endpoint_values(
        """
        let guaranteed;
        if (flag) {
            guaranteed = window.fetch;
        } else {
            guaranteed = self.fetch;
        }
        guaranteed("/api/guaranteed");

        let stable = fetch;
        if (flag) {
            stable = globalThis.fetch;
        }
        stable("/api/stable-no-else");

        let maybe;
        if (flag) {
            maybe = fetch;
        }
        maybe("/api/maybe");

        let mixed;
        if (flag) {
            mixed = fetch;
        } else {
            mixed = localTransport;
        }
        mixed("/api/mixed");

        let killed = fetch;
        if (flag) {
            killed = localTransport;
        }
        killed("/api/killed");
        """
    )

    # The undefined alternative cannot complete a call; mixed custom/unknown callees can.
    assert endpoints == {"/api/guaranteed", "/api/stable-no-else", "/api/maybe"}


def test_nested_fetch_branches_and_source_order_are_preserved() -> None:
    endpoints = _endpoint_values(
        """
        let nested;
        if (outer) {
            if (inner) {
                nested = fetch;
                nested("/api/inner-a");
            } else {
                nested = window.fetch;
                nested("/api/inner-b");
            }
        } else {
            nested = globalThis.fetch;
            nested("/api/outer-b");
        }
        nested("/api/after-nested");
        """
    )

    assert endpoints == {
        "/api/inner-a",
        "/api/inner-b",
        "/api/outer-b",
        "/api/after-nested",
    }


def test_exact_boolean_if_executes_only_the_guaranteed_branch() -> None:
    endpoints = _endpoint_values(
        """
        let fromFalse;
        if (false) {
            fromFalse = localTransport;
            fetch("/api/dead-false");
        } else {
            fromFalse = fetch;
        }
        fromFalse("/api/live-false");

        let fromTrue = fetch;
        if (true) {
            fromTrue = localTransport;
        } else {
            fromTrue = fetch;
            fetch("/api/dead-true");
        }
        fromTrue("/api/killed-true");

        let unknown = fetch;
        if (flag) {
            unknown = localTransport;
        } else {
            unknown = fetch;
        }
        unknown("/api/killed-unknown-join");
        """
    )

    assert endpoints == {"/api/live-false"}


def test_exact_boolean_logical_short_circuit_and_unknown_join() -> None:
    endpoints = _endpoint_values(
        """
        const fromOr = false || fetch;
        fromOr("/api/false-or-fetch");
        const fromAnd = true && window.fetch;
        fromAnd("/api/true-and-fetch");

        let preservedOr = fetch;
        true || (preservedOr = localTransport);
        preservedOr("/api/preserved-or");
        let preservedAnd = fetch;
        false && (preservedAnd = localTransport);
        preservedAnd("/api/preserved-and");

        let killedOr = fetch;
        false || (killedOr = localTransport);
        killedOr("/api/killed-or");
        let killedAnd = fetch;
        true && (killedAnd = localTransport);
        killedAnd("/api/killed-and");

        let maybe = fetch;
        flag && (maybe = localTransport);
        maybe("/api/killed-unknown-effect");
        const maybeAlias = flag || fetch;
        maybeAlias("/api/killed-unknown-result");

        false && fetch("/api/dead-logical");
        """
    )

    assert endpoints == {
        "/api/false-or-fetch",
        "/api/true-and-fetch",
        "/api/preserved-or",
        "/api/preserved-and",
    }


def test_global_member_branch_join_requires_native_provenance_on_every_exit() -> None:
    endpoints = _endpoint_values(
        """
        const nativeFetch = window.fetch;
        if (flag) {
            self.fetch = customTransport;
        } else {
            globalThis.fetch = nativeFetch;
        }
        window.fetch("/api/killed-global-join");

        window.fetch = nativeFetch;
        if (otherFlag) {
            self.fetch = nativeFetch;
        } else {
            globalThis.fetch = nativeFetch;
        }
        window.fetch("/api/restored-global-join");
        """
    )

    assert endpoints == {"/api/restored-global-join"}


def test_static_object_self_reference_does_not_break_unknown_branch_join() -> None:
    endpoints = _endpoint_values(
        """
        const holder = {};
        holder.self = holder;
        if (flag) {
            void 1;
        } else {
            void 2;
        }
        fetch("/api/after-cyclic-object");
        """
    )

    assert endpoints == {"/api/after-cyclic-object"}


def test_axios_module_and_client_branch_meets_keep_only_common_state() -> None:
    endpoints = _endpoint_values(
        """
        import ax from "axios";
        let moduleAlias;
        if (flag) {
            moduleAlias = ax;
        } else {
            moduleAlias = require("axios").default;
        }
        moduleAlias.post("/api/module");

        let sameClient;
        if (flag) {
            sameClient = ax.create({baseURL: "https://api.example.test"});
        } else {
            sameClient = ax.create({baseURL: "https://api.example.test"});
        }
        sameClient.get("/same");

        let divergentClient;
        if (flag) {
            divergentClient = ax.create({baseURL: "https://a.example.test"});
        } else {
            divergentClient = ax.create({baseURL: "https://b.example.test"});
        }
        divergentClient.get("/common-relative");

        let maybeClient;
        if (flag) {
            maybeClient = ax.create();
        }
        maybeClient.get("/api/maybe-client");
        """
    )

    assert endpoints == {
        "/api/module",
        "https://api.example.test/same",
        "/common-relative",
        "/api/maybe-client",
    }


def test_xhr_branch_meet_handles_allocation_and_reassignment() -> None:
    endpoints = _endpoint_values(
        """
        let guaranteed;
        if (flag) {
            guaranteed = new XMLHttpRequest();
        } else {
            guaranteed = new XMLHttpRequest();
        }
        guaranteed.open("POST", "/api/xhr-guaranteed");

        let nested;
        if (outer) {
            if (inner) {
                nested = new XMLHttpRequest();
            } else {
                nested = new XMLHttpRequest();
            }
        } else {
            nested = new XMLHttpRequest();
        }
        nested.open("PUT", "/api/xhr-nested");

        let maybe;
        if (flag) {
            maybe = new XMLHttpRequest();
        }
        maybe.open("POST", "/api/xhr-maybe");

        let killed = new XMLHttpRequest();
        if (flag) {
            killed = localTransport;
        }
        killed.open("POST", "/api/xhr-killed");
        """
    )

    # An undefined receiver throws before open; every completing maybe.open uses native XHR.
    assert endpoints == {"/api/xhr-guaranteed", "/api/xhr-nested", "/api/xhr-maybe"}


def test_xhr_branch_join_preserves_shared_alias_allocation_identity() -> None:
    findings = _endpoints_by_value(
        """
        let xhr;
        let alias;
        if (flag) {
            xhr = new XMLHttpRequest();
            alias = xhr;
        } else {
            xhr = new XMLHttpRequest();
            alias = xhr;
        }
        xhr.open("POST", "/api/xhr-aliased");
        alias.setRequestHeader("X-Branch", "joined");
        alias.send(JSON.stringify({joined: true}));
        """
    )

    contract = findings["/api/xhr-aliased"].metadata["request_contract"]
    assert contract["headers"] == {"X-Branch": "joined"}
    assert contract["body"]["shape"] == {"joined": "boolean"}


def test_generic_query_mutate_subscribe_receivers_are_not_graphql_clients() -> None:
    operations = _graphql_values(
        """
        db.query({query: "query Database { rows { id } }"});
        model.mutate({mutation: "mutation Model { save { ok } }"});
        pubsub.subscribe({subscription: "subscription Bus { event { id } }"});
        client.query({query: "query Unproven { viewer { id } }"});
        const createClient = localFactory;
        const local = createClient();
        local.query({query: "query LocalFactory { viewer { id } }"});
        """
    )

    assert not operations


def test_imported_apollo_and_urql_clients_are_verified() -> None:
    operations = _graphql_values(
        """
        import {ApolloClient} from "@apollo/client";
        import {createClient as createUrqlClient} from "urql";
        const apollo = new ApolloClient({uri: "/graphql"});
        apollo.query({query: "query ApolloVerified { viewer { id } }"});
        const urql = createUrqlClient({url: "/graphql"});
        urql.query("query UrqlVerified { viewer { id } }", {});
        """
    )

    assert operations == {"query ApolloVerified", "query UrqlVerified"}


def test_required_graphql_request_client_and_branch_join_are_verified() -> None:
    operations = _graphql_values(
        """
        const {GraphQLClient} = require("graphql-request");
        let client;
        if (flag) {
            client = new GraphQLClient("/graphql-a");
        } else {
            client = new GraphQLClient("/graphql-b");
        }
        client.request("query RequestVerified { viewer { id } }");

        let maybe;
        if (flag) {
            maybe = new GraphQLClient("/graphql");
        }
        maybe.request("query RequestMaybe { viewer { id } }");
        """
    )

    assert operations == {"query RequestVerified", "query RequestMaybe"}


def test_graphql_client_reassignment_cannot_restore_global_http_authority() -> None:
    operations = _graphql_values(
        """
        import {ApolloClient} from "@apollo/client";
        let client = new ApolloClient({uri: "/graphql"});
        client = db;
        client.query({query: "query Killed { viewer { id } }"});
        fetch("/graphql", {
            method: "POST",
            body: JSON.stringify({query: "query TransportVerified { viewer { id } }"})
        });
        """
    )

    # The opaque db.query may replace global fetch before that later lookup.
    assert operations == set()


def test_graphql_client_reassignment_preserves_acquired_http_transport() -> None:
    operations = _graphql_values(
        """
        import {ApolloClient} from "@apollo/client";
        const nativeFetch = fetch;
        let client = new ApolloClient({uri: "/graphql"});
        client = db;
        client.query({query: "query Killed { viewer { id } }"});
        nativeFetch("/graphql", {
            method: "POST",
            body: JSON.stringify({query: "query TransportVerified { viewer { id } }"})
        });
        """
    )
    assert operations == {"query TransportVerified"}


def test_opaque_client_call_can_replace_only_later_global_fetch_acquisition() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the JavaScript acquisition-order oracle")
    result = subprocess.run(
        [node, "-e", r'''
const vm=require("node:vm"),out=[];
for(const saved of [false,true]) {
  const calls=[],context=vm.createContext({record:value=>calls.push(value)});
  vm.runInContext(`globalThis.fetch=value=>record(value);
    globalThis.db={query(){globalThis.fetch=()=>{}}};`,context);
  vm.runInContext(`const nativeFetch=fetch;let client=db;
    client.query({query:"query Killed { viewer { id } }"});
    ${saved?"nativeFetch":"fetch"}("/graphql",{method:"POST",
      body:JSON.stringify({query:"query TransportVerified { viewer { id } }"})});`,context);
  out.push(calls);
}
process.stdout.write(JSON.stringify(out));
'''], text=True, capture_output=True, check=True, timeout=10,
    )
    assert json.loads(result.stdout) == [[], ["/graphql"]]


def test_local_gql_call_and_tag_bindings_do_not_create_operations() -> None:
    operations = _graphql_values(
        """
        function gql(value) { return value; }
        gql("query LocalCall { viewer { id } }");
        gql`query LocalTag { viewer { id } }`;

        function render(graphql) {
            graphql("query LocalParam { viewer { id } }");
            graphql`query LocalParamTag { viewer { id } }`;
        }
        {
            const gql = localTag;
            gql("query LocalBlock { viewer { id } }");
        }
        """
    )

    assert not operations


def test_verified_global_import_and_require_gql_bindings_remain_operations() -> None:
    operations = _graphql_values(
        """
        import {gql as apolloGql} from "@apollo/client";
        import graphqlTag from "graphql-tag";
        const requiredTag = require("graphql-tag");
        const {gql: requiredApolloGql} = require("@apollo/client");

        gql`query GlobalTag { viewer { id } }`;
        graphql("query GlobalCall { viewer { id } }");
        apolloGql`query ImportedApollo { viewer { id } }`;
        graphqlTag("query ImportedTag { viewer { id } }");
        requiredTag`query RequiredTag { viewer { id } }`;
        requiredApolloGql("query RequiredApollo { viewer { id } }");
        """
    )

    assert operations == {
        "query GlobalTag",
        "query GlobalCall",
        "query ImportedApollo",
        "query ImportedTag",
        "query RequiredTag",
        "query RequiredApollo",
    }


def test_nested_var_gql_hoists_without_shadowing_the_outer_program() -> None:
    operations = _graphql_values(
        """
        function localScope() {
            gql`query FunctionBeforeVar { viewer { id } }`;
            if (enabled) {
                var gql = localTag;
            }
            gql`query FunctionAfterVar { viewer { id } }`;
        }
        gql`query OuterGlobal { viewer { id } }`;
        """
    )

    assert operations == {"query OuterGlobal"}


def test_graphql_documents_follow_source_order_in_clients_tags_and_transport() -> None:
    operations = _graphql_values(
        """
        import {ApolloClient, gql as apolloGql} from "@apollo/client";
        const client = new ApolloClient({uri: "/graphql"});

        let clientDoc = "query ClientStable { viewer { id } }";
        client.query({query: clientDoc});
        clientDoc = runtimeClientDoc;
        client.query({query: clientDoc});
        try {
            client.query({query: futureClientDoc});
        } catch {}
        const futureClientDoc = "query ClientFuture { viewer { id } }";
        {
            const scopedClientDoc = "query ClientScoped { viewer { id } }";
            client.query({query: scopedClientDoc});
        }
        try {
            client.query({query: scopedClientDoc});
        } catch {}

        let tagDoc = "query TagStable { viewer { id } }";
        apolloGql(tagDoc);
        tagDoc = runtimeTagDoc;
        apolloGql(tagDoc);
        try {
            apolloGql(futureTagDoc);
        } catch {}
        const futureTagDoc = "query TagFuture { viewer { id } }";

        let transportDoc = "query TransportStable { viewer { id } }";
        fetch("/graphql/stable", {
            method: "POST",
            body: JSON.stringify({query: transportDoc})
        });
        transportDoc = runtimeTransportDoc;
        fetch("/graphql/killed", {
            method: "POST",
            body: JSON.stringify({query: transportDoc})
        });
        fetch("/graphql/future", {
            method: "POST",
            body: JSON.stringify({query: futureTransportDoc})
        });
        const futureTransportDoc = "query TransportFuture { viewer { id } }";
        """
    )

    assert operations == {
        "query ClientStable",
        "query ClientScoped",
        "query TagStable",
        "query TransportStable",
    }


def test_graphql_documents_require_a_nonsuppressed_http_transport() -> None:
    operations = _graphql_values(
        """
        fetch("/static/app.js", {
            body: JSON.stringify({
                query: "query StaticFetch { viewer { id } }"
            })
        });
        axios({
            method: "POST",
            url: "/static/vendor.js",
            data: {query: "query StaticAxios { viewer { id } }"}
        });
        """
    )

    assert not operations


_NORMAL_NATIVE_BRANCH_CASES = {
    "fetch-undefined": (
        'let receiver; if(flag) receiver=fetch; receiver("/api/native");'
    ),
    "axios-undefined": (
        'const ax=require("axios"); let receiver; if(flag) receiver=ax.create();'
        'receiver.get("/api/native");'
    ),
    "graphql-undefined": (
        'const {GraphQLClient}=require("graphql-request"); let receiver;'
        'if(flag) receiver=new GraphQLClient("/graphql");'
        'receiver.request("query BranchNative { viewer { id } }");'
    ),
}
for _name, _initializer in (("undefined", "let receiver;"), ("null", "let receiver=null;")):
    _NORMAL_NATIVE_BRANCH_CASES[f"xhr-{_name}"] = (
        _initializer
        + 'if(flag) receiver=new XMLHttpRequest(); try {'
        'receiver.open("POST",(fetch("/api/argument"),"/api/native"));'
        'fetch("/api/normal"); } catch { fetch("/api/catch"); }'
    )
    _NORMAL_NATIVE_BRANCH_CASES[f"xhr-{_name}-only"] = (
        _initializer
        + 'try { receiver.open("POST",(fetch("/api/dead-argument"),"/api/dead-native"));'
        'fetch("/api/dead-normal"); } catch { fetch("/api/catch"); }'
    )
for _name, _initializer in (("unknown", "localTransport"), ("custom", "{open(){}}")):
    _NORMAL_NATIVE_BRANCH_CASES[f"xhr-{_name}"] = (
        f"let receiver={_initializer}; if(flag) receiver=new XMLHttpRequest();"
        'receiver.open("POST","/api/native");'
    )


@pytest.fixture(scope="module")
def normal_native_branch_oracle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the JavaScript branch-completion oracle")
    script = r'''
const vm=require("node:vm"), fs=require("node:fs");
const cases=JSON.parse(fs.readFileSync(0,"utf8")), results={};
for (const [name,source] of Object.entries(cases)) {
    results[name]=[];
    for (const flag of [false,true]) {
        const calls=[];
        const scope={
            flag,
            fetch(value){ calls.push(String(value)); },
            XMLHttpRequest:class { open(_method,url){ calls.push(url); } },
            localTransport:{open(){}},
            require(name){
                if(name==="axios") return {create:()=>({get(url){calls.push(url);}})};
                if(name==="graphql-request") return {
                    GraphQLClient:class {
                        request(document){ calls.push(document.match(/^query\s+\w+/)[0]); }
                    }
                };
                throw new Error("Unexpected module");
            }
        };
        let completion="normal";
        try { vm.runInNewContext(source,scope,{timeout:1000}); }
        catch(error) { completion=error.name; }
        results[name].push({flag,calls,completion});
    }
}
process.stdout.write(JSON.stringify(results));
'''
    result = subprocess.run(
        [node, "-e", script], input=json.dumps(_NORMAL_NATIVE_BRANCH_CASES),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("name", _NORMAL_NATIVE_BRANCH_CASES)
@pytest.mark.parametrize("whole_engine", [False, True], ids=["detector", "engine"])
def test_native_branch_authority_follows_completing_receivers(
    name, whole_engine, normal_native_branch_oracle,
):
    source = _NORMAL_NATIVE_BRANCH_CASES[name]
    branches = normal_native_branch_oracle[name]
    if name in {"xhr-unknown", "xhr-custom"}:
        # Both receivers can complete, so one native branch is insufficient authority.
        assert [branch["completion"] for branch in branches] == ["normal", "normal"]
        assert [branch["calls"] for branch in branches] == [[], ["/api/native"]]
        expected = set()
    else:
        expected = {value for branch in branches for value in branch["calls"]}
        if name in {"xhr-undefined", "xhr-null"}:
            assert [branch["calls"] for branch in branches] == [
                ["/api/catch"], ["/api/argument", "/api/native", "/api/normal"],
            ]
        elif name.endswith("-only"):
            assert [branch["calls"] for branch in branches] == [
                ["/api/catch"], ["/api/catch"],
            ]
        else:
            assert [branch["completion"] for branch in branches] == ["TypeError", "normal"]
            assert branches[0]["calls"] == []
            assert len(branches[1]["calls"]) == 1

    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "branch-completion.js", "branch-completion")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        rows = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        rows = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    value_type = "graphql_operation" if name == "graphql-undefined" else "api_endpoint"
    findings = [row for row in rows if row.value_type == value_type]
    assert {row.extracted_value for row in findings} == expected
    assert all(row.confidence.value == "high" for row in findings)
    if name == "axios-undefined":
        assert context.metadata.get("analysis_incomplete") == [{
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": "ambient_property_read_unresolved",
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        }]
    elif name not in {"xhr-unknown", "xhr-custom"}:
        assert not context.metadata.get("analysis_incomplete")
