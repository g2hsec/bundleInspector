"""Branch joins and explicit GraphQL-client provenance regressions."""

from __future__ import annotations

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector


def _findings(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    return list(EndpointDetector().match(ir, context))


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

    assert endpoints == {"/api/guaranteed", "/api/stable-no-else"}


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

    assert endpoints == {"/api/xhr-guaranteed", "/api/xhr-nested"}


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

    assert operations == {"query RequestVerified"}


def test_graphql_client_reassignment_kills_provenance_but_http_context_remains() -> None:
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

    assert operations == {"query TransportVerified"}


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
