"""Source-ordered HTTP provenance and request-contract regressions."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated


def _analyze(source: str) -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    findings = [
        finding
        for finding in authenticated(EndpointDetector().match(ir, context), context.source_content)
        if finding.value_type == "api_endpoint"
    ]
    return findings, context


def _with_saved_fetch(source: str) -> str:
    return "const observedFetch=fetch;\n" + re.sub(r"(?<![\w$.])fetch\(", "observedFetch(", source)


def _http_events(*reasons: str) -> list[dict[str, Any]]:
    return [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in reasons]


def _assert_ambient_getter_can_replace_fetch(source: str, expected: set[str]) -> None:
    """Execute only these authored completion fixtures with an observable getter."""
    properties = sorted(set(re.findall(r"globalThis\.(maybe|flag|obj|x)\b", source)))
    assert properties
    script = r"""
const vm=require('node:vm');
const {source,control,properties}=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const rows=[];
for(const code of [source,control]) {
  const calls=[];let reads=0;
  const context=vm.createContext({fetch:x=>{calls.push(String(x));return {}},
    atob:x=>Buffer.from(x,'base64').toString('binary')});
  for(const name of properties) Object.defineProperty(context,name,{get(){
    reads++;context.fetch=()=>({});
    return name==='obj'?{x:false}:name==='x'?1:name==='flag'?false:null;
  }});
  try {vm.runInContext(code,context,{timeout:1000})} catch(error) {
    if(!['ReferenceError','TypeError'].includes(error.name) && error!==1) throw error;
  }
  rows.push({calls,reads});
}
process.stdout.write(JSON.stringify(rows));
"""
    result = subprocess.run(
        ["node", "-e", script],
        input=json.dumps({"source": source, "control": _with_saved_fetch(source), "properties": properties}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    original, control = json.loads(result.stdout)
    assert original["reads"] > 0 and control["reads"] > 0
    assert original["calls"] == []
    assert set(control["calls"]) <= expected


def _by_url(source: str) -> dict[str, RuleResult]:
    findings, _ = _analyze(source)
    return {finding.extracted_value: finding for finding in findings}


def _contract(finding: RuleResult) -> dict[str, Any]:
    contract = finding.metadata.get("request_contract")
    assert isinstance(contract, dict)
    return contract


def test_request_inline_bound_clone_and_fetch_override_contracts() -> None:
    findings = _by_url(
        """
        fetch(new Request("/api/inline", {
            method: "POST",
            headers: {Authorization: "Bearer inline-secret"},
            body: JSON.stringify({name: "inline"})
        }));
        const bound = new Request("/api/bound?mode=full", {
            method: "DELETE",
            headers: {Authorization: "Bearer bound-secret", "X-Base": "yes"},
            body: JSON.stringify({id: 1})
        });
        fetch(bound, {method: "PATCH"});
        const cloned = new Request("/api/clone", {
            method: "POST",
            headers: {"X-Base": "replaced"},
            body: "old=1"
        }).clone();
        fetch(cloned, {
            method: "PUT",
            headers: {"X-Call": "effective"},
            body: JSON.stringify({replacement: true})
        });
        """
    )

    inline = _contract(findings["/api/inline"])
    assert inline["method"] == "POST"
    assert inline["auth"]["scheme"] == "bearer"
    assert inline["headers"] == {"Authorization": "Bearer inline-secret"}
    assert inline["body"]["shape"] == {"name": "string"}

    bound = _contract(findings["/api/bound?mode=full"])
    assert bound["method"] == "PATCH"
    assert bound["query_params"] == {"mode": "full"}
    assert set(bound["headers"]) == {"Authorization", "X-Base"}
    assert bound["body"]["shape"] == {"id": "number"}

    clone = _contract(findings["/api/clone"])
    assert clone["method"] == "PUT"
    assert clone["headers"] == {"X-Call": "effective"}
    assert clone["body"]["shape"] == {"replacement": "boolean"}


def test_global_fetch_destructure_bind_assignment_and_sequence_provenance() -> None:
    findings = _by_url(
        """
        const {fetch: destructured} = window;
        destructured("/api/destructured", {method: "POST"});
        const bound = window.fetch.bind(window);
        bound("/api/bound", {method: "PUT"});
        let assigned;
        assigned = globalThis.fetch;
        assigned("/api/assigned", {method: "PATCH"});
        (0, self.fetch)("/api/sequence", {method: "DELETE"});
        """
    )
    assert {(url, finding.metadata["method"]) for url, finding in findings.items()} == {
        ("/api/destructured", "POST"),
        ("/api/bound", "PUT"),
        ("/api/assigned", "PATCH"),
        ("/api/sequence", "DELETE"),
    }


def test_global_fetch_member_kill_and_exact_reacquisition_are_shared_by_hosts() -> None:
    findings = _by_url(
        """
        const nativeFetch = window.fetch;
        window.fetch = customTransport;
        globalThis.fetch("/api/killed-cross-host");
        const {fetch: killedAlias} = self;
        killedAlias("/api/killed-destructure");

        self.fetch = nativeFetch;
        const {fetch: restoredAlias} = globalThis;
        restoredAlias("/api/restored-destructure", {method: "POST"});

        window.fetch++;
        self.fetch("/api/killed-update");
        globalThis.fetch = nativeFetch;
        window.fetch += nativeFetch;
        globalThis.fetch("/api/killed-compound");

        self["fetch"] = nativeFetch;
        window.fetch("/api/restored-computed", {method: "PATCH"});
        """
    )

    assert set(findings) == {
        "/api/restored-destructure",
        "/api/restored-computed",
    }
    assert findings["/api/restored-destructure"].metadata["method"] == "POST"
    assert findings["/api/restored-computed"].metadata["method"] == "PATCH"


def test_global_request_url_and_xhr_members_require_matching_native_restoration() -> None:
    source = """
        const NativeRequest = window.Request;
        const NativeURL = self.URL;
        const NativeXHR = globalThis.XMLHttpRequest;

        window.Request = CustomRequest;
        fetch(new globalThis.Request("/api/killed-request"));
        self.Request = NativeURL;
        fetch(new window.Request("/api/wrong-kind-request"));
        globalThis.Request = NativeRequest;
        fetch(new self.Request("/api/restored-request", {method: "POST"}));

        globalThis.URL = CustomURL;
        fetch(new window.URL("/api/killed-url", "https://api.example"));
        self.URL = NativeURL;
        fetch(new globalThis.URL("/api/restored-url", "https://api.example"));

        self.XMLHttpRequest = CustomXHR;
        const killedXhr = new window.XMLHttpRequest();
        killedXhr.open("PUT", "/api/killed-xhr");
        killedXhr.send();
        window.XMLHttpRequest = NativeXHR;
        const restoredXhr = new globalThis.XMLHttpRequest();
        restoredXhr.open("DELETE", "/api/restored-xhr");
        restoredXhr.send();
        """
    original, original_context = _analyze(source)
    assert [item.extracted_value for item in original] == ['${dynamic}', '/api/restored-xhr']
    assert original_context.metadata.get("analysis_incomplete", []) == _http_events('implicit_coercion_unresolved', 'ambient_property_read_unresolved')
    findings = _by_url(_with_saved_fetch(source))

    assert "/api/killed-request" not in findings
    assert "/api/wrong-kind-request" not in findings
    assert "https://api.example/api/killed-url" not in findings
    assert "/api/killed-xhr" not in findings
    assert findings["/api/restored-request"].metadata["method"] == "POST"
    assert "https://api.example/api/restored-url" in findings
    assert findings["/api/restored-xhr"].metadata["method"] == "DELETE"


def test_destructuring_targets_kill_and_restore_shared_global_native_members() -> None:
    source = """
        const nativeFetch = window.fetch;
        const nativeRequest = self.Request;

        ({fetch: globalThis.fetch} = {fetch: customTransport});
        self.fetch("/api/killed-target-fetch");
        ({fetch: window.fetch} = {fetch: nativeFetch});
        globalThis.fetch("/api/restored-target-fetch", {method: "PUT"});

        ({Request: self.Request} = {Request: CustomRequest});
        fetch(new window.Request("/api/killed-target-request"));
        ({Request: globalThis.Request} = {Request: nativeRequest});
        fetch(new self.Request("/api/restored-target-request", {method: "PATCH"}));

        const mutableSource = {fetch: nativeFetch};
        mutableSource.fetch = customTransport;
        ({fetch: self.fetch} = mutableSource);
        window.fetch("/api/killed-mutated-source");
        mutableSource.fetch = nativeFetch;
        ({fetch: globalThis.fetch} = mutableSource);
        self.fetch("/api/restored-mutated-source", {method: "DELETE"});
        """
    original, original_context = _analyze(source)
    assert [item.extracted_value for item in original] == ['/api/restored-target-fetch', '${dynamic}', '/api/restored-mutated-source']
    assert original_context.metadata.get("analysis_incomplete", []) == _http_events('implicit_coercion_unresolved')
    findings = _by_url(_with_saved_fetch(source))

    assert "/api/killed-target-fetch" not in findings
    assert "/api/killed-target-request" not in findings
    assert "/api/killed-mutated-source" not in findings
    assert findings["/api/restored-target-fetch"].metadata["method"] == "PUT"
    assert findings["/api/restored-target-request"].metadata["method"] == "PATCH"
    assert findings["/api/restored-mutated-source"].metadata["method"] == "DELETE"


def test_fetch_shadow_and_reassignment_kill_do_not_restore_name_only_detection() -> None:
    findings, _ = _analyze(
        """
        const alias = window.fetch;
        alias = localFetch;
        alias("/api/killed-alias");
        function shadowed(fetch) {
            fetch("/api/shadowed-param");
        }
        function shadowedGlobal(window) {
            window.fetch("/api/shadowed-global");
        }
        {
            const window = {fetch: localFetch};
            window.fetch("/api/shadowed-window");
        }
        """
    )
    assert not findings


def test_axios_import_require_create_assignment_and_empty_create() -> None:
    findings = _by_url(
        """
        import ax from "axios";
        ax.post("/api/imported", {name: "a"});
        const required = require("axios").default;
        required.put("/api/required", {name: "b"});
        let client;
        client = ax.create({
            baseURL: "https://api.example.com",
            headers: {Authorization: "Bearer default-secret", "X-Mode": "default"}
        });
        client.get("/users", {headers: {"x-mode": "call"}});
        const empty = required.create();
        empty.post("/api/empty-create", {enabled: true});
        """
    )
    assert _contract(findings["/api/imported"])["body"]["shape"] == {"name": "string"}
    assert _contract(findings["/api/required"])["method"] == "PUT"

    client = _contract(findings["https://api.example.com/users"])
    assert client["auth"]["scheme"] == "bearer"
    assert set(client["headers"]) == {"Authorization", "x-mode"}
    assert client["headers"]["x-mode"] == "call"

    empty = _contract(findings["/api/empty-create"])
    assert empty["method"] == "POST"
    assert empty["body"]["shape"] == {"enabled": "boolean"}


def test_axios_shadow_module_and_client_reassignment_are_killed() -> None:
    findings, _ = _analyze(
        """
        const axios = {post() {}, create() { return {get() {}}; }};
        axios.post("/api/shadowed-axios");
        const notAxios = require("./axios");
        notAxios.post("/api/non-package-require");
        """
    )
    assert not findings

    killed_findings, _ = _analyze(
        """
        import ax from "axios";
        let client = ax.create();
        client = localClient;
        client.get("/api/killed-client");
        function shadowedAlias(ax) {
            ax.post("/api/shadowed-import-alias");
        }
        """
    )
    assert not killed_findings

    wrong_import_findings, _ = _analyze(
        'import ax from "./axios"; ax.post("/api/non-package-import");'
    )
    assert not wrong_import_findings


def test_xhr_open_headers_send_are_correlated_per_allocation() -> None:
    findings = _by_url(
        """
        let first = new XMLHttpRequest();
        first.open("POST", "/api/first");
        first.setRequestHeader("Authorization", token);
        first.send(JSON.stringify({first: 1}));

        let second = new XMLHttpRequest();
        second.open("PUT", "/api/second");
        second.setRequestHeader("X-Second", "yes");
        second.send(JSON.stringify({second: true}));

        first = new XMLHttpRequest();
        first.open("PATCH", "/api/reallocated");
        first.setRequestHeader("X-New", "new");
        first.send("value=1");
        """
    )
    first = _contract(findings["/api/first"])
    assert first["method"] == "POST"
    assert first["auth"]["scheme"] == "bearer?"
    assert first["body"]["shape"] == {"first": "number"}

    second = _contract(findings["/api/second"])
    assert second["headers"] == {"X-Second": "yes"}
    assert second["body"]["shape"] == {"second": "boolean"}

    reallocated = _contract(findings["/api/reallocated"])
    assert reallocated["headers"] == {"X-New": "new"}
    assert reallocated["body"]["kind"] == "urlencoded"
    assert "allocation and source order" in reallocated["notes"][0]


def test_xhr_reassignment_and_shadowed_constructor_do_not_correlate() -> None:
    findings, _ = _analyze(
        """
        let xhr = new XMLHttpRequest();
        xhr = localTransport;
        xhr.open("POST", "/api/killed-xhr");
        {
            const XMLHttpRequest = LocalXHR;
            const local = new XMLHttpRequest();
            local.open("POST", "/api/shadowed-xhr");
        }
        function shadowedConstructor(XMLHttpRequest) {
            const local = new XMLHttpRequest();
            local.open("POST", "/api/shadowed-xhr-param");
        }
        """
    )
    assert not findings


def test_url_search_params_mutations_follow_alias_and_allocation_order() -> None:
    findings = _by_url(
        """
        const url = new URL("/users?remove=1", "https://api.example.com");
        const alias = url;
        alias.searchParams.delete("remove");
        url.searchParams.set("id", userId);
        alias.searchParams.append("mode", "full");
        fetch(url);

        let replaced = new URL("/old", "https://api.example.com");
        replaced = other;
        fetch(replaced);

        const branchUrl = new URL("/branch", "https://api.example.com");
        const branchAlias = branchUrl;
        if (enabled) {
            branchAlias.searchParams.set("mode", "branch");
            fetch(branchUrl);
        }
        """
    )
    effective = "https://api.example.com/users?id=${...}&mode=full"
    assert effective in findings
    assert _contract(findings[effective])["query_params"] == {
        "id": "${...}",
        "mode": "full",
    }
    assert "https://api.example.com/old" not in findings
    assert "${dynamic}" in findings
    assert "https://api.example.com/branch?mode=branch" in findings


def test_empty_concat_and_generic_dynamic_fetch_paths_are_distinct() -> None:
    findings = _by_url(
        """
        fetch("/api/exact" + "");
        fetch(prefix + segment);
        fetch(runtimeValue);
        """
    )
    # Unknown operands may be numbers or objects with observable conversion;
    # their identifier names do not prove a string-concatenation contract.
    assert set(findings) == {"/api/exact", "${dynamic}"}
    assert findings["/api/exact"].confidence.value == "high"
    assert findings["${dynamic}"].confidence.value == "low"
    dynamic_contract = _contract(findings["${dynamic}"])
    assert dynamic_contract["confidence"] == "low"
    assert dynamic_contract["notes"] == [
        "URL remained dynamic after bounded static resolution",
        "URL remained dynamic after source-ordered lexical resolution",
    ]
    control = _by_url('const prefix="/api/",segment="joined";fetch(prefix+segment);')
    assert set(control) == {"/api/joined"}
    assert control["/api/joined"].confidence.value == "high"


def test_resolver_budget_boundary_keeps_partial_evidence_and_discloses_loss() -> None:
    below_expr = '"/api/boundary"' + '+ "x"' * 249
    below_findings, below_context = _analyze(f"fetch({below_expr});")
    assert below_findings[0].extracted_value == "/api/boundary" + "x" * 249
    assert "analysis_incomplete" not in below_context.metadata

    capped_expr = '"/api/boundary"' + '+ "x"' * 250
    capped_findings, capped_context = _analyze(f"fetch({capped_expr});")
    # The resolver gives up at its budget and says so. The source projection of the same
    # concatenation still supplies the complete text, at reduced confidence.
    assert capped_findings[0].extracted_value == "/api/boundary" + "x" * 250
    assert capped_findings[0].confidence.value == "medium"
    assert below_findings[0].confidence.value == "high"
    events = capped_context.metadata["analysis_incomplete"]
    resolver_events = [
        event for event in events if event.get("reason") == "resolver_budget_exhausted"
    ]
    assert resolver_events == [
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "string_resolution",
            "reason": "resolver_budget_exhausted",
            "partial_results": True,
            "limit": 250,
        }
    ]


def test_static_asset_and_non_http_receiver_negatives_remain_suppressed() -> None:
    findings, _ = _analyze(
        """
        fetch("/static/app.js");
        import ax from "axios";
        ax({method: "GET", url: "/static/vendor.js"});
        const map = new Map();
        map.get("/api/not-http");
        """
    )
    assert not findings


def test_source_order_prevents_future_killed_and_escaped_constant_attribution() -> None:
    findings, _ = _analyze(
        """
        let stable = "/api/stable-before-kill";
        fetch(stable);
        stable = runtimeValue;
        fetch(stable);

        try {
            fetch(future);
        } catch {}
        const future = "/api/future-declaration";

        {
            const scoped = "/api/scoped";
            fetch(scoped);
        }
        fetch(scoped);
        """
    )
    calls = [finding for finding in findings if finding.value_type == "api_endpoint"]
    exact = {finding.extracted_value: finding for finding in calls}

    assert "/api/stable-before-kill" in exact
    assert "/api/scoped" in exact
    assert "/api/future-declaration" not in exact
    assert all(
        finding.confidence.value != "high" and _contract(finding)["confidence"] != "high"
        for finding in calls
        if finding.extracted_value not in {"/api/stable-before-kill", "/api/scoped"}
    )


def test_declared_local_clients_do_not_inherit_name_only_http_provenance() -> None:
    findings, _ = _analyze(
        """
        function invoke(client) {
            client.get("/api/local-client-param");
        }
        function shadowAxios(axios) {
            const client = axios.create({baseURL: "https://local.invalid"});
            client.get("/api/local-shadowed-axios");
        }
        {
            const axios = localAxios;
            const client = axios.create();
            client.post("/api/local-shadowed-block");
        }
        """
    )

    assert not findings


def test_conditional_do_body_and_finally_preserve_guaranteed_fetch_aliases() -> None:
    findings = _by_url(
        """
        const conditional = flag ? fetch : window.fetch;
        conditional("/api/conditional-alias");

        let fromDo;
        do {
            fromDo = self.fetch;
        } while (again);
        fromDo("/api/do-body-alias");

        let fromFinally;
        try {
            mayThrow();
        } finally {
            fromFinally = globalThis.fetch;
        }
        fromFinally("/api/finally-alias");
        """
    )

    assert set(findings) == {
        "/api/conditional-alias",
        "/api/do-body-alias",
        "/api/finally-alias",
    }


def test_nested_var_http_names_hoist_but_block_lexicals_do_not_escape() -> None:
    program = """
        fetch("/api/program-before-var");
        if (enabled) {
            var fetch = localFetch;
        }
        fetch("/api/program-after-var");
        """
    # A module's hoisted `var fetch` is `undefined` until its declaration runs.
    module_findings, _ = _analyze("export {};" + program)
    assert not module_findings
    # A classic script's top-level `var fetch` is the global property `window.fetch`: hoisting
    # leaves the native in place, so the first call sends the request; the second may call
    # `localFetch`.
    program_findings, _ = _analyze(program)
    assert [
        (finding.value_type, finding.extracted_value) for finding in program_findings
    ] == [("api_endpoint", "/api/program-before-var")]

    function_findings, _ = _analyze(
        """
        function invoke() {
            axios.post("/api/function-before-var");
            {
                var axios = localAxios;
            }
            axios.post("/api/function-after-var");
        }
        """
    )
    assert not function_findings

    block_findings = _by_url(
        """
        fetch("/api/outside-before");
        try {
            {
                fetch("/api/block-tdz");
                let fetch = localFetch;
                fetch("/api/block-local");
            }
        } catch {
        }
        fetch("/api/outside-after");
        """
    )
    assert set(block_findings) == {"/api/outside-before", "/api/outside-after"}


def test_request_details_follow_source_order_for_scalar_and_object_bindings() -> None:
    source = """
        let method = "POST";
        let headers = {"X-Stable": "yes"};
        let config = {method, headers};
        fetch("/api/details-stable", config);

        method = runtimeMethod;
        headers = runtimeHeaders;
        config = runtimeConfig;
        fetch("/api/details-killed", {method, headers});
        fetch("/api/details-config-killed", config);

        try {
            fetch("/api/details-future", {
                method: futureMethod,
                headers: futureHeaders
            });
        } catch {
        }
        const futureMethod = "DELETE";
        const futureHeaders = {"X-Future": "no"};

        {
            const scopedMethod = "PATCH";
            const scopedHeaders = {"X-Scoped": "yes"};
            fetch("/api/details-scoped", {
                method: scopedMethod,
                headers: scopedHeaders
            });
        }
        fetch("/api/details-escaped", {
            method: scopedMethod,
            headers: scopedHeaders
        });

        const verbs = {write: "PUT"};
        const {write: destructuredMethod} = verbs;
        const aliasedHeaders = {"X-Alias": "kept"};
        const headerAlias = aliasedHeaders;
        fetch("/api/details-alias", {
            method: destructuredMethod,
            headers: headerAlias
        });

        const mutableConfig = {
            method: "DELETE",
            headers: {"X-Mutable": "before"}
        };
        const mutableAlias = mutableConfig;
        fetch("/api/details-member-before", mutableAlias);
        mutableConfig.method = runtimeMethod;
        mutableConfig.headers = runtimeHeaders;
        fetch("/api/details-member-killed", mutableAlias);
        mutableConfig.method = "PATCH";
        mutableConfig.headers = {"X-Mutable": "restored"};
        fetch("/api/details-member-restored", mutableAlias);

        const computedConfig = {
            method: "POST",
            headers: {"X-Computed": "before"}
        };
        computedConfig[runtimeKey] = runtimeValue;
        fetch("/api/details-computed-killed", computedConfig);
        """
    original, original_context = _analyze(source)
    assert [item.extracted_value for item in original] == ['/api/details-stable', '/api/details-killed', '/api/details-config-killed']
    assert original_context.metadata.get("analysis_incomplete", []) == _http_events('native_argument_conversion_unresolved', 'member_update_semantics_unresolved')
    findings = _by_url(_with_saved_fetch(source))

    stable = _contract(findings["/api/details-stable"])
    assert stable["method"] == "POST"
    assert stable["headers"] == {"X-Stable": "yes"}

    for url in (
        "/api/details-killed",
        "/api/details-config-killed",
        "/api/details-escaped",
    ):
        contract = _contract(findings[url])
        # WP-04A keeps unresolved methods UNKNOWN, not a guessed fetch default.
        assert contract["method"] == "UNKNOWN"
        assert contract["headers"] == {}
    assert "/api/details-future" not in findings

    scoped = _contract(findings["/api/details-scoped"])
    assert scoped["method"] == "PATCH"
    assert scoped["headers"] == {"X-Scoped": "yes"}

    alias = _contract(findings["/api/details-alias"])
    assert alias["method"] == "PUT"
    assert alias["headers"] == {"X-Alias": "kept"}

    member_before = _contract(findings["/api/details-member-before"])
    assert member_before["method"] == "DELETE"
    assert member_before["headers"] == {"X-Mutable": "before"}

    member_killed = _contract(findings["/api/details-member-killed"])
    assert member_killed["method"] == "UNKNOWN"
    assert member_killed["headers"] == {}

    member_restored = _contract(findings["/api/details-member-restored"])
    # Earlier conversion exposed this same object to unknown code; later writes
    # cannot prove its descriptors or retained aliases are safe.
    assert member_restored["method"] == "UNKNOWN"
    assert member_restored["headers"] == {}
    fresh = _by_url(_with_saved_fetch(source) +
        'observedFetch("/api/details-fresh",{method:"PATCH",headers:{"X-Mutable":"restored"}});')
    assert _contract(fresh["/api/details-fresh"])["method"] == "PATCH"
    assert _contract(fresh["/api/details-fresh"])["headers"] == {"X-Mutable": "restored"}

    computed_killed = _contract(findings["/api/details-computed-killed"])
    assert computed_killed["method"] == "UNKNOWN"
    assert computed_killed["headers"] == {}


def test_request_detail_spreads_use_last_wins_and_kill_unknown_guarantees() -> None:
    source = """
        const known = {
            method: "PUT",
            headers: {"X-Known": "yes"}
        };
        const dynamic = runtimeOptions;
        fetch("/api/spread-known", {
            method: "POST",
            headers: {"X-Old": "old"},
            ...known
        });
        fetch("/api/spread-unknown", {
            method: "POST",
            headers: {"X-Stale": "no"},
            ...dynamic
        });
        fetch("/api/spread-restored", {
            method: "POST",
            headers: {"X-Stale": "no"},
            ...dynamic,
            method: "PATCH",
            headers: {...runtimeHeaders, "X-New": "yes"}
        });
        """
    original, original_context = _analyze(source)
    assert [item.extracted_value for item in original] == ['/api/spread-known', '/api/spread-unknown']
    assert original_context.metadata.get("analysis_incomplete", []) == _http_events('member_update_semantics_unresolved', 'native_argument_conversion_unresolved')
    findings = _by_url(_with_saved_fetch(source))

    known = _contract(findings["/api/spread-known"])
    assert known["method"] == "PUT"
    assert known["headers"] == {"X-Known": "yes"}

    unknown = _contract(findings["/api/spread-unknown"])
    assert unknown["method"] == "UNKNOWN"
    assert unknown["headers"] == {}

    restored = _contract(findings["/api/spread-restored"])
    assert restored["method"] == "UNKNOWN"
    assert restored["headers"] == {}
    # Project known own fields into a closed RequestInit instead of forwarding
    # all unknown fields whose Web IDL conversion can run arbitrary code.
    closed = _by_url('const send=fetch;const options={...runtimeOptions,method:"PATCH"};'
                     'send("/api/spread-closed",{method:options.method,headers:{"X-New":"yes"}});')
    assert _contract(closed["/api/spread-closed"])["method"] == "PATCH"
    assert _contract(closed["/api/spread-closed"])["headers"] == {"X-New": "yes"}


def test_legacy_config_helper_fallback_requires_a_live_lexical_binding() -> None:
    findings = _by_url(
        """
        const liveHelper = () => ({
            method: "POST",
            url: "/api/helper-live",
            headers: {"X-Live": "yes"}
        });
        axios(liveHelper());

        let killedHelper = () => ({
            method: "DELETE",
            url: "/api/helper-killed",
            headers: {"X-Killed": "no"}
        });
        killedHelper = runtimeHelper;
        axios(killedHelper());

        try {
            axios(futureHelper());
        } catch {
        }
        const futureHelper = () => ({
            method: "PATCH",
            url: "/api/helper-future",
            headers: {"X-Future": "no"}
        });

        {
            const scopedHelper = () => ({
                method: "PUT",
                url: "/api/helper-scoped",
                headers: {"X-Scoped": "yes"}
            });
            axios(scopedHelper());
        }
        axios(scopedHelper());
        """
    )

    live = _contract(findings["/api/helper-live"])
    assert live["method"] == "POST"

    scoped = _contract(findings["/api/helper-scoped"])
    assert scoped["method"] == "PUT"
    assert len(findings["/api/helper-scoped"].metadata["call_sites"]) == 1

    assert "/api/helper-killed" not in findings
    assert "/api/helper-future" not in findings


def test_no_witness_binding_kinds_and_cross_scope_writes_preserve_abruptness() -> None:
    hoisted = _by_url(
        """
        future();
        function future() {}
        fetch("/api/function-hoist-live");
        """
    )
    assert set(hoisted) == {"/api/function-hoist-live"}

    const_tdz = _by_url(
        """
        future();
        const future = () => {};
        fetch("/api/const-after-dead");
        """
    )
    assert not const_tdz

    var_preinit = _by_url(
        """
        future();
        var future = () => {};
        fetch("/api/var-after-dead");
        """
    )
    assert not var_preinit

    cross_scope_write = _by_url(
        """
        let client;
        function configure() {
            client = fetch;
        }
        configure();
        client("/api/helper-written");
        """
    )
    assert set(cross_scope_write) == {"/api/helper-written"}


def test_parameter_default_tdz_depends_on_the_active_default() -> None:
    abrupt = _by_url(
        """
        function run(value = later, later = () => {}) {}
        run();
        fetch("/api/parameter-default-dead");
        """
    )
    assert not abrupt

    bypassed = _by_url(
        """
        function run(value = later, later = () => {}) {}
        run(1);
        fetch("/api/parameter-default-live");
        """
    )
    assert set(bypassed) == {"/api/parameter-default-live"}


def test_named_class_heritage_tdz_blocks_only_the_abrupt_program() -> None:
    abrupt = _by_url(
        """
        const C = class fetch extends fetch("/api/class-heritage-dead") {};
        fetch("/api/class-after-dead");
        """
    )
    assert not abrupt

    live = _by_url(
        """
        const C = class Local {
            static {
                fetch("/api/class-static-live");
            }
        };
        fetch("/api/class-after-live");
        """
    )
    assert set(live) == {"/api/class-static-live", "/api/class-after-live"}


def test_parameter_default_tdz_preserves_call_mode_and_nested_order() -> None:
    for source in (
        """
        function* run(value = later, later = 1) {}
        run();
        fetch("/api/generator-default-dead");
        """,
        """
        async function* run(value = later, later = 1) {}
        run();
        fetch("/api/async-generator-default-dead");
        """,
        """
        function run({value = later, later = 1} = {}) {}
        run();
        fetch("/api/object-sibling-default-dead");
        """,
        """
        function run([value = later, later = 1] = []) {}
        run();
        fetch("/api/array-sibling-default-dead");
        """,
        """
        function run(value = (() => later)(), later = 1) {}
        run();
        fetch("/api/immediate-iife-default-dead");
        """,
    ):
        assert not _by_url(source)

    live = _by_url(
        """
        async function asyncRun(value = later, later = 1) {}
        asyncRun();

        function earlierSibling({earlier = 1, later = earlier} = {}) {}
        earlierSibling();

        function dormant(value = () => later, later = 1) {}
        dormant();

        function skipped(value = false && later, later = 1) {}
        skipped();

        fetch("/api/parameter-mode-controls-live");
        """
    )
    assert set(live) == {"/api/parameter-mode-controls-live"}


def test_class_definition_completion_evaluates_only_runtime_phases() -> None:
    for source in (
        """
        {
            class fetch {
                [fetch("/api/class-computed-inner-dead")]() {}
            }
        }
        fetch("/api/class-computed-after-dead");
        """,
        """
        const C = class Request extends new Request("/api/class-new-inner-dead") {};
        fetch("/api/class-new-after-dead");
        """,
        """
        class C {
            static {
                throw 0;
            }
        }
        fetch("/api/class-static-throw-after-dead");
        """,
        """
        class C {
            static value = future();
        }
        const future = () => 1;
        fetch("/api/class-static-field-after-dead");
        """,
    ):
        assert not _by_url(source)

    live = _by_url(
        """
        class InstanceControl {
            value = future();
            method() {
                throw 0;
            }
        }
        const future = () => 1;

        class BaseControl extends Base {}
        fetch("/api/class-dormant-controls-live");
        """
    )
    assert set(live) == {"/api/class-dormant-controls-live"}


def test_generator_parameter_defaults_execute_without_executing_the_body() -> None:
    generator = _by_url(
        """
        function* run(value = fetch(atob("L2FwaS9nZW4tZGVmYXVsdA=="))) {}
        run();
        """
    )
    assert set(generator) == {"/api/gen-default"}

    async_generator = _by_url(
        """
        async function* run(
            value = fetch(atob("L2FwaS9hc3luYy1nZW4tZGVmYXVsdA=="))
        ) {}
        run();
        """
    )
    assert set(async_generator) == {"/api/async-gen-default"}

    computed_key = _by_url(
        """
        function* run({
            [fetch(atob("L2FwaS9nZW4tZGVmYXVsdA=="))]: value
        }) {}
        run({});
        """
    )
    assert set(computed_key) == {"/api/gen-default"}

    async_computed_key = _by_url(
        """
        async function* run({
            [fetch(atob("L2FwaS9hc3luYy1nZW4tZGVmYXVsdA=="))]: value
        }) {}
        run({});
        """
    )
    assert set(async_computed_key) == {"/api/async-gen-default"}

    nullish_before_key = _by_url(
        """
        function* run({
            [fetch(atob("L2FwaS9nZW4tZGVmYXVsdA=="))]: value
        }) {}
        run();
        fetch("/api/nullish-before-key-dead");
        """
    )
    assert not nullish_before_key

    inactive_default = _by_url(
        """
        function* run(value = fetch(atob("L2FwaS9nZW4tZGVmYXVsdA=="))) {}
        run(1);
        fetch("/api/generator-supplied-live");
        """
    )
    assert set(inactive_default) == {"/api/generator-supplied-live"}

    dormant_body = _by_url(
        """
        function* run() {
            fetch(atob("L2FwaS9nZW5lcmF0b3ItYm9keS1kZWFk"));
        }
        run();
        fetch("/api/generator-body-control-live");
        """
    )
    assert set(dormant_body) == {"/api/generator-body-control-live"}

    active_mutation = _by_url(
        """
        function customAtob() {
            return "/api/default-state-custom";
        }
        function* run(value = (window.atob = customAtob)) {}
        run();
        fetch(atob("L2FwaS9kZWZhdWx0LXN0YXRlLW5hdGl2ZQ=="));
        """
    )
    assert "/api/default-state-native" not in active_mutation

    skipped_mutation = _by_url(
        """
        function customAtob() {
            return "/api/default-state-custom";
        }
        function* run(value = (window.atob = customAtob)) {}
        run(1);
        fetch(atob("L2FwaS9kZWZhdWx0LXN0YXRlLW5hdGl2ZQ=="));
        """
    )
    assert "/api/default-state-native" in skipped_mutation


def test_callee_tdz_precedes_arguments_but_parameter_defaults_follow_them() -> None:
    for source in (
        """
        future(fetch("/api/callee-argument-dead"));
        const future = () => {};
        fetch("/api/callee-suffix-dead");
        """,
        """
        client.get(fetch("/api/member-argument-dead"));
        const client = {get() {}};
        fetch("/api/member-suffix-dead");
        """,
        """
        class Local extends Local(fetch("/api/class-argument-dead")) {}
        fetch("/api/class-suffix-dead");
        """,
    ):
        assert not _by_url(source)

    parameter_default = _by_url(
        """
        function run(first, value = later, later = 1) {}
        run(fetch("/api/default-argument-live"));
        fetch("/api/default-suffix-dead");
        """
    )
    assert set(parameter_default) == {"/api/default-argument-live"}


def test_parameter_default_tdz_requires_every_normal_path_to_reach_it() -> None:
    live_sources = (
        "false && later",
        "true || later",
        "1 ?? later",
        "false ? later : 1",
        "null?.[later]",
        "globalThis.flag && later",
        "globalThis.flag ? later : 1",
    )
    for index, default_expression in enumerate(live_sources):
        source = f"""
            function run(value = {default_expression}, later = 1) {{}}
            run();
            fetch("/api/path-live-{index}");
            """
        expected = {f"/api/path-live-{index}"}
        original, context = _analyze(source)
        if index >= 5:
            assert original == []
            assert context.metadata.get("analysis_incomplete", []) == _http_events("ambient_property_read_unresolved")
            _assert_ambient_getter_can_replace_fetch(source, expected)
            assert set(_by_url(_with_saved_fetch(source))) == expected
        else:
            assert {item.extracted_value for item in original} == expected
            assert context.metadata.get("analysis_incomplete", []) == []

    abrupt_sources = (
        "true && later",
        "false || later",
        "null ?? later",
        "true ? later : 1",
        "globalThis.flag ? later : later",
        "({})?.[later]",
    )
    for index, default_expression in enumerate(abrupt_sources):
        assert not _by_url(
            f"""
            function run(value = {default_expression}, later = 1) {{}}
            run();
            fetch("/api/path-dead-{index}");
            """
        )


def test_parameter_initialization_stops_later_encoded_and_state_effects() -> None:
    for declaration in ("function", "async function", "function*", "async function*"):
        findings = _by_url(
            f"""
            {declaration} run(
                value = later,
                later = 1,
                decoded = fetch(atob("L2FwaS9sYXRlLWRlZmF1bHQ="))
            ) {{}}
            try {{
                run();
            }} catch {{}}
            fetch("/api/parameter-order-after");
            """
        )
        assert set(findings) == {"/api/parameter-order-after"}

    later_mutation = _by_url(
        """
        function customAtob(value) {
            return value;
        }
        function run(
            value = later,
            later = 1,
            mutation = (window.atob = customAtob)
        ) {}
        try {
            run();
        } catch {}
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        """
    )
    assert "/api/state-native" in later_mutation

    earlier_mutation = _by_url(
        """
        function customAtob(value) {
            return value;
        }
        function run(
            mutation = (window.atob = customAtob),
            value = later,
            later = 1
        ) {}
        try {
            run();
        } catch {}
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        fetch("/api/mutation-before-after");
        """
    )
    assert "/api/state-native" not in earlier_mutation
    assert "/api/mutation-before-after" in earlier_mutation

    possible_source = """
        function run(
            value = globalThis.flag && later,
            later = 1,
            decoded = fetch(atob("L2FwaS9wb3NzaWJsZS1kZWZhdWx0"))
        ) {}
        run();
        fetch("/api/possible-default-after");
        """
    assert _by_url(possible_source) == {}
    possible_normal = _by_url(_with_saved_fetch(possible_source))
    assert set(possible_normal) == {
        "${dynamic}",
        "/api/possible-default-after",
    }


def test_class_definition_abrupt_phase_blocks_later_runtime_phases() -> None:
    for source in (
        """
        class C extends Future() {
            [fetch("/api/class-heritage-key-dead")]() {}
            static value = fetch("/api/class-heritage-static-dead");
        }
        const Future = () => class {};
        fetch("/api/class-heritage-suffix-dead");
        """,
        """
        class C {
            [future()]() {}
            static value = fetch("/api/class-key-static-dead");
        }
        const future = () => "key";
        fetch("/api/class-key-suffix-dead");
        """,
        """
        class C {
            static first = future();
            static second = fetch("/api/class-static-later-dead");
        }
        const future = () => 1;
        fetch("/api/class-static-suffix-dead");
        """,
        """
        class C {
            static {
                throw 0;
            }
            static later = fetch("/api/class-block-later-dead");
        }
        fetch("/api/class-block-suffix-dead");
        """,
    ):
        assert not _by_url(source)


def test_lexical_tdz_phase_is_independent_of_atob_witness() -> None:
    for source in (
        """
        atob("eA==");
        client.get(fetch("/api/witness-member-argument-dead"));
        const client = {get() {}};
        fetch("/api/witness-member-suffix-dead");
        """,
        """
        atob("eA==");
        new Future(fetch("/api/witness-new-argument-dead"));
        const Future = class {};
        fetch("/api/witness-new-suffix-dead");
        """,
        """
        client[fetch("/api/computed-key-dead")](
            fetch("/api/computed-argument-dead")
        );
        const client = {};
        fetch("/api/computed-suffix-dead");
        """,
    ):
        assert not _by_url(source)

    var_call = _by_url(
        """
        atob("eA==");
        future(fetch("/api/var-argument-live"));
        var future;
        fetch("/api/var-suffix-dead");
        """
    )
    assert set(var_call) == {"/api/var-argument-live"}


def test_parameter_coercion_eval_and_nested_effect_regions_are_ordered() -> None:
    object_coercion = _by_url(
        """
        function customAtob(value) {
            return value;
        }
        function run({
            [(window.atob = customAtob)]: value
        }) {}
        try {
            run(null);
        } catch {}
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        """
    )
    assert "/api/state-native" in object_coercion

    array_coercion = _by_url(
        """
        function run(
            [value],
            decoded = fetch(atob("L2FwaS9sYXRlLWRlZmF1bHQ="))
        ) {}
        try {
            run(1);
        } catch {}
        fetch("/api/array-coercion-after");
        """
    )
    assert set(array_coercion) == {"/api/array-coercion-after"}

    computed_key_tdz = _by_url(
        """
        function run({
            [later()]: value,
            later = () => {}
        } = {}) {}
        run();
        fetch("/api/parameter-computed-key-suffix-dead");
        """
    )
    assert not computed_key_tdz

    active_eval = _by_url(
        """
        const runtimeSource = "window.atob = value => value";
        function* run(value = eval(runtimeSource)) {}
        run();
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        """
    )
    assert "/api/state-native" not in active_eval

    dormant_eval = _by_url(
        """
        const runtimeSource = "window.atob = value => value";
        function* run() {
            eval(runtimeSource);
        }
        run();
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        """
    )
    assert "/api/state-native" in dormant_eval

    nested_ordinary_mutation = _by_url(
        """
        function customAtob(value) {
            return value;
        }
        function mutate() {
            window.atob = customAtob;
        }
        function* run(value = mutate()) {}
        run();
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        """
    )
    assert "/api/state-native" not in nested_ordinary_mutation

    nested_generator_mutation = _by_url(
        """
        function customAtob(value) {
            return value;
        }
        function* mutate() {
            window.atob = customAtob;
        }
        function* run(value = mutate()) {}
        run();
        fetch(atob("L2FwaS9zdGF0ZS1uYXRpdmU="));
        """
    )
    assert "/api/state-native" in nested_generator_mutation


def test_direct_member_and_optional_calls_preserve_argument_phase() -> None:
    for declaration in ("var", "let"):
        direct_call = _by_url(
            f"""
            {declaration} future;
            future(fetch("/api/{declaration}-call-argument-live"));
            fetch("/api/{declaration}-call-suffix-dead");
            """
        )
        assert set(direct_call) == {f"/api/{declaration}-call-argument-live"}

        direct_new = _by_url(
            f"""
            {declaration} Future;
            new Future(fetch("/api/{declaration}-new-argument-live"));
            fetch("/api/{declaration}-new-suffix-dead");
            """
        )
        assert set(direct_new) == {f"/api/{declaration}-new-argument-live"}

        member_call = _by_url(
            f"""
            {declaration} client;
            client.get(fetch("/api/{declaration}-member-argument-dead"));
            fetch("/api/{declaration}-member-suffix-dead");
            """
        )
        assert not member_call

    optional_member = _by_url(
        """
        var client;
        client?.get(fetch("/api/optional-argument-dead"));
        fetch("/api/optional-suffix-live");
        """
    )
    assert set(optional_member) == {"/api/optional-suffix-live"}

    optional_computed = _by_url(
        """
        var client;
        client?.[fetch("/api/optional-key-dead")](
            fetch("/api/optional-computed-argument-dead")
        );
        fetch("/api/optional-computed-suffix-live");
        """
    )
    assert set(optional_computed) == {"/api/optional-computed-suffix-live"}

    optional_tdz = _by_url(
        """
        client?.get(fetch("/api/optional-tdz-argument-dead"));
        const client = {get() {}};
        fetch("/api/optional-tdz-suffix-dead");
        """
    )
    assert not optional_tdz


def test_call_wrapper_abrupt_barriers_stop_at_the_exact_phase() -> None:
    sequence_callee = _by_url(
        """
        (fetch("/api/sequence-callee-live"), future)(
            fetch("/api/sequence-argument-dead")
        );
        const future = () => {};
        fetch("/api/sequence-suffix-dead");
        """
    )
    assert set(sequence_callee) == {"/api/sequence-callee-live"}

    for source in (
        """
        future.call(null, fetch("/api/call-wrapper-argument-dead"));
        const future = () => {};
        fetch("/api/call-wrapper-suffix-dead");
        """,
        """
        future.apply(null, [fetch("/api/apply-wrapper-argument-dead")]);
        const future = () => {};
        fetch("/api/apply-wrapper-suffix-dead");
        """,
        """
        Reflect.apply(
            future,
            null,
            [fetch("/api/reflect-apply-argument-dead")]
        );
        const future = () => {};
        fetch("/api/reflect-apply-suffix-dead");
        """,
    ):
        assert not _by_url(source)


def test_class_definition_completion_is_transactional_and_export_aware() -> None:
    preserved = _by_url(
        """
        import axios from "axios";
        let client = axios.create({baseURL: "https://class.example"});
        try {
            client = class {
                static {
                    throw 0;
                }
            };
        } catch {}
        client.get("/api/class-assignment-preserved");
        """
    )
    assert set(preserved) == {"https://class.example/api/class-assignment-preserved"}

    for source in (
        """
        class C {
            [future()]() {}
            [fetch("/api/class-later-key-dead")]() {}
            static value = fetch("/api/class-later-static-dead");
        }
        const future = () => "key";
        fetch("/api/class-later-suffix-dead");
        """,
        """
        class C {
            [true && future()]() {}
            static value = fetch("/api/class-logical-static-dead");
        }
        const future = () => "key";
        fetch("/api/class-logical-suffix-dead");
        """,
        """
        const object = {};
        class C {
            [object[future()]]() {}
            static value = fetch("/api/class-member-static-dead");
        }
        const future = () => "key";
        fetch("/api/class-member-suffix-dead");
        """,
        """
        export class C {
            static {
                throw 0;
            }
        }
        fetch("/api/export-named-class-suffix-dead");
        """,
        """
        export default class {
            static {
                throw 0;
            }
        }
        fetch("/api/export-default-class-suffix-dead");
        """,
        """
        class InvalidHeritage extends 1 {}
        fetch("/api/invalid-heritage-suffix-dead");
        """,
    ):
        assert not _by_url(source)

    valid_null_heritage = _by_url(
        """
        class NullHeritage extends null {}
        fetch("/api/null-heritage-suffix-live");
        """
    )
    assert set(valid_null_heritage) == {"/api/null-heritage-suffix-live"}


def test_for_statement_uses_loop_lexicals_but_commits_var_client_initializers() -> None:
    source = """
        import ax from "axios";

        for (
            let fetch = localFetch;
            fetch("/api/loop-test");
            fetch("/api/loop-update")
        ) {
            fetch("/api/loop-body");
            break;
        }
        fetch("/api/after-loop");

        for (
            let lexicalClient = ax.create({baseURL: "https://let.example"});
            keepGoing;
            tick()
        ) {
            lexicalClient.get("/api/let-inside");
            break;
        }
        lexicalClient.get("/api/let-escaped");

        for (
            var functionClient = ax.create({baseURL: "https://var.example"});
            keepGoing;
            tick()
        ) {
            functionClient.get("/api/var-inside");
            break;
        }
        functionClient.get("/api/var-client");

        let assignedClient;
        for (
            assignedClient = ax.create({baseURL: "https://assigned.example"});
            false;
            tick()
        ) {
            assignedClient.get("/api/assigned-inside");
        }
        assignedClient.get("/api/assigned-client");
        """
    original, original_context = _analyze(source)
    assert [item.extracted_value for item in original] == ['https://let.example/api/let-inside', 'https://var.example/api/var-inside', 'https://var.example/api/var-client', 'https://assigned.example/api/assigned-client']
    assert original_context.metadata.get("analysis_incomplete", []) == _http_events('ambient_property_read_unresolved')
    findings = _by_url("const observedFetch=fetch;" + source.replace('fetch("/api/after-loop")', 'observedFetch("/api/after-loop")'))

    assert set(findings) == {
        "/api/after-loop",
        "https://let.example/api/let-inside",
        "https://var.example/api/var-inside",
        "https://var.example/api/var-client",
        "https://assigned.example/api/assigned-client",
    }


def test_destructuring_assignment_tracks_fetch_alias_and_kill_provenance() -> None:
    findings = _by_url(
        """
        let assigned;
        ({fetch: assigned} = window);
        assigned("/api/destructure-assigned", {method: "POST"});

        ({fetch: assigned} = localRuntime);
        assigned("/api/destructure-killed");

        let custom;
        ({fetch: custom} = {fetch: localFetch});
        custom("/api/destructure-custom");

        let fromRest = window.fetch;
        ({fetch: ignored, ...fromRest} = window);
        fromRest("/api/destructure-rest-killed");

        function shadowed(assigned) {
            ({fetch: assigned} = localRuntime);
            assigned("/api/destructure-shadowed");
        }
        """
    )

    assert set(findings) == {"/api/destructure-assigned"}
    assert findings["/api/destructure-assigned"].metadata["method"] == "POST"


def test_destructuring_assignment_restores_config_details_in_source_order() -> None:
    source = """
        let method;
        let headers;
        let config;
        ({
            method,
            headers,
            config
        } = {
            method: "POST",
            headers: {"X-Assigned": "yes"},
            config: {
                method: "PATCH",
                headers: {"X-Config": "yes"}
            }
        });
        fetch("/api/assigned-details", {method, headers});
        fetch("/api/assigned-config", config);

        ({method, headers} = runtimeConfig);
        fetch("/api/assigned-unknown", {method, headers});

        ({method, headers} = {
            method: "DELETE",
            headers: {"X-Stale": "no"},
            ...runtimeConfig
        });
        fetch("/api/assigned-spread-killed", {method, headers});

        ({method, headers} = {
            ...runtimeConfig,
            method: "PUT",
            headers: {"X-Restored": "yes"}
        });
        fetch("/api/assigned-spread-restored", {method, headers});

        let assignedBeforeDeclaration;
        let headersBeforeDeclaration;
        try {
            ({
                method: assignedBeforeDeclaration,
                headers: headersBeforeDeclaration
            } = futureConfig);
        } catch {
        }
        const futureConfig = {
            method: "DELETE",
            headers: {"X-Future": "no"}
        };
        fetch("/api/assigned-tdz", {
            method: assignedBeforeDeclaration,
            headers: headersBeforeDeclaration
        });

        let restConfig = {
            method: "POST",
            headers: {"X-Rest": "stale"}
        };
        ({method, ...restConfig} = runtimeConfig);
        fetch("/api/assigned-rest-killed", restConfig);
        """
    original, original_context = _analyze(source)
    assert [item.extracted_value for item in original] == ['/api/assigned-details', '/api/assigned-config']
    assert original_context.metadata.get("analysis_incomplete", []) == _http_events('ambient_property_read_unresolved', 'member_update_semantics_unresolved')
    findings = _by_url(_with_saved_fetch(source))

    assigned = _contract(findings["/api/assigned-details"])
    assert assigned["method"] == "POST"
    assert assigned["headers"] == {"X-Assigned": "yes"}

    config = _contract(findings["/api/assigned-config"])
    assert config["method"] == "PATCH"
    assert config["headers"] == {"X-Config": "yes"}

    restored = _contract(findings["/api/assigned-spread-restored"])
    assert restored["method"] == "PUT"
    assert restored["headers"] == {"X-Restored": "yes"}

    for url in {
        "/api/assigned-unknown",
        "/api/assigned-spread-killed",
        "/api/assigned-tdz",
        "/api/assigned-rest-killed",
    }:
        contract = _contract(findings[url])
        assert contract["method"] == "UNKNOWN"
        assert contract["headers"] == {}


def test_config_helper_alias_and_safe_call_preserve_exact_contract() -> None:
    findings = _by_url(
        """
        const requestConfig = (url, method) => ({
            url,
            method,
            headers: {"X-Helper": "yes"}
        });
        const alias = requestConfig;
        axios(alias("/api/helper-alias", "PATCH"));

        const callAlias = requestConfig;
        axios(callAlias.call(null, "/api/helper-call", "DELETE"));

        let killed = requestConfig;
        killed = runtimeHelper;
        axios(killed("/api/helper-killed", "POST"));

        function shadowed(alias) {
            axios(alias("/api/helper-shadowed", "PUT"));
        }

        const nameOnly = runtimeHelper;
        axios(nameOnly("/api/helper-name-only", "POST"));

        const unsafeThis = requestConfig;
        axios(unsafeThis.call(window, "/api/helper-unsafe-this", "POST"));

        function receiverConfig(url, method) {
            return this.create(url, method);
        }
        try {
            axios(receiverConfig.call(window, "/api/helper-receiver-dependent", "POST"));
        } catch {
        }

        function recursiveConfig() {
            return recursiveConfig();
        }
        const recursiveAlias = recursiveConfig;
        axios(recursiveAlias());
        """
    )

    alias = _contract(findings["/api/helper-alias"])
    assert alias["method"] == "PATCH"
    assert alias["headers"] == {"X-Helper": "yes"}

    called = _contract(findings["/api/helper-call"])
    assert called["method"] == "DELETE"
    assert called["headers"] == {"X-Helper": "yes"}

    assert "/api/helper-unsafe-this" not in findings
    # Before an opaque call can replace Function.prototype.call, this lexical
    # arrow ignores the receiver and its exact config is still recoverable.
    direct = _by_url('const requestConfig=(url,method)=>({url,method,headers:{"X-Helper":"yes"}});'
                     'const alias=requestConfig;axios(alias.call(window,"/api/helper-unsafe-this","POST"));')
    unsafe_this = _contract(direct["/api/helper-unsafe-this"])
    assert unsafe_this["method"] == "POST"
    assert unsafe_this["headers"] == {"X-Helper": "yes"}

    assert "/api/helper-killed" not in findings
    assert "/api/helper-shadowed" not in findings
    assert "/api/helper-name-only" not in findings
    assert "/api/helper-receiver-dependent" not in findings


def test_helper_symbolic_parameter_respects_shadow_live_tdz_and_reassignment() -> None:
    shadow_findings = _by_url(
        """
        const shadowRoute = shadowId => "/api/shadow/" + shadowId;
        const shadowValue = "outer";
        {
            const shadowValue = runtimeShadowValue;
            fetch(shadowRoute(shadowValue));
        }
        """
    )
    live_findings = _by_url(
        """
        const liveRoute = liveId => "/api/live/" + liveId;
        const liveValue = runtimeLiveValue;
        fetch(liveRoute(liveValue));
        """
    )
    tdz_findings = _by_url(
        """
        const tdzRoute = futureId => "/api/tdz/" + futureId;
        try {
            fetch(tdzRoute(futureValue));
        } catch {
        }
        let futureValue = "future";
        """
    )
    reassigned_findings = _by_url(
        """
        const reassignedRoute = reassignedId => "/api/reassigned/" + reassignedId;
        let reassignedValue = "known";
        reassignedValue = runtimeReassignedValue;
        fetch(reassignedRoute(reassignedValue));
        """
    )

    # The helper's literal prefix is kept and the unresolved argument is a slot, the
    # shape a template literal always had. It is never the stale outer or initial value.
    assert "/api/shadow/outer" not in shadow_findings
    assert set(shadow_findings) == {"/api/shadow/${...}"}
    assert set(live_findings) == {"/api/live/${...}"}
    assert shadow_findings["/api/shadow/${...}"].confidence.value == "medium"
    assert live_findings["/api/live/${...}"].confidence.value == "medium"
    assert "/api/tdz/future" not in tdz_findings
    assert "/api/tdz/${futureId}" not in tdz_findings
    assert set(tdz_findings) == set()
    assert "/api/reassigned/known" not in reassigned_findings
    assert set(reassigned_findings) == {"/api/reassigned/${...}"}
    assert reassigned_findings["/api/reassigned/${...}"].confidence.value == "medium"
    exact = _by_url('const route=id=>"/api/"+id;const value="outer";'
                    '{const value="inner";fetch(route(value));}'
                    'fetch(route(value));let changed="old";changed="new";fetch(route(changed));')
    assert set(exact) == {"/api/inner", "/api/outer", "/api/new"}
    assert all(item.confidence.value == "high" for item in exact.values())


def test_static_atob_authority_tracks_captured_identity_across_opaque_effects() -> None:
    encoded = "L2FwaS9lZmZlY3QtYXV0aG9yaXR5"
    endpoint = "/api/effect-authority"
    positive_sources = (
        (
            "captured-alias-extra",
            "const nativeAtob=atob;"
            "function send(value){fetch(nativeAtob(value))}"
            f'send("{encoded}",globalThis.runtimeEffect());',
        ),
        (
            "direct-callee-captured-before-extra",
            f'fetch(atob("{encoded}",globalThis.runtimeEffect()));',
        ),
        (
            "captured-alias-before-effect",
            "const nativeAtob=atob;globalThis.runtimeEffect();"
            "function send(value){fetch(nativeAtob(value))}"
            f'send("{encoded}");',
        ),
    )
    negative_sources = (
        (
            "global-helper-extra",
            "function send(value){fetch(atob(value))}"
            f'send("{encoded}",globalThis.runtimeEffect());',
        ),
        (
            "global-before-helper",
            "globalThis.runtimeEffect();function send(value){fetch(atob(value))}"
            f'send("{encoded}");',
        ),
        (
            "global-member-before-helper",
            "globalThis.runtimeEffect();function send(value){fetch(window.atob(value))}"
            f'send("{encoded}");',
        ),
    )

    for name, source in positive_sources:
        original = {endpoint} if name == "direct-callee-captured-before-extra" else set()
        assert set(_by_url(source)) == original, name
        assert endpoint in _by_url(_with_saved_fetch(source)), name
    for name, source in negative_sources:
        assert not _by_url(source), name
        assert endpoint not in _by_url(_with_saved_fetch(source)), name


def test_static_atob_effect_authority_restores_and_joins_conservatively() -> None:
    effect_encoded = "L2FwaS9lZmZlY3QtYXV0aG9yaXR5"
    restored_encoded = "L2FwaS9yZXN0b3JlZC1hdXRob3JpdHk="
    restored_source = (
        "const nativeAtob=atob;"
        "function unsafe(value){fetch(atob(value))}"
        f'unsafe("{effect_encoded}",globalThis.runtimeEffect());'
        "window.atob=nativeAtob;"
        "function restored(value){fetch(atob(value))}"
        f'restored("{restored_encoded}",false);'
    )
    assert not _by_url(restored_source)
    restored = _by_url(_with_saved_fetch(restored_source))
    joined_source = (
        "const nativeAtob=atob;"
        "if(globalThis.ready)globalThis.runtimeEffect();"
        "else globalThis.otherRuntimeEffect();"
        "function captured(value){fetch(nativeAtob(value))}"
        "function mutable(value){fetch(atob(value))}"
        f'captured("{effect_encoded}");mutable("{restored_encoded}");'
    )
    assert not _by_url(joined_source)
    joined = _by_url(_with_saved_fetch(joined_source))

    assert "/api/effect-authority" not in restored
    assert "/api/restored-authority" in restored
    assert "/api/effect-authority" in joined
    assert "/api/restored-authority" not in joined


def test_effectful_helper_call_forms_preserve_only_captured_atob_identity() -> None:
    encoded = "L2FwaS9lZmZlY3QtYXV0aG9yaXR5"
    endpoint = "/api/effect-authority"
    cases = (
        (
            "call-global",
            "function send(value){fetch(atob(value))}"
            f'send.call(null,"{encoded}",globalThis.runtimeEffect());',
            False,
        ),
        (
            "call-captured",
            "const nativeAtob=atob;function send(value){fetch(nativeAtob(value))}"
            f'send.call(null,"{encoded}",globalThis.runtimeEffect());',
            True,
        ),
        (
            "apply-global",
            "function send(value){fetch(atob(value))}"
            f'send.apply(null,["{encoded}",globalThis.runtimeEffect()]);',
            False,
        ),
        (
            "apply-captured",
            "const nativeAtob=atob;function send(value){fetch(nativeAtob(value))}"
            f'send.apply(null,["{encoded}",globalThis.runtimeEffect()]);',
            True,
        ),
        (
            "bind-global",
            "function send(value){fetch(atob(value))}"
            f'const bound=send.bind(null,"{encoded}",globalThis.runtimeEffect());bound();',
            False,
        ),
        (
            "bind-captured",
            "const nativeAtob=atob;function send(value){fetch(nativeAtob(value))}"
            f'const bound=send.bind(null,"{encoded}",globalThis.runtimeEffect());bound();',
            True,
        ),
        (
            "construct-global",
            "function Sender(value){fetch(atob(value))}"
            f'new Sender("{encoded}",globalThis.runtimeEffect());',
            False,
        ),
        (
            "construct-captured",
            "const nativeAtob=atob;function Sender(value){fetch(nativeAtob(value))}"
            f'new Sender("{encoded}",globalThis.runtimeEffect());',
            True,
        ),
    )

    for name, source, expected in cases:
        assert not _by_url(source), name
        assert (endpoint in _by_url(_with_saved_fetch(source))) is expected, name


@pytest.mark.parametrize(
    ("source_template", "expected_urls", "captured_urls"),
    [
        pytest.param(
            'function send(value){fetch(atob(value))}send("{E}",new globalThis.RuntimeEffect());',
            (),
            ('${dynamic}',),
            id="red-opaque-new-extra",
        ),
        pytest.param(
            'function send(value){fetch(atob(value))}send("{E}",globalThis.runtimeEffect``);',
            (),
            ('${dynamic}',),
            id="red-unknown-tag-extra",
        ),
        pytest.param(
            'function send(value){fetch(atob(value))}try{send("{E}",1``)}catch{}',
            (),
            (),
            id="red-definite-noncallable-tag-abrupt",
        ),
        pytest.param(
            'function tag(){window.atob=()=>"/evil"}'
            "function send(value){fetch(atob(value))}"
            'send("{E}",tag``);',
            ('/evil',),
            ('/evil',),
            id="red-known-mutating-function-tag",
        ),
        pytest.param(
            'const tag=()=>{window.atob=()=>"/evil"};'
            "function send(value){fetch(atob(value))}"
            'send("{E}",tag``);',
            ('/evil',),
            ('/evil',),
            id="red-known-mutating-arrow-tag",
        ),
        pytest.param(
            'function send(value){fetch(atob(value))}send("{E}",globalThis.runtimeValue);',
            (),
            ('${dynamic}',),
            id="red-observable-member-extra",
        ),
        pytest.param(
            'const side={get value(){window.atob=()=>"/evil"}};'
            "function send(value){fetch(atob(value))}"
            'send("{E}",side.value);',
            ('/evil',),
            ('/evil',),
            id="red-object-getter-mutates-atob",
        ),
        pytest.param(
            'class Side{get value(){window.atob=()=>"/evil"}}const side=new Side();'
            "function send(value){fetch(atob(value))}"
            'send("{E}",side.value);',
            ('/evil',),
            ('/evil',),
            id="red-class-getter-mutates-atob",
        ),
        pytest.param(
            "const side={get value(){throw 1}};"
            "function send(value){fetch(atob(value))}"
            'try{send("{E}",side.value)}catch{}',
            (),
            (),
            id="red-throwing-getter-aborts-helper",
        ),
        pytest.param(
            'const nativeAtob=atob;globalThis.runtimeEffect();fetch(nativeAtob.call(null,"{E}"));',
            (),
            ('${dynamic}',),
            id="red-late-atob-call-member",
        ),
        pytest.param(
            "const nativeAtob=atob;globalThis.runtimeEffect();"
            'fetch(nativeAtob.bind(null,"{E}")());',
            (),
            ('${dynamic}',),
            id="red-late-atob-bind-member",
        ),
        pytest.param(
            "const nativeAtob=atob;"
            'fetch(nativeAtob.apply(null,["{E}",globalThis.runtimeEffect()]));',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="red-apply-member-captured-before-array-effect",
        ),
        pytest.param(
            'const nativeAtob=atob;globalThis.runtimeEffect();fetch(nativeAtob("{E}"));',
            (),
            ('/api/effect-authority',),
            id="green-direct-callee-captured",
        ),
        pytest.param(
            'const nativeAtob=atob;fetch(nativeAtob.call(null,"{E}",globalThis.runtimeEffect()));',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-call-member-captured-before-argument",
        ),
        pytest.param(
            'const nativeAtob=atob;fetch(nativeAtob.apply(null,["{E}"]));',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-native-apply-baseline",
        ),
        pytest.param(
            'const decode=atob.bind(null);globalThis.runtimeEffect();fetch(decode("{E}"));',
            (),
            ('/api/effect-authority',),
            id="green-bound-callable-before-effect",
        ),
        pytest.param(
            "const side={value:false};function send(value){fetch(atob(value))}"
            'send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-known-own-data-extra",
        ),
        pytest.param(
            "const side={get value(){return false}};"
            "function send(value){fetch(atob(value))}"
            'send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-pure-getter-extra",
        ),
        pytest.param(
            "class PureEffect{}function send(value){fetch(atob(value))}"
            'send("{E}",new PureEffect());',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-known-pure-constructor-extra",
        ),
        pytest.param(
            "function tag(){return false}function send(value){fetch(atob(value))}"
            'send("{E}",tag``);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-known-pure-tag-extra",
        ),
        pytest.param(
            'function send(value){fetch(atob(value))}try{send("{E}",new (0)())}catch{}',
            (),
            (),
            id="green-definite-nonconstructor-abrupt",
        ),
        pytest.param(
            "const nativeAtob=atob;globalThis.runtimeEffect();"
            'fetch(nativeAtob.apply(null,["{E}"]));',
            (),
            ('${dynamic}',),
            id="green-late-apply-abstains",
        ),
    ],
)
def test_static_atob_opaque_effect_authority_matrix(
    source_template: str,
    expected_urls: tuple[str, ...],
    captured_urls: tuple[str, ...],
) -> None:
    encoded = "L2FwaS9lZmZlY3QtYXV0aG9yaXR5"
    source = source_template.replace("{E}", encoded)

    assert set(_by_url(source)) == set(expected_urls)
    assert set(_by_url(_with_saved_fetch(source))) == set(captured_urls)


@pytest.mark.parametrize(
    ("source_template", "expected_urls", "captured_urls"),
    [
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'Object.defineProperty(side,"value",null);send("{E}",false);',
            (),
            (),
            id="red-null-descriptor-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}Object.defineProperty("
            'null,"value",{value:false});send("{E}",false);',
            (),
            (),
            id="red-null-target-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'Object.defineProperty(side,"value",{get:1});send("{E}",false);',
            (),
            (),
            id="red-noncallable-get-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'Object.defineProperty(side,"value",{set:false});send("{E}",false);',
            (),
            (),
            id="red-noncallable-set-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{value:false,get(){return false}});send("{E}",false);',
            (),
            (),
            id="red-mixed-value-get-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{writable:true,set(v){}});send("{E}",false);',
            (),
            (),
            id="red-mixed-writable-set-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'const d={get get(){window.atob=()=>"/evil";return ()=>false}};'
            'Object.defineProperty(side,"value",d);send("{E}",side.value);',
            ('/evil',),
            ('/evil',),
            id="red-descriptor-meta-getter-mutates-atob",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'const d={get get(){throw 1}};Object.defineProperty(side,"value",d);'
            'send("{E}",false);',
            (),
            (),
            id="red-descriptor-meta-getter-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'const d={get set(){throw 1}};Object.defineProperty(side,"value",d);'
            'send("{E}",false);',
            (),
            (),
            id="red-descriptor-meta-setter-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};try{Object.defineProperties("
            'side,{a:{get(){window.atob=()=>"/evil"}},b:{get:1}})}catch{}'
            'send("{E}",side.a);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="red-define-properties-invalid-is-atomic",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            "const bad={get get(){throw 1}};try{Object.defineProperties("
            'side,{a:{get(){window.atob=()=>"/evil"}},b:bad})}catch{}'
            'send("{E}",side.a);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="red-define-properties-meta-abrupt-is-atomic",
        ),
        pytest.param(
            'const side={};const d={get enumerable(){fetch("/desc-enum");return true},'
            'get configurable(){fetch("/desc-config");throw 1},'
            'get value(){fetch("/desc-value-dead");return false}};'
            'try{Object.defineProperty(side,"value",d)}catch{}fetch("/desc-after");',
            ('/desc-enum', '/desc-config', '/desc-after'),
            ('/desc-enum', '/desc-config', '/desc-after'),
            id="red-descriptor-field-abrupt-order",
        ),
        pytest.param(
            'const side={};const d={get enumerable(){fetch("/d-e");return true},'
            'get configurable(){fetch("/d-c");return true},'
            'get value(){fetch("/d-v");return false},'
            'get writable(){fetch("/d-w");return true},'
            'get get(){fetch("/d-g");return ()=>false},'
            'get set(){fetch("/d-s");return undefined}};'
            'Object.defineProperty(side,"value",d);fetch("/d-after-dead");',
            ('/d-e', '/d-c', '/d-v', '/d-w', '/d-g', '/d-s'),
            ('/d-e', '/d-c', '/d-v', '/d-w', '/d-g', '/d-s'),
            id="red-descriptor-field-read-order-before-mixed-abrupt",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'const defs={get a(){fetch("/defs-get");return {value:false}}};'
            'Object.defineProperties(side,defs);send("{E}",side.a);',
            ('/defs-get', '/api/effect-authority'),
            ('/defs-get', '/api/effect-authority'),
            id="green-define-properties-own-getter",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            'Object.defineProperty(side,"value",{value:false});send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-data-descriptor",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{get(){return false}});send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-pure-getter-descriptor",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{get(){window.atob=()=>"/evil"}});send("{E}",side.value);',
            ('/evil',),
            ('/evil',),
            id="green-mutating-getter-descriptor",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{get(){throw 1}});try{send("{E}",side.value)}catch{}'
            'fetch("/getter-after");',
            ('/getter-after',),
            ('/getter-after',),
            id="green-throwing-getter-descriptor",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{set(v){window.atob=()=>"/evil"}});send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-setter-not-called-on-read",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperty("
            'side,"value",{get:undefined,set(v){window.atob=()=>"/evil"}});'
            'send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-explicit-undefined-getter",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};Object.defineProperties("
            "side,{a:{value:false},b:{get(){return false}}});"
            'send("{E}",side.a);send("{E}",side.b);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-define-properties-valid",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={value:false};"
            'Object.defineProperty(side,"blocked",{value:0,configurable:false});'
            'try{Object.defineProperties(side,{value:{get(){window.atob=()=>"/evil";'
            'return false}},blocked:{value:1}});fetch("/define-success-dead")}catch{'
            'fetch("/define-caught")}send("{E}",side.value);',
            ('/define-caught', '/evil'),
            ('/define-caught', '/evil'),
            id="red-define-properties-application-partial-commit",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}"
            'class Base{get value(){if(this.mutate){window.atob=()=>"/evil"}return false}}'
            "class Side extends Base{constructor(){super();this.mutate=true}}"
            'const side=new Side();send("{E}",side.value);',
            ('/evil',),
            ('/evil',),
            id="green-inherited-getter-receiver",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}"
            'class Base{get base(){if(this.mutate){window.atob=()=>"/evil"}return false}}'
            "class Side extends Base{constructor(){super();this.mutate=true}"
            'get value(){return super.base}}const side=new Side();send("{E}",side.value);',
            ('/evil',),
            ('/evil',),
            id="green-super-getter-derived-receiver",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}"
            'class Base{get base(){if(this.mutate){window.atob=()=>"/evil"}return false}}'
            "class Side extends Base{constructor(){super();this.mutate=false}"
            'get value(){return super.base}}const side=new Side();send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-super-getter-pure-receiver",
        ),
        pytest.param(
            'function send(v,x){fetch(atob(v))}const side=null;send("{E}",side?.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-optional-null-skips-getter",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}"
            'const side={get value(){window.atob=()=>"/evil"}};'
            'send("{E}",side?.value);',
            ('/evil',),
            ('/evil',),
            id="green-optional-live-runs-getter",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const nativeAtob=atob;const side={};"
            'Object.defineProperty(side,"value",{get(){window.atob=()=>"/evil";'
            'window.atob=nativeAtob;return false}});send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="green-getter-restores-atob",
        ),
        pytest.param(
            "function send(v,x){fetch(atob(v))}const side={};"
            "const d={get get(){return ()=>false}};Object.defineProperty("
            'side,"value",d);send("{E}",side.value);',
            ('/api/effect-authority',),
            ('/api/effect-authority',),
            id="red-pure-descriptor-meta-getter",
        ),
    ],
)
def test_object_descriptor_completion_and_accessor_authority_matrix(
    source_template: str,
    expected_urls: tuple[str, ...],
    captured_urls: tuple[str, ...],
) -> None:
    encoded = "L2FwaS9lZmZlY3QtYXV0aG9yaXR5"
    source = source_template.replace("{E}", encoded)

    assert set(_by_url(source)) == set(expected_urls)
    assert set(_by_url(_with_saved_fetch(source))) == set(captured_urls)


def test_callable_axios_created_client_preserves_defaults_and_alias_identity() -> None:
    findings = _by_url(
        """
        import axios from "axios";
        const client = axios.create({
            baseURL: "https://api.example.com",
            headers: {"X-Client": "created"}
        });
        client({url: "/direct", method: "POST", data: {direct: true}});
        const alias = client;
        alias({url: "/alias", method: "PATCH", data: {alias: true}});
        const bound = client.bind(null);
        bound({url: "/bound", method: "PUT", data: {bound: true}});
        """
    )

    direct = _contract(findings["https://api.example.com/direct"])
    assert direct["method"] == "POST"
    assert direct["headers"] == {"X-Client": "created"}
    assert direct["body"]["shape"] == {"direct": "boolean"}

    alias = _contract(findings["https://api.example.com/alias"])
    assert alias["method"] == "PATCH"
    assert alias["headers"] == {"X-Client": "created"}
    assert alias["body"]["shape"] == {"alias": "boolean"}

    bound = _contract(findings["https://api.example.com/bound"])
    assert bound["method"] == "PUT"
    assert bound["headers"] == {"X-Client": "created"}
    assert bound["body"]["shape"] == {"bound": "boolean"}


def test_all_axios_request_methods_and_form_aliases_keep_exact_contracts() -> None:
    source = """
        axios.request({url: "/request", method: "TRACE"});
        axios.get("/get");
        axios.delete("/delete");
        axios.head("/head");
        axios.options("/options");
        axios.post("/post", {post: true});
        axios.put("/put", {put: true});
        axios.patch("/patch", {patch: true});
        axios.postForm("/post-form", {postForm: true});
        axios.putForm("/put-form", {putForm: true});
        axios.patchForm("/patch-form", {patchForm: true});
        """
    original, original_context = _analyze(source)
    assert [finding.extracted_value for finding in original] == ['/request']
    assert original_context.metadata.get("analysis_incomplete", []) == [{'component': 'endpoint_detector', 'rule_id': 'endpoint-detector', 'phase': 'http_provenance', 'reason': 'ambient_property_read_unresolved', 'partial_results': True, 'limit': 0, 'coverage_preserved': True}]
    findings = _by_url("import axios from 'axios';\n" + source)

    expected_methods = {
        "/request": "TRACE",
        "/get": "GET",
        "/delete": "DELETE",
        "/head": "HEAD",
        "/options": "OPTIONS",
        "/post": "POST",
        "/put": "PUT",
        "/patch": "PATCH",
        "/post-form": "POST",
        "/put-form": "PUT",
        "/patch-form": "PATCH",
    }
    assert {url: _contract(findings[url])["method"] for url in expected_methods} == expected_methods
    for url, field in {
        "/post": "post",
        "/put": "put",
        "/patch": "patch",
        "/post-form": "postForm",
        "/put-form": "putForm",
        "/patch-form": "patchForm",
    }.items():
        assert _contract(findings[url])["body"]["shape"] == {field: "boolean"}


def test_axios_form_aliases_preserve_saved_bound_destructured_and_client_identity() -> None:
    source = """
        import axios from "axios";
        const saved = axios.postForm;
        saved("/saved-form", {saved: true});
        const bound = axios.putForm.bind(axios);
        bound("/bound-form", {bound: true});
        const {patchForm: destructured} = axios;
        destructured("/destructured-form", {destructured: true});
        const client = axios.create({baseURL: "https://forms.example"});
        client.postForm("/client-form", {client: true});
        const {putForm: clientAlias} = client;
        clientAlias("/client-alias-form", {clientAlias: true});
        """
    original, original_context = _analyze(source)
    assert [finding.extracted_value for finding in original] == ['/saved-form', 'https://forms.example/client-form', 'https://forms.example/client-alias-form']
    assert original_context.metadata.get("analysis_incomplete", []) == [{'component': 'endpoint_detector', 'rule_id': 'endpoint-detector', 'phase': 'http_provenance', 'reason': 'ambient_property_read_unresolved', 'partial_results': True, 'limit': 0, 'coverage_preserved': True}]
    findings = _by_url("const apply=Reflect.apply,bind=Function.prototype.bind;" + source.replace(
        "axios.putForm.bind(axios)", "apply(bind,axios.putForm,[axios])",
    ))

    expected = {
        "/saved-form": "POST",
        "/bound-form": "PUT",
        "/destructured-form": "PATCH",
        "https://forms.example/client-form": "POST",
        "https://forms.example/client-alias-form": "PUT",
    }
    assert {url: _contract(findings[url])["method"] for url in expected} == expected


def test_axios_form_and_global_member_provenance_kills_custom_receivers() -> None:
    source = """
        window.axios.get("/host-member");
        const {axios: hostAlias} = globalThis;
        hostAlias.post("/host-destructured", {host: true});

        const nativeAxios = window.axios;
        window.axios = customTransport;
        axios.get("/killed-global-member");

        self.axios = nativeAxios;
        axios.get("/restored-global-member");

        const customAxios = {postForm() {}};
        customAxios.postForm("/custom-form");

        let saved = nativeAxios.postForm;
        saved = customTransport;
        saved("/killed-saved-form");

        function shadowed(axios) {
            axios.postForm("/shadowed-form");
        }
        """
    original, original_context = _analyze(source)
    assert [finding.extracted_value for finding in original] == ['/host-member']
    assert original_context.metadata.get("analysis_incomplete", []) == [{'component': 'endpoint_detector', 'rule_id': 'endpoint-detector', 'phase': 'http_provenance', 'reason': 'ambient_property_read_unresolved', 'partial_results': True, 'limit': 0, 'coverage_preserved': True}]
    findings = _by_url("const nativeAxios=window.axios;const customTransport=()=>{};" + source
        .replace("const nativeAxios = window.axios;", "")
        .replace('window.axios.get("/host-member")', 'nativeAxios.get("/host-member")')
        .replace("const {axios: hostAlias} = globalThis;", "const hostAlias=nativeAxios;"))

    assert _contract(findings["/host-member"])["method"] == "GET"
    assert _contract(findings["/host-destructured"])["method"] == "POST"
    assert "/restored-global-member" in findings
    assert {
        "/killed-global-member",
        "/custom-form",
        "/killed-saved-form",
        "/shadowed-form",
    }.isdisjoint(findings)


def test_axios_method_member_kill_preserves_saved_snapshot_and_exact_restore() -> None:
    source = """
        const nativeGet = axios.get;
        axios.get = customTransport;
        nativeGet("/saved-before-method-kill");
        axios.get("/killed-method-member");
        axios.get = nativeGet;
        axios.get("/restored-method-member");
        """
    original, original_context = _analyze(source)
    assert [finding.extracted_value for finding in original] == ['/saved-before-method-kill']
    assert original_context.metadata.get("analysis_incomplete", []) == [{'component': 'endpoint_detector', 'rule_id': 'endpoint-detector', 'phase': 'http_provenance', 'reason': 'ambient_property_read_unresolved', 'partial_results': True, 'limit': 0, 'coverage_preserved': True}, {'component': 'endpoint_detector', 'rule_id': 'endpoint-detector', 'phase': 'http_provenance', 'reason': 'member_update_semantics_unresolved', 'partial_results': True, 'limit': 0, 'coverage_preserved': True}]
    findings = _by_url("import axios from 'axios';const customTransport=()=>{};" + source)

    assert _contract(findings["/saved-before-method-kill"])["method"] == "GET"
    assert _contract(findings["/restored-method-member"])["method"] == "GET"
    assert "/killed-method-member" not in findings


def test_nested_abrupt_expressions_preserve_only_executed_prefixes() -> None:
    cases = (
        (
            "direct-let",
            'fetch(d("{E}"));let d=atob.bind(null);fetch("/direct-let-dead");',
            set(),
        ),
        (
            "direct-var",
            'fetch(d("{E}"));var d=atob.bind(null);fetch("/direct-var-dead");',
            set(),
        ),
        (
            "call-arguments",
            (
                "function consume(){}"
                'consume(fetch("/call-live"),d("{E}"),fetch("/call-dead"));'
                'let d=atob.bind(null);fetch("/call-suffix-dead");'
            ),
            {"/call-live"},
        ),
        (
            "new-arguments",
            (
                "class Box{}"
                'new Box(fetch("/new-live"),d("{E}"),fetch("/new-dead"));'
                'let d=atob.bind(null);fetch("/new-suffix-dead");'
            ),
            {"/new-live"},
        ),
        (
            "sequence",
            (
                "function consume(){}"
                'consume((fetch("/sequence-live"),d("{E}"),fetch("/sequence-dead")));'
                'let d=atob.bind(null);fetch("/sequence-suffix-dead");'
            ),
            {"/sequence-live"},
        ),
        (
            "array",
            (
                "function consume(){}"
                'consume([fetch("/array-live"),d("{E}"),fetch("/array-dead")]);'
                'let d=atob.bind(null);fetch("/array-suffix-dead");'
            ),
            {"/array-live"},
        ),
        (
            "array-spread",
            (
                "function consume(){}"
                'consume([fetch("/spread-live"),...d("{E}"),fetch("/spread-dead")]);'
                'let d=atob.bind(null);fetch("/spread-suffix-dead");'
            ),
            {"/spread-live"},
        ),
        (
            "object",
            (
                "function consume(){}"
                'consume({before:fetch("/object-live"),value:d("{E}"),'
                'after:fetch("/object-dead")});'
                'let d=atob.bind(null);fetch("/object-suffix-dead");'
            ),
            {"/object-live"},
        ),
        (
            "template",
            (
                "function consume(){}"
                'consume(`${fetch("/template-live")}${d("{E}")}'
                '${fetch("/template-dead")}`);'
                'let d=atob.bind(null);fetch("/template-suffix-dead");'
            ),
            {"/template-live"},
        ),
        (
            "tagged-template",
            (
                "function tag(){}"
                'tag`${fetch("/tag-live")}${d("{E}")}${fetch("/tag-dead")}`;'
                'let d=atob.bind(null);fetch("/tag-suffix-dead");'
            ),
            {"/tag-live"},
        ),
        (
            "binary",
            (
                "function consume(){}"
                'consume(fetch("/binary-live")+d("{E}")+fetch("/binary-dead"));'
                'let d=atob.bind(null);fetch("/binary-suffix-dead");'
            ),
            {"/binary-live"},
        ),
        (
            "computed-member",
            (
                "const consume={};"
                'consume[(fetch("/member-live"),d("{E}"),fetch("/member-dead"))];'
                'let d=atob.bind(null);fetch("/member-suffix-dead");'
            ),
            {"/member-live"},
        ),
        (
            "assignment-rhs",
            (
                "let target;"
                'target=(fetch("/rhs-live"),d("{E}"),fetch("/rhs-dead"));'
                'let d=atob.bind(null);fetch("/rhs-suffix-dead");'
            ),
            {"/rhs-live"},
        ),
        (
            "assignment-lhs-key",
            (
                "const target={};"
                'target[(fetch("/lhs-live"),d("{E}"),fetch("/lhs-dead"))]='
                'fetch("/lhs-rhs-dead");'
                'let d=atob.bind(null);fetch("/lhs-suffix-dead");'
            ),
            {"/lhs-live"},
        ),
        (
            "caught-abrupt",
            (
                "function consume(){}"
                'try{consume((fetch("/caught-live"),d("{E}"),'
                'fetch("/caught-dead")))}catch{}'
                'let d=atob.bind(null);fetch("/caught-after");'
            ),
            {"/caught-live", "/caught-after"},
        ),
        (
            "optional-nullish",
            ('const absent=null;absent?.(d("{E}"));let d=atob.bind(null);fetch("/optional-live");'),
            {"/optional-live"},
        ),
        (
            "conditional-all-abrupt",
            (
                "function consume(){}"
                "consume(globalThis.flag"
                '?(fetch("/conditional-a"),d("{E}"))'
                ':(fetch("/conditional-b"),d("{E}")));'
                'let d=atob.bind(null);fetch("/conditional-suffix-dead");'
            ),
            {"/conditional-a", "/conditional-b"},
        ),
        (
            "conditional-possible-normal",
            (
                "function consume(){}"
                "consume(globalThis.flag"
                '?(fetch("/possible-a"),d("{E}"))'
                ':fetch("/possible-b"));'
                'let d=atob.bind(null);fetch("/possible-suffix-live");'
            ),
            {"/possible-a", "/possible-b", "/possible-suffix-live"},
        ),
    )

    _assert_exact_completion_cases(cases)


def test_effect_derived_control_decisions_propagate_exact_completions() -> None:
    encoded = "L2FwaS9hZG1pbi1leHBvcnQ="
    cases = (
        (
            "conditional-selected-abrupt",
            (
                "let f=false;"
                '(fetch("/ct-live"),(f=true),f)'
                '?d("{E}"):fetch("/ct-normal-dead");'
                'let d=atob.bind(null);fetch("/ct-suffix-dead");'
            ),
            {"/ct-live"},
        ),
        (
            "logical-forced-abrupt",
            ('(fetch("/lg-live"),true)&&d("{E}");let d=atob.bind(null);fetch("/lg-suffix-dead");'),
            {"/lg-live"},
        ),
        (
            "optional-call-derived-null",
            ('let n=()=>{};(n=null,n)?.(d("{E}"));let d=atob.bind(null);fetch("/oc-suffix-live");'),
            {"/oc-suffix-live"},
        ),
        (
            "optional-member-derived-null",
            ('let n={};(n=null,n)?.[d("{E}")];let d=atob.bind(null);fetch("/om-suffix-live");'),
            {"/om-suffix-live"},
        ),
        (
            "logical-member-assignment-abrupt",
            ('const o={x:true};o.x&&=d("{E}");let d=atob.bind(null);fetch("/lam-suffix-dead");'),
            set(),
        ),
    )

    for name, template, expected in cases:
        findings, context = _analyze(template.replace("{E}", encoded))
        values = [finding.extracted_value for finding in findings]
        assert set(values) == expected, name
        assert values == list(dict.fromkeys(values)), name
        assert "${dynamic}" not in values, name
        assert encoded not in values, name
        assert "/api/admin-export" not in values, name
        assert context.metadata.get("analysis_incomplete", []) == [], name


def _assert_exact_completion_cases(
    cases: tuple[tuple[str, str, set[str]], ...],
) -> None:
    encoded = "L2FwaS9hZG1pbi1leHBvcnQ="
    for name, template, expected in cases:
        source = template.replace("{E}", encoded)
        expected_events = _http_events("implicit_coercion_unresolved") if name == "template" else []
        if re.search(r"globalThis\.(maybe|flag|obj|x)\b", source):
            # These original cases read an ambient property before their first
            # fetch. Its getter can replace the global transport. Preserve that
            # negative case and check all original completion paths using a
            # separately captured transport.
            original, original_context = _analyze(source)
            assert original == [], name
            expected_events = _http_events("ambient_property_read_unresolved")
            assert original_context.metadata.get("analysis_incomplete", []) == expected_events, name
            _assert_ambient_getter_can_replace_fetch(source, expected)
            source = _with_saved_fetch(source)
        findings, context = _analyze(source)
        values = [finding.extracted_value for finding in findings]
        assert set(values) == expected, name
        assert values == list(dict.fromkeys(values)), name
        assert "${dynamic}" not in values, name
        assert encoded not in values, name
        assert "/api/admin-export" not in values, name
        assert context.metadata.get("analysis_incomplete", []) == expected_events, name


def test_effect_derived_statement_frontiers_use_actual_completion() -> None:
    _assert_exact_completion_cases(
        (
            (
                "if-test",
                (
                    'if((fetch("/if-live"),d("{E}"),fetch("/if-test-dead")))'
                    '{fetch("/if-then-dead")}else{fetch("/if-else-dead")}'
                    'let d=atob.bind(null);fetch("/if-suffix-dead");'
                ),
                {"/if-live"},
            ),
            (
                "while-test",
                (
                    'while((fetch("/while-live"),d("{E}"),fetch("/while-test-dead")))'
                    '{fetch("/while-body-dead")}'
                    'let d=atob.bind(null);fetch("/while-suffix-dead");'
                ),
                {"/while-live"},
            ),
            (
                "for-init",
                (
                    'for((fetch("/fi-live"),d("{E}"),fetch("/fi-init-dead"));'
                    ';fetch("/fi-update-dead")){fetch("/fi-body-dead");break}'
                    'let d=atob.bind(null);fetch("/fi-suffix-dead");'
                ),
                {"/fi-live"},
            ),
            (
                "for-test",
                (
                    'for(;(fetch("/ft-live"),d("{E}"),fetch("/ft-test-dead"));'
                    'fetch("/ft-update-dead")){fetch("/ft-body-dead");break}'
                    'let d=atob.bind(null);fetch("/ft-suffix-dead");'
                ),
                {"/ft-live"},
            ),
            (
                "switch-discriminant",
                (
                    'switch((fetch("/sw-live"),d("{E}"),fetch("/sw-disc-dead")))'
                    '{case 1:fetch("/sw-case-dead");break;'
                    'default:fetch("/sw-default-dead")}'
                    'let d=atob.bind(null);fetch("/sw-suffix-dead");'
                ),
                {"/sw-live"},
            ),
            (
                "multi-declarator",
                (
                    "let f=false;"
                    'const a=((f=true),f)?d("{E}"):0,b=fetch("/var-second-dead");'
                    'let d=atob.bind(null);fetch("/var-suffix-dead");'
                ),
                set(),
            ),
            (
                "do-body",
                (
                    'do{fetch("/do-live");d("{E}");fetch("/do-body-dead")}'
                    'while(fetch("/do-test-dead"));'
                    'let d=atob.bind(null);fetch("/do-suffix-dead");'
                ),
                {"/do-live"},
            ),
            (
                "for-of-right",
                (
                    'for(const x of (fetch("/fo-live"),d("{E}"),'
                    'fetch("/fo-right-dead"))){fetch("/fo-body-dead")}'
                    'let d=atob.bind(null);fetch("/fo-suffix-dead");'
                ),
                {"/fo-live"},
            ),
            (
                "for-in-right",
                (
                    'for(const x in (fetch("/fn-live"),d("{E}"),'
                    'fetch("/fn-right-dead"))){fetch("/fn-body-dead")}'
                    'let d=atob.bind(null);fetch("/fn-suffix-dead");'
                ),
                {"/fn-live"},
            ),
            (
                "switch-case-test",
                (
                    "switch(2){"
                    'case(fetch("/sct-live"),d("{E}"),fetch("/sct-test-dead")):'
                    'fetch("/sct-body1-dead");break;'
                    'default:fetch("/sct-default-dead")}'
                    'let d=atob.bind(null);fetch("/sct-suffix-dead");'
                ),
                {"/sct-live"},
            ),
            (
                "try-catch-state",
                (
                    'let f=false;let u="/before";'
                    'try{((f=true),f)?(u="/bad",d("{E}")):(u="/normal")}'
                    'catch{u="/caught"}'
                    "let d=atob.bind(null);fetch(u);"
                ),
                {"/caught"},
            ),
        )
    )


def test_optional_unknown_paths_retain_normal_completion() -> None:
    _assert_exact_completion_cases(
        (
            (
                "unknown-optional-call",
                ('globalThis.maybe?.(d("{E}"));let d=atob.bind(null);fetch("/ouc-suffix-live");'),
                {"/ouc-suffix-live"},
            ),
            (
                "unknown-optional-member",
                ('globalThis.maybe?.[d("{E}")];let d=atob.bind(null);fetch("/oum-suffix-live");'),
                {"/oum-suffix-live"},
            ),
            (
                "unknown-optional-member-call",
                (
                    'globalThis.maybe?.method(d("{E}"));'
                    'let d=atob.bind(null);fetch("/oumc-suffix-live");'
                ),
                {"/oumc-suffix-live"},
            ),
            (
                "unknown-optional-call-on-member",
                (
                    'globalThis.maybe.method?.(d("{E}"));'
                    'let d=atob.bind(null);fetch("/oucm-suffix-live");'
                ),
                {"/oucm-suffix-live"},
            ),
            (
                "unknown-double-optional",
                (
                    'globalThis.maybe?.method?.(d("{E}"));'
                    'let d=atob.bind(null);fetch("/oud-suffix-live");'
                ),
                {"/oud-suffix-live"},
            ),
            (
                "nonnull-control",
                '(()=>{})?.(fetch("/onc-arg-live"));fetch("/onc-suffix-live");',
                {"/onc-arg-live", "/onc-suffix-live"},
            ),
            (
                "null-control",
                'null?.(fetch("/onz-arg-dead"));fetch("/onz-suffix-live");',
                {"/onz-suffix-live"},
            ),
        )
    )


def test_function_completion_blocks_unreachable_body_and_defaults() -> None:
    _assert_exact_completion_cases(
        (
            (
                "return-arg",
                (
                    "function r(){"
                    'return(fetch("/rd-live"),d("{E}"),fetch("/rd-arg-dead"));'
                    'fetch("/rd-body-dead")}'
                    "try{r()}catch{}"
                    'let d=atob.bind(null);fetch("/rd-after");'
                ),
                {"/rd-live", "/rd-after"},
            ),
            (
                "throw-arg",
                (
                    "function t(){"
                    'throw(fetch("/td-live"),d("{E}"),fetch("/td-arg-dead"));'
                    'fetch("/td-body-dead")}'
                    "try{t()}catch{}"
                    'let d=atob.bind(null);fetch("/td-after");'
                ),
                {"/td-live", "/td-after"},
            ),
            (
                "return-effect",
                (
                    "function r(){let f=false;"
                    'return((f=true),f)?(fetch("/rdy-live"),d("{E}")):'
                    'fetch("/rdy-normal-dead");'
                    'fetch("/rdy-body-dead")}'
                    "try{r()}catch{}"
                    'let d=atob.bind(null);fetch("/rdy-after");'
                ),
                {"/rdy-live", "/rdy-after"},
            ),
            (
                "concise-return-control",
                'const r=()=>fetch("/rc-live");r();fetch("/rc-after");',
                {"/rc-live", "/rc-after"},
            ),
            (
                "helper-direct-arg",
                (
                    'function work(x){fetch("/ha-body-dead")}'
                    'try{work(fetch("/ha-live"),d("{E}"),fetch("/ha-arg-dead"))}'
                    "catch{}"
                    'let d=atob.bind(null);fetch("/ha-after");'
                ),
                {"/ha-live", "/ha-after"},
            ),
            (
                "helper-effect-arg",
                (
                    'function work(x){fetch("/he-body-dead")}'
                    "let f=false;"
                    'try{work(((f=true),f)?(fetch("/he-live"),d("{E}")):'
                    'fetch("/he-normal-dead"),fetch("/he-arg2-dead"))}'
                    "catch{}"
                    'let d=atob.bind(null);fetch("/he-after");'
                ),
                {"/he-live", "/he-after"},
            ),
            (
                "helper-direct-default",
                (
                    'function work(a=(fetch("/hd-live"),d("{E}"),'
                    'fetch("/hd-default-dead")),'
                    'b=fetch("/hd-later-default-dead")){fetch("/hd-body-dead")}'
                    "try{work()}catch{}"
                    'let d=atob.bind(null);fetch("/hd-after");'
                ),
                {"/hd-live", "/hd-after"},
            ),
            (
                "helper-effect-default",
                (
                    "function work(a=false,"
                    'b=((a=true),a)?(fetch("/hed-live"),d("{E}")):'
                    'fetch("/hed-normal-dead"),'
                    'c=fetch("/hed-later-default-dead")){fetch("/hed-body-dead")}'
                    "try{work()}catch{}"
                    'let d=atob.bind(null);fetch("/hed-after");'
                ),
                {"/hed-live", "/hed-after"},
            ),
            (
                "helper-normal-control",
                (
                    'function work(a=fetch("/hc-default-live"))'
                    '{fetch("/hc-body-live")}'
                    'work();fetch("/hc-after");'
                ),
                {"/hc-default-live", "/hc-body-live", "/hc-after"},
            ),
        )
    )


def test_loop_completion_sequences_body_update_and_exit() -> None:
    _assert_exact_completion_cases(
        (
            (
                "abrupt-body-blocks-update",
                (
                    'for(let i=0;i<1;fetch("/lbu-update-dead"))'
                    '{fetch("/lbu-live");d("{E}");fetch("/lbu-body-dead")}'
                    'let d=atob.bind(null);fetch("/lbu-suffix-dead");'
                ),
                {"/lbu-live"},
            ),
            (
                "break-skips-update",
                ('for(;;fetch("/br-update-dead")){fetch("/br-live");break}fetch("/br-after");'),
                {"/br-live", "/br-after"},
            ),
            (
                "effect-update-blocks-suffix",
                (
                    "let f=false;"
                    'for(;true;(fetch("/lu-update-live"),d("{E}"),'
                    'fetch("/lu-update-dead")))'
                    '{if(((f=true),f)){fetch("/lu-body-live")}else{break}}'
                    'let d=atob.bind(null);fetch("/lu-suffix-dead");'
                ),
                {"/lu-body-live", "/lu-update-live"},
            ),
            (
                "continue-reaches-update-control",
                (
                    "let i=0;"
                    'for(;i<1;(i++,fetch("/co-update-live")))'
                    '{fetch("/co-body-live");continue}'
                    'fetch("/co-after");'
                ),
                {"/co-body-live", "/co-update-live", "/co-after"},
            ),
        )
    )


def test_try_and_class_phases_use_actual_completion() -> None:
    _assert_exact_completion_cases(
        (
            (
                "try-effect-normal",
                (
                    'let f=false;let u="/before";'
                    'try{((f=true),f)?(u="/tr-normal"):d("{E}")}'
                    'catch{fetch("/tr-catch-dead");u="/tr-caught"}'
                    "let d=atob.bind(null);fetch(u);"
                ),
                {"/tr-normal"},
            ),
            (
                "try-effect-abrupt",
                (
                    'let f=false;let u="/before";'
                    'try{((f=true),f)?(u="/ta-bad",d("{E}")):(u="/ta-normal")}'
                    'catch{u="/ta-caught"}'
                    "let d=atob.bind(null);fetch(u);"
                ),
                {"/ta-caught"},
            ),
            (
                "try-normal-control",
                (
                    'let u="/before";try{u="/tc-normal"}'
                    'catch{fetch("/tc-catch-dead");u="/tc-caught"}fetch(u);'
                ),
                {"/tc-normal"},
            ),
            (
                "try-abrupt-control",
                ('let u="/before";try{u="/bad";throw 1}catch{u="/tc-caught"}fetch(u);'),
                {"/tc-caught"},
            ),
            (
                "class-heritage-effect",
                (
                    "let f=false;"
                    "class C extends "
                    '(((f=true),f)?(fetch("/ch-live"),d("{E}")):Object)'
                    '{[fetch("/ch-key-dead")](){}'
                    'static x=fetch("/ch-static-dead")}'
                    'let d=atob.bind(null);fetch("/ch-suffix-dead");'
                ),
                {"/ch-live"},
            ),
            (
                "class-key-effect",
                (
                    "let f=false;class C extends Object{"
                    '[((f=true),f)?(fetch("/ck-live"),d("{E}")):"ok"](){}'
                    'static x=fetch("/ck-static-dead")}'
                    'let d=atob.bind(null);fetch("/ck-suffix-dead");'
                ),
                {"/ck-live"},
            ),
            (
                "class-static-effect",
                (
                    "let f=false;class C extends Object{"
                    'static x=((f=true),f)?(fetch("/cs-live"),d("{E}")):0;'
                    'static y=fetch("/cs-later-dead")}'
                    'let d=atob.bind(null);fetch("/cs-suffix-dead");'
                ),
                {"/cs-live"},
            ),
            (
                "class-normal-control",
                (
                    "class C extends Object{"
                    '[fetch("/cc-key-live")](){}'
                    'static x=fetch("/cc-static-live")}'
                    'fetch("/cc-after");'
                ),
                {"/cc-key-live", "/cc-static-live", "/cc-after"},
            ),
        )
    )


def test_new_constructor_and_instance_phases_propagate_exact_completion() -> None:
    _assert_exact_completion_cases(
        (
            (
                "new-default-uncaught",
                (
                    "class C{constructor("
                    'a=(fetch("/ndu-live"),d("{E}"),fetch("/ndu-def-dead")),'
                    'b=fetch("/ndu-later-dead")){fetch("/ndu-body-dead")}}'
                    'new C();let d=atob.bind(null);fetch("/ndu-suffix-dead");'
                ),
                {"/ndu-live"},
            ),
            (
                "new-body-uncaught",
                (
                    'class C{constructor(){fetch("/nbu-live");d("{E}");'
                    'fetch("/nbu-body-dead")}}'
                    'new C();let d=atob.bind(null);fetch("/nbu-suffix-dead");'
                ),
                {"/nbu-live"},
            ),
            (
                "instance-field-uncaught",
                (
                    'class C{a=(fetch("/ifu-live"),d("{E}"),'
                    'fetch("/ifu-field-dead"));b=fetch("/ifu-later-dead");'
                    'constructor(){fetch("/ifu-body-dead")}}'
                    'new C();let d=atob.bind(null);fetch("/ifu-suffix-dead");'
                ),
                {"/ifu-live"},
            ),
            (
                "instance-field-caught",
                (
                    'class C{a=(fetch("/ifc-live"),d("{E}"),'
                    'fetch("/ifc-field-dead"));b=fetch("/ifc-later-dead");'
                    'constructor(){fetch("/ifc-body-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/ifc-after");'
                ),
                {"/ifc-live", "/ifc-after"},
            ),
            (
                "instance-default-constructor",
                (
                    'class C{a=(fetch("/idc-live"),d("{E}"),'
                    'fetch("/idc-field-dead"));b=fetch("/idc-later-dead")}'
                    'new C();let d=atob.bind(null);fetch("/idc-suffix-dead");'
                ),
                {"/idc-live"},
            ),
            (
                "new-argument-blocks-fields",
                (
                    'class C{a=fetch("/nab-field-dead");'
                    'constructor(){fetch("/nab-body-dead")}}'
                    'new C(fetch("/nab-live"),d("{E}"),fetch("/nab-arg-dead"));'
                    'let d=atob.bind(null);fetch("/nab-suffix-dead");'
                ),
                {"/nab-live"},
            ),
            (
                "new-callee-abrupt",
                (
                    'class C{a=fetch("/nca-field-dead");'
                    'constructor(){fetch("/nca-body-dead")}}'
                    'new (fetch("/nca-live"),d("{E}"),C)'
                    '(fetch("/nca-arg-dead"));'
                    'let d=atob.bind(null);fetch("/nca-suffix-dead");'
                ),
                {"/nca-live"},
            ),
            (
                "new-destructure-default",
                (
                    "class C{constructor("
                    '{x=(fetch("/ndp-live"),d("{E}"),'
                    'fetch("/ndp-pattern-dead"))}={})'
                    '{fetch("/ndp-body-dead")}}'
                    'new C();let d=atob.bind(null);fetch("/ndp-suffix-dead");'
                ),
                {"/ndp-live"},
            ),
            (
                "derived-base-field-abrupt",
                (
                    'class B{b=(fetch("/dbf-live"),d("{E}"),'
                    'fetch("/dbf-field-dead"));'
                    'constructor(){fetch("/dbf-base-body-dead")}}'
                    'class C extends B{c=fetch("/dbf-derived-field-dead");'
                    'constructor(){super();fetch("/dbf-derived-body-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/dbf-after");'
                ),
                {"/dbf-live", "/dbf-after"},
            ),
            (
                "derived-super-argument-abrupt",
                (
                    'class B{b=fetch("/dsa-base-field-dead");'
                    'constructor(){fetch("/dsa-base-body-dead")}}'
                    'class C extends B{c=fetch("/dsa-derived-field-dead");'
                    'constructor(){super(fetch("/dsa-live"),d("{E}"),'
                    'fetch("/dsa-arg-dead"));'
                    'fetch("/dsa-derived-body-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/dsa-after");'
                ),
                {"/dsa-live", "/dsa-after"},
            ),
            (
                "derived-base-body-abrupt",
                (
                    'class B{b=fetch("/dbb-base-field-live");'
                    'constructor(){fetch("/dbb-base-body-live");d("{E}");'
                    'fetch("/dbb-base-body-dead")}}'
                    'class C extends B{c=fetch("/dbb-derived-field-dead");'
                    'constructor(){super();fetch("/dbb-derived-body-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/dbb-after");'
                ),
                {"/dbb-base-field-live", "/dbb-base-body-live", "/dbb-after"},
            ),
            (
                "base-normal-derived-field-abrupt",
                (
                    'class B{b=fetch("/bnd-base-field");'
                    'constructor(){fetch("/bnd-base-ctor")}}'
                    'class C extends B{d=(fetch("/bnd-derived-live"),d("{E}"),'
                    'fetch("/bnd-derived-dead"));e=fetch("/bnd-later-dead");'
                    'constructor(){super();fetch("/bnd-body-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/bnd-after");'
                ),
                {
                    "/bnd-base-field",
                    "/bnd-base-ctor",
                    "/bnd-derived-live",
                    "/bnd-after",
                },
            ),
            (
                "function-constructor-default-uncaught",
                (
                    "function C("
                    'a=(fetch("/fcd-live"),d("{E}"),fetch("/fcd-def-dead")),'
                    'b=fetch("/fcd-later-dead")){fetch("/fcd-body-dead")}'
                    'new C();let d=atob.bind(null);fetch("/fcd-suffix-dead");'
                ),
                {"/fcd-live"},
            ),
            (
                "function-constructor-body-uncaught",
                (
                    'function C(){fetch("/fcb-live");d("{E}");'
                    'fetch("/fcb-dead")}'
                    'new C();let d=atob.bind(null);fetch("/fcb-suffix-dead");'
                ),
                {"/fcb-live"},
            ),
            (
                "class-direct-throw-uncaught",
                (
                    'class C{constructor(){fetch("/cdt-live");throw 1;'
                    'fetch("/cdt-dead")}}'
                    'new C();fetch("/cdt-suffix-dead");'
                ),
                {"/cdt-live"},
            ),
            (
                "field-normal-constructor-abrupt",
                (
                    'class C{a=fetch("/fnc-field-live");'
                    'b=fetch("/fnc-field2-live");'
                    'constructor(){fetch("/fnc-ctor-live");throw 1;'
                    'fetch("/fnc-ctor-dead")}}'
                    'new C();fetch("/fnc-suffix-dead");'
                ),
                {"/fnc-field-live", "/fnc-field2-live", "/fnc-ctor-live"},
            ),
            (
                "new-body-catch-state",
                (
                    'let u="/before";class C{constructor(){u="/bad";throw 1}}'
                    'try{new C()}catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "function-new-catch-state",
                (
                    'let u="/before";function C(){u="/bad";throw 1}'
                    'try{new C()}catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "new-multideclarator-throw",
                (
                    'class C{constructor(){fetch("/nmd-live");throw 1}}'
                    'const a=new C(),b=fetch("/nmd-b-dead");'
                    'fetch("/nmd-suffix-dead");'
                ),
                {"/nmd-live"},
            ),
            (
                "same-instance-state-abrupt-normal",
                (
                    'function boom(){throw 1}let u="/before",flag=true;'
                    'class C{x=flag?(u="/bad",boom()):(u="/good")}'
                    "try{new C()}catch{}fetch(u);"
                    "flag=false;new C();fetch(u);"
                ),
                {"/bad", "/good"},
            ),
            (
                "same-instance-state-normal-abrupt",
                (
                    'function boom(){throw 1}let u="/before",flag=false;'
                    'class C{x=flag?(u="/bad",boom()):(u="/good")}'
                    "new C();fetch(u);flag=true;"
                    "try{new C()}catch{}fetch(u);"
                ),
                {"/good", "/bad"},
            ),
            (
                "ordinary-destructure-default",
                (
                    "function boom(){throw 1}"
                    'function f({x=(fetch("/odp-live"),boom(),'
                    'fetch("/odp-dead"))}={}){fetch("/odp-body-dead")}'
                    'try{f()}catch{}fetch("/odp-after");'
                ),
                {"/odp-live", "/odp-after"},
            ),
            (
                "ordinary-destructure-catch-state",
                (
                    'function boom(){throw 1}let u="/before";'
                    'function f({x=(u="/bad",boom())}={}){u="/body"}'
                    'try{f()}catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "export-dormant-class-abrupt",
                (
                    "function boom(){throw 1}"
                    'export class C{a=(fetch("/edca-live"),boom(),'
                    'fetch("/edca-field-dead"));'
                    'b=fetch("/edca-later-dead");'
                    'constructor(){fetch("/edca-body-dead")}}'
                    'fetch("/edca-module-after");'
                ),
                {"/edca-live", "/edca-module-after"},
            ),
            (
                "export-default-new-abrupt",
                (
                    'class C{constructor(){fetch("/edna-live");throw 1;'
                    'fetch("/edna-dead")}}'
                    'export default new C();fetch("/edna-suffix-dead");'
                ),
                {"/edna-live"},
            ),
        )
    )


def test_unknown_switch_case_tests_gate_all_reachable_paths() -> None:
    _assert_exact_completion_cases(
        (
            (
                "unknown-switch-first-test-abrupt",
                (
                    "function boom(){throw 1}"
                    "try{switch(globalThis.x){"
                    'case(fetch("/usf-live"),boom()):'
                    'fetch("/usf-one-dead");break;'
                    'default:fetch("/usf-default-dead")}}'
                    'catch{}fetch("/usf-after");'
                ),
                {"/usf-live", "/usf-after"},
            ),
            (
                "unknown-switch-second-test-abrupt",
                (
                    "function boom(){throw 1}"
                    "try{switch(globalThis.x){"
                    'case(fetch("/uss-test1"),1):fetch("/uss-one");break;'
                    'case(fetch("/uss-test2"),boom()):'
                    'fetch("/uss-two-dead");'
                    'default:fetch("/uss-default-dead")}}'
                    'catch{}fetch("/uss-after");'
                ),
                {"/uss-test1", "/uss-one", "/uss-test2", "/uss-after"},
            ),
            (
                "unknown-switch-no-default-abrupt",
                (
                    "function boom(){throw 1}"
                    "try{switch(globalThis.x){"
                    'case(fetch("/usn-live"),boom()):'
                    'fetch("/usn-body-dead")}}'
                    'catch{}fetch("/usn-after");'
                ),
                {"/usn-live", "/usn-after"},
            ),
            (
                "unknown-switch-third-test-abrupt",
                (
                    "function boom(){throw 1}"
                    "try{switch(globalThis.x){"
                    'case(fetch("/us3-t1"),1):fetch("/us3-b1");break;'
                    'case(fetch("/us3-t2"),2):fetch("/us3-b2");break;'
                    'case(fetch("/us3-t3"),boom()):'
                    'fetch("/us3-b3-dead");'
                    'default:fetch("/us3-def-dead")}}'
                    'catch{}fetch("/us3-after");'
                ),
                {
                    "/us3-t1",
                    "/us3-b1",
                    "/us3-t2",
                    "/us3-b2",
                    "/us3-t3",
                    "/us3-after",
                },
            ),
            (
                "unknown-switch-abrupt-catch-state",
                (
                    "function boom(){throw 1}"
                    'let u="/before";'
                    "try{switch(globalThis.x){"
                    'case((u="/bad"),boom()):u="/body";'
                    'default:u="/default"}}'
                    'catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "unknown-switch-default-before-abrupt-test",
                (
                    "function boom(){throw 1}"
                    "try{switch(globalThis.x){"
                    'default:fetch("/sdb-default-dead");break;'
                    'case(fetch("/sdb-live"),boom()):'
                    'fetch("/sdb-body-dead")}}'
                    'catch{}fetch("/sdb-after");'
                ),
                {"/sdb-live", "/sdb-after"},
            ),
        )
    )


def test_unknown_logical_assignments_preserve_short_circuit_exits() -> None:
    _assert_exact_completion_cases(
        (
            (
                "logical-and-unknown",
                (
                    "let x=globalThis.x;"
                    'x&&=(fetch("/lau-live"),d("{E}"));'
                    'let d=atob.bind(null);fetch("/lau-suffix-live");'
                ),
                {"/lau-live", "/lau-suffix-live"},
            ),
            (
                "logical-or-unknown",
                (
                    "let x=globalThis.x;"
                    'x||=(fetch("/lou-live"),d("{E}"));'
                    'let d=atob.bind(null);fetch("/lou-suffix-live");'
                ),
                {"/lou-live", "/lou-suffix-live"},
            ),
            (
                "logical-nullish-unknown",
                (
                    "let x=globalThis.x;"
                    'x??=(fetch("/lnu-live"),d("{E}"));'
                    'let d=atob.bind(null);fetch("/lnu-suffix-live");'
                ),
                {"/lnu-live", "/lnu-suffix-live"},
            ),
            (
                "logical-member-and-unknown",
                (
                    "const o={x:globalThis.x};"
                    'o.x&&=(fetch("/lma-live"),d("{E}"));'
                    'let d=atob.bind(null);fetch("/lma-suffix-live");'
                ),
                {"/lma-live", "/lma-suffix-live"},
            ),
            (
                "logical-and-unknown-argument-tail",
                (
                    "function c(){}let x=globalThis.x;"
                    'c(x&&=(fetch("/laa-rhs"),d("{E}")),'
                    'fetch("/laa-arg2"));'
                    'let d=atob.bind(null);fetch("/laa-suffix");'
                ),
                {"/laa-rhs", "/laa-arg2", "/laa-suffix"},
            ),
            (
                "logical-or-unknown-argument-tail",
                (
                    "function c(){}let x=globalThis.x;"
                    'c(x||=(fetch("/loa-rhs"),d("{E}")),'
                    'fetch("/loa-arg2"));'
                    'let d=atob.bind(null);fetch("/loa-suffix");'
                ),
                {"/loa-rhs", "/loa-arg2", "/loa-suffix"},
            ),
            (
                "logical-nullish-unknown-argument-tail",
                (
                    "function c(){}let x=globalThis.x;"
                    'c(x??=(fetch("/lna-rhs"),d("{E}")),'
                    'fetch("/lna-arg2"));'
                    'let d=atob.bind(null);fetch("/lna-suffix");'
                ),
                {"/lna-rhs", "/lna-arg2", "/lna-suffix"},
            ),
            (
                "logical-unknown-catch-state",
                (
                    'let x=globalThis.x,u="/before";'
                    'try{x&&=((u="/bad"),(()=>{throw 1})())}'
                    'catch{u="/caught"}fetch(u);'
                ),
                {"/before", "/caught"},
            ),
            (
                "logical-and-known-false-control",
                ('let x=false;x&&=fetch("/lak-rhs-dead");fetch("/lak-suffix");'),
                {"/lak-suffix"},
            ),
            (
                "logical-or-known-true-control",
                ('let x=true;x||=fetch("/lok-rhs-dead");fetch("/lok-suffix");'),
                {"/lok-suffix"},
            ),
            (
                "logical-nullish-known-value-control",
                ('let x=1;x??=fetch("/lnk-rhs-dead");fetch("/lnk-suffix");'),
                {"/lnk-suffix"},
            ),
        )
    )


def test_optional_unknown_branches_join_only_normal_state() -> None:
    _assert_exact_completion_cases(
        (
            (
                "optional-unknown-normal-state",
                ('let u="/before";globalThis.maybe?.(u="/called");fetch(u);'),
                {"/before", "/called"},
            ),
            (
                "optional-unknown-member-state",
                ('let u="/before";globalThis.maybe?.[u="/key"];fetch(u);'),
                {"/before", "/key"},
            ),
            (
                "optional-unknown-body-state",
                ('let u="/before";function cb(){u="/body"}globalThis.maybe?.(cb());fetch(u);'),
                {"/before", "/body"},
            ),
            (
                "optional-unknown-abrupt-no-catch",
                (
                    'function boom(){throw 1}let u="/before";'
                    'globalThis.maybe?.((u="/bad"),boom());fetch(u);'
                ),
                {"/before"},
            ),
            (
                "optional-unknown-member-abrupt-no-catch",
                (
                    'function boom(){throw 1}let u="/before";'
                    'globalThis.maybe?.[(u="/bad",boom())];fetch(u);'
                ),
                {"/before"},
            ),
            (
                "optional-unknown-abrupt-caught",
                (
                    'function boom(){throw 1}let u="/before";'
                    'try{globalThis.maybe?.((u="/bad"),boom())}'
                    "catch{}fetch(u);"
                ),
                {"/before", "/bad"},
            ),
            (
                "optional-unknown-call-body-abrupt",
                (
                    'function boom(){throw 1}let u="/before";'
                    'function cb(){u="/bad";boom()}'
                    "try{globalThis.maybe?.(cb())}catch{}fetch(u);"
                ),
                {"/before", "/bad"},
            ),
            (
                "same-optional-abrupt-state-live-first",
                (
                    'function boom(){throw 1}let u="/before";'
                    'function use(t){t?.((u="/bad"),boom());fetch(u)}'
                    "try{use(()=>{})}catch{}use(null);"
                ),
                {"/bad"},
            ),
            (
                "same-optional-abrupt-state-null-first",
                (
                    'function boom(){throw 1}let u="/before";'
                    'function use(t){t?.((u="/bad"),boom());fetch(u)}'
                    "use(null);try{use(()=>{})}catch{}fetch(u);"
                ),
                {"/before", "/bad"},
            ),
            (
                "same-optional-call-null-live-control",
                (
                    'function use(t){t?.(fetch("/soc-arg"));'
                    'fetch("/soc-tail")}'
                    'use(null);use(()=>{});fetch("/soc-after");'
                ),
                {"/soc-arg", "/soc-tail", "/soc-after"},
            ),
            (
                "same-optional-call-live-null-control",
                (
                    'function use(t){t?.(fetch("/soa-arg"));'
                    'fetch("/soa-tail")}'
                    'use(()=>{});use(null);fetch("/soa-after");'
                ),
                {"/soa-arg", "/soa-tail", "/soa-after"},
            ),
            (
                "same-optional-member-null-live-control",
                (
                    'function use(t){t?.[(fetch("/som-key"),"x")];'
                    'fetch("/som-tail")}'
                    'use(null);use({});fetch("/som-after");'
                ),
                {"/som-key", "/som-tail", "/som-after"},
            ),
            (
                "same-optional-endpoint-abrupt-null-first-control",
                (
                    "function boom(){throw 1}"
                    'function use(t){t?.(boom());fetch("/soan-tail")}'
                    'use(null);try{use(()=>{})}catch{}fetch("/soan-after");'
                ),
                {"/soan-tail", "/soan-after"},
            ),
            (
                "same-optional-endpoint-abrupt-live-first-control",
                (
                    "function boom(){throw 1}"
                    'function use(t){t?.(boom());fetch("/soaa-tail")}'
                    'try{use(()=>{})}catch{}use(null);fetch("/soaa-after");'
                ),
                {"/soaa-tail", "/soaa-after"},
            ),
        )
    )


def test_loop_cardinality_and_nested_finally_preserve_exact_exits() -> None:
    _assert_exact_completion_cases(
        (
            (
                "loop-throw-update",
                (
                    "function f(){"
                    'for(;;fetch("/ltu-update-dead")){'
                    'fetch("/ltu-live");throw 1;fetch("/ltu-body-dead")}'
                    'fetch("/ltu-tail-dead")}'
                    'try{f()}catch{}fetch("/ltu-after");'
                ),
                {"/ltu-live", "/ltu-after"},
            ),
            (
                "for-return-argument-abrupt",
                (
                    "function f(){"
                    'for(;;fetch("/fra-update-dead")){'
                    'return(fetch("/fra-live"),d("{E}"),'
                    'fetch("/fra-arg-dead"))}'
                    'fetch("/fra-tail-dead")}'
                    "try{f()}catch{}"
                    'let d=atob.bind(null);fetch("/fra-after");'
                ),
                {"/fra-live", "/fra-after"},
            ),
            (
                "for-absent-test-catch-state",
                (
                    'let u="/before";'
                    'function f(){for(;;){u="/bad";throw 1}u="/tail"}'
                    'try{f()}catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "for-of-throw-static-one",
                (
                    "function f(){for(const x of [1]){"
                    'fetch("/fot-live");throw 1}'
                    'fetch("/fot-tail-dead")}'
                    'try{f()}catch{}fetch("/fot-after");'
                ),
                {"/fot-live", "/fot-after"},
            ),
            (
                "for-of-return-static-one",
                (
                    "function f(){for(const x of [1]){"
                    'fetch("/for-live");return}'
                    'fetch("/for-tail-dead")}'
                    'f();fetch("/for-after");'
                ),
                {"/for-live", "/for-after"},
            ),
            (
                "for-in-throw-static-one",
                (
                    "function f(){for(const x in {a:1}){"
                    'fetch("/fit-live");throw 1}'
                    'fetch("/fit-tail-dead")}'
                    'try{f()}catch{}fetch("/fit-after");'
                ),
                {"/fit-live", "/fit-after"},
            ),
            (
                "for-of-static-catch-state",
                (
                    'let u="/before";'
                    'function f(){for(const x of [1]){u="/bad";throw 1}'
                    'u="/tail"}'
                    'try{f()}catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "nested-finally-environment",
                ('let u="/before";try{try{u="/try";throw 1}finally{u="/finally"}}catch{}fetch(u);'),
                {"/finally"},
            ),
            (
                "nested-catch-finally-environment",
                (
                    'let u="/before";'
                    'try{try{u="/inner";throw 1}'
                    'catch{u="/caught";throw 2}'
                    'finally{u="/final"}}catch{}fetch(u);'
                ),
                {"/final"},
            ),
            (
                "nested-finally-throw-outer-catch-environment",
                (
                    'let u="/before";'
                    'try{try{u="/inner"}finally{u="/final";throw 1}}'
                    'catch{u+="/caught"}fetch(u);'
                ),
                {"/final/caught"},
            ),
            (
                "nested-finally-outer-catch-state",
                (
                    'let u="/before";'
                    'try{try{u="/bad";throw 1}finally{u="/final"}}'
                    'catch{u+="/caught"}fetch(u);'
                ),
                {"/final/caught"},
            ),
            (
                "for-of-empty-control",
                (
                    "function f(){for(const x of []){"
                    'fetch("/foe-body-dead");throw 1}'
                    'fetch("/foe-tail")}'
                    'f();fetch("/foe-after");'
                ),
                {"/foe-tail", "/foe-after"},
            ),
            (
                "for-in-empty-control",
                (
                    "function f(){for(const x in {}){"
                    'fetch("/fie-body-dead");throw 1}'
                    'fetch("/fie-tail")}'
                    'f();fetch("/fie-after");'
                ),
                {"/fie-tail", "/fie-after"},
            ),
            (
                "try-finally-path-environments",
                (
                    'let u="/start";'
                    'try{if(globalThis.x){u="/a";throw 1}else{u="/b"}}'
                    "finally{fetch(u)}"
                ),
                {"/a", "/b", "/start"},
            ),
            (
                "try-catch-finally-path-environments",
                (
                    'let u="/start";'
                    'try{if(globalThis.x){u="/a";throw 1}else{u="/b"}}'
                    'catch{u="/caught"}finally{fetch(u)}'
                ),
                {"/b", "/caught"},
            ),
            (
                "for-true-test-catch-state-control",
                (
                    'let u="/before";'
                    'function f(){for(;true;){u="/bad";throw 1}u="/tail"}'
                    'try{f()}catch{u="/caught"}fetch(u);'
                ),
                {"/caught"},
            ),
            (
                "while-throw-control",
                (
                    "function f(){while(true){"
                    'fetch("/wth-live");throw 1;fetch("/wth-dead")}'
                    'fetch("/wth-tail-dead")}'
                    'try{f()}catch{}fetch("/wth-after");'
                ),
                {"/wth-live", "/wth-after"},
            ),
            (
                "do-throw-control",
                (
                    "function f(){do{"
                    'fetch("/dth-live");throw 1;fetch("/dth-dead")}'
                    'while(fetch("/dth-test-dead"));'
                    'fetch("/dth-tail-dead")}'
                    'try{f()}catch{}fetch("/dth-after");'
                ),
                {"/dth-live", "/dth-after"},
            ),
            (
                "continue-update-throw-control",
                (
                    "function boom(){throw 1}"
                    "function f(){"
                    'for(let i=0;i<1;(fetch("/cut-update-live"),boom(),'
                    'fetch("/cut-update-dead"))){'
                    'fetch("/cut-body-live");continue}'
                    'fetch("/cut-tail-dead")}'
                    'try{f()}catch{}fetch("/cut-after");'
                ),
                {"/cut-body-live", "/cut-update-live", "/cut-after"},
            ),
            (
                "finally-return-overrides-throw-control",
                (
                    "function f(){"
                    'try{fetch("/frt-try");throw 1}'
                    'finally{fetch("/frt-final");return}'
                    'fetch("/frt-body-dead")}'
                    'f();fetch("/frt-after");'
                ),
                {"/frt-try", "/frt-final", "/frt-after"},
            ),
            (
                "finally-throw-overrides-return-control",
                (
                    "function f(){"
                    'try{return fetch("/ftr-ret")}'
                    'finally{fetch("/ftr-final");throw 1}'
                    'fetch("/ftr-body-dead")}'
                    'try{f()}catch{}fetch("/ftr-after");'
                ),
                {"/ftr-ret", "/ftr-final", "/ftr-after"},
            ),
        )
    )


def test_nonconstructible_new_and_nested_patterns_stop_at_exact_phase() -> None:
    _assert_exact_completion_cases(
        (
            (
                "new-async-function",
                (
                    'async function C(){fetch("/naf-body-dead")}'
                    'new C(fetch("/naf-arg-live"));'
                    'fetch("/naf-suffix-dead");'
                ),
                {"/naf-arg-live"},
            ),
            (
                "new-generator-function",
                (
                    'function* C(){fetch("/ngf-body-dead")}'
                    'new C(fetch("/ngf-arg-live"));'
                    'fetch("/ngf-suffix-dead");'
                ),
                {"/ngf-arg-live"},
            ),
            (
                "new-arrow",
                (
                    'const C=()=>{fetch("/nar-body-dead")};'
                    'new C(fetch("/nar-arg-live"));'
                    'fetch("/nar-suffix-dead");'
                ),
                {"/nar-arg-live"},
            ),
            (
                "new-async-arrow",
                (
                    'const C=async()=>{fetch("/naa-body-dead")};'
                    'new C(fetch("/naa-arg-live"));'
                    'fetch("/naa-suffix-dead");'
                ),
                {"/naa-arg-live"},
            ),
            (
                "derived-return-object-before-super",
                (
                    'class B{b=fetch("/dro-base-dead")}'
                    'class C extends B{d=fetch("/dro-derived-dead");'
                    'constructor(){fetch("/dro-live");return {}}}'
                    'new C();fetch("/dro-after");'
                ),
                {"/dro-live", "/dro-after"},
            ),
            (
                "derived-return-primitive-before-super",
                (
                    'class B{b=fetch("/drp-base-dead")}'
                    'class C extends B{d=fetch("/drp-derived-dead");'
                    'constructor(){fetch("/drp-live");return 1}}'
                    'new C();fetch("/drp-suffix-dead");'
                ),
                {"/drp-live"},
            ),
            (
                "variable-object-default-abrupt",
                (
                    'const {x=(fetch("/vod-live"),d("{E}"),'
                    'fetch("/vod-dead"))}={};'
                    'let d=atob.bind(null);fetch("/vod-suffix-dead");'
                ),
                {"/vod-live"},
            ),
            (
                "variable-array-default-abrupt",
                (
                    'const [x=(fetch("/vad-live"),d("{E}"),'
                    'fetch("/vad-dead"))]=[];'
                    'let d=atob.bind(null);fetch("/vad-suffix-dead");'
                ),
                {"/vad-live"},
            ),
            (
                "assignment-object-default-control",
                (
                    "let x;"
                    '({x=(fetch("/aod-live"),d("{E}"),'
                    'fetch("/aod-dead"))}={});'
                    'let d=atob.bind(null);fetch("/aod-suffix-dead");'
                ),
                {"/aod-live"},
            ),
            (
                "for-of-pattern-default-abrupt",
                (
                    "for(const "
                    '[x=(fetch("/fpd-live"),d("{E}"),'
                    'fetch("/fpd-dead"))] of [[]])'
                    '{fetch("/fpd-body-dead")}'
                    'let d=atob.bind(null);fetch("/fpd-suffix-dead");'
                ),
                {"/fpd-live"},
            ),
            (
                "catch-pattern-default-abrupt",
                (
                    "function boom(){throw {}}"
                    "try{boom()}catch("
                    '{x=(fetch("/cpd-live"),(()=>{throw 2})(),'
                    'fetch("/cpd-dead"))})'
                    '{fetch("/cpd-body-dead")}'
                    'fetch("/cpd-suffix-dead");'
                ),
                {"/cpd-live"},
            ),
            (
                "parameter-computed-key-abrupt",
                (
                    "function boom(){throw 1}"
                    "function f({["
                    '(fetch("/pck-live"),boom())'
                    ']:x}){fetch("/pck-body-dead")}'
                    'try{f({})}catch{}fetch("/pck-after");'
                ),
                {"/pck-live", "/pck-after"},
            ),
        )
    )


def test_member_heritage_summary_generator_and_null_reductions() -> None:
    _assert_exact_completion_cases(
        (
            (
                "effect-derived-member-object-success",
                (
                    'let f=false,u="/before";'
                    'try{(((f=true),f)?{x:1}:d("{E}")).x;u="/normal"}'
                    'catch{u="/caught"}'
                    "let d=atob.bind(null);fetch(u);"
                ),
                {"/normal"},
            ),
            (
                "effect-derived-member-key-success",
                (
                    'let f=false,u="/before";const o={x:1};'
                    'try{o[((f=true),f)?"x":d("{E}")];u="/normal"}'
                    'catch{u="/caught"}'
                    "let d=atob.bind(null);fetch(u);"
                ),
                {"/normal"},
            ),
            (
                "helper-returned-invalid-heritage",
                (
                    "function bad(){return 1}"
                    "class C extends bad(){"
                    '[fetch("/ih-key-dead")](){}'
                    'static x=fetch("/ih-static-dead")}'
                    'fetch("/ih-suffix-dead");'
                ),
                set(),
            ),
            (
                "helper-returned-null-heritage-control",
                (
                    "function base(){return null}"
                    "class C extends base(){"
                    '[fetch("/nh-key-live")](){}'
                    'static x=fetch("/nh-static-live")}'
                    'fetch("/nh-suffix-live");'
                ),
                {"/nh-key-live", "/nh-static-live", "/nh-suffix-live"},
            ),
            (
                "pure-helper-summary-exact-normal-control",
                (
                    'let u="/before";function value(){return "/ok"}'
                    'try{u=value()}catch{u="/caught"}fetch(u);'
                ),
                {"/ok"},
            ),
            (
                "generator-next-definite-throw",
                (
                    "function* g(){"
                    'fetch("/gnt-live");throw 1;fetch("/gnt-dead")}'
                    "const it=g();it.next();"
                    'fetch("/gnt-suffix-dead");'
                ),
                {"/gnt-live"},
            ),
            (
                "generator-next-definite-throw-caught-control",
                (
                    "function* g(){"
                    'fetch("/gnc-live");throw 1;fetch("/gnc-dead")}'
                    "const it=g();try{it.next()}catch{}"
                    'fetch("/gnc-after");'
                ),
                {"/gnc-live", "/gnc-after"},
            ),
            (
                "null-member-read-uncaught",
                ('fetch("/nmr-prefix");null.x;fetch("/nmr-suffix-dead");'),
                {"/nmr-prefix"},
            ),
            (
                "null-member-read-caught",
                ('let u="/before";try{u="/bad";null.x}catch{u="/caught"}fetch(u);'),
                {"/caught"},
            ),
            (
                "null-member-simple-write-uncaught",
                ('let x=null;x.y=fetch("/nsw-rhs-live");fetch("/nsw-suffix-dead");'),
                {"/nsw-rhs-live"},
            ),
            (
                "null-member-simple-write-caught-control",
                ('let x=null;try{x.y=fetch("/nmc-rhs-live")}catch{}fetch("/nmc-after");'),
                {"/nmc-rhs-live", "/nmc-after"},
            ),
            (
                "null-member-computed-simple-write",
                (
                    "let x=null;"
                    'x[fetch("/ncs-key-live")]=fetch("/ncs-rhs-live");'
                    'fetch("/ncs-suffix-dead");'
                ),
                {"/ncs-key-live", "/ncs-rhs-live"},
            ),
            (
                "null-member-compound-write",
                ('let x=null;x.y+=fetch("/ncw-rhs-dead");fetch("/ncw-suffix-dead");'),
                set(),
            ),
            (
                "null-member-logical-write",
                ('let x=null;x.y&&=fetch("/nlw-rhs-dead");fetch("/nlw-suffix-dead");'),
                set(),
            ),
            (
                "null-member-update",
                'let x=null;x.y++;fetch("/nu-suffix-dead");',
                set(),
            ),
        )
    )


def test_reused_ast_and_export_wrappers_keep_invocation_local_outcomes() -> None:
    _assert_exact_completion_cases(
        (
            (
                "same-function-normal-abrupt",
                (
                    "function boom(){throw 1}"
                    'function f(x){x?fetch("/sfn-live"):boom();'
                    'fetch("/sfn-tail")}'
                    'f(true);try{f(false)}catch{}fetch("/sfn-after");'
                ),
                {"/sfn-live", "/sfn-tail", "/sfn-after"},
            ),
            (
                "same-function-abrupt-normal",
                (
                    "function boom(){throw 1}"
                    'function f(x){x?fetch("/sfa-live"):boom();'
                    'fetch("/sfa-tail")}'
                    'try{f(false)}catch{}f(true);fetch("/sfa-after");'
                ),
                {"/sfa-live", "/sfa-tail", "/sfa-after"},
            ),
            (
                "same-default-normal-abrupt",
                (
                    "function boom(){throw 1}"
                    'function f(flag,x=flag?fetch("/sdn-live"):boom())'
                    '{fetch("/sdn-body")}'
                    'f(true);try{f(false)}catch{}fetch("/sdn-after");'
                ),
                {"/sdn-live", "/sdn-body", "/sdn-after"},
            ),
            (
                "same-default-abrupt-normal",
                (
                    "function boom(){throw 1}"
                    'function f(flag,x=flag?fetch("/sda-live"):boom())'
                    '{fetch("/sda-body")}'
                    'try{f(false)}catch{}f(true);fetch("/sda-after");'
                ),
                {"/sda-live", "/sda-body", "/sda-after"},
            ),
            (
                "same-class-normal-abrupt",
                (
                    "function boom(){throw 1}let flag=false;"
                    'class C{x=flag?boom():fetch("/scn-field");'
                    'constructor(){fetch("/scn-body")}}'
                    "new C();flag=true;try{new C()}catch{}"
                    'fetch("/scn-after");'
                ),
                {"/scn-field", "/scn-body", "/scn-after"},
            ),
            (
                "same-class-abrupt-normal",
                (
                    "function boom(){throw 1}let flag=true;"
                    'class C{x=flag?boom():fetch("/sca-field");'
                    'constructor(){fetch("/sca-body")}}'
                    "try{new C()}catch{}flag=false;new C();"
                    'fetch("/sca-after");'
                ),
                {"/sca-field", "/sca-body", "/sca-after"},
            ),
            (
                "same-switch-known-order-control",
                (
                    "function f(x){switch(x){"
                    'case 1:fetch("/ssk-one");break;'
                    'default:fetch("/ssk-def")}}'
                    'f(1);f(2);fetch("/ssk-after");'
                ),
                {"/ssk-one", "/ssk-def", "/ssk-after"},
            ),
            (
                "export-const-abrupt",
                (
                    'export const a=(fetch("/eca-live"),d("{E}"),'
                    'fetch("/eca-init-dead")),b=fetch("/eca-b-dead");'
                    'let d=atob.bind(null);fetch("/eca-suffix-dead");'
                ),
                {"/eca-live"},
            ),
            (
                "export-default-expression-abrupt",
                (
                    'export default (fetch("/ede-live"),d("{E}"),'
                    'fetch("/ede-dead"));'
                    'let d=atob.bind(null);fetch("/ede-suffix-dead");'
                ),
                {"/ede-live"},
            ),
            (
                "export-class-static-abrupt",
                (
                    "let f=false;export class C{"
                    'static x=((f=true),f)?(fetch("/ecs-live"),d("{E}")):0;'
                    'static y=fetch("/ecs-static-dead")}'
                    'let d=atob.bind(null);fetch("/ecs-suffix-dead");'
                ),
                {"/ecs-live"},
            ),
            (
                "export-default-class-heritage-abrupt",
                (
                    "let f=false;export default class C extends "
                    '(((f=true),f)?(fetch("/edc-live"),d("{E}")):Object)'
                    '{static x=fetch("/edc-static-dead")}'
                    'let d=atob.bind(null);fetch("/edc-suffix-dead");'
                ),
                {"/edc-live"},
            ),
        )
    )


def test_new_repeated_ast_export_and_unknown_path_completions() -> None:
    _assert_exact_completion_cases(
        (
            (
                "new-argument-abrupt",
                (
                    "class C{"
                    'x=fetch("/na-field-dead");'
                    'constructor(){fetch("/na-ctor-dead")}}'
                    'try{new C(d("{E}"))}catch{}'
                    'let d=atob.bind(null);fetch("/na-after-live");'
                ),
                {"/na-after-live"},
            ),
            (
                "new-constructor-default-abrupt",
                (
                    "class C{"
                    'x=fetch("/nd-field-live");'
                    'constructor(a=d("{E}"),b=fetch("/nd-default-dead"))'
                    '{fetch("/nd-ctor-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/nd-after-live");'
                ),
                {"/nd-field-live", "/nd-after-live"},
            ),
            (
                "new-instance-initializer-abrupt",
                (
                    "class C{"
                    'x=(fetch("/ni-live"),d("{E}"),fetch("/ni-dead"));'
                    'y=fetch("/ni-field-tail-dead");'
                    'constructor(){fetch("/ni-ctor-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/ni-after-live");'
                ),
                {"/ni-live", "/ni-after-live"},
            ),
            (
                "new-constructor-body-abrupt",
                (
                    "class C{"
                    'x=fetch("/nc-field-live");'
                    'constructor(){fetch("/nc-body-live");d("{E}");'
                    'fetch("/nc-body-dead")}}'
                    "try{new C()}catch{}"
                    'let d=atob.bind(null);fetch("/nc-after-live");'
                ),
                {"/nc-field-live", "/nc-body-live", "/nc-after-live"},
            ),
            (
                "helper-normal-then-abrupt",
                (
                    'function work(a=d("{E}")){fetch("/rhn-body-live")}'
                    "try{work(0);work()}catch{}"
                    'let d=atob.bind(null);fetch("/rhn-after-live");'
                ),
                {"/rhn-body-live", "/rhn-after-live"},
            ),
            (
                "helper-abrupt-then-normal",
                (
                    'function work(a=d("{E}")){fetch("/rha-body-live")}'
                    "try{work()}catch{}work(0);"
                    'let d=atob.bind(null);fetch("/rha-after-live");'
                ),
                {"/rha-body-live", "/rha-after-live"},
            ),
            (
                "class-abrupt-then-normal",
                (
                    'class C{x=fetch("/rca-field-live");'
                    'constructor(){fetch("/rca-ctor-live")}}'
                    'try{new C(d("{E}"))}catch{}new C(0);'
                    'let d=atob.bind(null);fetch("/rca-after-live");'
                ),
                {"/rca-field-live", "/rca-ctor-live", "/rca-after-live"},
            ),
            (
                "class-normal-then-abrupt",
                (
                    'class C{x=fetch("/rcn-field-live");'
                    'constructor(){fetch("/rcn-ctor-live")}}'
                    'try{new C(0);new C(d("{E}"))}catch{}'
                    'let d=atob.bind(null);fetch("/rcn-after-live");'
                ),
                {"/rcn-field-live", "/rcn-ctor-live", "/rcn-after-live"},
            ),
            (
                "optional-null-then-callable",
                (
                    'function opt(x){x?.(fetch("/ron-arg-live"))}'
                    "opt(null);opt(()=>{});"
                    'fetch("/ron-after-live");'
                ),
                {"/ron-arg-live", "/ron-after-live"},
            ),
            (
                "optional-callable-then-null",
                (
                    'function opt(x){x?.(fetch("/roc-arg-live"))}'
                    "opt(()=>{});opt(null);"
                    'fetch("/roc-after-live");'
                ),
                {"/roc-arg-live", "/roc-after-live"},
            ),
            (
                "return-skips-loop-update",
                (
                    "function stop(){"
                    'for(;;fetch("/lr-update-dead"))'
                    '{fetch("/lr-body-live");return}}'
                    'stop();fetch("/lr-after-live");'
                ),
                {"/lr-body-live", "/lr-after-live"},
            ),
            (
                "throw-skips-loop-update",
                (
                    "function stop(){"
                    'for(;;fetch("/lt-update-dead"))'
                    '{fetch("/lt-body-live");throw 1}'
                    'fetch("/lt-inner-dead")}'
                    "try{stop()}catch{}"
                    'fetch("/lt-after-live");'
                ),
                {"/lt-body-live", "/lt-after-live"},
            ),
            (
                "export-default-effect-abrupt",
                (
                    "let f=false;"
                    "export default "
                    '((f=true),f)?(fetch("/exd-live"),d("{E}")):0;'
                    'let d=atob.bind(null);fetch("/exd-suffix-dead");'
                ),
                {"/exd-live"},
            ),
            (
                "export-multi-declarator-effect-abrupt",
                (
                    "let f=false;"
                    'export const a=((f=true),f)?d("{E}"):0,'
                    'b=fetch("/exv-second-dead");'
                    'let d=atob.bind(null);fetch("/exv-suffix-dead");'
                ),
                set(),
            ),
            (
                "unknown-switch-union",
                (
                    "switch(globalThis.flag){"
                    'case(fetch("/usu-test1-live"),1):'
                    'fetch("/usu-body1-live");break;'
                    'case(fetch("/usu-test2-live"),2):'
                    'fetch("/usu-body2-live");break}'
                    'fetch("/usu-after-live");'
                ),
                {
                    "/usu-test1-live",
                    "/usu-test2-live",
                    "/usu-body1-live",
                    "/usu-body2-live",
                    "/usu-after-live",
                },
            ),
            (
                "unknown-logical-and-assignment",
                (
                    'let o=globalThis.obj;o.x&&=d("{E}");'
                    'let d=atob.bind(null);fetch("/ula-after-live");'
                ),
                {"/ula-after-live"},
            ),
            (
                "unknown-logical-or-assignment",
                (
                    'let o=globalThis.obj;o.x||=d("{E}");'
                    'let d=atob.bind(null);fetch("/ulo-after-live");'
                ),
                {"/ulo-after-live"},
            ),
            (
                "unknown-nullish-assignment",
                (
                    'let o=globalThis.obj;o.x??=d("{E}");'
                    'let d=atob.bind(null);fetch("/uln-after-live");'
                ),
                {"/uln-after-live"},
            ),
        )
    )
