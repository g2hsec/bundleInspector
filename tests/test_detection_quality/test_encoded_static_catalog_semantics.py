"""Exact regressions for encoded static values, lexical globals, and dormant catalogs."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import sanitize_finding_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import routes as route_module
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from tests.fixtures.wpa_lane_support import authenticated

_AWS_DECODED = "AKIAABCDEFGHIJKLMNOP"
_AWS_ENCODED = "QUtJQUFCQ0RFRkdISUpLTE1OT1A="
_INNER_HTML_ENCODED = "aW5uZXJIVE1M"
_ADMIN_EXPORT_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


def _analyze(source: str, *, file_url: str = "fixture.js") -> tuple[list[Finding], dict]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "fixture-hash")
    context = AnalysisContext(
        file_url=file_url,
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return authenticated(engine.analyze(ir, context), context.source_content), context.metadata


def _values(findings: list[Finding], value_type: str) -> list[str]:
    return [finding.extracted_value for finding in findings if finding.value_type == value_type]


def test_runtime_decoded_aws_is_classified_without_plaintext_disclosure() -> None:
    findings, _ = _analyze(f'const credential=atob("{_AWS_ENCODED}");')

    aws = [
        finding
        for finding in findings
        if finding.category.value == "secret" and finding.value_type == "aws_access_key"
    ]
    assert len(aws) == 1
    assert aws[0].extracted_value == _AWS_ENCODED
    assert aws[0].metadata["static_transform"] == "atob"
    assert aws[0].metadata["decoded_value_length"] == len(_AWS_DECODED)
    assert aws[0].metadata["decoded_value_sha256"]
    assert aws[0].metadata["decoded_credential"] == _AWS_DECODED
    assert _AWS_DECODED in json.dumps(
        aws[0].model_dump(mode="json"),
        sort_keys=True,
    )
    # Sanitizing for a committed report keeps it, as it does for a literal credential.
    assert _AWS_DECODED in json.dumps(
        sanitize_finding_copy(aws[0]).model_dump(mode="json"),
        sort_keys=True,
    )
    assert _AWS_ENCODED not in _values(findings, "potential_secret")


@pytest.mark.parametrize("host", ["", "window.", "self.", "globalThis."])
def test_static_atob_endpoint_resolves_without_dynamic_duplicate(host: str) -> None:
    findings, _ = _analyze(f'fetch({host}atob("{_ADMIN_EXPORT_ENCODED}"));')

    endpoints = _values(findings, "api_endpoint")
    assert "/api/admin-export" in endpoints
    assert "${dynamic}" not in endpoints
    assert _ADMIN_EXPORT_ENCODED not in _values(findings, "potential_secret")


@pytest.mark.parametrize(
    "source",
    [
        (f'const encoded="{_ADMIN_EXPORT_ENCODED}";fetch(atob(encoded));'),
        (f'const encoded="{_ADMIN_EXPORT_ENCODED[:-1]}"+"=";fetch(atob(encoded));'),
        ('fetch(atob("L2FwaS9hZG1pbi1leHBvcnQ"));'),
        ('fetch(atob("L2FwaS9hZG1pbi1l\\neHBvcnQ="));'),
    ],
)
def test_static_atob_endpoint_resolves_bounded_static_input_forms(source: str) -> None:
    findings, _ = _analyze(source)
    assert "/api/admin-export" in _values(findings, "api_endpoint")


@pytest.mark.parametrize("host", ["", "window.", "self.", "globalThis."])
def test_static_atob_computed_dom_key_is_sink_and_taint(host: str) -> None:
    source = f'document.body[{host}atob("{_INNER_HTML_ENCODED}")]=location.hash;'
    findings, metadata = _analyze(source)
    assert _values(findings, "dom_html_sink") == []
    assert _values(findings, "taint_flow") == []
    assert metadata["analysis_incomplete"] == [{
        "component": "public_config_detector", "rule_id": "public-config-detector",
        "phase": "static_atob_authority", "reason": "static_atob_effect_authority_unresolved",
        "partial_results": True, "limit": 256,
    }, *[{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason, "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in ["ambient_property_read_unresolved", "member_update_semantics_unresolved"]]]

    captured = f'const read={host}atob;' + source.replace(f"{host}atob(", "read(")
    findings, _ = _analyze(captured)

    assert "innerHTML=" in _values(findings, "dom_html_sink")
    flows = [finding for finding in findings if finding.value_type == "taint_flow"]
    assert len(flows) == 1
    assert flows[0].metadata["source_kind"] == "location"
    assert flows[0].metadata["sink"] == "innerhtml="

    # Evaluate only these authored fixtures. The body getter runs before the
    # computed key; a decoder captured before the getter remains unchanged.
    script = r"""
const vm=require('node:vm'),fs=require('node:fs');
const outcomes=JSON.parse(fs.readFileSync(0,'utf8')).map(source=>{
 const keys=[],context={atob:s=>Buffer.from(s,'base64').toString('binary'),location:{hash:'payload'}};
 context.window=context;context.self=context;
 context.document={get body(){context.atob=()=> 'textContent';return new Proxy({},{set(t,k,v){keys.push(k);return true}})}};
 vm.runInNewContext(source,context,{timeout:1000});return keys;
});process.stdout.write(JSON.stringify(outcomes));
"""
    done = subprocess.run(["node", "-e", script], input=json.dumps([source, captured]),
                          capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(done.stdout) == [["textContent"], ["innerHTML"]]


def test_static_atob_const_alias_computed_dom_key() -> None:
    findings, _ = _analyze(
        f'const sinkName=atob("{_INNER_HTML_ENCODED}");document.body[sinkName]=location.hash;'
    )

    assert "innerHTML=" in _values(findings, "dom_html_sink")
    assert len(_values(findings, "taint_flow")) == 1


@pytest.mark.parametrize(
    "source",
    [
        (f'function atob(value){{return value}};fetch(atob("{_ADMIN_EXPORT_ENCODED}"));'),
        (f'(function(atob){{fetch(atob("{_ADMIN_EXPORT_ENCODED}"))}})(value=>value);'),
        (f'window.atob=value=>"/safe";fetch(window.atob("{_ADMIN_EXPORT_ENCODED}"));'),
        (
            f'Object.defineProperty(globalThis,"atob",'
            f'{{value:value=>"/safe"}});'
            f'fetch(globalThis.atob("{_ADMIN_EXPORT_ENCODED}"));'
        ),
        (
            f'Reflect.set(window,"atob",value=>"/safe");'
            f'fetch(window.atob("{_ADMIN_EXPORT_ENCODED}"));'
        ),
        (
            'function mutateAtob(){window.atob=value=>"/safe"}'
            "mutateAtob();"
            f'fetch(atob("{_ADMIN_EXPORT_ENCODED}"));'
        ),
    ],
)
def test_shadowed_or_mutated_atob_is_not_constant_folded(source: str) -> None:
    findings, _ = _analyze(source)

    assert "/api/admin-export" not in _values(findings, "api_endpoint")
    assert not any(
        finding.value_type == "aws_access_key"
        and finding.metadata.get("static_transform") == "atob"
        for finding in findings
    )


@pytest.mark.parametrize(
    "source",
    [
        (f'fetch(atob("{_ADMIN_EXPORT_ENCODED}"));window.atob=value=>"/safe";'),
        (
            'function mutateLocal(window){window.atob=value=>"/safe"}'
            "mutateLocal({});"
            f'fetch(atob("{_ADMIN_EXPORT_ENCODED}"));'
        ),
    ],
)
def test_non_effective_atob_mutations_preserve_static_endpoint(source: str) -> None:
    findings, _ = _analyze(source)
    assert "/api/admin-export" in _values(findings, "api_endpoint")


@pytest.mark.parametrize(
    "encoded",
    [
        "YQ=",
        "Y===",
        "YWJjZA=",
        "_-",
        "aW5uZXJIVE1M===",
        "\u00e9",
    ],
)
def test_invalid_browser_atob_inputs_are_not_constant_folded(encoded: str) -> None:
    findings, _ = _analyze(f'fetch(atob("{encoded}"));')
    assert not any(value and value != "${dynamic}" for value in _values(findings, "api_endpoint"))


@pytest.mark.parametrize(
    "source",
    [
        ('(function(location){document.body.innerHTML=location.hash;})({hash:"safe"});'),
        'function f(location){document.body.innerHTML=location.hash}f({hash:"safe"});',
        'const f=(location)=>document.body.innerHTML=location.hash;f({hash:"safe"});',
        (
            "function f({location}){document.body.innerHTML=location.hash}"
            'f({location:{hash:"safe"}});'
        ),
        'import location from "./safe.js";document.body.innerHTML=location.hash;',
        "function f(window){document.body.innerHTML=window.location.hash}",
        "function f(document){document.body.innerHTML=document.cookie}",
        "function f(location){location.assign(location.hash)}",
    ],
)
def test_lexically_shadowed_browser_sources_and_sinks_do_not_taint(source: str) -> None:
    findings, _ = _analyze(source)
    assert _values(findings, "taint_flow") == []


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML=location.hash;",
        "document.body.innerHTML=window.location.hash;",
        "document.body.innerHTML=document.location.hash;",
        "document.body.innerHTML=document.cookie;",
    ],
)
def test_real_browser_globals_remain_taint_sources(source: str) -> None:
    findings, _ = _analyze(source)
    assert len(_values(findings, "taint_flow")) == 1


@pytest.mark.parametrize(
    "source",
    [
        'const flagKey="feature_flag_checkout_000";',
        'const flagKey="feature_"+"flag_checkout_000";',
        'const flagKey=`feature_${"flag"}_checkout_000`;',
    ],
)
def test_feature_flag_keys_emit_flag_without_entropy_secret(source: str) -> None:
    findings, _ = _analyze(source)

    assert _values(findings, "feature_flag") == ["feature_flag_checkout_000"]
    assert _values(findings, "potential_secret") == []


def test_feature_flag_entropy_suppression_preserves_real_secret_families() -> None:
    source = "\n".join(
        [
            'const opaque="aX9bY2cZmN4pQ7rT8sV1wU3x00000";',
            'const secret="feature_flag_checkout_000";',
            'const apiKey="feature_flag_checkout_001";',
            'const provider="feature_flag_AKIAABCDEFGHIJKLMNOP";',
        ]
    )
    findings, _ = _analyze(source)

    assert "aX9bY2cZmN4pQ7rT8sV1wU3x00000" in _values(
        findings,
        "potential_secret",
    )
    assert "feature_flag_checkout_000" in _values(findings, "generic_secret")
    assert "feature_flag_checkout_001" in _values(findings, "api_key")
    assert _AWS_DECODED in _values(findings, "aws_access_key")


def test_all_25_operational_feature_flag_rows_are_not_secret_duplicates() -> None:
    source = (
        Path(__file__).parents[1] / "corpus" / "manual" / "flag_literal_positive.js"
    ).read_text(encoding="utf-8")
    findings, _ = _analyze(source, file_url="flag_literal_positive.js")

    assert len(_values(findings, "feature_flag")) == 25
    assert not any(finding.category.value == "secret" for finding in findings)


def test_unused_typescript_and_static_route_catalogs_are_complete() -> None:
    source = """
        export enum AppRoutes {
            Home = "/",
            Admin = "/admin",
            User = "/users/:id"
        }
        const ROUTE_PATHS = {
            Settings: "/settings",
            Team: `/teams/${teamId}`,
        } as const;
        const ROUTE_LIST = Object.freeze(["/billing", "/reports"]);
    """
    findings, metadata = _analyze(source, file_url="fixture.ts")

    assert {
        "/",
        "/admin",
        "/users/:id",
        "/settings",
        "/teams/${...}",
        "/billing",
        "/reports",
    } <= set(_values(findings, "client_route"))
    assert not any(
        event.get("component") == "route_detector"
        for event in metadata.get("analysis_incomplete", [])
    )


def test_unused_transpiled_typescript_route_enum_is_recovered() -> None:
    source = """
        var Routes;
        (function (Routes) {
            Routes["Audit"] = "/audit";
            Routes.Settings = "/settings/security";
        })(Routes || (Routes = {}));
    """
    findings, _ = _analyze(source)
    assert {"/audit", "/settings/security"} <= set(_values(findings, "client_route"))


def test_unused_route_catalog_alias_spread_concat_factory_and_member_write() -> None:
    source = """
        const PREFIX = "/admin";
        const BASE_ROUTES = { Root: "/", Users: PREFIX + "/users" };
        const ROUTES = {
            ...BASE_ROUTES,
            Team: id => `/teams/${id}`,
        };
        ROUTES.Audit = "/audit";
    """
    findings, _ = _analyze(source)
    assert {"/", "/admin/users", "/teams/${...}", "/audit"} <= set(
        _values(findings, "client_route")
    )


def test_non_route_enums_and_catalogs_remain_silent() -> None:
    source = """
        enum Status { Admin = "/admin", Ready = "ready" }
        const MIME_TYPES = { Json: "application/json", Html: "text/html" };
        const COLORS = { Primary: "#ffffff", Accent: "rgb(0,0,0)" };
        const ASSETS = ["/img/logo.svg", "/js/app.js"];
        const arbitrary = { Admin: "/admin" };
    """
    findings, _ = _analyze(source, file_url="fixture.ts")
    assert _values(findings, "client_route") == []


def test_transpiled_non_route_enum_and_shadowed_object_freeze_remain_silent() -> None:
    source = """
        var Status;
        (function (Status) {
            Status["Admin"] = "/admin";
            Status.Ready = "/ready";
        })(Status || (Status = {}));
        function localCatalog(Object) {
            const ROUTES = Object.freeze(["/not-proven"]);
        }
    """
    findings, _ = _analyze(source)
    assert _values(findings, "client_route") == []


def test_unused_same_named_route_catalogs_in_distinct_scopes_are_all_recovered() -> None:
    source = """
        function firstInventory() {
            const ROUTES = ["/first"];
        }
        function secondInventory() {
            const ROUTES = ["/second"];
        }
    """
    findings, _ = _analyze(source)
    assert {"/first", "/second"} <= set(_values(findings, "client_route"))


def test_route_catalog_item_cap_is_atomic_and_emits_incomplete_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)

    findings, metadata = _analyze('const ROUTES=["/first","/second","/third"];')

    assert _values(findings, "client_route") == []
    reasons = {
        event.get("reason")
        for event in metadata.get("analysis_incomplete", [])
        if event.get("component") == "route_detector"
    }
    assert "route_catalog_item_budget_exhausted" in reasons
    assert "route_finding_budget_exhausted" not in reasons


def test_route_catalog_finding_cap_emits_incomplete_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_FINDINGS", 1)

    findings, metadata = _analyze('const ROUTES=["/first","/second","/third"];')

    assert _values(findings, "client_route") == ["/first"]
    reasons = {
        event.get("reason")
        for event in metadata.get("analysis_incomplete", [])
        if event.get("component") == "route_detector"
    }
    assert "route_finding_budget_exhausted" in reasons
    assert "route_catalog_item_budget_exhausted" not in reasons


def test_route_static_value_limit_emits_incomplete_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(route_module, "_MAX_ROUTE_VALUE_LENGTH", 8)

    findings, metadata = _analyze('const ROUTES=["/route-value-exceeds-limit"];')

    assert _values(findings, "client_route") == []
    assert any(
        event.get("component") == "route_detector"
        and event.get("reason") == "route_static_value_length_exhausted"
        for event in metadata.get("analysis_incomplete", [])
    )
