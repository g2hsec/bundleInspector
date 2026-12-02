"""WP-D flag regressions: FLG-01 standalone client-side role checks, FLG-02 LaunchDarkly reads,
FLG-03 flag-object property reads used in conditions."""

from __future__ import annotations

import time

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.access_control import render_expression
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import flags as flags_module
from bundleInspector.rules.detectors.flags import FlagDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category

BENCH_ACCESS_CONTROL = (
    'function Ae(){var e=Ot();return"admin"===e.role||e.isSuperuser?(0,r.jsx)(AdminPanel,{}):'
    '(0,r.jsx)(Navigate,{to:"/login"})}var ff=ldClient.variation("enable-new-billing",!1);'
    'if(window.localStorage.getItem("debug_mode")==="1"){window.__DEV_TOOLS__=!0}'
    "var showBeta=e.featureFlags&&e.featureFlags.betaPayments;"
    'console.log("auth token",localStorage.getItem("token"));'
)


def _run(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    ir = build_ir(parsed.ast, "flags.js", "hash")
    context = AnalysisContext(file_url="flags.js", file_hash="hash", source_content=source)
    return list(FlagDetector().match(ir, context)), context


def _flags(source: str):
    return _run(source)[0]


def _of(source: str, value_type: str):
    return [item for item in _flags(source) if item.value_type == value_type]


def _values(source: str, value_type: str) -> list[str]:
    return [item.extracted_value for item in _of(source, value_type)]


# --------------------------------------------------------------------------- bench acceptance


def test_bench_access_control_file_reports_all_five_signals_through_the_engine():
    parsed = parse_js(BENCH_ACCESS_CONTROL)
    ir = build_ir(parsed.ast, "p.js", "hash")
    context = AnalysisContext(file_url="p.js", file_hash="hash", source_content=BENCH_ACCESS_CONTROL)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    flag_rows = {(f.value_type, f.extracted_value) for f in findings if f.category == Category.FLAG}
    assert ("client_role_check", '("admin" === e.role) || e.isSuperuser') in flag_rows
    assert ("flag_sdk", "enable-new-billing") in flag_rows
    assert ("feature_flag", "debug_mode") in flag_rows
    assert ("feature_flag", "betaPayments") in flag_rows
    assert any(f.category == Category.DEBUG and f.value_type == "debug_logging" for f in findings)


# --------------------------------------------------------------------------- FLG-01


def test_bench_role_check_is_one_finding_for_the_whole_condition():
    checks = _of(BENCH_ACCESS_CONTROL, "client_role_check")
    assert len(checks) == 1
    check = checks[0]
    assert check.category == Category.FLAG
    assert check.severity.value == "medium"
    assert check.metadata == {
        "check_kinds": ["comparison", "privileged_flag"],
        "privileged_values": ["admin"],
        "role_subjects": ["e.isSuperuser", "e.role"],
        "guard_source": "ternary",
    }
    assert (check.line, check.column) == (1, BENCH_ACCESS_CONTROL.index('"admin"'))
    assert "client-role-check" in check.tags


@pytest.mark.parametrize(
    "source,expression,guard,kinds",
    [
        ('function a(u){if(u.role==="admin"){show()}}', 'u.role === "admin"', "if", ["comparison"]),
        ('function a(u){if("superuser"==u.userRole)show()}', '"superuser" == u.userRole', "if", ["comparison"]),
        ('function a(u){return u.role!=="owner"?deny():ok()}', 'u.role !== "owner"', "ternary", ["comparison"]),
        ('function a(u){return u.isStaff&&render()}', "u.isStaff && render()", "logical", ["privileged_flag"]),
        ('function a(u){if(u.is_staff)x()}', "u.is_staff", "if", ["privileged_flag"]),
        ('function a(u){if(user.admin)x()}', "user.admin", "if", ["privileged_flag"]),
        ('function a(u){if(!u.hasRole("ROLE_ADMIN"))return;go()}', '!u.hasRole("ROLE_ADMIN")', "if", ["role_call"]),
        ('function a(u){return u.roles.includes("admin")?1:2}', 'u.roles.includes("admin")', "ternary", ["role_membership"]),
        (
            'function a(u){if(u.permissions.includes("users:delete"))del()}',
            'u.permissions.includes("users:delete")',
            "if",
            ["permission_membership"],
        ),
        ('function a(u){if(hasPermission("billing.write"))x()}', 'hasPermission("billing.write")', "if", ["permission_call"]),
        (
            'function a(u){if(u.roles.indexOf("admin")!==-1)x()}',
            'u.roles.indexOf("admin") !== -1',
            "if",
            ["role_membership"],
        ),
        ('function a(u){if(user.type==="admin")x()}', 'user.type === "admin"', "if", ["comparison"]),
        ('function a(u){if(getRole()==="sysadmin")x()}', 'getRole() === "sysadmin"', "if", ["comparison"]),
        ('function a(u){if(u.get("role")==="admin")x()}', 'u.get("role") === "admin"', "if", ["comparison"]),
        ('function a(u){if(auth.isSuperAdmin())x()}', "auth.isSuperAdmin()", "if", ["privileged_flag"]),
        ('function a(u){if(e?.role==="admin")x()}', 'e?.role === "admin"', "if", ["comparison"]),
    ],
)
def test_role_and_permission_checks_are_reported(source, expression, guard, kinds):
    checks = _of(source, "client_role_check")
    assert [(item.extracted_value, item.metadata["guard_source"], item.metadata["check_kinds"]) for item in checks] == [
        (expression, guard, kinds)
    ]
    assert checks[0].severity.value == "medium"


def test_switch_case_role_check():
    checks = _of('function a(u){switch(u.role){case "owner":x();break;case "viewer":y()}}', "client_role_check")
    assert [(item.extracted_value, item.metadata["guard_source"]) for item in checks] == [
        ('u.role case "owner"', "switch")
    ]


def test_role_check_assigned_to_a_value_is_low_severity():
    checks = _of('const canManage = user.role === "admin";', "client_role_check")
    assert [(item.extracted_value, item.severity.value, item.metadata["guard_source"]) for item in checks] == [
        ('user.role === "admin"', "low", "expression")
    ]


@pytest.mark.parametrize(
    "source",
    [
        'function a(e){return e.type==="admin"?1:2}',  # i18n / generic discriminator
        'const t={admin:"Administrator",user:"User"};if(lang.key==="admin")x();',
        'function a(e){if(e.role==="presentation")x();el.setAttribute("role","button")}',  # ARIA
        'const c=jsx("div",{role:"button",className:"admin"});',
        'function a(e){if(e.className==="admin")x();if(e.classList.contains("admin"))y()}',
        'function a(node){if(node.isRoot)x();if(link.isInternal)y()}',
        'const user={isAdmin:true,isStaff:false};',  # a definition, not a check
        'function a(u){const v=u.isStaff;return v}',  # not consumed as a condition
        'function a(u){if(u.role==="non_admin")x()}',  # negated role literal
        'function a(u){if(url.includes("admin"))x()}',  # not a role collection
        'function a(u){if(u.roles.includes("viewer"))x()}',  # not a privileged role
        'function a(d){if(d.hasOwner)x()}',  # ownership fact, not a privileged role
    ],
)
def test_benign_look_alikes_are_not_role_checks(source):
    assert _of(source, "client_role_check") == []


def test_admin_flag_name_is_not_reported_twice():
    rows = [(item.value_type, item.extracted_value) for item in _flags('function a(u){if(u.isAdmin){x()}}')]
    assert rows == [("admin_flag", "isAdmin")]
    mixed = _of('function a(u){if(u.isAdmin||u.role==="owner"){x()}}', "client_role_check")
    assert [item.metadata["role_subjects"] for item in mixed] == [["u.isAdmin", "u.role"]]


def test_endpoint_gating_annotation_is_unchanged():
    source = 'function h(user){ if(user.role==="admin"){ fetch("/api/v1/admin/users"); } }h({role:"admin"});'
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "g.js", "hash")
    context = AnalysisContext(file_url="g.js", file_hash="hash", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    endpoint = next(f for f in findings if f.extracted_value == "/api/v1/admin/users")
    assert "client_side_gated_endpoint" in endpoint.tags
    assert endpoint.metadata["guard_kind"] == "role"
    assert [f.value_type for f in findings if f.category == Category.FLAG] == ["client_role_check"]


def test_render_expression_is_bounded():
    long_source = "if(" + "||".join(f'u.role==="admin{i}"' for i in range(80)) + "){x()}"
    text = render_expression(parse_js(long_source).ast["body"][0]["test"])
    assert len(text) <= 160 and text.endswith("…")


# --------------------------------------------------------------------------- FLG-02


def test_bench_launchdarkly_variation_on_ld_client():
    rows = _of(BENCH_ACCESS_CONTROL, "flag_sdk")
    assert [(item.extracted_value, item.metadata) for item in rows] == [
        (
            "enable-new-billing",
            {"sdk": "launchdarkly", "flag_key": "enable-new-billing", "sdk_provenance": "client_name"},
        )
    ]
    assert rows[0].severity.value == "medium"


def test_syntactic_launchdarkly_reads_carry_no_semantic_secret_authority():
    """Only provenance-verified flag_sdk findings carry {"sdk", "flag"}: the semantic layer keys
    secret-suppression authority on that pair, so syntactic reads use `flag_key` instead."""
    rows = _of(
        'ldClient.variation("QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ", false); t.variationDetail("beta-x",!1);'
        'function H(){const f=useFlags();return f.newBilling}',
        "flag_sdk",
    )
    assert [item.extracted_value for item in rows] == ["QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ", "beta-x", "newBilling"]
    assert all("flag" not in item.metadata and item.metadata["flag_key"] == item.extracted_value for item in rows)
    verified = _of(
        'import LD from "launchdarkly-js-client-sdk"; const c=LD.initialize(k); c.variation("my-flag", false);',
        "flag_sdk",
    )
    assert [item.metadata.get("flag") for item in verified] == ["my-flag"]


@pytest.mark.parametrize(
    "source,expected",
    [
        ('window.ldClient.variation("new-nav",false);', [("new-nav", "client_name")]),
        ('this.ldClient.variation("new-nav",false);', [("new-nav", "client_name")]),
        ('function H(){const c=useLDClient();return c.variation("new-billing",false)}', [("new-billing", "react_hook_client")]),
        ('function H(){return(0,s.useLDClient)().variation("new-billing",!1)}', [("new-billing", "react_hook_client")]),
        ('t.variationDetail("beta-x",!1);', [("beta-x", "vendor_method")]),
        ('n.boolVariation("checkout-v2",ctx,false);', [("checkout-v2", "vendor_method")]),
        # FIX-C S-6: the generic `useFlags` hook is attributed to LaunchDarkly only with vendor
        # provenance in the file (here: the vendor package import / require).
        ('import {useFlags} from "launchdarkly-react-client-sdk";function H(){const f=useFlags();return f.newBilling?1:0}', [("newBilling", "react_hook_flags")]),
        ('var s=require("launchdarkly-react-client-sdk");function H(){return(0,s.useFlags)().darkMode&&x()}', [("darkMode", "react_hook_flags")]),
        ('import {useFlags} from "launchdarkly-react-client-sdk";function H(){const {betaPayments,darkMode:dm}=useFlags()}', [("betaPayments", "react_hook_flags"), ("darkMode", "react_hook_flags")]),
        ('const all=ldClient.allFlags();if(all["new-billing"])x();', [("allFlags()", "vendor_method"), ("new-billing", "all_flags")]),
    ],
)
def test_launchdarkly_reads_are_flag_sdk(source, expected):
    rows = _of(source, "flag_sdk")
    assert [(item.extracted_value, item.metadata["sdk_provenance"]) for item in rows] == expected
    assert all(item.metadata["sdk"] == "launchdarkly" for item in rows)


@pytest.mark.parametrize(
    "source",
    [
        'calculator000.variation("display-000");',  # generic name on an untracked receiver
        'product.variation("color","red");',
        'x.variation("a-b",1);',
        't.variationDetail(key,!1);',  # no static key
        't.variationDetail();',
        'function H(){const f=useFlags(["font_size"]);return f.font_size?1:0}',  # not the LD hook shape
        'function H(){const c=useLDClient();function g(c){return c.variation("x-y",1)}}',  # shadowed
        'function H(){let c=useLDClient();c=other;return c.variation("x-y",1)}',  # rebound
        'ldClient.allFlags(scope);',
    ],
)
def test_launchdarkly_look_alikes_are_not_flag_sdk(source):
    assert _of(source, "flag_sdk") == []


def test_verified_sdk_read_is_not_duplicated():
    rows = _of(
        'import LD from "launchdarkly-js-client-sdk"; const c=LD.initialize(k); c.variation("my-flag", false);'
        'ldClient.variation("other-flag", false);',
        "flag_sdk",
    )
    assert sorted((item.extracted_value, item.metadata.get("sdk_provenance")) for item in rows) == [
        ("my-flag", None),
        ("other-flag", "client_name"),
    ]


# --------------------------------------------------------------------------- FLG-03


@pytest.mark.parametrize(
    "source,expected",
    [
        ("var showBeta=e.featureFlags&&e.featureFlags.betaPayments;", ["betaPayments"]),
        ("if(flags.newCheckout){x()}", ["newCheckout"]),
        ('var v=features["dark-mode"]?a:b;', ["dark-mode"]),
        ("if(!toggles.legacyNav)x();", ["legacyNav"]),
        ('if(experiments.checkout_v2==="treatment")x();', ["checkout_v2"]),
        ("flags.newBilling.enabled&&x();", ["newBilling"]),
        ("cfg.featureToggles?.beta&&x();", ["beta"]),
        ("if(flags.newCheckout){x()}if(flags.newCheckout){y()}", ["newCheckout"]),  # one per key
    ],
)
def test_flag_object_reads_in_conditions_are_feature_flags(source, expected):
    rows = _of(source, "feature_flag")
    assert [item.extracted_value for item in rows] == expected
    assert all(item.metadata["flag_source"] == "object_property_read" for item in rows)
    assert all(item.severity.value == "low" for item in rows)


@pytest.mark.parametrize(
    "source",
    [
        "if(process.features.inspector)x();",  # Node.js runtime capability table
        "if(flags.length)x();",
        'if(flags.get("x"))x();',
        "flags.newCheckout=true;",
        "const x=flags.newCheckout;",  # not consumed as a condition
        "if(re.flags)x();",  # RegExp#flags is a property of `re`, not a flag table read
        "if(features.map(f=>f.id).length)x();",
        "if(config.flagsEnabled)x();",
        "if(experiments.active)x();",  # container state, not a flag key
        'if(geo.features.type==="FeatureCollection")x();',
        "if(flags.version>2)x();",
    ],
)
def test_flag_object_look_alikes_are_not_feature_flags(source):
    assert _of(source, "feature_flag") == []


def test_flag_key_inventoried_by_its_definition_is_not_repeated():
    source = "const flags={checkout_variant:true};if(flags.checkout_variant){render();}"
    assert _values(source, "feature_flag") == ["checkout_variant"]


# --------------------------------------------------------------------------- degraded-valid analysis

CANARY = (
    'function WpdCanary(e){if("admin"===e.role||e.isSuperuser){render()}'
    'var v=ldClient.variation("enable-new-billing",!1);'
    "var s=e.featureFlags&&e.featureFlags.betaPayments;"
    'return fetch("https://jenkins.corp.canary-internal.net/job")}'
)


def _degraded_valid(monkeypatch):
    """Simulate a public static analysis that keeps the source binding but has no advanced facts
    (the shape `_public_static_analysis_without_advanced_facts(source_binding_valid=True)` returns
    for authority / work caps on large bundles)."""
    from bundleInspector.rules import source_syntax as source_syntax_module
    from bundleInspector.rules.detectors import public_config

    degraded = public_config._public_static_analysis_without_advanced_facts(source_binding_valid=True)
    assert degraded.source_binding_valid and not degraded.authority_valid
    for module in (public_config, flags_module, source_syntax_module):
        monkeypatch.setattr(module, "public_static_analysis", lambda ir, context=None: degraded)


def _large_ast_ir(extra_nodes: int):
    parsed = parse_js(CANARY)
    assert parsed.success and not parsed.partial
    padding = [
        {
            "type": "Literal",
            "value": 0,
            "raw": "0",
            "range": [0, 1],
            "loc": {"start": {"line": 1, "column": 0}, "end": {"line": 1, "column": 1}},
        }
        for _ in range(extra_nodes)
    ]
    parsed.ast["body"].insert(0, {
        "type": "ExpressionStatement",
        "expression": {"type": "ArrayExpression", "elements": padding, "range": [0, 1]},
        "range": [0, 1],
    })
    return build_ir(parsed.ast, "large.js", "hash")


def _degraded_run(ir, rule):
    context = AnalysisContext(file_url="large.js", file_hash="hash", source_content=CANARY)
    started = time.perf_counter()
    results = list(rule.match(ir, context))
    return results, context, time.perf_counter() - started


def test_degraded_valid_analysis_keeps_structural_flags_on_a_200k_node_ast(monkeypatch):
    _degraded_valid(monkeypatch)
    ir = _large_ast_ir(205_000)
    results, context, elapsed = _degraded_run(ir, FlagDetector())
    assert {(item.value_type, item.extracted_value) for item in results} == {
        ("client_role_check", '("admin" === e.role) || e.isSuperuser'),
        ("flag_sdk", "enable-new-billing"),
        ("feature_flag", "betaPayments"),
    }
    events = context.metadata.get("analysis_incomplete", [])
    assert not [event for event in events if event.get("component") == "flag_detector"]
    assert elapsed < 120.0


def test_degraded_valid_analysis_structural_index_bound_is_disclosed(monkeypatch):
    _degraded_valid(monkeypatch)
    monkeypatch.setattr(flags_module, "_MAX_STRUCTURAL_FLAG_NODES", 200_000)
    ir = _large_ast_ir(205_000)
    results, context, _ = _degraded_run(ir, FlagDetector())
    assert not [item for item in results if item.value_type in {"client_role_check", "flag_sdk"}]
    assert any(
        event.get("reason") == "flag_ast_node_cap" for event in context.metadata.get("analysis_incomplete", [])
    )


def test_degraded_valid_analysis_domain_detection_on_a_200k_node_ast(monkeypatch):
    from bundleInspector.rules.detectors.domains import DomainDetector

    _degraded_valid(monkeypatch)
    ir = _large_ast_ir(205_000)
    results, _, elapsed = _degraded_run(ir, DomainDetector())
    assert [(item.value_type, item.extracted_value) for item in results] == [
        ("internal_domain", "jenkins.corp.canary-internal.net")
    ]
    assert elapsed < 120.0


def test_degraded_valid_analysis_on_small_ast_runs_structural_paths(monkeypatch):
    _degraded_valid(monkeypatch)
    results, _ = _run(CANARY)
    assert ("client_role_check", '("admin" === e.role) || e.isSuperuser') in {
        (item.value_type, item.extracted_value) for item in results
    }


# --------------------------------------------------------------------------- bounds


def test_structural_node_bound_records_an_event_and_keeps_established_results(monkeypatch):
    source = 'const k="feature_flag_new_checkout"; if(flags.newCheckout){x()}'
    monkeypatch.setattr(flags_module, "_MAX_STRUCTURAL_FLAG_NODES", 3)
    findings, context = _run(source)
    assert [(item.value_type, item.extracted_value) for item in findings] == [
        ("feature_flag", "feature_flag_new_checkout")
    ]
    assert {
        "component": "flag_detector",
        "phase": "structural_flag_index",
        "reason": "flag_ast_node_cap",
        "partial_results": True,
        "limit": 3,
    } in context.metadata["analysis_incomplete"]


def test_role_literal_shapes_are_linear_on_adversarial_input():
    adversarial = "a" + "_" * 50_000 + "admin"
    started = time.perf_counter()
    _flags(f'if(u.role==="{adversarial}")x();')
    assert time.perf_counter() - started < 5.0
