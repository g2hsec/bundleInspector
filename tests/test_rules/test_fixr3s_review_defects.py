"""FIX-R3S regressions for reviewer R3 items R3-04, R3-07 and R3-03 (LaunchDarkly part).

Every credential-shaped value is a synthetic, non-functional fixture assembled from fragments. Each
item has the reviewer's shape (from ``.tmp-review-r3``) and benign look-alikes that must stay quiet.
"""

from __future__ import annotations

import json

import pytest

from bundleInspector.config import Config, RuleConfig
from bundleInspector.core.dedup import SOURCE_ALIAS_URLS_METADATA_KEY
from bundleInspector.core.vendor import classify_vendor_file
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter, _location_path
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.semantic_evidence import (
    SafeStringRole,
    collect_safe_string_roles,
    launchdarkly_initialize_client_side_id,
)
from bundleInspector.storage.models import Category, Confidence, Finding, Severity

_STRIPE = "sk" + "_live_" + "9fKq2Lr7Xc4Vb8Nm1Zt6Yw3P"
_GITHUB = "gh" + "p_" + "Xq7Lm2Np9Rt4Vw6Yz8Ab1Cd3Ef5Gh7Jk9Lm2"
_CONFIG = (
    f'export const cfg={{stripe:{{secretKey:"{_STRIPE}"}},github:{{token:"{_GITHUB}"}},'
    'db:{password:"Xk29fj3Qp7Lm"}};'
)
_HEX32 = "4747652274a1e5395a8ce3be0895d1ca"
_HEX32_B = "59f34cac5658cd749e17a32a6a3af3e7"
_B62_40 = "qHKCn8TSCpqglNnhF6bQmBVeRL8f38uTvQE2KFvV"
_LD_ID = "5f1a2b3c4d5e6f7a8b9c0d1e"
_CHUNK = '(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{1:function(e,t,n){%s}}]);'


def _engine(
    source: str,
    *,
    file_url: str = "https://app.acme-corp.com/static/js/main.4f3a.js",
    min_confidence: str = "low",
    metadata: dict | None = None,
) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "fixture-hash")
    context = AnalysisContext(
        file_url=file_url, file_hash="fixture-hash", source_content=source, is_first_party=True,
    )
    if metadata:
        context.metadata.update(metadata)
    engine = RuleEngine(Config().rules if min_confidence == "low" else RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()
    return list(engine.analyze(ir, context))


def _secrets(findings: list[Finding]) -> dict[str, Finding]:
    return {f.extracted_value: f for f in findings if f.category is Category.SECRET}


# ----------------------------------------------------------------------------------------- R3-04


@pytest.mark.parametrize(
    ("location", "path"),
    [
        ("https://app.test.acme-corp.com/static/js/main.js", "/static/js/main.js"),
        ("https://cdn.acme-corp.com/static/main.js?v=x.test.1#spec/", "/static/main.js"),
        ("//cdn.acme-corp.com/test/main.js", "/test/main.js"),
        ("file:///C:/repo/src/__tests__/x.test.js", "/C:/repo/src/__tests__/x.test.js"),
        ("C:\\repo\\c#\\tests\\creds.js", "C:\\repo\\c#\\tests\\creds.js"),
        ("src/creds.test.js", "src/creds.test.js"),
        ("\\\\server\\share\\fixtures\\creds.js", "\\\\server\\share\\fixtures\\creds.js"),
        ("https://[bad/fixtures/x.js", "https://[bad/fixtures/x.js"),
    ],
)
def test_r304_location_path_excludes_scheme_host_query_and_fragment(location, path):
    assert _location_path(location) == path


@pytest.mark.parametrize(
    "location",
    [
        "https://app.test.acme-corp.com/static/js/main.4f3a.js",
        "https://shop.example.com/static/js/main.js",
        "https://tests.acme-corp.com/static/js/main.js",
        "https://cdn.acme-corp.com/static/main.js?mode=spec.test.v1",
        "https://cdn.acme-corp.com/static/main.js#/fixtures/",
    ],
)
def test_r304_host_and_query_are_not_test_context(location):
    assert not ContextFilter()._is_test_file(location)
    findings = _secrets(_engine(_CONFIG, file_url=location, min_confidence="medium"))
    assert (findings[_STRIPE].severity, findings[_STRIPE].confidence) == (Severity.CRITICAL, Confidence.HIGH)
    assert "test-context" not in findings[_GITHUB].tags


@pytest.mark.parametrize(
    "location",
    [
        "https://cdn.acme-corp.com/test/static/js/main.4f3a.js",
        "https://www.acme-corp.com/assets/fixtures/main.js",
        "https://www.acme-corp.com/spec/app.js",
        "https://www.acme-corp.com/static/app.spec.js",
        "file:///C:/repo/src/__tests__/creds.test.js",
        "C:\\repo\\tests\\creds.js",
    ],
)
@pytest.mark.parametrize("threshold", ["low", "medium", "high"])
def test_r304_test_path_never_drops_a_provider_secret(location, threshold):
    findings = _secrets(_engine(_CONFIG, file_url=location, min_confidence=threshold))

    for value in (_STRIPE, _GITHUB):
        assert findings[value].confidence is Confidence.HIGH
        assert findings[value].severity is Severity.HIGH
        assert findings[value].metadata["pre_demotion_severity"] == "critical"
        assert "test-context" in findings[value].tags
        assert findings[value].metadata["test_context_reason"].startswith(
            "Finding is in a test/mock file (path marker "
        )


def test_r304_generic_secret_keeps_the_confidence_demotion_with_tag_and_reason():
    findings = _secrets(_engine(_CONFIG, file_url="https://www.acme-corp.com/spec/app.js"))

    password = findings["Xk29fj3Qp7Lm"]
    assert (password.severity, password.confidence) == (Severity.MEDIUM, Confidence.LOW)
    assert "test-context" in password.tags
    assert "'/spec/'" in password.metadata["test_context_reason"]
    assert "pre_demotion_severity" not in password.metadata


def test_r304_test_context_marking_is_idempotent():
    findings = _engine(_CONFIG, file_url="https://www.acme-corp.com/spec/app.js")
    secrets = [f for f in findings if f.category is Category.SECRET]

    again = ContextFilter().filter_findings(
        secrets, source_content=_CONFIG, file_url="https://www.acme-corp.com/spec/app.js",
    )

    stripe = next(f for f in again if f.extracted_value == _STRIPE)
    assert stripe.severity is Severity.HIGH
    assert stripe.tags.count("test-context") == 1


def test_r304_s4_source_alias_still_lifts_the_test_context():
    findings = _secrets(
        _engine(
            _CONFIG,
            file_url="file:///repo/__tests__/creds.test.js",
            metadata={SOURCE_ALIAS_URLS_METADATA_KEY: ("file:///repo/src/config.js",)},
        )
    )

    assert (findings[_STRIPE].severity, findings[_STRIPE].confidence) == (Severity.CRITICAL, Confidence.HIGH)
    assert "test-context" not in findings[_STRIPE].tags


@pytest.mark.parametrize(
    ("url", "vendor"),
    [
        ("https://jquery.com", None),
        ("https://lodash.com", None),
        ("https://cdn.acme-corp.com/static/jquery.min.js", "jquery"),
        ("https://www.acme-corp.com/vendor/app.js", "vendor-dir"),
        ("jquery.min.js", "jquery"),
    ],
)
def test_r304_vendor_classification_uses_the_path_never_the_host(url, vendor):
    assert classify_vendor_file(url) == vendor


# ----------------------------------------------------------------------------------------- R3-07


@pytest.mark.parametrize(
    ("source", "value_type", "value"),
    [
        (f'export const go=()=>fetch("/api/x",{{headers:{{Authorization:`Bearer {_HEX32}`}}}});', "auth_header", _HEX32),
        (f'export const go=()=>fetch("/api/x",{{headers:{{Authorization:"Bearer "+"{_HEX32}"}}}});', "auth_header", _HEX32),
        (f'export const go=()=>fetch("/api/x",{{headers:{{Authorization:`Basic {_B62_40}`}}}});', "auth_header", _B62_40),
        (f'export const go=()=>fetch("/x",{{headers:{{"X-API-Key":`{_HEX32}`}}}});', "api_key", _HEX32),
        (f'export const c={{apiKey:window.ENV_API_KEY||"{_B62_40}"}};', "api_key", _B62_40),
        (f'export const c={{apiKey:window.KEY??"{_B62_40}"}};', "api_key", _B62_40),
        (f'export const c={{token:window.TOKEN||"{_HEX32}"}};', "generic_secret", _HEX32),
        (f'cfg.apiKey=window.K||"{_B62_40}";', "api_key", _B62_40),
        (f'const accessToken=globalThis.T??"{_B62_40}";export{{accessToken}};', "access_token", _B62_40),
        (f'const clientSecret=`{_B62_40}`;export{{clientSecret}};', "generic_secret", _B62_40),
    ],
)
def test_r307_credential_slot_shapes_get_the_plain_string_classification(source, value_type, value):
    findings = _secrets(_engine(source))

    assert findings[value].value_type == value_type
    assert "likely_fp" not in findings[value].metadata
    assert "entropy" not in findings[value].tags


@pytest.mark.parametrize(
    "source",
    [
        f'export const c={{apiKey:isProd?"{_B62_40}":"{_HEX32_B}"}};',
        f'export const c={{apiKey:a||(b?"{_B62_40}":"{_HEX32_B}")}};',
    ],
)
def test_r307_every_conditional_alternative_is_the_slot_value(source):
    findings = _secrets(_engine(source))

    assert {(v, f.value_type, f.metadata.get("slot_value_alternative")) for v, f in findings.items()} == {
        (_B62_40, "api_key", "?:"),
        (_HEX32_B, "api_key", "?:"),
    }


def test_r307_bearer_credential_carries_its_own_offsets():
    source = f'export const go=()=>fetch("/api/x",{{headers:{{Authorization:`Bearer {_HEX32}`}}}});'
    finding = _secrets(_engine(source))[_HEX32]

    assert finding.metadata["matched_text"] == f"Bearer {_HEX32}"
    assert finding.metadata["resolved_match_start"] == len("Bearer ")
    assert finding.metadata["resolved_match_end"] == len("Bearer ") + len(_HEX32)


@pytest.mark.parametrize(
    "source",
    [
        'export const c={title:x||"Untitled quarterly report"};',
        'export const c={apiKey:x||"YOUR_API_KEY_HERE_REPLACE_ME"};',
        'export const c={token:t??""};',
        'export const go=t=>fetch("/x",{headers:{Authorization:`Bearer ${t}`}});',
        'export const go=t=>fetch("/x",{headers:{Authorization:"Bearer "+t}});',
        'export const c={apiKey:p?"a":"b"};',
        'export const c={password:p?"password":"Password"};',
        'export const go=c=>fetch("/x",{headers:{"X-Requested-With":c?"XMLHttpRequest":"fetch"}});',
        'export const go=(u,p)=>fetch("/x",{headers:{Authorization:"Basic "+btoa(u+":"+p)}});',
        'export const go=()=>fetch("/x",{headers:{Authorization:`Bearer`}});',
        f'export const go=()=>fetch("/x",{{headers:{{Authorization:`Token {_HEX32}`}}}});',
    ],
)
def test_r307_lookalikes_are_not_credentials(source):
    assert not [f for f in _engine(source) if f.category is Category.SECRET]


@pytest.mark.parametrize(
    "source",
    [
        'const clientSecret = "1234567890-" + "abc123def456.apps.googleusercontent.com";',
        'export const c={clientSecret:window.ID||"1234567890-abc123def456.apps.googleusercontent.com"};',
    ],
)
def test_r307_public_configuration_in_a_credential_slot_is_not_a_secret(source):
    findings = _engine(source)

    assert not [f for f in findings if f.category is Category.SECRET]
    assert [f.value_type for f in findings if f.category is Category.CONFIG] == ["google_oauth_client"]


def test_r307_non_credential_slot_alternative_stays_in_the_entropy_lane():
    findings = _secrets(_engine(f'export const c={{label:x||"{_B62_40}"}};'))

    assert findings[_B62_40].value_type == "potential_secret"


@pytest.mark.parametrize(
    ("slot", "value", "expected"),
    [
        ("Authorization", f"Bearer {_HEX32}", ("auth_header", 7)),
        ("authorization", f"basic {_B62_40}", ("auth_header", 6)),
        ("X-API-Key", _HEX32, ("api_key", 0)),
        ("REACT_APP_API_KEY", _B62_40, ("api_key", 0)),
        ("Authorization", f"Token {_HEX32}", None),
        ("apiKeyHint", _B62_40, None),
        ("apiKey", f'{_B62_40}"', None),
        ("a" * 129, _B62_40, None),
    ],
)
def test_r307_slot_value_matcher(slot, value, expected):
    typed = SecretDetector()._slot_value_secret(slot, value)

    assert (None if typed is None else (typed[0], typed[3])) == expected


# ----------------------------------------------------------------------------------- R3-03 (LD)


def _flags(findings: list[Finding]) -> dict[str, Finding]:
    return {f.extracted_value: f for f in findings if f.category is Category.FLAG}


@pytest.mark.parametrize(
    ("source", "flag", "provenance"),
    [
        (_CHUNK % f'var r=n(3411);const c=r.initialize("{_LD_ID}",{{key:"u1"}});t.f=function(){{return c.variation("enable-admin-export",!1)}};',
         "enable-admin-export", "initialize_shape_client"),
        (_CHUNK % f'var a=n(1);t.f=()=>a.initialize("{_LD_ID}",{{kind:"user",key:"u"}}).variation("enable-x",!1);',
         "enable-x", "initialize_shape_client"),
        ('import{useLDClient as e}from"launchdarkly-react-client-sdk";export function A(){const c=e();return c.variation("beta-reports",false)}',
         "beta-reports", "react_hook_client"),
        ('import{useFlags as e}from"launchdarkly-react-client-sdk";export function A(){const{newBilling:t}=e();return t}',
         "newBilling", "react_hook_flags"),
        ('const{useFlags:e}=require("launchdarkly-react-client-sdk");function A(){const{newBilling:t}=e();return t}module.exports=A;',
         "newBilling", "react_hook_flags"),
    ],
)
def test_r303_launchdarkly_clients_and_aliased_hooks_report_flag_reads(source, flag, provenance):
    flags = _flags(_engine(source))

    assert flags[flag].value_type == "flag_sdk"
    assert flags[flag].metadata.get("sdk") == "launchdarkly"
    if provenance is not None:
        assert flags[flag].metadata["sdk_provenance"] == provenance


@pytest.mark.parametrize(
    "source",
    [
        'import{useFlags as e}from"launchdarkly-react-client-sdk";export function A(e){const{newBilling:t}=e();return t}',
        'import{useFlags as e}from"./my-flags";export function A(){const{newBilling:t}=e();return t}',
        _CHUNK % 'var a=n(1);const c=a.initialize("not-a-client-id",{key:"u"});t.f=()=>c.variation("enable-x",!1);',
        _CHUNK % f'var a=n(1);const c=a.initialize("{_LD_ID}");t.f=()=>c.variation("enable-x",!1);',
        _CHUNK % f'var a=n(1);const c=a.initialize("{_LD_ID}",{{debug:!0}});t.f=()=>c.variation("enable-x",!1);',
        _CHUNK % f'var a=n(1);const c=a.initialize("{_LD_ID.upper()}",{{key:"u"}});t.f=()=>c.variation("enable-x",!1);',
        _CHUNK % f'var a=n(1);const c=a.initialize("{_LD_ID}",{{key:"u"}},{{}},1);t.f=()=>c.variation("enable-x",!1);',
        _CHUNK % f'var a=n(1);let c=a.initialize("{_LD_ID}",{{key:"u"}});c=n(2);t.f=()=>c.variation("enable-x",!1);',
        f'Pendo.initialize({{visitor:{{id:"{_LD_ID}"}}}});',
        # An LD import client is the semantic layer's verified read, which refuses a mutated client.
        'import*as LD from"launchdarkly-js-client-sdk";const c=LD.initialize("client-id");'
        'c.variation=custom;c.variation("enable-x",false);',
    ],
)
def test_r303_lookalikes_are_not_launchdarkly_flag_reads(source):
    assert not [f for f in _engine(source) if f.value_type == "flag_sdk"]


@pytest.mark.parametrize(
    ("call", "classified"),
    [
        (f'a.initialize("{_LD_ID}",{{key:"u"}})', True),
        (f'(0,a.initialize)("{_LD_ID}",{{anonymous:!0}})', True),
        (f'initialize("{_LD_ID}",{{"kind":"multi"}},{{bootstrap:"localStorage"}})', True),
        (f'a.initialize("{_LD_ID}",user)', False),
        (f'a.initialize("{_LD_ID}")', False),
        (f'a.init("{_LD_ID}",{{key:"u"}})', False),
        (f'a.initialize("{_LD_ID}0",{{key:"u"}})', False),
        (f'a.initialize(`{_LD_ID}`,{{key:"u"}})', False),
    ],
)
def test_r303_client_side_id_shape(call, classified):
    source = f"{call};"
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    expression = parsed.ast["body"][0]["expression"]
    literal = launchdarkly_initialize_client_side_id(expression)

    assert (literal is not None) is classified
    flags = _flags(_engine(source))
    secrets = _secrets(_engine(source))
    if classified:
        assert flags[_LD_ID].value_type == "launchdarkly_client_side_id"
        assert flags[_LD_ID].metadata["public_identifier"] is True
        assert _LD_ID not in secrets
    else:
        assert _LD_ID not in flags


def test_r303_client_side_id_role_is_occurrence_scoped():
    source = f'a.initialize("{_LD_ID}",{{key:"u"}});\nconst token="{_LD_ID}";'
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "safe-role.js", "h")
    context = AnalysisContext(file_url="safe-role.js", file_hash="h", source_content=source)
    roles = collect_safe_string_roles(ir, context)

    assert {key[0]: role for key, role in roles.items() if key[2] == _LD_ID} == {
        1: SafeStringRole.SDK_CLIENT_SIDE_ID,
    }
    assert [f.evidence.line for f in _engine(source) if f.category is Category.SECRET] == [2]


def test_r303_provider_values_are_never_client_side_ids():
    key = "sdk-" + "5f1a2b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c"
    source = f'a.initialize({json.dumps(key)},{{key:"u"}});'

    assert not [f for f in _engine(source) if f.value_type == "launchdarkly_client_side_id"]
