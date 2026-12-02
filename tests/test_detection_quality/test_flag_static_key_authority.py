"""Full-engine regressions for exact flag values and secret occurrence authority."""

from __future__ import annotations

import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

_FLAG_KEY = "QWxwaGFCZXRhR2FtbWFEZWx0YUVwc2lsb24="
_ENCODED_CANONICAL_FLAG = "ZmVhdHVyZV9mbGFnX2NoZWNrb3V0XzAwMA=="
_DECODED_CANONICAL_FLAG = "feature_flag_checkout_000"
_AWS_ACCESS_KEY = "AKIAABCDEFGHIJKLMNOP"
_ENCODED_AWS_ACCESS_KEY = "QUtJQUFCQ0RFRkdISUpLTE1OT1A="
_ENCODED_NON_FLAG = "L2FwaS9wdWJsaWM="
_LD_IMPORT_AND_CLIENT = (
    'import * as LDClient from "launchdarkly-js-client-sdk";'
    'const client=LDClient.initialize("client-id");'
)
_CUSTOM_LD_CLIENT = "const custom={initialize(){return {variation(key){return false}}}};"


def _analyze(source: str) -> tuple[list[Finding], dict]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "flag-authority.js", "flag-authority-hash")
    context = AnalysisContext(
        file_url="flag-authority.js",
        file_hash="flag-authority-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context), context.metadata


def _of_type(findings: list[Finding], value_type: str) -> list[Finding]:
    return [finding for finding in findings if finding.value_type == value_type]


def _values(findings: list[Finding], value_type: str) -> list[str]:
    return [finding.extracted_value for finding in _of_type(findings, value_type)]


def _assert_exact_sdk_flag(findings: list[Finding]) -> None:
    sdk_flags = _of_type(findings, "flag_sdk")
    assert len(sdk_flags) == 1
    assert sdk_flags[0].extracted_value == _FLAG_KEY
    assert sdk_flags[0].metadata["sdk"] == "launchdarkly"
    assert sdk_flags[0].metadata["flag"] == _FLAG_KEY
    assert _FLAG_KEY not in _values(findings, "potential_secret")


@pytest.mark.parametrize(
    ("setup", "argument"),
    [
        (f'const KEY="{_FLAG_KEY}";', "KEY"),
        (f'const KEYS={{checkout:"{_FLAG_KEY}"}};', "KEYS.checkout"),
        (f'const KEYS=["{_FLAG_KEY}"];', "KEYS[0]"),
    ],
    ids=["const-identifier", "immutable-object-member", "immutable-array-index"],
)
def test_verified_sdk_static_key_transport_is_exact(
    setup: str,
    argument: str,
) -> None:
    findings, _ = _analyze(_LD_IMPORT_AND_CLIENT + setup + f"client.variation({argument},false);")

    _assert_exact_sdk_flag(findings)


def test_verified_sdk_direct_literal_control_is_exact() -> None:
    findings, _ = _analyze(_LD_IMPORT_AND_CLIENT + f'client.variation("{_FLAG_KEY}",false);')

    _assert_exact_sdk_flag(findings)


def test_verified_sdk_static_computed_read_is_exact() -> None:
    findings, _ = _analyze(_LD_IMPORT_AND_CLIENT + f'client["variation"]("{_FLAG_KEY}",false);')

    _assert_exact_sdk_flag(findings)


def test_verified_sdk_commonjs_provider_is_exact() -> None:
    findings, _ = _analyze(
        'const LDClient=require("launchdarkly-js-client-sdk");'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )

    _assert_exact_sdk_flag(findings)


@pytest.mark.parametrize(
    "module",
    [
        "launchdarkly-js-client-sdk/internal",
        "@launchdarkly/js-client-sdk",
    ],
    ids=["deep-package-import", "scoped-package-import"],
)
def test_verified_sdk_esm_package_boundary_controls_are_exact(module: str) -> None:
    findings, _ = _analyze(
        f'import * as LDClient from "{module}";'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )

    _assert_exact_sdk_flag(findings)


@pytest.mark.parametrize(
    "module",
    [
        "not-launchdarkly-sdk",
        "@evil/launchdarkly-js-client-sdk",
    ],
    ids=["near-name-package", "unrelated-scope"],
)
def test_unverified_esm_provider_retains_secret(module: str) -> None:
    findings, _ = _analyze(
        f'import * as LDClient from "{module}";'
        'const client=LDClient.initialize("client-id");'
        f'client.variation("{_FLAG_KEY}",false);'
    )

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")


@pytest.mark.parametrize(
    "source",
    [
        (
            'const LDClient=require("not-launchdarkly-sdk");'
            'const client=LDClient.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
        (
            "function run(require){"
            'const LDClient=require("launchdarkly-js-client-sdk");'
            'const client=LDClient.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
            "}run(customRequire);"
        ),
        (
            'const LDClient=require("launchdarkly-js-client-sdk");'
            "LDClient.initialize=custom;"
            'const client=LDClient.initialize("client-id");'
            f'client.variation("{_FLAG_KEY}",false);'
        ),
    ],
    ids=["near-name-module", "shadowed-require", "mutated-commonjs-factory"],
)
def test_unverified_commonjs_provider_retains_secret(source: str) -> None:
    findings, _ = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")


@pytest.mark.parametrize(
    "source",
    [
        (
            _LD_IMPORT_AND_CLIENT + f'let KEY="{_FLAG_KEY}";KEY=runtimeKey;'
            "client.variation(KEY,false);"
        ),
        (
            _LD_IMPORT_AND_CLIENT + f'const KEYS={{checkout:"{_FLAG_KEY}"}};'
            "KEYS.checkout=runtimeKey;"
            "client.variation(KEYS.checkout,false);"
        ),
        (
            _LD_IMPORT_AND_CLIENT + f'const KEYS=["{_FLAG_KEY}"];'
            "KEYS[0]=runtimeKey;"
            "client.variation(KEYS[0],false);"
        ),
        (
            _LD_IMPORT_AND_CLIENT + f'const KEYS={{checkout:"{_FLAG_KEY}"}};'
            "client.variation(KEYS[runtimeIndex],false);"
        ),
    ],
    ids=[
        "identifier-reassigned",
        "object-member-reassigned",
        "array-index-reassigned",
        "dynamic-index",
    ],
)
def test_ambiguous_sdk_static_key_retains_secret(source: str) -> None:
    findings, _ = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")


def test_unquoted_canonical_flag_property_is_inventory() -> None:
    findings, _ = _analyze("const config={feature_flag_checkout_000:true,ordinary:false};")

    assert _values(findings, "feature_flag") == [_DECODED_CANONICAL_FLAG]


@pytest.mark.parametrize("value", ["variant", "toggle"])
def test_generic_flag_noun_data_literal_is_not_inventory(value: str) -> None:
    findings, _ = _analyze(f'const label="{value}";')

    assert _values(findings, "feature_flag") == []


def test_lexically_bound_flag_named_parameter_is_not_a_flag_call() -> None:
    findings, _ = _analyze(
        'function run(hasFeature){hasFeature("ordinary-value")}run(console.log);'
    )

    assert _values(findings, "flag_check") == []


def test_replaced_unbound_flag_named_call_is_not_a_flag_call() -> None:
    findings, _ = _analyze('hasFeature=console.log;hasFeature("ordinary-value");')

    assert _values(findings, "flag_check") == []


def test_unbound_flag_named_call_remains_positive_control() -> None:
    findings, _ = _analyze('hasFeature("ordinary-value");')

    assert _values(findings, "flag_check") == ["ordinary-value"]


@pytest.mark.parametrize(
    ("source", "value_type", "expected"),
    [
        (
            'const secret="feature_flag_checkout_000";',
            "generic_secret",
            "feature_flag_checkout_000",
        ),
        (
            'const secret="feature_"+"flag_checkout_000";',
            "generic_secret",
            "feature_flag_checkout_000",
        ),
        (
            'const secret=`feature_${"flag"}_checkout_000`;',
            "generic_secret",
            "feature_flag_checkout_000",
        ),
        (
            'const apiKey="feature_flag_"+"checkout_001";',
            "api_key",
            "feature_flag_checkout_001",
        ),
        (
            'const cfg={secret:"feature_"+"flag_checkout_000"};',
            "generic_secret",
            "feature_flag_checkout_000",
        ),
        (
            'const cfg={apiKey:"feature_flag_"+"checkout_001"};',
            "api_key",
            "feature_flag_checkout_001",
        ),
    ],
    ids=[
        "direct-secret-control",
        "binary-secret",
        "template-secret",
        "binary-api-key",
        "object-binary-secret",
        "object-binary-api-key",
    ],
)
def test_explicit_secret_family_retains_full_composed_flag_value(
    source: str,
    value_type: str,
    expected: str,
) -> None:
    findings, _ = _analyze(source)

    assert expected in _values(findings, "feature_flag")
    assert _values(findings, value_type) == [expected]


def test_composed_provider_secret_remains_positive_control() -> None:
    findings, _ = _analyze(f'const value="feature_flag_"+"{_AWS_ACCESS_KEY}";')

    assert _AWS_ACCESS_KEY in _values(findings, "aws_access_key")


def test_duplicate_composed_secret_context_never_restores_raw_fragments() -> None:
    source = (
        'const marker="astral-\U0001f600";'
        'const first={secret:"feature_"+"flag_checkout_000"};'
        'const second={secret:"feature_"+"flag_checkout_000"};'
    )
    findings, _ = _analyze(source)
    assert _values(findings, "generic_secret") == [_DECODED_CANONICAL_FLAG] * 2
    expression = '"feature_"+"flag_checkout_000"'
    starts = [source.index(expression), source.rindex(expression)]
    assert [(row.metadata["source_start"], row.metadata["source_end"])
            for row in _of_type(findings, "generic_secret")] == [
                (start, start + len(expression)) for start in starts
            ]


def test_encoded_canonical_flag_is_privacy_safe_inventory() -> None:
    findings, metadata = _analyze(f'const flagKey=atob("{_ENCODED_CANONICAL_FLAG}");')

    flags = _of_type(findings, "feature_flag")
    assert len(flags) == 1
    assert flags[0].extracted_value == _ENCODED_CANONICAL_FLAG
    assert flags[0].metadata["static_transform"] == "atob"
    assert flags[0].metadata["decoded_value_length"] == len(_DECODED_CANONICAL_FLAG)
    assert (
        flags[0].metadata["decoded_value_sha256"]
        == hashlib.sha256(_DECODED_CANONICAL_FLAG.encode()).hexdigest()
    )
    assert set(flags[0].metadata) <= {
        "decoded_value_length",
        "decoded_value_sha256",
        "is_first_party",
        "static_transform",
    }
    assert _values(findings, "potential_secret") == []
    serialized = json.dumps(
        {
            "findings": [finding.model_dump(mode="json") for finding in findings],
            "metadata": metadata,
        },
        sort_keys=True,
    )
    assert _DECODED_CANONICAL_FLAG not in serialized


def test_invoked_encoded_flag_helper_is_privacy_safe_inventory() -> None:
    findings, metadata = _analyze(
        "function decode(value){return atob(value)}"
        f'const flagKey=decode("{_ENCODED_CANONICAL_FLAG}");'
    )

    flags = _of_type(findings, "feature_flag")
    assert len(flags) == 1
    assert flags[0].extracted_value == _ENCODED_CANONICAL_FLAG
    assert flags[0].metadata["static_transform"] == "atob"
    assert flags[0].metadata["decoded_value_length"] == len(_DECODED_CANONICAL_FLAG)
    assert (
        flags[0].metadata["decoded_value_sha256"]
        == hashlib.sha256(_DECODED_CANONICAL_FLAG.encode()).hexdigest()
    )
    assert _values(findings, "potential_secret") == []
    serialized = json.dumps(
        {
            "findings": [finding.model_dump(mode="json") for finding in findings],
            "metadata": metadata,
        },
        sort_keys=True,
    )
    assert _DECODED_CANONICAL_FLAG not in serialized


def test_uninvoked_encoded_flag_helper_retains_raw_secret() -> None:
    findings, _ = _analyze(f'function dormant(){{return atob("{_ENCODED_CANONICAL_FLAG}")}}')

    assert _values(findings, "feature_flag") == []
    assert _ENCODED_CANONICAL_FLAG in _values(findings, "potential_secret")


def test_shadowed_atob_never_creates_transformed_flag_authority() -> None:
    findings, _ = _analyze(
        f'function atob(value){{return value}}const flagKey=atob("{_ENCODED_CANONICAL_FLAG}");'
    )

    assert _values(findings, "feature_flag") == []
    assert _ENCODED_CANONICAL_FLAG in _values(findings, "potential_secret")


def test_encoded_non_flag_remains_non_flag_control() -> None:
    findings, _ = _analyze(f'const path=atob("{_ENCODED_NON_FLAG}");')

    assert _values(findings, "feature_flag") == []


def test_encoded_provider_secret_remains_secret_control() -> None:
    findings, _ = _analyze(f'const credential=atob("{_ENCODED_AWS_ACCESS_KEY}");')

    assert _ENCODED_AWS_ACCESS_KEY in _values(findings, "aws_access_key")
    assert _values(findings, "feature_flag") == []


def test_unmodified_browser_sdk_global_is_exact_control() -> None:
    findings, _ = _analyze(
        f'const client=LDClient.initialize("client-id");client.variation("{_FLAG_KEY}",false);'
    )

    _assert_exact_sdk_flag(findings)


@pytest.mark.parametrize(
    "mutation",
    [
        "LDClient=custom;",
        "LDClient.initialize=custom.initialize;",
        "window.LDClient=custom;",
        "globalThis.LDClient=custom;",
        "self.LDClient=custom;",
        "window.LDClient.initialize=custom.initialize;",
        "globalThis.LDClient.initialize=custom.initialize;",
        "self.LDClient.initialize=custom.initialize;",
        "const host=globalThis;host.LDClient=custom;",
        "const host=globalThis;host.LDClient.initialize=custom.initialize;",
        'Object.defineProperty(globalThis,"LDClient",{value:custom});',
        ('Object.defineProperty(globalThis.LDClient,"initialize",{value:custom.initialize});'),
        'eval("LDClient=custom");',
        'eval("window.LDClient=custom");',
        'eval("globalThis.LDClient=custom");',
        'eval("LDClient.initialize=custom.initialize");',
    ],
    ids=[
        "direct-root-control",
        "direct-factory-control",
        "window-root",
        "global-this-root",
        "self-root",
        "window-factory",
        "global-this-factory",
        "self-factory",
        "stable-host-alias-root",
        "stable-host-alias-factory",
        "descriptor-root",
        "descriptor-factory",
        "direct-eval-bare-root",
        "direct-eval-window-root",
        "direct-eval-global-root",
        "direct-eval-factory",
    ],
)
def test_mutated_browser_sdk_global_never_authorizes_suppression(
    mutation: str,
) -> None:
    findings, _ = _analyze(
        _CUSTOM_LD_CLIENT
        + mutation
        + 'const client=LDClient.initialize("client-id");'
        + f'client.variation("{_FLAG_KEY}",false);'
    )

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")


def test_possible_browser_sdk_global_mutation_is_raw_free_and_fail_closed() -> None:
    source = (
        _CUSTOM_LD_CLIENT
        + "if(runtimeCondition){window.LDClient=custom}"
        + 'const client=LDClient.initialize("client-id");'
        + f'client.variation("{_FLAG_KEY}",false);'
    )
    findings, metadata = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")
    issues = [
        issue
        for issue in metadata.get("analysis_incomplete", [])
        if issue.get("reason") == "sdk_provider_state_ambiguous"
    ]
    assert len(issues) == 1
    serialized = json.dumps(issues, sort_keys=True)
    assert _FLAG_KEY not in serialized
    assert _DECODED_CANONICAL_FLAG not in serialized


def test_possible_browser_host_alias_mutation_is_raw_free_and_fail_closed() -> None:
    source = (
        _CUSTOM_LD_CLIENT
        + "const local={};let host=globalThis;"
        + "if(runtimeCondition){host=local}"
        + "host.LDClient=custom;"
        + 'const client=LDClient.initialize("client-id");'
        + f'client.variation("{_FLAG_KEY}",false);'
    )
    findings, metadata = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")
    issues = [
        issue
        for issue in metadata.get("analysis_incomplete", [])
        if issue.get("reason") == "sdk_provider_state_ambiguous"
    ]
    assert len(issues) == 1
    serialized = json.dumps(issues, sort_keys=True)
    assert _FLAG_KEY not in serialized
    assert _DECODED_CANONICAL_FLAG not in serialized


def test_definitely_reassigned_local_host_alias_preserves_sdk_authority() -> None:
    findings, _ = _analyze(
        _CUSTOM_LD_CLIENT
        + "const local={};let host=globalThis;host=local;host.LDClient=custom;"
        + 'const client=LDClient.initialize("client-id");'
        + f'client.variation("{_FLAG_KEY}",false);'
    )

    _assert_exact_sdk_flag(findings)


@pytest.mark.parametrize(
    "eval_source",
    [
        '"if(globalThis.runtimeCondition){globalThis.LDClient=custom}"',
        "globalThis.runtimeSource",
    ],
    ids=["possible-target-write", "unresolved-source"],
)
def test_ambiguous_eval_sdk_state_is_raw_free_and_fail_closed(eval_source: str) -> None:
    source = (
        _CUSTOM_LD_CLIENT
        + f"eval({eval_source});"
        + 'const client=LDClient.initialize("client-id");'
        + f'client.variation("{_FLAG_KEY}",false);'
    )
    findings, metadata = _analyze(source)

    assert _values(findings, "flag_sdk") == []
    assert _FLAG_KEY in _values(findings, "potential_secret")
    issues = [
        issue
        for issue in metadata.get("analysis_incomplete", [])
        if issue.get("reason") == "sdk_provider_state_ambiguous"
    ]
    assert len(issues) == 1
    serialized = json.dumps(issues, sort_keys=True)
    assert _FLAG_KEY not in serialized
    assert _DECODED_CANONICAL_FLAG not in serialized


@pytest.mark.parametrize(
    "prefix",
    [
        'eval("var unrelated=1");',
        'const eval=value=>value;eval("LDClient.initialize=custom.initialize");',
    ],
    ids=["harmless-direct-eval", "shadowed-eval"],
)
def test_non_mutating_eval_preserves_exact_sdk_authority(prefix: str) -> None:
    findings, _ = _analyze(prefix + _LD_IMPORT_AND_CLIENT + f'client.variation("{_FLAG_KEY}");')

    _assert_exact_sdk_flag(findings)


def test_eval_mutation_after_sdk_read_is_not_retroactive() -> None:
    findings, _ = _analyze(
        _CUSTOM_LD_CLIENT
        + 'const client=LDClient.initialize("client-id");'
        + f'client.variation("{_FLAG_KEY}",false);'
        + 'eval("LDClient.initialize=custom.initialize");'
    )

    _assert_exact_sdk_flag(findings)
