"""FIX-C regressions for the review defects R1-03, R1-12, R1-13, R1-14, R1-16, R1-17, R1-18 and the
coordinator items S-3c, S-4, S-6 (wp/REVIEW-R1_REPORT.md).

Every credential-shaped value is a synthetic, non-functional fixture assembled from fragments (see
``tests/fixtures/fake_secrets.py`` for the convention). The R1-12 noise values are verbatim code /
regex / path strings from the Playwright driver bundles (not credentials). Each defect has the
reviewer's positive shape and at least one benign look-alike.
"""

from __future__ import annotations

import json
import time

import pytest

from bundleInspector.config import Config
from bundleInspector.core.dedup import (
    MAX_SOURCE_ALIAS_URLS,
    SOURCE_ALIAS_URLS_METADATA_KEY,
    source_alias_urls,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.detectors import flags as flags_module
from bundleInspector.rules.detectors.flags import FlagDetector
from bundleInspector.rules.detectors.routes import RouteDetector, _next_build_output_page_route
from bundleInspector.rules.detectors.secrets import (
    SecretDetector,
    _LiteralSpan,
    _SourceCoordinates,
)
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Finding, Severity

_HEX_32 = "9f8a7b6c" + "5d4e3f2a" + "1b0c9d8e" + "7f6a5b4c"
_PASSWORD = "Tr0ub4dor" + "&3xZ9"
_TOKEN_40 = "Zx81kQpT7mV3nB6c" + "F1hJ5sD0aG2eUiXrVtYw9LuK"
_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"
_AWS_SECRET = "Kq8vR2mX9pL4tZ7w" + "Y3nB6cF1hJ5sD0aG2eUiOyTz"
_SHA1_HEX = "da39a3ee5e6b4b0d" + "3255bfef95601890afd80709"
_GITHUB_PAT = "gh" + "p_" + "R8xvT2mQ9pL4kZ7wY3nB6cF1hJ5sD0aG2eUi"
_STRIPE_LIVE = "sk" + "_live_" + "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea"
_OPAQUE = "Qv7N10062Zx4P8mK" + "2rT6wY9cH3sJ5dF1a"


def _engine(source: str, *, file_url: str = "fixture.js", metadata: dict | None = None) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "fixture-hash")
    context = AnalysisContext(file_url=file_url, file_hash="fixture-hash", source_content=source)
    if metadata:
        context.metadata.update(metadata)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


def _secrets(source: str, **kwargs: object) -> list[Finding]:
    return [f for f in _engine(source, **kwargs) if f.category == Category.SECRET]  # type: ignore[arg-type]


def _by_value(findings: list[Finding], value: str) -> list[Finding]:
    return [f for f in findings if f.extracted_value == value]


# --------------------------------------------------------------------------------------- R1-03


@pytest.mark.parametrize(
    ("source", "value", "value_type", "severity"),
    [
        (f'fetch("/api/x",{{headers:{{"X-API-Key":"{_HEX_32}"}}}});', _HEX_32, "api_key", Severity.HIGH),
        (f'fetch("/api/x",{{headers:{{"x-api-key":"{_HEX_32}"}}}});', _HEX_32, "api_key", Severity.HIGH),
        (f'fetch("/api/x",{{headers:{{"X-Auth-Token":"{_HEX_32}"}}}});', _HEX_32, "auth_token", Severity.HIGH),
        (f"var h={{'x-auth-token':'{_HEX_32}'}};", _HEX_32, "auth_token", Severity.HIGH),
        (f'var h={{"x-access-token":"{_TOKEN_40}"}};', _TOKEN_40, "access_token", Severity.HIGH),
        (f'var c={{"REACT_APP_API_KEY":"{_HEX_32}"}};', _HEX_32, "api_key", Severity.HIGH),
        (f'var c={{"stripe_api_key":"{_HEX_32}"}};', _HEX_32, "api_key", Severity.HIGH),
        (f'var c={{"db_password":"{_PASSWORD}",db_user:"svc"}};', _PASSWORD, "generic_secret", Severity.MEDIUM),
        (f'var c={{"DB_PASSWORD":"{_PASSWORD}"}};', _PASSWORD, "generic_secret", Severity.MEDIUM),
        (f'var c={{"dbPassword":"{_PASSWORD}"}};', _PASSWORD, "generic_secret", Severity.MEDIUM),
        (f'e.exports={{"smtp_password":"{_PASSWORD}","smtp_user":"svc"}};', _PASSWORD, "generic_secret", Severity.MEDIUM),
        (f'var c={{"admin_passwd":"{_PASSWORD}"}};', _PASSWORD, "generic_secret", Severity.MEDIUM),
        (f'var c={{"client-secret":"{_HEX_32}"}};', _HEX_32, "generic_secret", Severity.MEDIUM),
        (f'var c={{"app.secret":"{_HEX_32}"}};', _HEX_32, "generic_secret", Severity.MEDIUM),
        (f'var c={{"jwt_secret":"{_HEX_32}"}};', _HEX_32, "generic_secret", Severity.MEDIUM),
        (f'var h={{"PRIVATE-TOKEN":"{_HEX_32}"}};', _HEX_32, "generic_secret", Severity.MEDIUM),
        (f'var c={{ /* db */ "db_password" : "{_PASSWORD}" }};', _PASSWORD, "generic_secret", Severity.MEDIUM),
    ],
)
def test_r103_prefixed_quoted_credential_keys_are_slots_again(source, value, value_type, severity):
    findings = _by_value(_secrets(source), value)

    assert [(f.value_type, f.severity, f.confidence) for f in findings] == [
        (value_type, severity, Confidence.HIGH)
    ]


@pytest.mark.parametrize(
    "source",
    [
        # A quoted literal in a conditional branch selects a value; it is not a property key.
        'var h=legacy?"X-API-Key":"Authorization-Token-Header";',
        'var h=legacy ? "api_key" : "Authorization-Token-Header";',
        # A key token inside another literal never forms a slot with a later literal (SEC-04).
        'var u="/api?token="+t;\nvar io_=io("https://rt.example.test");',
        'var a="x-api-key:"+"abcdefghijklmnopqrstuvwxyz";',
    ],
)
def test_r103_conditional_and_cross_literal_look_alikes_are_not_slots(source):
    assert not [
        f for f in _secrets(source) if f.value_type in {"api_key", "auth_token", "generic_secret"}
    ]


def test_r103_conditional_branch_look_back_is_bounded():
    source = "x ?" + " " * 5000 + '"k"'
    start = source.index('"k"')
    span = _LiteralSpan(start=start, end=start + 3, body_start=start + 1, body_end=start + 2, template=False)
    coordinates = _SourceCoordinates(source, utf16=False)

    assert not SecretDetector._literal_is_conditional_branch(source, span, coordinates)
    near = "x ? " + '"k"'
    near_span = _LiteralSpan(start=4, end=7, body_start=5, body_end=6, template=False)
    assert SecretDetector._literal_is_conditional_branch(near, near_span, _SourceCoordinates(near, utf16=False))


# --------------------------------------------------------------------------------------- R1-14


@pytest.mark.parametrize("value", ["changeme123!", "ChangeMe2024", "changeme_prod_db"])
def test_r114_password_that_starts_with_changeme_is_an_ordinary_password(value):
    findings = _by_value(_secrets(f'export const cfg={{password:"{value}"}};'), value)

    assert [(f.value_type, f.severity) for f in findings] == [("generic_secret", Severity.MEDIUM)]
    assert "default_credential" not in findings[0].tags


@pytest.mark.parametrize("value", ["changeme", "change_me", "Change-Me"])
def test_r114_exact_default_password_is_reported_low_never_dropped(value):
    findings = _by_value(_secrets(f'export const cfg={{password:"{value}"}};'), value)

    assert [(f.value_type, f.severity) for f in findings] == [("generic_secret", Severity.LOW)]
    assert "default_credential" in findings[0].tags
    assert findings[0].metadata["default_credential"] is True
    assert findings[0].metadata["pre_demotion_severity"] == "medium"


# --------------------------------------------------------------------------------------- R1-13


@pytest.mark.parametrize(
    "url",
    [
        "postgres://postgres:changeme@db.internal.acme.io:5432/app",  # reviewer repro
        "postgres://admin:Xk29fj3Qp7@db.example.com:5432/app",  # marker word in the host
        "mysql://svc:Dummy-Xk29fj3Qp7@db.acme.io:3306/example_db",  # marker prefix + db name
    ],
)
def test_r113_connection_url_in_data_type_slot_keeps_critical(url):
    findings = [
        f for f in _secrets(f'export const defaults={{name:"primary",default:"{url}"}};')
        if f.extracted_value == url
    ]

    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].confidence == Confidence.HIGH
    assert "context-suppressed" not in findings[0].tags


@pytest.mark.parametrize(
    "password",
    ["<password>", "${DB_PASS}", "example_password", "your_password", "XXXXXXXX", "REDACTED"],
)
def test_r113_placeholder_passwords_are_demoted_but_kept(password):
    url = f"postgres://user:{password}@db.acme.io:5432/app"
    findings = [
        f for f in _secrets(f'export const defaults={{default:"{url}"}};')
        if f.extracted_value == url
    ]

    assert len(findings) == 1  # INV-02: demoted, never dropped
    assert findings[0].confidence == Confidence.LOW
    assert "context-suppressed" in findings[0].tags


def test_r113_password_component_helpers():
    assert ContextFilter._connection_url_password("postgres://u:p4ss@h/db") == "p4ss"
    assert ContextFilter._connection_url_password("mongodb://u:a:b@h") == "a:b"
    assert ContextFilter._connection_url_password("postgres://nouserinfo/db") is None
    assert ContextFilter._connection_url_password("not-a-url") is None
    assert ContextFilter._is_placeholder_password("dummy_pass")
    assert ContextFilter._is_placeholder_password("examplepassword")
    assert not ContextFilter._is_placeholder_password("dummy-xk29fj3")
    assert not ContextFilter._is_placeholder_password("changeme")


# --------------------------------------------------------------------------------------- R1-17


def test_r117_neutral_secret_slot_in_another_object_is_not_paired():
    source = (
        f'export const aws={{accessKeyId:"{_AWS_KEY_ID}"}};\n'
        f'export const webhook={{secret:"{_SHA1_HEX}"}};'
    )
    findings = _by_value(_secrets(source), _SHA1_HEX)

    assert [(f.value_type, f.severity) for f in findings] == [("generic_secret", Severity.MEDIUM)]


@pytest.mark.parametrize(
    "source",
    [
        f'const c={{accessKeyId:"{_AWS_KEY_ID}",secretKey:"{_AWS_SECRET}"}};',  # same object
        f'const keyId="{_AWS_KEY_ID}",secret="{_AWS_SECRET}";',  # same declaration
        f'const k="{_AWS_KEY_ID}";function m(){{return {{accessKey:k,secretKey:"{_AWS_SECRET}"}};}}',
    ],
)
def test_r117_pairing_by_object_or_declaration_stays_critical(source):
    typed = [f for f in _secrets(source) if f.value_type == "aws_secret_key"]

    assert [(f.extracted_value, f.severity, f.metadata["aws_credential_pairing"]) for f in typed] == [
        (_AWS_SECRET, Severity.CRITICAL, "paired")
    ]


@pytest.mark.parametrize(
    "source",
    [
        f'const keyId="{_AWS_KEY_ID}";\nconst other={{secret:"{_AWS_SECRET}"}};',  # module scope only
        f'function a(){{var k="{_AWS_KEY_ID}";var o={{secretKey:"{_AWS_SECRET}"}};}}',  # function scope
        f'const c={{accessKeyId:"{_AWS_KEY_ID}",secretKey:"{_SHA1_HEX}"}};',  # hex digest
        f'const c={{accessKeyId:"{_AWS_KEY_ID}",secretKey:"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN"}};',
        f'const c={{secretAccessKey:"{_SHA1_HEX}"}};',  # strict AWS name, hex digest
    ],
)
def test_r117_scope_pairing_hex_and_sequential_values_are_not_typed(source):
    assert not [f for f in _secrets(source) if f.value_type == "aws_secret_key"]


def test_r117_sequential_run_helper():
    assert SecretDetector._has_sequential_run("xyzabcdefq")
    assert SecretDetector._has_sequential_run("Q9876543Z")
    assert not SecretDetector._has_sequential_run(_AWS_SECRET)


# ---------------------------------------------------------------------------------------- S-3c


@pytest.mark.parametrize(
    ("value", "value_type"),
    [
        ("AKIA" + "X" * 16, "aws_access_key"),
        ("AKIA" + "0" * 15 + "1", "aws_access_key"),
        ("gh" + "p_" + "x" * 36, "github_pat"),
        ("sk" + "_live_" + "0" * 24, "stripe_secret_key"),
        ("xox" + "b-0000000000-0000000000-" + "X" * 24, "slack_token"),
    ],
)
def test_s3c_provider_placeholder_fill_is_demoted_never_dropped(value, value_type):
    findings = [f for f in _secrets(f'const xs="{value}";') if f.value_type == value_type]

    assert [f.extracted_value for f in findings] == [value]
    assert findings[0].severity == Severity.LOW
    assert "placeholder_credential" in findings[0].tags
    assert findings[0].metadata["placeholder_credential"] is True


@pytest.mark.parametrize(
    ("value", "value_type"),
    [(_AWS_KEY_ID, "aws_access_key"), (_GITHUB_PAT, "github_pat"), (_STRIPE_LIVE, "stripe_secret_key")],
)
def test_s3c_real_looking_provider_values_stay_critical(value, value_type):
    findings = [f for f in _secrets(f'const xs="{value}";') if f.value_type == value_type]

    assert [f.severity for f in findings] == [Severity.CRITICAL]
    assert "placeholder_credential" not in findings[0].tags


def test_s3c_documentation_example_keeps_its_original_pre_demotion_severity():
    doc = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    findings = [f for f in _secrets(f'const k="{doc}";') if f.value_type == "aws_access_key"]

    assert findings[0].metadata["pre_demotion_severity"] == "critical"
    assert "placeholder_credential" not in findings[0].tags


# ---------------------------------------------------------------------------------------- S-4


_SOURCE = f'export const cfg={{accessKeyId:"{_AWS_KEY_ID}",stripe:"{_STRIPE_LIVE}"}};'


def test_s4_content_also_at_a_source_path_is_not_test_context():
    findings = _secrets(
        _SOURCE,
        file_url="file:///repo/__tests__/creds.test.js",
        metadata={SOURCE_ALIAS_URLS_METADATA_KEY: ("file:///repo/src/config.js",)},
    )

    assert {(f.value_type, f.confidence) for f in findings} == {
        ("aws_access_key", Confidence.HIGH),
        ("stripe_secret_key", Confidence.HIGH),
    }


@pytest.mark.parametrize(
    "metadata",
    [None, {SOURCE_ALIAS_URLS_METADATA_KEY: ("file:///repo/fixtures/data.js", "file:///repo/x.spec.js")}],
)
def test_s4_test_only_content_keeps_test_context(metadata):
    findings = _secrets(_SOURCE, file_url="file:///repo/__tests__/creds.test.js", metadata=metadata)

    # Test context demotes these provider secrets by one severity step and keeps their confidence,
    # so no `rules.min_confidence` threshold drops them (R3-04, FIX-R3S).
    assert findings and all(
        f.confidence == Confidence.HIGH
        and f.severity == Severity.HIGH
        and f.metadata["pre_demotion_severity"] == "critical"
        and "test-context" in f.tags
        for f in findings
    )


def test_s4_source_alias_urls_are_deterministic_and_bounded():
    urls = ["b", "a", "primary", "a", "", None, 7]

    assert source_alias_urls("primary", urls) == ("a", "b")
    assert source_alias_urls("primary", reversed(urls)) == ("a", "b")
    many = [f"u{index:05d}" for index in range(MAX_SOURCE_ALIAS_URLS + 10)]
    assert len(source_alias_urls("p", many)) == MAX_SOURCE_ALIAS_URLS


# --------------------------------------------------------------------------------------- R1-16


def _flag_rows(source: str, value_type: str = "feature_flag") -> list:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "flags.js", "hash")
    context = AnalysisContext(file_url="flags.js", file_hash="hash", source_content=source)
    return [r for r in FlagDetector().match(ir, context) if r.value_type == value_type]


@pytest.mark.parametrize(
    "source",
    [
        "class W{paint(){if(this.flags.dragging)a();if(!this.flags.isDestroyed)b();}}",
        'function row(plan){return plan.features.sso?"yes":"no"}',
        "if(support.features.flexbox)c();",
        "if(ui.toggles.darkMode)dark();",
        "if(this.toggles.sidebar)open();",
        "if(argv.flags.help)usage();",
        "if(cmd.flags.verbose)log();",
        "if(config.experiments.topLevelAwait)a();",
        "if(compiler.options.experiments.css)b();",
        "if(hotel.features.wifi)icon();",
        "if(a().flags.x)y();",
    ],
)
def test_r116_owned_generic_flag_objects_are_not_feature_flags(source):
    assert _flag_rows(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("if(flags.newCheckout)x();", ["newCheckout"]),
        ("if(window.flags.newCheckout)x();", ["newCheckout"]),
        ("if(featureService.flags.newCheckout)x();", ["newCheckout"]),
        ("if(growthbook.features.darkMode)x();", ["darkMode"]),
        ("if(this.featureFlags.betaPayments)x();", ["betaPayments"]),
        ("if(store.featureToggles.beta)x();", ["beta"]),
    ],
)
def test_r116_flag_tables_with_owner_evidence_stay_feature_flags(source, expected):
    assert [r.extracted_value for r in _flag_rows(source)] == expected


def test_r116_owner_evidence_helper():
    evidence = flags_module._generic_flag_object_has_owner_evidence

    assert evidence(["flags"])
    assert evidence(["globalThis", "flags"])
    assert evidence(["app", "featureService", "flags"])
    assert not evidence(["this", "flags"])
    assert not evidence(["argv", "flags"])
    assert not evidence(None)


# ---------------------------------------------------------------------------------------- S-6


@pytest.mark.parametrize(
    "source",
    [
        "function H(){const {showBanner}=useFlags();return showBanner}",
        "function H(){const f=useFlags();return f.newBilling?1:0}",
        "const all=svc.allFlags();if(all.newBilling)x();",
    ],
)
def test_s6_generic_flag_hooks_without_vendor_provenance_are_vendor_neutral(source):
    rows = _flag_rows(source, "flag_sdk")

    assert rows
    assert all("launchdarkly" not in r.tags and "sdk" not in r.metadata for r in rows)
    assert all(r.metadata["sdk_vendor_attribution"] == "unattributed" for r in rows)
    assert all(r.metadata["sdk_provenance"] != "vendor_method" for r in rows)


@pytest.mark.parametrize(
    "prefix",
    [
        'import {useFlags} from "launchdarkly-react-client-sdk";',
        'const ld=require("launchdarkly-js-client-sdk");',
        "export default withLDProvider({clientSideID:k})(App);",
        "const cfg={clientSideID:k};",
        "const c=LDClient.initialize(k,u);",
        "function P(){const c=useLDClient();return c}",
        "ldClient.identify(u);",
    ],
)
def test_s6_vendor_provenance_attributes_generic_hooks_to_launchdarkly(prefix):
    rows = _flag_rows(prefix + "function H(){const {showBanner}=useFlags();return showBanner}", "flag_sdk")
    rows = [r for r in rows if r.extracted_value == "showBanner"]

    assert [(r.metadata.get("sdk"), "launchdarkly" in r.tags) for r in rows] == [("launchdarkly", True)]


def test_s6_all_flags_on_a_tracked_client_stays_launchdarkly():
    rows = _flag_rows("const all=ldClient.allFlags();", "flag_sdk")

    assert [(r.extracted_value, r.metadata.get("sdk")) for r in rows] == [("allFlags()", "launchdarkly")]


# --------------------------------------------------------------------------------------- R1-18


@pytest.mark.parametrize(
    ("chunk", "route"),
    [
        ("static/chunks/pages/blog/last-decade.js", "/blog/last-decade"),
        ("static/chunks/pages/add-facade.js", "/add-facade"),
        ("static/chunks/pages/beef-face.js", "/beef-face"),
        ("static/chunks/pages/admin/users-4d5e6f.js", "/admin/users"),
        ("static/chunks/pages/index-1a2b3c.js", "/"),
        ("static/chunks/pages/report-abcdefab.js", "/report"),  # 8+ hex: a hash even without digits
        ("static/chunks/app/(shop)/cart/page-0123abcd4567ef89.js", "/cart"),
    ],
)
def test_r118_only_real_content_hashes_are_stripped(chunk, route):
    assert _next_build_output_page_route(chunk) == route


def test_r118_unhashed_dev_chunk_names_are_routes_end_to_end():
    source = (
        'const chunks=["static/chunks/pages/blog/last-decade.js","static/chunks/pages/add-facade.js"];'
        "export default chunks;"
    )
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="next.js", file_hash="h", source_content=source)
    results = RouteDetector().match(build_ir(parsed.ast, "next.js", "h"), context)

    assert {r.extracted_value for r in results if r.metadata.get("kind") == "next_file_route"} == {
        "/blog/last-decade",
        "/add-facade",
    }


# --------------------------------------------------------------------------------------- R1-12

# Verbatim context-less strings from Playwright `utilsBundle.js`, `codeMirrorModule-*.js` and
# `serverRegistry.js` (bundles outside the SEC-08x/y tuning sets).
_R112_SHAPES = [
    "WS_ERR_TOO_MANY_BUFFERED_PARTS",
    "WS_ERR_UNEXPECTED_RSV_2_3",
    "WS_ERR_INVALID_UTF8",
    "}([\\s\\u200B]+|$)|[^\\s\\u200B]+?([\\s\\u200B]+|$)",
    "(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PR-TZcf-ntqry=><~]))",
    "(?:(?!(?:\\/|^)(?:\\.{1,2})($|\\/)).)*?",
    "^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-",
    "^(\\p{Extended_Pictographic}|\\p{Emoji_Component})+$",
    "){5}[0-9A-F]{2}$|^(?:[0-9a-f]{2}",
    "){5}[0-9a-f]{2}$",
    "(?:[01]\\d|2[0-3]):[0-5]\\d",
    "(?::[0-5]\\d(?:\\.\\d+)?)?",
    "([+-]\\d{2}:?\\d{2})",
    '=(?:"([^"]+)"|([^\\s,]+))',
    "\\s*=\\s*('|\")?([^'\"]+)('|\")?\\s*",
    "(?!(?:^|\\/)\\.{1,2}(?:\\/|$))",
    "\\.{1,2}(?:[\\\\/]|$)",
    "a-zA-Z0-9_\\u{AD}\\u{C0}-\\u{D6}\\u{D8}-\\u{F6}\\u{F8}-\\u{2C6}",
    'require("ajv/dist/runtime/uri").default',
    'require("ajv/dist/runtime/ucs2length").default',
    'require("ajv-formats/dist/formats").',
    "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
    "-ExecutionPolicy",
    "com.apple.LaunchServices/com.apple.launchservices.secure",
    "x-scheme-handler/http",
    "node:stream/promises",
    "io.modelcontextprotocol/related-task",
    "sampling/createMessage",
    "ABCDEFGHIJKLMNOPQRSTUVXYZabcdefghijklmnopqrstuvxyz0123456789",
    "base64url\u30a8\u30f3\u30b3\u30fc\u30c9\u6587\u5b57\u5217",
    "width.min-width.max-width.height.min-height.max-height.device-width.min-device-width",
    "abs.all.any.bin.bool.bytearray.callable.chr.classmethod.compile.complex.delattr.dict.dir."
    "divmod.enumerate.eval.filter.float.format.frozenset.getattr.globals.hasattr.hash.help.hex.id."
    "input.int.isinstance.issubclass.iter.len.list.locals.map.max.memoryview.min.next.object.oct."
    "open.ord.pow.property.range.repr.reversed.round.set.setattr.slice.sorted.staticmethod.str."
    "sum.super.tuple.type.vars.zip.__import__",
    "accent-color.aspect-ratio.border-block.transform-style.perspective.preserve-3d.rotate3d",
    "background-color:#",
]

# Same families, values not taken from the bundles (generalisation).
_R112_FAMILIES = [
    "HTTP_ERR_TOO_MANY_REDIRECTS",
    "(?:\\d{3}-\\d{4})?",
    "^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$",
    'require("lodash/fp/merge").default',
    "C:\\Tools\\Vendor\\bin\\tool.exe",
    "--disable-background-timer-throttling",
    "tools/listChanged",
    "\u65e5\u672c\u8a9e\u30c6\u30ad\u30b9\u30c8abc",
    "if.then.else.while.return.function.yield",
]

# Password- and token-like values that must stay in the LOW lane.
_R112_MUST_SURVIVE = [
    _OPAQUE,
    "aX9bY2cZmN4pQ7rT8sV1wU3x00000",
    "x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG",
    "Kq8vR2mX9pL4/tZ7wY3nB6cF1hJ5sD0aG2eUiOyTz",  # base64 with slashes
    "P@ssw0rd!Xk29fj$",  # one regex-like construct (anchor) only
    "orangeKitten42/summer",
    "API_TOKEN_2024_VALUE",
    "my.secret.path.value",
    "-aB3dE5fG7hJ9kL1mN3p",
    "jsonSchema2019-09",  # word + date suffix: indistinguishable from season+year passwords
    "kQz.RtMw.PxYl.SnVb",
]


def _potential(source: str) -> list[Finding]:
    return [f for f in _engine(source) if f.value_type == "potential_secret"]


@pytest.mark.parametrize("value", _R112_SHAPES)
def test_r112_bundle_noise_shapes_are_not_emitted(value, monkeypatch):
    source = f"const table={{entry:{json.dumps(value)}}};"

    assert SecretDetector()._is_obvious_non_secret_shape(value)
    assert _potential(source) == []
    # Positive control: without the shape filter the same literal reaches the LOW lane.
    monkeypatch.setattr(SecretDetector, "_is_obvious_non_secret_shape", lambda self, value: False)
    assert [f.extracted_value for f in _potential(source)] == [value]


@pytest.mark.parametrize("value", _R112_FAMILIES)
def test_r112_shape_families_generalise(value):
    assert SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize("value", _R112_MUST_SURVIVE)
def test_r112_opaque_and_password_like_values_are_not_shapes(value):
    assert not SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('var $ZodCheckMaxSize=$constructor("$ZodCheckMaxSize",(i,d)=>{});', "$ZodCheckMaxSize"),
        ('check("writeBigUInt64BE");f(Buffer.prototype.writeBigUInt64BE);', "writeBigUInt64BE"),
        (
            'if("token_endpoint_auth_method" in c&&c.token_endpoint_auth_method)x();',
            "token_endpoint_auth_method",
        ),
    ],
)
def test_r112_literal_naming_program_code_is_not_emitted(source, value):
    assert value not in {f.extracted_value for f in _potential(source)}


@pytest.mark.parametrize(
    "source",
    [
        # Same opaque value, but no identifier of the file carries it.
        f'track("{_OPAQUE}");',
        f'var table={{entry:"{_OPAQUE}"}};',
        # A different identifier that merely contains the value.
        f'var x{_OPAQUE}=1;var t={{entry:"{_OPAQUE}"}};',
    ],
)
def test_r112_opaque_value_without_a_name_role_stays_reported(source):
    findings = [f for f in _potential(source) if f.extracted_value == _OPAQUE]

    assert findings and findings[0].confidence == Confidence.LOW
    assert "entropy-no-context" in findings[0].tags


def test_r112_credential_slot_bypasses_the_new_shapes():
    findings = _secrets('const cfg={password:"(?:[01]\\\\d|2[0-3])"};')

    assert any(f.value_type == "generic_secret" for f in findings)


def test_r112_corpus_and_heldout_generic_labels_match_no_new_shape():
    from pathlib import Path

    tests_root = Path(__file__).resolve().parents[1]
    detector = SecretDetector()
    values = []
    for manifest in (
        tests_root / "corpus" / "manifest.jsonl",
        tests_root / "heldout" / "source" / "corpus" / "manifest.jsonl",
    ):
        for line in manifest.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            values.extend(
                label["value"]
                for label in record.get("labels", [])
                if label.get("subtype") == "potential_secret"
            )

    assert len(values) >= 278
    assert [value for value in values if detector._is_obvious_non_secret_shape(value)] == []
    assert [
        value for value in values if detector._is_placeholder_provider_value(value, "potential_secret")
    ] == []


@pytest.mark.parametrize(
    "poison",
    [
        "(" * 100_000,
        "[" + "a-" * 50_000,
        "\\" * 100_000,
        "{1," * 30_000,
        "a." * 50_000,
        "a/" * 50_000,
        "-" + "a-" * 50_000,
        '"a' * 50_000,
        "(?" + "|" * 100_000,
    ],
    ids=["parens", "class-ranges", "backslashes", "quantifiers", "dots", "slashes", "option", "quotes", "alternation"],
)
def test_r112_new_shapes_are_linear_on_adversarial_input(poison):
    detector = SecretDetector()
    started = time.perf_counter()
    detector._is_obvious_non_secret_shape(poison)
    assert time.perf_counter() - started < 1.0
