"""WP-C secret precision/recall regressions (SEC-01..SEC-09, RT-06, CLS-02).

Every credential-shaped value below is a synthetic, non-functional fixture assembled from fragments
(see ``tests/fixtures/fake_secrets.py`` for the convention). Each issue has positive cases and at
least one benign look-alike that must stay negative.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time

import pytest

from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.detectors.public_config import iter_public_configuration_matches
from bundleInspector.rules.detectors.secrets import (
    SecretDetector,
    _LiteralSpanIndex,
    _SourceCoordinates,
)
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    RiskTier,
    Severity,
    StringLiteral,
)

_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"
_AWS_KEY_ID_2 = "ASIA" + "Q2W3E4R5T6Y7U8I9"
_AWS_DOC_KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
_AWS_DOC_KEY_ID_2 = "AKIA" + "I44QH8DHB" + "EXAMPLE"
_AWS_DOC_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
_AWS_SECRET = "Kq8vR2mX9pL4tZ7wY3nB6cF1hJ5sD0aG2eUiOyTz"
_GITHUB_PAT = "gh" + "p_" + "R8xvT2mQ9pL4kZ7wY3nB6cF1hJ5sD0aG2eUi"
_STRIPE_LIVE = "sk" + "_live_" + "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea"
_OPAQUE = "Fg8iJk2mNo4qRs6uVw7yZa9c"


def _encoded(value: str) -> str:
    return base64.b64encode(value.encode("ascii")).decode("ascii")


def _engine(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


def _detect(source: str) -> tuple[list, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    return list(SecretDetector().match(ir, context)), context


def _secrets(findings: list[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.category == Category.SECRET]


def _of_type(findings: list[Finding], value_type: str) -> list[Finding]:
    return [finding for finding in findings if finding.value_type == value_type]


# --------------------------------------------------------------------------------------------- SEC-01


@pytest.mark.parametrize("example", [_AWS_DOC_KEY_ID, _AWS_DOC_KEY_ID_2])
def test_sec01_aws_documentation_access_key_is_demoted_and_tagged_not_dropped(example: str) -> None:
    findings = _of_type(_secrets(_engine(f'var ex="{example}";')), "aws_access_key")

    assert len(findings) == 1
    finding = findings[0]
    assert finding.extracted_value == example
    assert finding.severity == Severity.LOW
    assert "documentation_example" in finding.tags
    assert finding.metadata["documentation_example"] is True
    assert finding.metadata["documentation_example_provider"] == "aws"
    assert finding.metadata["pre_demotion_severity"] == "critical"


def test_sec01_aws_documentation_secret_key_is_demoted_in_typed_slot() -> None:
    findings = _secrets(_engine(f'const c={{secretAccessKey:"{_AWS_DOC_SECRET}"}};'))
    typed = _of_type(findings, "aws_secret_key")

    assert len(typed) == 1
    assert typed[0].severity == Severity.LOW
    assert "documentation_example" in typed[0].tags
    assert not _of_type(findings, "potential_secret")


def test_sec01_documentation_secret_in_generic_slot_is_demoted() -> None:
    findings = _of_type(_secrets(_engine(f'var c={{secret:"{_AWS_DOC_SECRET}"}};')), "generic_secret")

    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW
    assert "documentation_example" in findings[0].tags


@pytest.mark.parametrize(
    "value",
    [
        _AWS_KEY_ID,
        "AKIA" + "IOSFODNN7" + "EXAMPLX",  # one character off the documentation convention
        "AKIA" + "EXAMPLE" + "IOSFODNN7",  # EXAMPLE not in the documented suffix position
    ],
)
def test_sec01_real_shaped_access_keys_keep_critical_severity(value: str) -> None:
    findings = _of_type(_secrets(_engine(f'var key="{value}";')), "aws_access_key")

    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "documentation_example" not in findings[0].tags
    assert "documentation_example" not in findings[0].metadata


def test_cls02_tier_inversion_is_gone() -> None:
    """The documented example is not P0 while a real key in an accessKeyId slot is."""
    example = _of_type(_secrets(_engine(f'var ex="{_AWS_DOC_KEY_ID}";')), "aws_access_key")[0]
    real = _of_type(
        _secrets(_engine(f'const awsCfg={{accessKeyId:"{_AWS_KEY_ID}",region:"us-east-1"}};')),
        "aws_access_key",
    )[0]
    classifier = RiskClassifier()

    assert classifier.classify(example).tier != RiskTier.P0
    assert real.severity == Severity.CRITICAL
    assert real.confidence == Confidence.HIGH
    assert classifier.classify(real).tier == RiskTier.P0


# --------------------------------------------------------------------------------------------- SEC-02


@pytest.mark.parametrize(
    "source",
    [
        f'const awsCfg={{accessKeyId:"{_AWS_KEY_ID}",region:"us-east-1"}};',
        f'const cfg={{access_key_id:"{_AWS_KEY_ID}"}};',
        f'const AWS_ACCESS_KEY_ID="{_AWS_KEY_ID}";',
        f'const id = "{_AWS_KEY_ID}";',
        f'const userId = "{_GITHUB_PAT}";',
        f'const defaultToken = "{_STRIPE_LIVE}";',
        f'const opts={{keyId:"{_AWS_KEY_ID_2}"}};',
    ],
)
def test_sec02_slot_names_do_not_demote_self_identifying_provider_values(source: str) -> None:
    providers = [
        finding
        for finding in _secrets(_engine(source))
        if finding.value_type in {"aws_access_key", "aws_temp_access_key", "github_pat", "stripe_secret_key"}
    ]

    assert len(providers) == 1
    assert providers[0].confidence == Confidence.HIGH
    assert "context-suppressed" not in providers[0].tags
    assert "suppression_reason" not in providers[0].metadata


@pytest.mark.parametrize(
    "source",
    [
        f'const exampleKey = "{_AWS_KEY_ID}";',
        f'const fixtures = {{mockAccessKeyId: "{_AWS_KEY_ID}"}};',
        # A placeholder-shaped provider value keeps the full name heuristic.
        'const keyId = "AKIA' + "X" * 16 + '";',
    ],
)
def test_sec02_documentation_names_and_placeholders_still_demote_but_keep(source: str) -> None:
    providers = _of_type(_secrets(_engine(source)), "aws_access_key")

    assert len(providers) == 1  # INV-02: demoted, never dropped
    assert providers[0].confidence == Confidence.LOW
    assert "context-suppressed" in providers[0].tags


def test_sec02_generic_entropy_values_keep_name_heuristic() -> None:
    findings = _secrets(_engine(f'const userId = "{_OPAQUE}";'))

    assert not _of_type(findings, "potential_secret")


# --------------------------------------------------------------------------------------------- SEC-03


def test_sec03_paired_aws_secret_access_key_is_typed_critical() -> None:
    source = (
        f'const awsCfg={{accessKeyId:"{_AWS_KEY_ID}",secretAccessKey:"{_AWS_SECRET}",'
        'region:"us-east-1"};'
    )
    findings = _secrets(_engine(source))
    typed = _of_type(findings, "aws_secret_key")

    assert len(typed) == 1
    assert typed[0].extracted_value == _AWS_SECRET
    assert typed[0].severity == Severity.CRITICAL
    assert typed[0].confidence == Confidence.HIGH
    assert typed[0].metadata["aws_credential_pairing"] == "paired"
    assert typed[0].metadata["credential_slot"] == "secretAccessKey"
    assert not [f for f in findings if f.extracted_value == _AWS_SECRET and f.value_type != "aws_secret_key"]


@pytest.mark.parametrize(
    "source",
    [
        f'const AWS_SECRET_ACCESS_KEY="{_AWS_SECRET}";',
        f'config.aws_secret_access_key = "{_AWS_SECRET}";',
        f'const c={{"SecretAccessKey":"{_AWS_SECRET}"}};',
        f'const c={{secretAccessKey: process.env.AWS_SECRET || "{_AWS_SECRET}"}};',
        f"const c={{secretAccessKey:`{_AWS_SECRET}`}};",
    ],
)
def test_sec03_unpaired_aws_secret_slot_is_typed_high(source: str) -> None:
    typed = _of_type(_secrets(_engine(source)), "aws_secret_key")

    assert len(typed) == 1
    assert typed[0].extracted_value == _AWS_SECRET
    assert typed[0].severity == Severity.HIGH
    assert typed[0].metadata["aws_credential_pairing"] == "unpaired"


def test_sec03_generic_secret_slot_is_typed_only_when_paired_in_scope() -> None:
    paired = (
        f'const k="{_AWS_KEY_ID}";'
        f'function make(){{return {{accessKey:k,secretKey:"{_AWS_SECRET}"}};}}'
    )
    unpaired = (
        f'function a(){{return "{_AWS_KEY_ID}";}}'
        f'function b(){{return {{secretKey:"{_AWS_SECRET}"}};}}'
    )

    typed = _of_type(_secrets(_engine(paired)), "aws_secret_key")
    assert len(typed) == 1
    assert typed[0].severity == Severity.CRITICAL
    assert not _of_type(_secrets(_engine(unpaired)), "aws_secret_key")


def test_sec03_temporary_key_id_pairs_with_generic_slot() -> None:
    source = f'const creds={{accessKeyId:"{_AWS_KEY_ID_2}",secret:"{_AWS_SECRET}"}};'
    typed = _of_type(_secrets(_engine(source)), "aws_secret_key")

    assert [(f.severity, f.metadata["aws_credential_pairing"]) for f in typed] == [
        (Severity.CRITICAL, "paired")
    ]


@pytest.mark.parametrize(
    "source",
    [
        f"const c={{secretAccessKey:`{_AWS_SECRET[:20]}${{tail}}{_AWS_SECRET[20:]}`}};",
        f'const c={{secretAccessKey:"{_AWS_SECRET[:20]}"+tail}};',
    ],
)
def test_sec03_composed_values_are_not_typed(source: str) -> None:
    assert not _of_type(_secrets(_engine(source)), "aws_secret_key")


@pytest.mark.parametrize(
    "source",
    [
        f'const c={{secretKey:"{_AWS_SECRET}"}};',  # provider-neutral slot, no AWS key ID
        f'const c={{secretAccessKey:"{_AWS_SECRET[:-1]}"}};',  # 39 characters
        'const c={secretAccessKey:"' + "A" * 40 + '"};',  # repetitive placeholder
        'const c={secretAccessKey:"YOUR_SECRET_ACCESS_KEY_0000000000000000"};',
        f'const c={{region:"{_AWS_SECRET}"}};',  # not a credential slot
    ],
)
def test_sec03_lookalikes_are_not_typed_as_aws_secret(source: str) -> None:
    assert not _of_type(_secrets(_engine(source)), "aws_secret_key")


def test_sec03_fact_walk_cap_preserves_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SecretDetector, "_MAX_SECRET_AST_FACT_WORK", 3)
    results, context = _detect(f'const c={{secretAccessKey:"{_AWS_SECRET}"}};')

    assert not [r for r in results if r.value_type == "aws_secret_key"]
    assert [r for r in results if r.value_type == "potential_secret" and r.extracted_value == _AWS_SECRET]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if event.get("reason") == "secret_ast_fact_work_cap"
    ]
    assert events and events[0]["details"] == {"coverage_preserved": True}


# --------------------------------------------------------------------------------------------- SEC-04


@pytest.mark.parametrize(
    "source",
    [
        'var s=new WebSocket("wss://realtime.example.test/socket?token="+t);'
        'var io_=io("https://chat.example.test",{path:"/ws/chat"});',
        'var s = new WebSocket("wss://realtime.example.test/socket?token=" + t);\n'
        'var io_ = io("https://chat.example.test", { path: "/ws/chat" });',
        'u="https://api.example.test/x?password=" + encodeURIComponent(p) + "&next=/home";',
        "f('?secret=', g(h), 'tail-value-here-x');",
    ],
)
def test_sec04_generic_slot_never_spans_string_literal_boundaries(source: str) -> None:
    generic = {"generic_secret", "api_key", "secret_key", "session_token", "access_token",
               "auth_token", "auth_header"}

    assert not [f for f in _secrets(_engine(source)) if f.value_type in generic]


@pytest.mark.parametrize(
    ("source", "value_type"),
    [
        (f'const token = "{_OPAQUE}";', "generic_secret"),
        (f'const cfg = {{"password": "{_OPAQUE}"}};', "generic_secret"),
        (f"const cfg = {{'secret':'{_OPAQUE}'}};", "generic_secret"),
        (f"const doc = '{{\"password\":\"{_OPAQUE}\"}}';", "generic_secret"),  # embedded JSON
        (f'const headers = {{authorization: "Bearer {_OPAQUE}"}};', "auth_header"),
        (f'user.api_key = "{_OPAQUE}";', "api_key"),
    ],
)
def test_sec04_single_literal_slots_are_still_reported(source: str, value_type: str) -> None:
    findings = _of_type(_secrets(_engine(source)), value_type)

    assert [finding.extracted_value for finding in findings] == [_OPAQUE]


def test_sec04_source_coordinates_map_astral_characters_both_ways() -> None:
    source = 'const e="\U0001F600";const token="' + _OPAQUE + '";'
    utf16 = _SourceCoordinates(source, utf16=True)
    identity = _SourceCoordinates(source, utf16=False)
    index = source.index(_OPAQUE)

    assert identity.to_offset(index) == index
    assert utf16.to_offset(index) == index + 1
    assert utf16.to_index(utf16.to_offset(index)) == index
    emoji = source.index("\U0001F600")
    assert utf16.to_index(utf16.to_offset(emoji) + 1) is None  # inside a surrogate pair
    assert utf16.length("\U0001F600x") == 3


def test_sec04_literal_span_index_body_containment() -> None:
    literals = [
        StringLiteral(value="ab", raw='"ab"', line=1, column=0, source_start=0, source_end=4),
        StringLiteral(value="cd", raw="cd", line=1, column=6, source_start=6, source_end=10,
                      context="TemplateLiteral"),
    ]
    index = _LiteralSpanIndex.build(literals, coordinates=_SourceCoordinates("", utf16=False))

    assert index is not None
    assert index.starting_at(0) is not None and index.starting_at(1) is None
    assert index.body_containing(0) is None  # opening quote is not body
    assert index.body_containing(1) is not None and index.body_containing(3) is None
    assert index.body_containing(7) is not None
    assert _LiteralSpanIndex.build([], coordinates=_SourceCoordinates("", utf16=False)) is None


# --------------------------------------------------------------------------------------------- SEC-05


@pytest.mark.parametrize(
    "source",
    [
        'var cfg={password:"password"};',
        'var cfg={password:"Password"};',
        'var cfg={password:"newPassword"};',
        'var grant={token:"refresh_token"};',
        'var f={pwd:"user_password"};',
        'var m={password:"********"};',
        'var t={password:"{{password}}"};',
        'var t={secret:"YOUR_CLIENT_SECRET"};',
        'var t={token:"__API_TOKEN__"};',
        'var t={password:"undefined"};',
    ],
)
def test_sec05_self_referential_and_placeholder_values_are_not_reported(source: str) -> None:
    assert not _secrets(_engine(source))


@pytest.mark.parametrize(
    "value",
    # FIX-C R1-14: a password that merely starts with "changeme" is a real weak password.
    ["hunter2hunter2", "passw0rd!x", _OPAQUE, "correct horse battery", "changeme123"],
)
def test_sec05_real_password_values_are_still_reported(value: str) -> None:
    findings = _of_type(_secrets(_engine(f'var cfg={{password:"{value}"}};')), "generic_secret")

    assert [finding.extracted_value for finding in findings] == [value]


# --------------------------------------------------------------------------------------------- SEC-06


def _assumed(findings: list[Finding], value_type: str = "github_pat") -> list[Finding]:
    return [
        finding
        for finding in _of_type(_secrets(findings), value_type)
        if "static-transform-authority-assumed" in finding.tags
    ]


@pytest.mark.parametrize("callee", ["atob", "window.atob", "self.atob", "globalThis.atob"])
def test_sec06_direct_literal_atob_behind_external_call_is_decoded_and_typed(callee: str) -> None:
    encoded = _encoded(_GITHUB_PAT)
    source = (
        'var p1="sk_live_",p2="51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea";var key=p1+p2;Stripe(key);'
        f'var enc={callee}("{encoded}");'
        'fetch("/api/repo",{headers:{Authorization:"token "+enc}});'
    )
    findings = _engine(source)
    assumed = _assumed(findings)

    assert len(assumed) == 1
    finding = assumed[0]
    assert finding.extracted_value == encoded  # encoded subject; plaintext is never emitted
    assert finding.confidence == Confidence.MEDIUM
    assert finding.metadata["static_transform"] == "atob"
    assert finding.metadata["static_transform_authority"] == "assumed"
    assert finding.metadata["provenance_assumptions"] == ["external_code_preserves_decoder_globals"]
    assert finding.metadata["decoded_match_sha256"] == hashlib.sha256(_GITHUB_PAT.encode()).hexdigest()
    assert {"encoded-source", "static-transform-atob", "provenance-assumed"} <= set(finding.tags)
    serialized = json.dumps(
        [f.model_dump(mode="json") for f in _secrets(findings)],
        sort_keys=True,
    )
    assert finding.metadata["decoded_credential"] == _GITHUB_PAT
    assert _GITHUB_PAT in serialized
    assert not [f for f in _secrets(findings) if f.extracted_value == encoded and f.value_type == "potential_secret"]


def test_sec06_qualified_atob_is_not_duplicated_by_the_assumed_lane() -> None:
    findings = _secrets(_engine(f'const enc=atob("{_encoded(_GITHUB_PAT)}");'))
    typed = _of_type(findings, "github_pat")

    assert len(typed) == 1
    assert "static-transform-authority-assumed" not in typed[0].tags
    assert typed[0].confidence == Confidence.HIGH


@pytest.mark.parametrize(
    "prefix",
    [
        "function atob(s){return s;}",  # lexically shadowed
        "window.atob=function(s){return s;};",  # overwritten in this file
        "var atob=function(s){return s;};",
    ],
)
def test_sec06_shadowed_or_overwritten_atob_is_not_assumed(prefix: str) -> None:
    source = f'{prefix}Stripe(key);var enc=atob("{_encoded(_GITHUB_PAT)}");'

    assert not _of_type(_secrets(_engine(source)), "github_pat")


@pytest.mark.parametrize(
    "in_file_evidence",
    [
        'const side={get value(){window.atob=()=>"/custom"}};side.value;',
        'const side={};Object.defineProperty(side,"value",{get(){window.atob=()=>"/x"}});side.value;',
        'window["atob"]=function(s){return s;};',
        'var g=window;g[name]=impl;',
        "globalThis[k]=v;",
        "Object.assign(window,polyfills);",
        'Object.defineProperty(self,"atob",{value:f});',
        "delete window.atob;",
        "eval(code);",
        "with(scope){run();}",
    ],
)
def test_sec06_in_file_decoder_evidence_keeps_the_assumed_lane_closed(in_file_evidence: str) -> None:
    """00_WORKPLAN 2.1 P2: in-file evidence that may replace atob never promotes."""
    source = f'{in_file_evidence}Stripe(key);var enc=atob("{_encoded(_GITHUB_PAT)}");'

    assert not _assumed(_engine(source))


@pytest.mark.parametrize(
    "unrelated_write",
    [
        "exports[k]=v;",
        "module.exports.atobPolyfillVersion=2;",
        'cache["entry"]=1;',
        "const g=window;g.title=\"x\";",
    ],
)
def test_sec06_unrelated_writes_keep_external_assumption(unrelated_write: str) -> None:
    source = f'{unrelated_write}Stripe(key);var enc=atob("{_encoded(_GITHUB_PAT)}");'

    assert len(_assumed(_engine(source))) == 1


def test_sec06_non_provider_decoded_value_is_not_typed() -> None:
    source = f'Stripe(key);var enc=atob("{_encoded("Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a")}");'
    findings = _secrets(_engine(source))

    assert not [f for f in findings if "static-transform-authority-assumed" in f.tags]


@pytest.mark.parametrize("encoding", ["base64", "base64url"])
def test_sec06_buffer_from_base64_provider_credential_is_typed(encoding: str) -> None:
    encoded = _encoded(_GITHUB_PAT)
    if encoding == "base64url":
        encoded = encoded.replace("+", "-").replace("/", "_").rstrip("=")
    findings = _engine(f'const t=Buffer.from("{encoded}","{encoding}").toString();')
    typed = _assumed(findings)

    assert len(typed) == 1
    assert typed[0].extracted_value == encoded
    assert typed[0].metadata["static_transform"] == "buffer_base64"
    assert "static-transform-base64" in typed[0].tags
    assert typed[0].metadata["decoded_credential"] == _GITHUB_PAT
    assert _GITHUB_PAT in json.dumps(typed[0].model_dump(mode="json"))


@pytest.mark.parametrize(
    "source",
    [
        'const Buffer=require("buffer-shim");const t=Buffer.from("ENC","base64");',
        'Buffer.from=function(v){return v;};const t=Buffer.from("ENC","base64");',
        'Object.defineProperty(Buffer,"from",{value:f});const t=Buffer.from("ENC","base64");',
        'function g(Buffer){return Buffer.from("ENC","base64");}',
        'const t=Buffer.from("ENC","utf8");',
    ],
)
def test_sec06_bound_or_rewritten_buffer_is_not_assumed(source: str) -> None:
    findings = _secrets(_engine(source.replace("ENC", _encoded(_GITHUB_PAT))))

    assert not _of_type(findings, "github_pat")


@pytest.mark.parametrize(
    "binding",
    [
        'import { Buffer } from "buffer";',
        "import { Buffer } from 'node:buffer';",
        'const { Buffer } = require("buffer");',
        'var Buffer = require("buffer/").Buffer;',
    ],
)
def test_sec06_standard_buffer_module_binding_is_not_shadowing(binding: str) -> None:
    source = f'{binding}const t=Buffer.from("{_encoded(_GITHUB_PAT)}","base64").toString();'

    assert len(_assumed(_engine(source))) == 1


@pytest.mark.parametrize(
    "binding",
    [
        'import { Buffer } from "./not-the-buffer-module";',
        'const { Buffer } = require("./shim");',
        'var Buffer = loadShim().Buffer;',
    ],
)
def test_sec06_other_buffer_bindings_disable_the_lane(binding: str) -> None:
    source = f'{binding}const t=Buffer.from("{_encoded(_GITHUB_PAT)}","base64").toString();'

    assert not _assumed(_engine(source))


def test_sec06_buffer_decoder_rejects_invalid_and_binary_payloads() -> None:
    detector = SecretDetector()

    assert detector._decode_buffer_base64(_encoded(_GITHUB_PAT), "base64") == _GITHUB_PAT
    assert detector._decode_buffer_base64("not base64!", "base64") is None
    assert detector._decode_buffer_base64("A", "base64") is None
    assert detector._decode_buffer_base64(base64.b64encode(b"\x00\xff").decode(), "base64") is None


# --------------------------------------------------------------------------------------------- SEC-07


@pytest.mark.parametrize(
    ("url", "expected_type"),
    [
        ("postgres://admin:S3cr3tPass99@db.internal.example.test:5432/prod", "postgres_connection_string"),
        ("mongodb://user:Pa55word99@mongo.example.test:27017/app", "mongodb_connection_string"),
        ("mysql://root:Pa55word99@mysql.example.test/shop", "mysql_connection_string"),
        ("redis://default:Pa55word99@cache.example.test:6379/0", "redis_connection_string"),
    ],
)
def test_sec07_one_finding_per_connection_url_with_full_value(url: str, expected_type: str) -> None:
    findings = _secrets(_engine(f'var db="{url}";'))

    assert [(f.value_type, f.extracted_value) for f in findings] == [(expected_type, url)]


def test_sec07_generic_database_url_without_specific_type_is_unchanged() -> None:
    url = "amqp://admin:S3cretBrok3rPass@broker.example.test:5672/vhost"
    findings = _secrets(_engine(f'var broker="{url}";'))

    assert [(f.value_type, f.extracted_value) for f in findings] == [("database_url", url)]


def test_sec07_distinct_urls_in_one_value_stay_distinct() -> None:
    first = "postgres://a:Pa55word99@one.example.test/x"
    second = "postgres://b:Pa55word77@two.example.test/y"
    findings = _of_type(_secrets(_engine(f'var dbs="{first} {second}";')), "postgres_connection_string")

    assert sorted(f.extracted_value for f in findings) == sorted([first, second])
    assert not _of_type(_secrets(_engine(f'var dbs="{first} {second}";')), "database_url")


# ----------------------------------------------------------------------------------- SEC-08 / RT-06


@pytest.mark.parametrize(
    "value",
    [
        "__playwright_value_",
        "__playwright_current_src__",
        "shouldPopulateCanvasFromScreenshot",
        "extraFieldUnicodePath",
        "checkOverlappingEntryOnly",
        "javascript:void(0)",
        "chrome-extension://",
        "var(--vscode-list-warningForeground)",
        "static/chunks/pages/index-1a2b3c.js",
        "static/chunks/pages/account/[id]/billing-7a8b9c.js",
        "/auth/refresh-token",
        "template[__playwright_shadow_root_]",
        "body[__playwright_custom_elements__]",
    ],
)
def test_sec08_obvious_non_secret_shapes_are_not_emitted(value: str) -> None:
    findings = _secrets(_engine(f'const table={{entry:"{value}"}};'))

    assert not findings
    assert SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize(
    "value",
    [
        "Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a",
        "aX9bY2cZmN4pQ7rT8sV1wU3x00000",
        "deadbeefcafebabe0123456789abcdef",
        "xoxbFAKE1234567890abcdefghijABCDEF",
        "U2FsdGVkX1abcdefghijklmnop",
        "npmAbCdEfGhIjKlMnOpQrStUvWxYz012345",
        _AWS_DOC_SECRET,
        "AbCdEfGhIjKlMnOpQrStUv",
        "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC",
    ],
)
def test_sec08_opaque_tokens_are_not_non_secret_shapes(value: str) -> None:
    assert not SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize(
    "value",
    [
        "AlphaCredential123",
        "MySecretPasswordValue",
        "refreshTokenFallbackValue",
        "orangeKitten42",
        "Summer2024Holiday",
    ],
)
def test_sec08_word_and_digit_or_credential_words_stay_in_the_noise_lane(value: str) -> None:
    """Password-like word+digit strings and credential vocabulary are not 'obvious' non-secrets."""
    assert not SecretDetector()._is_word_identifier(value)


def test_sec08_contextless_random_token_is_still_reported_as_noise() -> None:
    value = "Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a"
    findings = _of_type(_secrets(_engine(f'const table={{entry:"{value}"}};')), "potential_secret")

    assert [f.extracted_value for f in findings] == [value]
    assert "entropy-no-context" in findings[0].tags


def test_sec08_shape_filter_never_applies_to_credential_slots() -> None:
    findings = _secrets(_engine('const c={apiToken:"/Ab3dEf5hIj7lMn9pQr2tUv4x/refresh-token"};'))

    assert findings  # explicit credential slot keeps the candidate


# --------------------------------------------------------------------------------------------- SEC-09


@pytest.mark.parametrize(
    "dsn",
    [
        "https://abc123@o1.ingest.sentry.io/42",
        "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/456",
        "https://0123456789abcdef0123456789abcdef@o123.ingest.us.sentry.io/456",
        "https://0123456789abcdef0123456789abcdef@o123.ingest.de.sentry.io/456",
        "https://0123456789abcdef0123456789abcdef@sentry.io/1234",
        "https://0123456789abcdef0123456789abcdef@app.getsentry.com/1234",
    ],
)
def test_sec09_realistic_sentry_dsns_are_public_config(dsn: str) -> None:
    findings = _engine(f'window.__CONFIG__={{sentry:"{dsn}"}};')

    assert [(f.category, f.value_type, f.extracted_value) for f in findings if f.category == Category.CONFIG] == [
        (Category.CONFIG, "sentry_dsn", dsn)
    ]
    assert not _secrets(findings)


@pytest.mark.parametrize(
    "value",
    [
        "https://0123456789abcdef:fedcba9876543210fedcba98@sentry.io/1234",  # legacy private DSN
        "https://0123456789abcdef0123456789abcdef@evil.o912.ingest.us.sentry.io/1200",
        "https://0123456789abcdef0123456789abcdef@o321.ingest.de.sentry.io/654x",
        "https://abc123@o1.ingest.sentry.io.evil.example/42",
        "https://ghijkl@o1.ingest.sentry.io/42",  # non-hex key
        "http://abc123@o1.ingest.sentry.io/42",
    ],
)
def test_sec09_sentry_lookalikes_are_not_public_config(value: str) -> None:
    assert not [m for m in iter_public_configuration_matches(value) if m.value_type == "sentry_dsn"]


# --------------------------------------------------------------------------------- ReDoS / bounds


@pytest.mark.parametrize(
    ("attribute", "prefix", "unit", "count", "suffix"),
    [
        ("_BUFFER_BASE64_HINT", 'Buffer.from("', "A", 200_000, ""),
        ("_AWS_SECRET_SLOT_HINT", "", "secret", 40_000, ""),
        ("_QUOTED_AWS_SECRET_SHAPE", "'", "A", 200_000, ""),
        ("_TAG_ATTRIBUTE_SELECTOR", "a", "[x", 50_000, ""),
        ("_URL_SCHEME_FRAGMENT", "javascript:", " ", 100_000, ""),
        ("_IDENTIFIER_TOKEN", "", "A", 200_000, "a"),
        ("_ATOB_DIRECT_CALL_PREFIX", "", " ", 100_000, ""),
    ],
    ids=lambda item: item if isinstance(item, str) and len(item) < 40 else None,
)
def test_new_secret_regexes_are_linear_on_adversarial_input(
    attribute: str,
    prefix: str,
    unit: str,
    count: int,
    suffix: str,
) -> None:
    payload = prefix + unit * count + suffix
    pattern: re.Pattern[str] = getattr(SecretDetector, attribute)
    started = time.perf_counter()
    pattern.search(payload)
    pattern.fullmatch(payload)
    list(pattern.finditer(payload[:20_000]))
    assert time.perf_counter() - started < 2.0


def _buffer_provider_finding(start: int, end: int) -> Finding:
    return Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        title="t",
        description="d",
        extracted_value="ENCODED",
        value_type="github_pat",
        evidence=Evidence(file_url="f.js", file_hash="h", line=1, column=2),
        tags=["secret", "github_pat", "encoded-source", "static-transform-base64"],
        metadata={
            "static_transform": "buffer_base64",
            "transformed_match_start": start,
            "transformed_match_end": end,
            "decoded_value_length": 81,
            "matched_pattern_type": "github_pat",
        },
    )


def test_context_filter_occurrence_key_distinguishes_buffer_provider_spans() -> None:
    first = _buffer_provider_finding(0, 40)
    second = _buffer_provider_finding(41, 81)

    assert ContextFilter._secret_occurrence_key(first) != ContextFilter._secret_occurrence_key(second)
