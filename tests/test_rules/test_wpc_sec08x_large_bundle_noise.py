"""SEC-08 extension: obvious non-secret shapes from large production bundles are not emitted.

SHARED-01 restored analysis of large bundles, which exposed context-less LOW generic-entropy noise.
The suppressed values below are verbatim context-less strings from the bench/real Playwright bundles
(they are code, selectors and charset tables, not credentials). The surviving values are synthetic
opaque fixtures assembled for tests (no real credentials) and must stay reported.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Finding

_REPO_TESTS = Path(__file__).resolve().parents[1]

# Every distinct LOW potential_secret value that SHARED-01 newly emitted on bench/real.
_LARGE_BUNDLE_NOISE = [
    '"][type="radio"]',
    "$1.internal:control=enter-frame",
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-#;/?:@&=+$_.!~*'()",
    "0123456789ABCDEFabcdef",
    "GetByRole(AriaRole.",
    "KEY_OVER_1024_CHARS",
    "OPTGROUP[DISABLED]",
    "Options().setExact(true))",
    "Pattern.compile(",
    "button,select,input,[role=button],[role=checkbox],[role=radio],a,[role=link]",
    "dangerouslySetInnerHTML",
    "filter(has_not_text=",
    "filter(has_text=",
    "getByRole(AriaRole.",
    "internal:attr=[$1=$2]",
    "internal:control=enter-frame",
    "internal:has-not-text=$1",
    "internal:has-not=",
    "internal:has-not=$1",
    "internal:has-text=$1",
    "internal:role=$1",
    "link[data-precedence],style[data-precedence]",
    'link[rel="modulepreload"][as="',
    'link[rel="preload"][as="',
    'link[rel="preload"][as="style"][',
    'link[rel="stylesheet"][',
    'link[rel="stylesheet"][data-precedence],style[data-precedence]',
    "locator($1).internal:has-not-text=$2",
    "locator($1).internal:has-text=$2",
    "network-websocket-message-direction-",
    "playwright-recording-",
    "playwrightReportBase64",
    "react.memo_cache_sentinel",
    'style[data-href~="',
    "supportZip64SplitFile",
    "tag:yaml.org,2002:",
    "tag:yaml.org,2002:binary",
    "tag:yaml.org,2002:bool",
    "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:int",
    "tag:yaml.org,2002:map",
    "tag:yaml.org,2002:merge",
    "tag:yaml.org,2002:null",
    "tag:yaml.org,2002:omap",
    "tag:yaml.org,2002:pairs",
    "tag:yaml.org,2002:seq",
    "tag:yaml.org,2002:set",
    "tag:yaml.org,2002:str",
    "tag:yaml.org,2002:timestamp",
    "trace-viewer-network-details-",
    "trace/index.html?",
    "unstable_legacy-backwards",
    "x-playwright/missing",
]

# Same shape families, values not taken from the bundles (generalisation, not a value list).
_SHAPE_FAMILY_NEGATIVES = [
    "useBase64Encoding",
    "decodeUtf8Stream",
    "readUint32Array",
    "MAX_RETRY_COUNT_3",
    "HTTP_404_NOT_FOUND",
    "parseHTMLFragment",
    "vendor.module_registry_cache",
    "toolbar-overflow-menu-",
    "modal_backdrop-visible",
    "input[type=checkbox],label.toggle,[aria-checked]",
    'meta[name="viewport"][content="',
    "tag:example.com,2024:widget",
    "selector.filter(has_text=",
    "internal:label=$1",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "docs/getting-started.md?",
]

# Opaque / password-like values that must never match a non-secret shape.
_MUST_SURVIVE = [
    "Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a",
    "aX9bY2cZmN4pQ7rT8sV1wU3x00000",
    "x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG",
    "deadbeefcafebabe0123456789abcdef",
    "xoxbFAKE1234567890abcdefghijABCDEF",
    "U2FsdGVkX1abcdefghijklmnop",
    "npmAbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "AbCdEfGhIjKlMnOpQrStUv",
    "kQzRtMwPxYlSnVbHcJd",
    "AlphaCredential123",
    "MySecretPasswordValue",
    "orangeKitten42",
    "Summer2024Holiday",
    "API_TOKEN_2024_VALUE",
    "secret-config-value-",
    "api_token_settings",
    "my.secret.path",
    "Zx9.Qp7:Lm2=Vn8",
    "AbCd.EfGh(IjKl)",
    "q8Lm[x7Rt=Vw2]",
    "Q8LM[X7RT=VW2]",
    "Qv7N,Zx4P[a]",
    "kQz-RtMw-PxYl",
    "kQzRt_MwPxYl_SnVb",
    "tag:yaml.org,2002:Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a",
    "0123456789abcdefghij0123",
    "abcdefghijklmnopqrstuvwxyz0123456789aa",
    # Single-case sequences are classic hard-coded keys/IVs; they stay reported unless a safe
    # alphabet role is proven by usage (test_secret_safe_roles.py, M01).
    "0123456789abcdef",
    "abcdefghijklmnopqrstuvwxyz0123456789",
]

# Random-looking values that the generic entropy lane must still report end to end.
_REPORTED_OPAQUE = [
    "Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a",
    "x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG",
    "aX9bY2cZmN4pQ7rT8sV1wU3x00000",
]


def _engine(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(file_url="fixture.js", file_hash="fixture-hash", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


def _potential_secrets(source: str) -> list[Finding]:
    return [
        finding
        for finding in _engine(source)
        if finding.category == Category.SECRET and finding.value_type == "potential_secret"
    ]


@pytest.mark.parametrize("value", _LARGE_BUNDLE_NOISE)
def test_large_bundle_noise_shapes_are_not_emitted(value: str) -> None:
    assert SecretDetector()._is_obvious_non_secret_shape(value)
    assert _potential_secrets(f"const table={{entry:{json.dumps(value)}}};") == []


@pytest.mark.parametrize("value", _SHAPE_FAMILY_NEGATIVES)
def test_same_shape_families_generalise(value: str) -> None:
    assert SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize("value", _MUST_SURVIVE)
def test_opaque_and_password_like_values_are_not_non_secret_shapes(value: str) -> None:
    assert not SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize("value", _REPORTED_OPAQUE)
def test_context_less_opaque_values_are_still_reported(value: str) -> None:
    findings = _potential_secrets(f"const table={{entry:{json.dumps(value)}}};")

    assert [finding.extracted_value for finding in findings] == [value]
    assert findings[0].confidence == Confidence.LOW
    assert "entropy-no-context" in findings[0].tags


def test_mixed_bundle_keeps_only_the_opaque_value() -> None:
    entries = ",".join(
        f"k{index}:{json.dumps(value)}" for index, value in enumerate(_LARGE_BUNDLE_NOISE)
    )
    opaque = _REPORTED_OPAQUE[0]
    findings = _potential_secrets(f"const table={{{entries},z:{json.dumps(opaque)}}};")

    assert [finding.extracted_value for finding in findings] == [opaque]


@pytest.mark.parametrize(
    "source",
    [
        'const config={password:"correct-horse-battery-staple"};',
        'const config={apiSecret:"internal:control=enter-frame"};',
    ],
)
def test_credential_slots_bypass_the_shape_filter(source: str) -> None:
    """The filter only applies to the context-less lane; an explicit credential slot keeps it."""
    assert [finding for finding in _engine(source) if finding.category == Category.SECRET]


def test_corpus_and_heldout_generic_labels_never_match_a_non_secret_shape() -> None:
    detector = SecretDetector()
    values = []
    for manifest in (
        _REPO_TESTS / "corpus" / "manifest.jsonl",
        _REPO_TESTS / "heldout" / "source" / "corpus" / "manifest.jsonl",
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


@pytest.mark.parametrize(
    "poison",
    [
        "[" * 100_000,
        '"]' + '[a="' * 25_000,
        "a-" * 50_000,
        "a." * 50_000,
        "tag:" + "a." * 50_000 + ",2002:",
        "A_" * 50_000,
        "a,[b]" * 20_000,
        "$1(" * 33_000,
        "ab" * 50_000,
    ],
    ids=[
        "open-brackets", "open-attributes", "hyphen-words", "dot-words", "tag-uri",
        "screaming-snake", "selector-list", "placeholders", "letters",
    ],
)
def test_shape_grammars_are_linear_on_adversarial_input(poison: str) -> None:
    detector = SecretDetector()
    started = time.perf_counter()
    detector._is_obvious_non_secret_shape(poison)
    assert time.perf_counter() - started < 1.0
