"""SEC-08y: obvious non-secret shapes from real public-site bundles are not emitted.

The suppressed values are verbatim context-less strings from captured public production bundles
(CSS class names, hook names, attribute lists, module ids): code, not credentials. Every credential-shaped value below is a synthetic fixture; the
real-site random residuals are imitated by look-alikes of the same shape, never copied.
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

# Every distinct LOW potential_secret value on two captured production assets (main).
_REAL_SITE_NOISE = [
    "$1javascript&#58;",
    ",key,ref,ref_for,ref_key,onVnodeBeforeMount,onVnodeMounted,onVnodeBeforeUpdate,onVnodeUpdated,"
    "onVnodeBeforeUnmount,onVnodeUnmounted",
    "BonusCustomRegExp",
    "attachment__caption-editor",
    "be-nav-language-selector--",
    "be-nav-language-selector__dropdown",
    "be-nav-language-selector__dropdown--",
    "be-nav-language-selector__dropdown--hidden",
    "be-nav-language-selector__dropdown-btn",
    "be-nav-language-selector__item-button",
    "be-nav-language-selector__item-button--active",
    "be-nav-language-selector__list",
    "be-nav-language-selector__list-item",
    "dropdown-toggle__chevron",
    "footer__selectors--two-children",
    "free-trial-navigation__desktop",
    "free-trial-navigation__mobile",
    "free-trial-navigation__nav",
    "i18n:beforeLocaleSwitch",
    "i18n:cached-locale-configs",
    "i18n:localeSwitched",
    "i18n:plugin:preload",
    "i18n:plugin:route-locale-detect",
    "i18n:plugin:ssg-detect",
    "i18n:plugin:switch-locale-path-ssr",
    "i18n:resolved-locale",
    "itemscope,allowfullscreen,formnovalidate,ismap,nomodule,novalidate,readonly",
    "locale_index_46yml_2118218d",
    "locale_index_46yml_351984a2",
    "locale_index_46yml_3da613bd",
    "locale_index_46yml_45496702",
    "locale_index_46yml_782ca233",
    "locale_index_46yml_853af082",
    "locale_index_46yml_b6052415",
    "locale_index_46yml_d78d4e22",
    "nuxt-site-config:i18n",
    "search-box__icon",
    "search-box__input",
    "side-navigation--dark",
    "side-navigation-layout--",
    "side-navigation__item",
    "side-navigation__link",
    "side-navigation__link--active",
    "slp-radio__checkmark",
]

# Same shape families, values not taken from the bundles (generalisation, not a value list).
_SHAPE_FAMILY_NEGATIVES = [
    "modal-dialog__close-button--disabled",
    "card__title--large",
    "page:loading:start",
    "i18n:locale-changed",
    "a11y:focus-trap",
    "disabled,checked,selected,multiple,required",
    ",onClick,onChange,onSubmit",
    "messages_index_46json_0a1b2c3d",
    "EmailValidatorRegExp",
    "$1mailto&#58;",
    "main:mktg:personal:homepage:home-uncookied-consumer:::",
    "i18n:i18n",
    "k8s:cluster-name",
    # Colon-joined plain words were already code fragments under SEC-08x (kept, removals-only).
    "article:published_time",
    "onUpdate:modelValue",
]

# Opaque / credential-like values that must never match a non-secret shape (all synthetic).
_MUST_SURVIVE = [
    "q8Lm__x7Rt--Vw2",
    "kQzRt__MwPx--YlSn",
    "Qv7N__Zx4P--mK2r",
    "admin:hunter2",
    "secret:value:store",
    "Qv7N:Zx4P:kQzR",
    "kimoTaz:QrWvXbNmLpZtYsKdHgFjCvBnMwQe",
    "apiKey,clientSecret,refreshToken",
    "Qv7N,Zx4P,kQzR,Lm2V",
    "kQz_46yml_deadbeef",
    "secret_store_46json_1a2b3c4d",
    "locale_index_46exe_351984a2",
    "AlphaRegExp123",
    "$1Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a",
    "&#58;Qv7N10062Zx4P8mK2rT6wY9cH3sJ5dF1a",
    "orangeKitten42",
    "AlphaCredential123",
    # Synthetic look-alikes of the real-site random residuals that stay reported.
    "6LcQx7AAAAAAK9mVz2_Rt4pWbCfLnHsYgTdXQe8M",
    "wXqR9EkPlmzv6UT0Yb43KdNMZ2BxtjQcAA7k=",
    "rtKMwNSE3pQjv_hbxyTUZV81YLop0Kq_",
    "3f9c2d71-a4b8-4c1e-9d07-6be2f58a1c94",
    "A7F31BC09E44DD82B5C6190F2E7A4D",
]

# Random-looking values that the generic entropy lane must still report end to end.
_REPORTED_OPAQUE = [
    "q8Lm__x7Rt--Vw2Zp9Kd",
    "kimoTaz:QrWvXbNmLpZtYsKdHgFjCvBnMwQe",
    "rtKMwNSE3pQjv_hbxyTUZV81YLop0Kq_",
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


@pytest.mark.parametrize("value", _REAL_SITE_NOISE)
def test_real_site_noise_shapes_are_not_emitted(value: str) -> None:
    assert SecretDetector()._is_obvious_non_secret_shape(value)
    assert _potential_secrets(f"const table={{entry:{json.dumps(value)}}};") == []


@pytest.mark.parametrize("value", _SHAPE_FAMILY_NEGATIVES)
def test_same_shape_families_generalise(value: str) -> None:
    assert SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize("value", _MUST_SURVIVE)
def test_opaque_and_credential_like_values_are_not_non_secret_shapes(value: str) -> None:
    assert not SecretDetector()._is_obvious_non_secret_shape(value)


@pytest.mark.parametrize("value", _REPORTED_OPAQUE)
def test_context_less_opaque_values_are_still_reported(value: str) -> None:
    findings = _potential_secrets(f"const table={{entry:{json.dumps(value)}}};")

    assert [finding.extracted_value for finding in findings] == [value]
    assert findings[0].confidence == Confidence.LOW
    assert "entropy-no-context" in findings[0].tags


def test_mixed_real_site_table_keeps_only_the_opaque_value() -> None:
    entries = ",".join(
        f"k{index}:{json.dumps(value)}" for index, value in enumerate(_REAL_SITE_NOISE)
    )
    opaque = _REPORTED_OPAQUE[0]
    findings = _potential_secrets(f"const table={{{entries},z:{json.dumps(opaque)}}};")

    assert [finding.extracted_value for finding in findings] == [opaque]


@pytest.mark.parametrize(
    "source",
    [
        'const config={password:"side-navigation__link--active"};',
        'const config={apiSecret:"i18n:plugin:ssg-detect"};',
        'const config={password:"orangeKitten42"};',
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
        "a__" * 33_000,
        "a--" * 33_000,
        "ab_-" * 25_000,
        "i18n:" * 20_000,
        ":a" * 50_000,
        ",a" * 50_000,
        "a_" * 50_000 + "46yml_deadbeef",
        "$1&#58;" * 14_000,
        "&#" * 50_000,
    ],
    ids=[
        "bem-elements", "bem-modifiers", "mixed-separators", "numeronym-segments",
        "colon-segments", "list-items", "module-id", "templates", "open-entities",
    ],
)
def test_shape_grammars_are_linear_on_adversarial_input(poison: str) -> None:
    detector = SecretDetector()
    started = time.perf_counter()
    detector._is_obvious_non_secret_shape(poison)
    assert time.perf_counter() - started < 1.0
