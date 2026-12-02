"""FIX-RX: `SecretDetector._is_regexp_grammar` is total and quiet over target text.

Before: only `re.error` was caught, so `a{4294967296}+` (OverflowError), `(?u)(?a)x` (ValueError)
or a repetition count beyond the int text limit (ValueError) raised out of the secret detector and
every secret of the file was lost (`rule_execution_error`); `[[a-z]]` / `[a&&b]` printed a
FutureWarning on every scan and raised under `-W error`. A value that does not compile is not
proven regular-expression grammar, exactly as an `re.error` value always was.
"""

from __future__ import annotations

import warnings

import pytest

from bundleInspector.rules.detectors.secrets import SecretDetector

_NOT_COMPILABLE = {
    "repeat-overflow": "a{4294967296}+",
    "range-overflow": "x{1,4294967296}",
    "flag-conflict": "(?u)(?a)x+",
    "locale-flag-on-str": "(?L)x+",
    "count-beyond-int-text-limit": "a{" + "9" * 500 + "}",
    "bad-escape": "\\q+",
    "duplicate-group": "(?P<a>x)(?P<a>y)",
    "js-named-group": "(?<year>\\d{4})",
    "variable-lookbehind": "(?<=a+)b",
    "unterminated-set": "[abc",
}
# Patterns the regex parser warns about (FutureWarning: possible nested set / set operation), with
# the verdict they must keep under every warnings filter.
_WARNING_PATTERNS = {
    "nested-set": ("[[a-z]]x+", True),
    "set-intersection": ("[a&&b]", True),
    "set-symmetric-difference": ("[a~~b]", True),
    "set-union": ("[a||b]", True),
    # Warns first, then fails with re.error ("bad character range a--").
    "set-difference": ("[a--b]", False),
}
_COMPILABLE = {
    "anchored-class": "^[a-z0-9_-]{3,16}$",
    "email-like": "^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$",
    "deep-groups": "(" * 200 + "a" + ")" * 200,
    "alternation": "foo|bar|baz+",
}


@pytest.mark.parametrize("value", list(_NOT_COMPILABLE.values()), ids=list(_NOT_COMPILABLE))
def test_non_compilable_value_is_not_regexp_grammar(value: str) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert SecretDetector._is_regexp_grammar(value) is False


@pytest.mark.parametrize(
    ("value", "verdict"), list(_WARNING_PATTERNS.values()), ids=list(_WARNING_PATTERNS)
)
def test_warning_patterns_keep_their_verdict_under_every_filter(value: str, verdict: bool) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        lenient = SecretDetector._is_regexp_grammar(value)
    assert caught == []
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        strict = SecretDetector._is_regexp_grammar(value)
    assert lenient is strict is verdict


@pytest.mark.parametrize("digit", [chr(0x0661), chr(0x0967)], ids=["arabic-indic", "devanagari"])
def test_non_ascii_group_reference_is_quiet_and_filter_independent(digit: str) -> None:
    # Python 3.12 rejects the reference (re.error); 3.10/3.11 warn (DeprecationWarning) and
    # compile. Either way the verdict must not depend on the warnings filter or print anything.
    value = "(a)(?(" + digit + ")b|c)"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        lenient = SecretDetector._is_regexp_grammar(value)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        strict = SecretDetector._is_regexp_grammar(value)
    assert caught == []
    assert lenient is strict


@pytest.mark.parametrize("value", list(_COMPILABLE.values()), ids=list(_COMPILABLE))
def test_compilable_values_stay_regexp_grammar(value: str) -> None:
    assert SecretDetector._is_regexp_grammar(value) is True


@pytest.mark.parametrize("value", ["", "abcdef", "x" * 513 + "+"])
def test_values_without_grammar_shape_are_not_compiled(value: str) -> None:
    assert SecretDetector._is_regexp_grammar(value) is False


def test_scoped_filter_does_not_leak_into_the_caller() -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        SecretDetector._is_regexp_grammar("[[a-z]]")
        warnings.warn("caller warning", FutureWarning, stacklevel=1)
    assert [str(item.message) for item in caught] == ["caller warning"]
