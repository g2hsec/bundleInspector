"""Resource ceilings for privileged secret matching and scalar redaction."""

from __future__ import annotations

import tracemalloc
from urllib.parse import unquote

import pytest

from bundleInspector.mcp_server.privileged import (
    PrivilegedAnalysisProjector,
)
from bundleInspector.mcp_server.privileged.redact import (
    _mask_secret_spans,
    redact_scalar,
    redact_source_slice_bytes_result,
)
from bundleInspector.reporter.public_view import _SecretReplacementIndex
from bundleInspector.reporter.redaction import REDACTED
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)

_KEY = b"k" * 32
_PATTERN_LIMIT = 4_096
_PATTERN_BYTE_LIMIT = 16 * 1_024
_TRANSFORM_SECRET = "CaseSensitiveCredentialValue123"
_UNICODE_TRANSFORM_SECRET = "P\ucc44ssCredentialValue123"
_FORM_SECRET = "A9z! Q7p# L2m$ X8v%"
_JS_ESCAPE_SECRET = "AKIAABCDEFGHIJKLMNOP"


def _percent_encode_all(value: str, *, lower: bool = False) -> str:
    encoded = "".join(f"%{byte:02X}" for byte in value.encode("utf-8"))
    return encoded.lower() if lower else encoded


def _percent_decode_passes(value: str, passes: int) -> str:
    decoded = value
    for _ in range(passes):
        decoded = unquote(decoded, errors="strict")
    return decoded


def _fullwidth_ascii(value: str) -> str:
    return "".join(
        chr(ord(character) + 0xFEE0)
        if 0x21 <= ord(character) <= 0x7E
        else character
        for character in value
    )


def _mathematical_bold_ascii(value: str) -> str:
    rendered: list[str] = []
    for character in value:
        if "A" <= character <= "Z":
            rendered.append(chr(0x1D400 + ord(character) - ord("A")))
        elif "a" <= character <= "z":
            rendered.append(chr(0x1D41A + ord(character) - ord("a")))
        elif "0" <= character <= "9":
            rendered.append(chr(0x1D7CE + ord(character) - ord("0")))
        else:
            rendered.append(character)
    return "".join(rendered)


def _secret_finding(raw: str, mask: str, *, index: int = 0) -> Finding:
    return Finding(
        rule_id="secret-budget",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret budget fixture",
        evidence=Evidence(
            file_url=f"https://example.test/{index}.js",
            file_hash="hash",
            line=1,
        ),
        extracted_value=raw,
        masked_value=mask,
    )


def _projector() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(_KEY)


def _count_boundary_patterns() -> list[str]:
    # One UTF-8 private-use scalar plus its compatible one-star mask consumes four bytes,
    # making 4,096 unique entries hit both privileged limits exactly without semantic variants.
    return [chr(0xE000 + index) for index in range(_PATTERN_LIMIT)]


def test_scalar_replacement_expansion_obeys_the_forward_output_ceiling() -> None:
    replacements = _SecretReplacementIndex((("x", "m" * 2_000),))

    result = redact_scalar("x" * 2_000, replacements, max_length=300)

    assert result == "x" * 297 + "..."
    assert len(result) <= 300


def test_source_slice_replacement_expansion_obeys_its_utf8_byte_ceiling() -> None:
    replacements = _SecretReplacementIndex((("x", "m" * 2_000),))

    result = redact_source_slice_bytes_result(
        b"x" * 2_000,
        0,
        2_000,
        replacements,
        max_utf8_bytes=300,
    )

    assert result.text == "x" * 297 + "..."
    assert len(result.text.encode("utf-8")) <= 300
    assert result.truncated is True




































@pytest.mark.parametrize(
    ("source", "secret"),
    [
        ("foo+bar?x=A+B", "foo bar"),
        ("static+name/file?x=A+B", "static name"),
    ],
)
def test_relative_query_plus_never_decodes_the_reference_path(
    source: str,
    secret: str,
) -> None:
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    scalar = redact_scalar(source, replacements, max_length=1_024)
    sliced = redact_source_slice_bytes_result(
        source.encode("ascii"),
        0,
        len(source),
        replacements,
        max_utf8_bytes=1_024,
    )

    assert scalar == source
    assert sliced.text == source




def test_canonical_source_view_checks_budget_before_provenance_allocation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.mcp_server.privileged.redact as redact_module

    data = ("\ufdfa" * 100_000).encode("utf-8")
    view = redact_module._SourceTransformView(data=data, source_base=0)
    budget = redact_module._SourceTransformBudget(1)

    def forbidden_array(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("provenance allocation happened before budget rejection")

    monkeypatch.setattr(redact_module, "array", forbidden_array)

    canonical, incomplete = redact_module._canonical_source_view(
        view,
        budget=budget,
    )

    assert canonical is None
    assert incomplete is True






def test_full_artifact_uri_scan_skips_nested_scheme_starts_linearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.mcp_server.privileged.redact as redact_module

    transform_calls = 0
    original = redact_module.uri_transform_contains_known_secret

    def counted_transform(value: str, replacements: object) -> bool:
        nonlocal transform_calls
        transform_calls += 1
        return original(value, replacements)

    monkeypatch.setattr(
        redact_module,
        "uri_transform_contains_known_secret",
        counted_transform,
    )
    data = b"https://example.test/" + (b"xhttps://" * 1_000)
    replacements = _SecretReplacementIndex((("unrelated-secret", "[MASKED]"),))

    result = _mask_secret_spans(
        data,
        0,
        len(data),
        (),
        replacements=replacements,
    )

    assert result == data
    assert transform_calls == 1


@pytest.mark.parametrize("label", ["xn--bcher-kva", "XN--BCHER-KVA", "xn--a"])
def test_privileged_idna_detection_controls_never_raise_or_overredact(label: str) -> None:
    source = f"https://{label}.example/a"
    replacements = _SecretReplacementIndex((("unrelated-secret", "[MASKED]"),))

    result = redact_scalar(source, replacements, max_length=300)

    assert "example" in result
    assert REDACTED not in result




def test_source_secret_span_budget_accepts_exact_and_short_circuits_crossing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    merge_calls = 0
    import bundleInspector.mcp_server.privileged.redact as redact_module

    original_merge = redact_module._merge_ranges

    def counted_merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
        nonlocal merge_calls
        merge_calls += 1
        return original_merge(ranges)

    monkeypatch.setattr(redact_module, "_merge_ranges", counted_merge)
    exact = b"a" * 4_097
    crossing = b"a" * 4_098

    assert _mask_secret_spans(exact, 0, len(exact), ("aa",)) == REDACTED.encode()
    assert merge_calls == 1
    merge_calls = 0
    assert _mask_secret_spans(
        crossing,
        0,
        len(crossing),
        ("aa",),
    ) == REDACTED.encode()
    assert merge_calls == 0


def test_dense_source_secret_spans_have_a_bounded_complete_redaction_fallback() -> None:
    data = b"a" * 8_192
    secrets = tuple("a" * length for length in range(2, 98))

    tracemalloc.start()
    try:
        result = _mask_secret_spans(data, 0, len(data), secrets)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result == REDACTED.encode()
    assert peak < 8 * 1_024 * 1_024


def test_literal_source_matching_uses_one_bounded_matcher_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.mcp_server.privileged.redact as redact_module

    calls: list[int] = []
    original_matches = redact_module._ByteSecretMatcher.matches

    def counted_matches(
        matcher: object,
        value: bytes,
    ) -> list[tuple[int, int]]:
        calls.append(len(value))
        return original_matches(matcher, value)

    monkeypatch.setattr(
        redact_module._ByteSecretMatcher,
        "matches",
        counted_matches,
    )
    secrets = tuple(f"{index:04x}" for index in range(4_096))
    data = (b"x" * (64 * 1_024 - 4)) + secrets[-1].encode("ascii")

    result = _mask_secret_spans(data, 0, len(data), secrets)

    assert result.endswith(REDACTED.encode())
    assert calls == [len(data)]
















@pytest.mark.parametrize(
    "source",
    [
        rb'// const key="\x41KIAABCDEFGHIJKLMNOP";',
        rb"const pattern=/\x41KIAABCDEFGHIJKLMNOP/;",
        rb"const key=String.raw`\x41KIAABCDEFGHIJKLMNOP`;",
        rb'const path="\\x41KIAABCDEFGHIJKLMNOP";',
    ],
)
def test_non_cooked_javascript_escape_text_is_not_over_redacted(
    source: bytes,
) -> None:
    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        _SecretReplacementIndex(((_JS_ESCAPE_SECRET, REDACTED),)),
        max_utf8_bytes=1024,
    )

    assert result.text == source.decode("ascii")


