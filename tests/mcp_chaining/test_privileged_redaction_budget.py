"""Resource ceilings for privileged secret matching and scalar redaction."""

from __future__ import annotations

import tracemalloc
import unicodedata
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote, unquote_plus

import pytest

from bundleInspector.core.source_limits import SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.mcp_server.privileged import (
    PrivilegedAnalysisProjector,
    PrivilegedProjectionError,
)
from bundleInspector.mcp_server.privileged.redact import (
    _mask_secret_spans,
    redact_scalar,
    redact_source_slice_bytes_result,
)
from bundleInspector.parser.js_string_codec import decode_js_string_literal
from bundleInspector.reporter.public_view import _SecretReplacementIndex
from bundleInspector.reporter.redaction import REDACTED, build_semantic_secret_index
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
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

    assert result == REDACTED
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

    assert result.text == REDACTED
    assert len(result.text.encode("utf-8")) <= 300
    assert result.truncated is False


@pytest.mark.parametrize(
    ("secret", "source", "max_length", "extra_replacement"),
    [
        ("abc", "a\x00bc", 300, None),
        ("abc", "https://X.test/a", 300, ("X", "ABC")),
        (("a" * 300) + "...", ("a" * 300) + "X", 300, None),
        ("päss", "https://xn--xpssy-hra.example/a", 300, None),
    ],
)
def test_privileged_scalar_final_transform_never_reconstructs_a_known_secret(
    secret: str,
    source: str,
    max_length: int,
    extra_replacement: tuple[str, str] | None,
) -> None:
    candidates = [(secret, "[MASKED]")]
    if extra_replacement is not None:
        candidates.append(extra_replacement)
    replacements = _SecretReplacementIndex(tuple(candidates))

    result = redact_scalar(source, replacements, max_length=max_length)

    assert secret not in result
    assert len(result) <= max_length + 3


def test_source_slice_final_utf8_clip_never_reconstructs_a_known_secret() -> None:
    max_utf8_bytes = 300
    secret = ("a" * (max_utf8_bytes - 3)) + "..."
    source = (("a" * max_utf8_bytes) + "X").encode("utf-8")
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        replacements,
        max_utf8_bytes=max_utf8_bytes,
    )

    assert secret not in result.text
    assert len(result.text.encode("utf-8")) <= max_utf8_bytes


def test_source_slice_final_multibyte_clip_never_reconstructs_a_known_secret() -> None:
    max_utf8_bytes = 10
    secret = ("é" * 3) + "..."
    source = ("é" * 10).encode("utf-8")
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        replacements,
        max_utf8_bytes=max_utf8_bytes,
    )

    assert secret not in result.text
    assert len(result.text.encode("utf-8")) <= max_utf8_bytes


def test_source_slice_detects_secret_inside_an_already_punycode_label() -> None:
    secret = "päss"
    encoded_label = "xn--xpssy-hra"
    source = f"const u = 'https://{encoded_label}.example/a';".encode()
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        replacements,
        max_utf8_bytes=300,
    )

    assert encoded_label not in result.text
    assert secret not in result.text


@pytest.mark.parametrize(
    ("secret", "host"),
    (
        ("abc", "ABC.example"),
        ("p\u00e4ss", "xn--xpssy-hra.example"),
    ),
)
@pytest.mark.parametrize("keep_prefix", (False, True))
def test_source_slice_masks_full_artifact_host_transform_across_cut_boundaries(
    secret: str,
    host: str,
    keep_prefix: bool,
) -> None:
    source = f"prefix https://{host}/private.js suffix".encode()
    host_start = source.index(host.encode())
    host_end = host_start + len(host.encode())
    start, end = (
        (0, host_end - 2)
        if keep_prefix
        else (host_start + 2, len(source))
    )
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        source,
        start,
        end,
        replacements,
        max_utf8_bytes=300,
    )

    assert REDACTED in result.text
    assert host.casefold() not in result.text.casefold()
    assert secret.casefold() not in result.text.casefold()


def test_source_slice_fails_closed_when_uri_token_contains_invalid_utf8() -> None:
    secret = "p\u00e4ss"
    encoded_host = b"xn--xpssy-hra.example"
    source = b"prefix https://" + encoded_host + b"/private.js\xfftail suffix"
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        replacements,
        max_utf8_bytes=300,
    )

    assert result.text == REDACTED
    assert encoded_host.decode() not in result.text
    assert secret not in result.text


@pytest.mark.parametrize(
    ("secret", "transport", "start", "end", "decode_passes", "exposed"),
    [
        pytest.param(
            _TRANSFORM_SECRET,
            _percent_encode_all(_TRANSFORM_SECRET),
            0,
            30,
            1,
            "CaseSensit",
            id="upper-prefix",
        ),
        pytest.param(
            _TRANSFORM_SECRET,
            _percent_encode_all(_TRANSFORM_SECRET),
            30,
            None,
            1,
            _TRANSFORM_SECRET[10:],
            id="upper-suffix",
        ),
        pytest.param(
            _TRANSFORM_SECRET,
            _percent_encode_all(_TRANSFORM_SECRET),
            9,
            30,
            1,
            _TRANSFORM_SECRET[3:10],
            id="upper-interior",
        ),
        pytest.param(
            _TRANSFORM_SECRET,
            _percent_encode_all(_TRANSFORM_SECRET, lower=True),
            0,
            30,
            1,
            "CaseSensit",
            id="lower-prefix",
        ),
        pytest.param(
            _TRANSFORM_SECRET,
            _percent_encode_all(_percent_encode_all(_TRANSFORM_SECRET)),
            0,
            90,
            2,
            "CaseSensit",
            id="double-prefix",
        ),
        pytest.param(
            _UNICODE_TRANSFORM_SECRET,
            _percent_encode_all(_UNICODE_TRANSFORM_SECRET),
            0,
            30,
            1,
            "ssCred",
            id="unicode-prefix",
        ),
        pytest.param(
            f"{_TRANSFORM_SECRET}!",
            quote(f"{_TRANSFORM_SECRET}!", safe=""),
            0,
            len(quote(f"{_TRANSFORM_SECRET}!", safe="")) - 2,
            1,
            _TRANSFORM_SECRET,
            id="mixed-escape-internal-tail",
        ),
        pytest.param(
            "Third Pass/Credential%123",
            _percent_encode_all(
                _percent_encode_all(
                    _percent_encode_all("Third Pass/Credential%123")
                )
            ),
            0,
            None,
            3,
            "Third Pass/Credential%123",
            id="third-pass-remains-fail-closed",
        ),
        pytest.param(
            "Alpha;BetaCredential123",
            "Alpha;%42etaCredential123",
            0,
            10,
            1,
            "Alpha;Be",
            id="mixed-semicolon-delimiter-cut",
        ),
        pytest.param(
            "Alpha BetaCredential123",
            "Alpha %42etaCredential123",
            0,
            10,
            1,
            "Alpha Be",
            id="mixed-space-delimiter-cut",
        ),
        pytest.param(
            "Alpha,BetaCredential123",
            "Alpha,%42etaCredential123",
            0,
            10,
            1,
            "Alpha,Be",
            id="mixed-comma-delimiter-cut",
        ),
    ],
)
def test_source_slice_transform_closure_masks_percent_views_and_cut_overlaps(
    secret: str,
    transport: str,
    start: int,
    end: int | None,
    decode_passes: int,
    exposed: str,
) -> None:
    data = transport.encode("ascii")
    slice_end = len(data) if end is None else end
    vulnerable_view = _percent_decode_passes(
        data[start:slice_end].decode("ascii"),
        decode_passes,
    )
    assert exposed in vulnerable_view
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        data,
        start,
        slice_end,
        replacements,
        max_utf8_bytes=4_096,
    )

    assert result.text == REDACTED
    assert exposed not in _percent_decode_passes(result.text, decode_passes)
    assert result.truncated is False


@pytest.mark.parametrize(
    ("source", "secret", "must_mask"),
    [
        pytest.param(
            "https://example.test/app.js?view=A+B",
            "A B",
            True,
            id="uri-query",
        ),
        pytest.param("view=A+B&mode=full", "A B", True, id="form-body"),
        pytest.param("\uc778\uc99d=A+B", "A B", True, id="unicode-form-field"),
        pytest.param(
            'const encoded = "view=A+B";',
            "A B",
            True,
            id="bounded-form-string",
        ),
        pytest.param(
            f"// transport={quote_plus(_FORM_SECRET, safe='')}",
            _FORM_SECRET,
            True,
            id="percent-plus-comment",
        ),
        pytest.param(
            quote_plus(_FORM_SECRET, safe=""),
            _FORM_SECRET,
            True,
            id="standalone-percent-plus-scalar",
        ),
        pytest.param(
            "Alpha+Beta+Credential+123",
            "Alpha Beta Credential 123",
            True,
            id="standalone-pure-plus-scalar",
        ),
        pytest.param(
            'const encoded = "Alpha+Beta+Credential+123";',
            "Alpha Beta Credential 123",
            True,
            id="quoted-pure-plus-scalar",
        ),
        pytest.param(
            "// Alpha+Beta+Credential+123",
            "Alpha Beta Credential 123",
            True,
            id="known-secret-comment-plus",
        ),
        pytest.param(
            'const note="prefix Alpha+Beta+Credential+123 suffix";',
            "Alpha Beta Credential 123",
            True,
            id="embedded-quoted-pure-plus",
        ),
        pytest.param(
            "fetch('/x');//Alpha+Beta+Credential+123",
            "Alpha Beta Credential 123",
            True,
            id="adjacent-line-comment-plus",
        ),
        pytest.param(
            "fetch('/x');/*Alpha+Beta+Credential+123*/",
            "Alpha Beta Credential 123",
            True,
            id="adjacent-block-comment-plus",
        ),
        pytest.param(
            "https://example.test/static/A+B.js",
            "A B",
            False,
            id="literal-uri-path-plus",
        ),
        pytest.param(
            "https://example.test/static/A%20B+C.js",
            "A B C",
            False,
            id="percent-bearing-uri-path-plus",
        ),
        pytest.param(
            "https://example.test/static/name=A%20B+C.js",
            "A B C",
            False,
            id="equals-bearing-uri-path-plus",
        ),
        pytest.param(
            "// chunk+vendor",
            "unrelated secret",
            False,
            id="ordinary-comment-plus",
        ),
        pytest.param(
            "const total = chunk + vendor;",
            "chunk vendor",
            False,
            id="arithmetic-plus",
        ),
        pytest.param(
            "const total=chunk+vendor;",
            "chunk vendor",
            False,
            id="minified-arithmetic-plus",
        ),
        pytest.param(
            "total=chunk+vendor;",
            "chunk vendor",
            False,
            id="bare-assignment-plus",
        ),
        pytest.param(
            "return chunk+vendor;",
            "chunk vendor",
            False,
            id="return-expression-plus",
        ),
        pytest.param(
            "foo(chunk+vendor);",
            "chunk vendor",
            False,
            id="call-argument-plus",
        ),
        pytest.param(
            "[chunk+vendor]",
            "chunk vendor",
            False,
            id="array-expression-plus",
        ),
        pytest.param(
            'const u="https://x/"; const total=chunk+vendor;',
            "chunk vendor",
            False,
            id="string-slashes-do-not-open-comment",
        ),
        pytest.param(
            "const x=flag?A+B:C;",
            "A B",
            False,
            id="ternary-is-not-query",
        ),
        pytest.param(
            "// chunk%ZZ+vendor",
            "chunk vendor",
            False,
            id="invalid-percent-comment",
        ),
    ],
)
def test_source_slice_form_plus_semantics_are_contextual(
    source: str,
    secret: str,
    must_mask: bool,
) -> None:
    data = source.encode("utf-8")
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))
    if must_mask:
        assert secret in unquote_plus(source, errors="strict")

    result = redact_source_slice_bytes_result(
        data,
        0,
        len(data),
        replacements,
        max_utf8_bytes=4_096,
    )

    if must_mask:
        assert REDACTED in result.text
        assert secret not in unquote_plus(result.text, errors="strict")
    else:
        assert result.text == source
    assert result.truncated is False


def test_source_transform_span_budget_accepts_exact_and_fails_closed_over() -> None:
    replacements = _SecretReplacementIndex((("A B", "[MASKED]"),))
    exact_source = "|".join("A%20B" for _ in range(4_096)).encode("ascii")
    crossing_source = exact_source + b"|A%20B"

    exact = redact_source_slice_bytes_result(
        exact_source,
        0,
        len(exact_source),
        replacements,
        max_utf8_bytes=64 * 1_024,
    )
    crossing = redact_source_slice_bytes_result(
        crossing_source,
        0,
        len(crossing_source),
        replacements,
        max_utf8_bytes=64 * 1_024,
    )

    assert exact.text != REDACTED
    assert exact.text.count(REDACTED) == 4_096
    assert exact.text.count("|") == 4_095
    assert exact.truncated is False
    assert crossing.text == REDACTED
    assert crossing.truncated is False


def test_source_transform_decode_work_budget_accepts_exact_and_fails_closed_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.mcp_server.privileged.redact as redact_module

    configured_limit = getattr(
        redact_module,
        "_MAX_SOURCE_TRANSFORM_DECODE_BYTES",
        None,
    )
    exact_source = b"left %61 right"
    crossing_source = exact_source + b"!"
    assert type(configured_limit) is int and configured_limit >= len(exact_source)
    monkeypatch.setattr(
        redact_module,
        "_MAX_SOURCE_TRANSFORM_DECODE_BYTES",
        len(exact_source),
    )
    replacements = _SecretReplacementIndex((("unrelated-secret", "[MASKED]"),))

    exact = redact_source_slice_bytes_result(
        exact_source,
        0,
        len(exact_source),
        replacements,
        max_utf8_bytes=128,
    )
    crossing = redact_source_slice_bytes_result(
        crossing_source,
        0,
        len(crossing_source),
        replacements,
        max_utf8_bytes=128,
    )

    assert exact.text == exact_source.decode("ascii")
    assert exact.truncated is False
    assert crossing.text == REDACTED
    assert crossing.truncated is False


def test_source_slice_rechecks_form_context_after_each_percent_decode() -> None:
    source = b"view%3DA%2BB"
    secret = "A B"
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))
    vulnerable_slice = source[7:12].decode("ascii")
    assert unquote_plus(unquote_plus(vulnerable_slice)) == secret

    result = redact_source_slice_bytes_result(
        source,
        7,
        12,
        replacements,
        max_utf8_bytes=128,
    )

    assert result.text == REDACTED
    assert result.truncated is False


def test_projected_secret_index_masks_nfkd_and_percent_encoded_nfkd_views() -> None:
    raw = "Prefix\u01c4Credential123"
    nfkd = unicodedata.normalize("NFKD", raw)
    assert nfkd != raw
    encoded_nfkd = quote(nfkd, safe="")
    report = Report(findings=[_secret_finding(raw, "[MASKED]")])
    replacements = _projector().replacements(report)
    assert isinstance(replacements, _SecretReplacementIndex)

    for source in (nfkd, encoded_nfkd):
        result = redact_source_slice_bytes_result(
            source.encode("utf-8"),
            0,
            len(source.encode("utf-8")),
            replacements,
            max_utf8_bytes=256,
        )

        assert result.text == REDACTED
        assert nfkd not in unquote(result.text)


def test_source_context_unknown_at_lookaround_start_fails_closed_for_known_plus_secret() -> None:
    secret = "Alpha Beta Credential 123"
    encoded = quote_plus(secret, safe="")
    source = f'const note="{"x" * 1_000} {encoded} suffix";'.encode("ascii")
    encoded_start = source.index(encoded.encode("ascii"))
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    result = redact_source_slice_bytes_result(
        source,
        encoded_start,
        encoded_start + len(encoded),
        replacements,
        max_utf8_bytes=128,
    )

    assert result.text == REDACTED


def test_scalar_and_source_clipping_repeat_semantic_form_closure() -> None:
    secret = "Alpha Beta! Credential123"
    encoded = quote_plus(secret, safe="")
    source = f"{encoded}/unsafe"
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))

    scalar = redact_scalar(
        source,
        replacements,
        max_length=len(encoded),
    )
    sliced = redact_source_slice_bytes_result(
        source.encode("ascii"),
        0,
        len(source),
        replacements,
        max_utf8_bytes=len(encoded) + 3,
    )

    assert scalar == REDACTED
    assert sliced.text == REDACTED
    assert sliced.truncated is True
    assert secret not in unquote_plus(scalar)
    assert secret not in unquote_plus(sliced.text)


def test_candidate_side_compatibility_normalization_masks_fullwidth_source_and_scalar() -> None:
    secret = "AlphaCredential123"
    fullwidth = "".join(
        chr(ord(character) + 0xFEE0)
        for character in secret
    )
    assert unicodedata.normalize("NFKC", fullwidth) == secret
    report = Report(findings=[_secret_finding(secret, "[MASKED]")])
    replacements = _projector().replacements(report)
    assert isinstance(replacements, _SecretReplacementIndex)
    encoded = fullwidth.encode("utf-8")

    scalar = redact_scalar(fullwidth, replacements, max_length=256)
    complete = redact_source_slice_bytes_result(
        encoded,
        0,
        len(encoded),
        replacements,
        max_utf8_bytes=256,
    )
    cut = redact_source_slice_bytes_result(
        encoded,
        0,
        len(encoded) // 2,
        replacements,
        max_utf8_bytes=256,
    )

    assert scalar == REDACTED
    assert complete.text == REDACTED
    assert cut.text == REDACTED


@pytest.mark.parametrize(
    ("secret", "source", "decode"),
    [
        pytest.param(
            "Alpha Beta Credential123",
            "\uff21\uff4c\uff50\uff48\uff41\uff0b\uff22\uff45\uff54\uff41\uff0b"
            "\uff23\uff52\uff45\uff44\uff45\uff4e\uff54\uff49\uff41\uff4c\uff11\uff12\uff13",
            lambda value: unquote_plus(unicodedata.normalize("NFKC", value)),
            id="normalize-then-form",
        ),
        pytest.param(
            "AlphaCredential123",
            _fullwidth_ascii(quote("AlphaCredential123", safe="")),
            lambda value: unquote(unicodedata.normalize("NFKC", value)),
            id="normalize-then-percent",
        ),
        pytest.param(
            "AlphaCredential123",
            quote(
                "\uff21\uff4c\uff50\uff48\uff41\uff23\uff52\uff45\uff44\uff45\uff4e"
                "\uff54\uff49\uff41\uff4c\uff11\uff12\uff13",
                safe="",
            ),
            lambda value: unicodedata.normalize("NFKC", unquote(value)),
            id="percent-then-normalize",
        ),
        pytest.param(
            "strassecredential123",
            "stra\u00dfecredential123",
            lambda value: value.casefold(),
            id="candidate-casefold",
        ),
    ],
)
def test_candidate_transform_frontier_composes_with_original_byte_provenance(
    secret: str,
    source: str,
    decode: Callable[[str], str],
) -> None:
    decoded = decode(source)
    assert decoded == secret
    report = Report(findings=[_secret_finding(secret, "[MASKED]")])
    replacements = _projector().replacements(report)
    assert isinstance(replacements, _SecretReplacementIndex)
    encoded = source.encode("utf-8")

    scalar = redact_scalar(source, replacements, max_length=1_024)
    complete = redact_source_slice_bytes_result(
        encoded,
        0,
        len(encoded),
        replacements,
        max_utf8_bytes=1_024,
    )
    cut = redact_source_slice_bytes_result(
        encoded,
        0,
        max(1, len(encoded) // 2),
        replacements,
        max_utf8_bytes=1_024,
    )

    assert scalar == REDACTED
    assert complete.text == REDACTED
    assert cut.text == REDACTED


@pytest.mark.parametrize(
    "source",
    [
        "https://x.test/?view=Alpha+Beta/Credential123",
        "view=Alpha+Beta/Credential123",
        '"view=Alpha+Beta/Credential123"',
    ],
)
def test_form_value_literal_slash_is_not_misclassified_as_uri_path(source: str) -> None:
    secret = "Alpha Beta/Credential123"
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))
    assert secret in unquote_plus(source)

    scalar = redact_scalar(source, replacements, max_length=1_024)
    sliced = redact_source_slice_bytes_result(
        source.encode("utf-8"),
        0,
        len(source.encode("utf-8")),
        replacements,
        max_utf8_bytes=1_024,
    )

    assert REDACTED in scalar
    assert REDACTED in sliced.text
    assert secret not in unquote_plus(scalar)
    assert secret not in unquote_plus(sliced.text)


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


def test_compatibility_percent_frontier_masks_every_disjoint_transport_byte() -> None:
    secret = "AlphaCredential123"
    compatibility = _mathematical_bold_ascii(secret)
    assert unicodedata.normalize("NFKC", compatibility) == secret
    transport = quote(quote(compatibility, safe=""), safe="").encode("ascii")
    replacements = build_semantic_secret_index(((secret, "[MASKED]"),))
    assert isinstance(replacements, _SecretReplacementIndex)
    assert len(transport) > 9 * len(secret.encode("utf-8"))

    rendered = [
        redact_source_slice_bytes_result(
            transport,
            offset,
            offset + 1,
            replacements,
            max_utf8_bytes=128,
        ).text
        for offset in range(len(transport))
    ]

    assert rendered
    assert all(part == REDACTED for part in rendered)
    reconstructed = "".join(rendered)
    assert secret not in unicodedata.normalize(
        "NFKC",
        _percent_decode_passes(reconstructed, 2),
    )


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


def test_userinfo_removal_cannot_reconstruct_a_secret_across_disjoint_slices() -> None:
    secret = "PRE https://host/path POST"
    source = b"PRE https://user:pass@host/path POST"
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))
    uri_start = source.index(b"https://")
    uri_end = source.index(b" POST")
    spans = ((0, uri_start), (uri_start, uri_end), (uri_end, len(source)))

    rendered = [
        redact_source_slice_bytes_result(
            source,
            start,
            end,
            replacements,
            max_utf8_bytes=1_024,
        ).text
        for start, end in spans
    ]

    assert REDACTED in "".join(rendered)
    assert secret not in "".join(rendered)


def test_max_artifact_source_redaction_avoids_observable_whole_artifact_searches() -> None:
    secret = "BoundedCredentialValue123456789"
    pattern_width = len(secret.encode("utf-8"))
    slice_length = 16 * 1_024
    utf8_slack = 8
    search_bound = slice_length + (2 * 9 * pattern_width) + utf8_slack
    transform_lookaround = max(
        36 * pattern_width,
        16_384 + pattern_width,
    ) + utf8_slack
    slice_bound = max(
        search_bound,
        slice_length + (2 * 16_384),
        slice_length + (2 * transform_lookaround),
    )
    slice_start = SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX // 2
    slice_end = slice_start + slice_length
    encoded = _percent_encode_all(_percent_encode_all(secret)).encode("ascii")
    buffer = bytearray(b"x") * SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
    buffer[slice_start:slice_end] = b"x" * slice_length
    left_start = slice_start - len(encoded) + 3
    right_start = slice_end - 3
    buffer[left_start : left_start + len(encoded)] = encoded
    buffer[right_start : right_start + len(encoded)] = encoded

    class SearchProbe(bytes):
        search_widths: list[int] = []
        slice_widths: list[int] = []

        def __contains__(self, value: object) -> bool:
            raise AssertionError(
                f"whole-artifact membership scan attempted for {value!r}"
            )

        def __getitem__(self, key: int | slice) -> int | bytes:
            if isinstance(key, slice):
                start, stop, step = key.indices(len(self))
                assert step == 1
                width = max(0, stop - start)
                self.slice_widths.append(width)
                assert width <= slice_bound
            return super().__getitem__(key)

        def find(
            self,
            sub: bytes,
            start: int = 0,
            end: int | None = None,
        ) -> int:
            resolved_end = len(self) if end is None else end
            width = max(0, resolved_end - start)
            self.search_widths.append(width)
            assert width <= search_bound
            return super().find(sub, start, resolved_end)

    data = SearchProbe(buffer)
    del buffer
    replacements = _SecretReplacementIndex(((secret, "[MASKED]"),))
    tracemalloc.start()
    try:
        result = redact_source_slice_bytes_result(
            data,
            slice_start,
            slice_end,
            replacements,
            max_utf8_bytes=32 * 1_024,
        )
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result.text.count(REDACTED) == 2
    assert result.truncated is False
    assert SearchProbe.search_widths == []
    assert SearchProbe.slice_widths
    assert max(SearchProbe.slice_widths) <= slice_bound
    assert peak < 16 * 1_024 * 1_024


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


@pytest.mark.parametrize(
    ("source", "secret", "mask", "max_utf8_bytes"),
    [
        (b"a" * 20, "aaaaaaa...", "é" * 10, 10),
        (b"abc", "..", "[MASKED]", 2),
    ],
)
def test_source_slice_final_match_uses_a_byte_safe_no_reclip_fallback(
    source: bytes,
    secret: str,
    mask: str,
    max_utf8_bytes: int,
) -> None:
    replacements = _SecretReplacementIndex(((secret, mask),))

    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        replacements,
        max_utf8_bytes=max_utf8_bytes,
    )

    assert result.text == ""
    assert result.truncated is True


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


def test_privileged_secret_pattern_count_accepts_the_exact_limit() -> None:
    patterns = _count_boundary_patterns()
    report = Report(
        findings=[
            _secret_finding(pattern, "*", index=index)
            for index, pattern in enumerate(patterns)
        ]
    )

    replacements = _projector().replacements(report)

    assert isinstance(replacements, _SecretReplacementIndex)
    assert len(replacements._patterns) == _PATTERN_LIMIT


def test_privileged_secret_pattern_count_rejects_one_over_without_omission() -> None:
    patterns = _count_boundary_patterns()
    canary = "privileged-count-overflow-secret"
    report = Report(
        findings=[
            _secret_finding(pattern, "*", index=index)
            for index, pattern in enumerate((*patterns, canary))
        ]
    )

    with pytest.raises(PrivilegedProjectionError) as raised:
        _projector().replacements(report)

    assert str(raised.value) == "privileged secret replacement budget exceeded"
    assert canary not in str(raised.value)


@pytest.mark.parametrize("extra_bytes", [0, 1])
def test_privileged_secret_pattern_bytes_enforce_exact_and_crossing_boundaries(
    extra_bytes: int,
) -> None:
    canary = "privileged-byte-budget-canary"
    mask = REDACTED
    raw = canary + (
        "a"
        * (
            _PATTERN_BYTE_LIMIT
            - len(canary.encode("utf-8"))
            - len(mask.encode("utf-8"))
            + extra_bytes
        )
    )
    report = Report(findings=[_secret_finding(raw, mask)])

    if extra_bytes == 0:
        replacements = _projector().replacements(report)
        assert isinstance(replacements, _SecretReplacementIndex)
        assert replacements._patterns == (raw,)
        assert replacements.pattern_bytes == _PATTERN_BYTE_LIMIT
        return

    with pytest.raises(PrivilegedProjectionError) as raised:
        _projector().replacements(report)
    assert str(raised.value) == "privileged secret replacement budget exceeded"
    assert canary not in str(raised.value)


@pytest.mark.asyncio
async def test_default_persisted_report_path_normalizes_masks_before_loading(
    tmp_path: Path,
) -> None:
    repository = JobRepository(tmp_path)
    job_path, owned = repository.prepare_job("job-1", "alice", create=True)
    assert owned is True and job_path is not None
    canary = "persisted-secret-canary"
    report = Report(
        id="report-1",
        job_id="job-1",
        findings=[_secret_finding(canary, "m" * 2_000)],
    )
    await FindingStore(job_path).store_report(report)

    loaded = await repository.get_report(
        "job-1",
        "alice",
        report_id="report-1",
    )

    assert loaded is not None
    assert loaded.findings[0].extracted_value != canary
    replacements = _projector().replacements(loaded)
    assert isinstance(replacements, _SecretReplacementIndex)
    assert replacements._patterns == (REDACTED,)
    assert replacements.pairs == ((REDACTED, ""),)
    assert canary not in repr(replacements.pairs)


def test_authenticated_protected_interval_masks_every_intersecting_one_byte_cut() -> None:
    source = rb'const key="\x41KIAABCDEFGHIJKLMNOP";'
    spelling = rb"\x41KIAABCDEFGHIJKLMNOP"
    interval_start = source.index(spelling)
    interval_end = interval_start + len(spelling)

    for offset in range(interval_start, interval_end):
        result = redact_source_slice_bytes_result(
            source,
            offset,
            offset + 1,
            (),
            max_utf8_bytes=64,
            protected_intervals=((interval_start, interval_end),),
        )

        assert result.text == REDACTED
        assert result.text != source[offset : offset + 1].decode("ascii")


@pytest.mark.parametrize(
    "intervals",
    [
        ((2, 6), (5, 7)),
        ((6, 8), (2, 4)),
        ((2, 4), (4, 6)),
        ((-1, 2),),
        ((2, 11),),
    ],
)
def test_malformed_protected_intervals_fail_closed(
    intervals: tuple[tuple[int, int], ...],
) -> None:
    result = redact_source_slice_bytes_result(
        b"0123456789",
        3,
        4,
        (),
        max_utf8_bytes=64,
        protected_intervals=intervals,
    )

    assert result.text == REDACTED


@pytest.mark.parametrize(
    "source",
    [
        rb'const key="\x41KIAABCDEFGHIJKLMNOP";',
        rb'const key="\u0041KIAABCDEFGHIJKLMNOP";',
        rb'const key="\u{41}KIAABCDEFGHIJKLMNOP";',
        rb'const key="\101KIAABCDEFGHIJKLMNOP";',
        b'const key="AKIAABCDEFGH\\\nIJKLMNOP";',
        rb"const key=`\x41KIAABCDEFGHIJKLMNOP`;",
    ],
)
def test_javascript_cooked_secret_spellings_use_fixed_source_marker(
    source: bytes,
) -> None:
    result = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        _SecretReplacementIndex(((_JS_ESCAPE_SECRET, "AKI*************MNOP"),)),
        max_utf8_bytes=1024,
    )

    assert REDACTED in result.text
    assert _JS_ESCAPE_SECRET not in result.text
    assert "AKI*************MNOP" not in result.text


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


def test_every_one_byte_js_escape_cut_is_semantically_non_reconstructable() -> None:
    source = rb'const key="\x41KIAABCDEFGHIJKLMNOP";'
    spelling = rb"\x41KIAABCDEFGHIJKLMNOP"
    start = source.index(spelling)
    end = start + len(spelling)
    replacements = _SecretReplacementIndex(((_JS_ESCAPE_SECRET, "[MASKED]"),))
    rendered = [
        redact_source_slice_bytes_result(
            source,
            offset,
            offset + 1,
            replacements,
            max_utf8_bytes=64,
        ).text
        for offset in range(start, end)
    ]

    assert all(value == REDACTED for value in rendered)
    decoded = decode_js_string_literal(f'"{"".join(rendered)}"')
    assert _JS_ESCAPE_SECRET not in decoded.value
