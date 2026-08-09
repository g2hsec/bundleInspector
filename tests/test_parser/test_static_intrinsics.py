"""Browser-compatible, bounded static intrinsic evaluation contracts."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import Protocol, cast

import pytest

from bundleInspector.parser.static_intrinsics import (
    BrowserAtobDecode,
    decode_browser_atob,
)


class _UncheckedAtob(Protocol):
    def __call__(
        self,
        value: object,
        *,
        max_input_chars: object,
        max_output_chars: object,
    ) -> BrowserAtobDecode: ...


_unchecked_atob = cast(_UncheckedAtob, decode_browser_atob)


@pytest.mark.parametrize(
    ("encoded", "decoded"),
    [
        ("", ""),
        ("YQ==", "a"),
        ("YQ", "a"),
        ("YWI=", "ab"),
        ("YWI", "ab"),
        ("Y W\nJ\tj", "abc"),
        ("/w==", "\xff"),
        ("AA==", "\x00"),
    ],
)
def test_browser_atob_resolves_forgiving_base64_and_latin1(
    encoded: str,
    decoded: str,
) -> None:
    result = decode_browser_atob(encoded)

    assert result == BrowserAtobDecode("resolved", decoded)
    assert result.resolved


@pytest.mark.parametrize(
    "encoded",
    [
        "A",
        "YQ=",
        "Y===",
        "YWJjZA=",
        "AA=A",
        "====",
        "_-",
        "\u00e9",
    ],
)
def test_browser_atob_rejects_non_browser_base64(encoded: str) -> None:
    result = decode_browser_atob(encoded)

    assert result.status == "invalid"
    assert not result.resolved
    assert result.value == ""


def test_browser_atob_limits_raw_input_and_decoded_output_independently() -> None:
    assert decode_browser_atob("Y Q==", max_input_chars=4).status == "input_limit"
    assert decode_browser_atob("YQ==", max_input_chars=4).value == "a"
    assert decode_browser_atob("YWI=", max_output_chars=1).status == "output_limit"
    assert decode_browser_atob("YWI=", max_output_chars=2).value == "ab"


@pytest.mark.parametrize(
    ("value", "input_limit", "output_limit"),
    [
        (b"YQ==", 4, 1),
        ("YQ==", True, 1),
        ("YQ==", 4, 1.5),
        ("YQ==", -1, 1),
        ("YQ==", 4, -1),
    ],
)
def test_browser_atob_rejects_invalid_types_and_limits(
    value: object,
    input_limit: object,
    output_limit: object,
) -> None:
    error = TypeError if type(value) is not str else ValueError
    with pytest.raises(error):
        _unchecked_atob(
            value,
            max_input_chars=input_limit,
            max_output_chars=output_limit,
        )


def test_browser_atob_result_is_immutable_and_repr_hides_decoded_value() -> None:
    result = decode_browser_atob("c2Vuc2l0aXZl")

    assert result.value == "sensitive"
    assert "sensitive" not in repr(result)
    attribute = "value"
    with pytest.raises(FrozenInstanceError):
        setattr(result, attribute, "changed")
