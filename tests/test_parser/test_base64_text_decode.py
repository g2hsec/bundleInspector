import base64

import pytest

from bundleInspector.parser.static_intrinsics import decode_base64_text


@pytest.mark.parametrize("urlsafe", [False, True])
@pytest.mark.parametrize("padding", [False, True])
def test_decodes_printable_unicode_and_mime_lines(urlsafe, padding):
    plain = "\ufeff한글과 😀 문장입니다.\r\n"
    encode = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    value = encode(plain.encode()).decode()
    if not padding:
        value = value.rstrip("=")
    result = decode_base64_text(value[:7] + "\r\n" + value[7:])
    assert result.status == "resolved"
    assert result.value == plain.lstrip("\ufeff")


@pytest.mark.parametrize(
    "value",
    [
        "c2FtcGxl====",
        "c2=FtcGxl",
        "c2Ftc",
        "aa+/aa-_",
        "/////w==",
        base64.b64encode(b"abc\x00def").decode(),
        base64.b64encode("abc\u0085def".encode()).decode(),
    ],
)
def test_invalid_and_binary_are_distinct_from_budget_loss(value):
    assert decode_base64_text(value).status == "invalid"
    assert decode_base64_text("c2FtcGxl", max_input_chars=7).status == "input_limit"
    assert decode_base64_text("c2FtcGxl", max_output_bytes=5).status == "output_limit"
