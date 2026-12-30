"""Loop-header worklist and HTTP-path authority for the Endpoint detector."""

from __future__ import annotations

import ast as python_ast
import base64
import copy
import functools
import gzip
import hashlib
import hmac
import json
import lzma
import os
import subprocess
import sys
import tempfile
import zlib
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.storage.models import FunctionCall

# zlib-ng (``zlib.ZLIBNG_VERSION``, linked by CPython 3.14's Windows builds) encodes DEFLATE
# differently from stock zlib. Kept local rather than imported from ``tests.fixtures``: worker
# processes execute this file by path, where the ``tests`` package may not be importable.
_ZLIB_NG = hasattr(zlib, "ZLIBNG_VERSION")

_PREFIX = 'const endpoint=atob("L2FwaS9hZG1pbi1leHBvcnQ=");'
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED = "/api/admin-export"
_DEAD = "/api/dead"
_SOURCE_DIGEST = "B93D443030919465B5B0B983D017D512084DB611BFAC20EED231BEEFF5EB978E"
# Re-frozen 2026-12-14: the expected rows gain the additive `request_reconstruction` of
# `fetch(endpoint)` (modify_plan F02 §14.2, `_RECONSTRUCTION`). In 32 of the 40 cases only that
# metadata changes; work counts and body activations are unchanged, and all 40 engine snapshots
# still equal their expected rows (previous digest 364A4930...7D97).
# Re-frozen 2026-12-28: a URL known without an absolute URL is written as its value
# (`/api/admin-export`) where the reconstruction wrote the name `{{endpoint}}`; nothing else
# changes in any case (previous digest CF1566B5...8D74).
_EXPECTED_SEMANTIC_DIGEST = "2C282216F95BEAC45BEB7AB2FF490ED1C07BD46EB5829A7E81F6AC8A31A901E0"
_CURRENT_SEMANTIC_DIGEST = "D1660150E0D6435A7F10F597B49793B915B2C224A590279499A4F09E13C55441"
_NODE_TRACE_DIGEST = "A9FA42AC2462DA33F4D7FA127A85E50F955E11416942D01993095CBAA462F6BD"
_NODE_CASE_DIGEST = "F4AA32DF4994FAD03A4115FFBE6DFCDE539A499290D8ABE081DD80A19D368C53"
_LT_D1C4_SEED_B64 = (
    "/Td6WFoAAArh+wyhAgAhARwAAAAQz1jM4Hn+C8hdAD2IiCd0KFilKkfMFiSKU5s8rdyHMA9wqQD4UMy/dfpT3ixbTM8Y542c"
    "ukyP0FfJ3QD/IMeMHJTC7OEPoJ5kzAMQUqj0tNrJQFdbF2e4CJqORNseXnlAU7fARXAXUyPO89WqhyajQYgr+rdFDIiPyq3I"
    "OTCyNayQBei3QK1w5T3VkjQIg0aAOpNue29TO1hWX8TUElgRw/KHV7DzAn92auZozj70+GONMbJQ0R93YeCcteZheGep6gyD"
    "FAJwPzI0UnYHFRIhUS0pGuIl17SfmlBOHoUMSt81Wxx3ArVY6IbN5iKWYve8YODlabt5HSALZyRA1PcaufTxwbS/GUO5HMGN"
    "6T/AvRw8Qjj6xxiYl8Umn48MWsTQUhF3f3Gc4pF83+3BEuOiJxtuiKnlgNTzTaTbbGgdwgOEHErg7gNgj7S37YTfHmZqdfT2"
    "5EQDu/6umVpUdqbxiuKB2CJIEjcdqou/WrQv0X/j+CHzQ4leWXW+sdPsd1PcZIdktJx4NX37qH4DTOfBHB4nuDF36uFsJKYG"
    "XgzDpFgOIiUF43wQPnVSDc231lJxy2MnMuBdjF4vnl5UvRjk4f/fJxyhA02gnV4+5VroeOMVLRle56LOB1QAsqaRdAkXscNv"
    "RMw8w4fowvM+Gt0D4wKsIp0Y4q/y/61hqvG1cU8eV/w7VEZHyP2Lntx8SYXoZaFNsB4t68p0uhjQvNNXz5NFRj1PNMscR01B"
    "+Z40+7zYRDxRJDPz7xcAdKdDjlqSz3TwAcLoY+ZHIaUe4VeB0ei2XKubkf7/OLHxWYVEkKBNoTEQEZcFR+T8x0vBfN7KDFo0"
    "qwcCfthkFyg8QrDON/uJV58mB8vDyqa+bMYAcCZQP632XASZyYEps3cQ+daPQy5P9/CypKWHBYnBG19WXNdtKmyFlgzrxA3n"
    "rAlMytuOEASyGuc9h0AKhog2KvFsEYT37KTpvjVUonHA1lFTYAosoSXmzAjjhEo+NRsjeGc4vBL/ynRB6HS0tHwC3ZLL4hAV"
    "ZmzQxTnpvbmnb3Er8+BqKQlif72oysZt9GgOKkzobV3HpscB+BJIQZG4DrKYvCDPe4YE7gBUCr4F5+mWB6CzPWxaevNJd2RP"
    "W2tQr9YVCl6uEkPBx6mscy+xHnIHdSyBJ7Fb+Kts3ilsYow3MjR1fFpKOo1l1gHLk3rRo7Y+lb8wVKF8AdpfdDEoE/Cwa9l1"
    "lSmsJrnm9ixUttYJmCz918iBGxHpCaSGb1rS22bj1UTQiVHZY8D80yTI62VJ2MMzXfQMeUqfVHDL/w9ksqSKwpt8YPTn+0nY"
    "yubQ6bqx1+oGBEgy8gfNoGbBa1JWlZvT0viHm11bgL2gtlsXK2m8G5NDvM5hVBP/Bl5fj90X9V40vRAqtvdcNW3wwbDdPF2t"
    "t3obx2oDMhJ3cEjSlwo4k3hL6PLdg7UTTepiunL1tuYa5EpOZ/ZWmaiJnmmuMHCX+ECZ5AE6vEz37rghj6SmFIhevvTqluan"
    "sjSU1H9AYaQRdXN9t7LtSMwWZQm3Y4s/LHXZHPlLcAU9woKZGUMyokFaMeB3KWDQG/zCzXf3G7MxzNUDNEARSfeTUeP1Qgza"
    "v5C3H1LsRzL9ofNvfoT9k2HZid7gcq/WHkbhhyQVpHNXhfpyQQF+3mKweETw5BTth7S3t4r1XFdgFCqrIJ90XIHLSoiAMbAB"
    "lQli1Jgj4Cfqb2enNB2bvFJIK7yy5QhpEwceiAZxAfB9cQ0IcS4Xphx7c29YkFgVpdg5y1d/L1ewz9umRI7hN6YWEvdRmjyP"
    "8ns02telXHkjEUb66gh9SqXwCLsfeZRFlxNw/+KQmI0X3mG2wpagyJ49X51YROK54yCCm2vxsh8DGSkcna1bA6V49NTfgOAg"
    "sRSqZlr/Do7ZyNiOQrnITL5FTfViduVRlM0HdrUX/rdSgn8PUoWAG8abMVow0tK4PxCVOuKNsWGOUirj9XKyiTj65zR5Fjyn"
    "BiHltxivqilGnlfdT78loj5RSnI8BNrZ142vGCV/spClXDPg9PeYjAFEoZoU9hu7H5yrb7LdmDcHDXVk5mSaLzPEpdIJQB2Q"
    "v0tJf/+qvPx5ukFX6kuOk5lp9WvHbVA0t1zF8HufETjjHJ2V7tQdcqDFxxNRTGM0u+6GdhU0dNia5eeazr3WKl+nQ0aAIyLO"
    "TMfVDusiRBWGDcHKK6MzLaf/5z4q+ucD9tWItm0E3T/V3V2zrU6Bp1wvb9COnUpmp66IJuYqloiBAzaydiBR8rkPXWvzV3q9"
    "TE16ZnCMNj96xQ+kimg82zIe2mCPJ/fV8/tV7SQwO/qamqKUf/oLx7is+ONY+PMmckRJDQ3u1IItDWGlD4fEB+MFCjAMbPXt"
    "vee6Eln3XkMg9ZSmo7sO8dk9oFlDMQIt+6AVVqpx7xoGwNctUyXcNF4KZfVGqplCvpTYGS/WuKRcZyPIQ9DGVdxgcvm3MgxW"
    "XNp5YAjdqr/4wCKhTH1DFADtWRUTQ+G6FiQekLmKAVXw1OTkswWvdBmgAG0GHm4xgfHZH40z05NN8UoNtBqyvHFu2Z5+dM/H"
    "MecYLusqZsHmMJ1lDVeSnfLgLWrsxjzE1Wwh8AdKNQh9bbcQMcCiPv7dq1HVlU95scCL8bJbxmLUMWIXcpLI0258PKbDqDAy"
    "3Yn7SI8Ms8MCRp6o/ZYD6+waZu9XimprUAxHl+HkWjpqjnplVHKQgKRxFtZ7R1TmcdmliAPg3CVkG5UO2Y5AxuYy31sHLMXI"
    "1ZMT9CQRLCUGq8ZhkWYKQYrzQajYHsA79PSG+vhNE3ewPFl2WUWba3acDdA4VB1chrSyEpXZbFK9CnjYiNAiivS/ih475Ngg"
    "7h+8c7wunQh0CNrPTUsZlaFO4R8XI8F5DUfRza1k2tNkZiKmJsnv8oK2XC6ofxRnMjoi4cX4PaIgi6kcaQaHqR2FQt47/pyS"
    "xcwgxp8vKg+YMRVREFO8L5xoSkZlVj0klTn1dut93Y4w0IdBmB4hKjQLxza6G90S+m4UUWlLjEGUi7sNvPbi3k/JMJP8fRex"
    "tOdjswcl9jja0FwWljx9i2/wXI1E9j3n4pFPysRxHXXgyZ7oYKrIC7w9KYFOblKEoFlK202YV28NTokP3PjUCwaKt5j7yvsx"
    "U3vrHM4csXapR7y2c+g5ALRhZ4De6VW2cd/4LA4KZK0jYpbV+R2IC3F1I1yq3fVtbuhrRzJPGcj8j0XnbekBREIHXOA/xi0O"
    "g+aJ08wLwcKPDALznI8h3oFjR52Pgzk/STCcCykXhSjdZqiJjzmbpG3nyNvwJpOWRBBXvUrullTIgxHE2yVI2GkYMT7tcnc3"
    "veiDJd+GZoHmk2Ajs+gO/v8yGFeUCGOBlPYHF/xdL7Zdcd6ynwQwEz69ro4qJDFIqsDKlCAcTCz1H03+0+TSoAWDSMaNid6+"
    "64YOFUR3FJIFlopDFsTLPz2IglnWVoYCWa9+KJ5SiTpzeLAj1EuMUsQeMMX8PoWpa22Tf3vT4SmmzJ23X2avmCVInW0drwG+"
    "yidmXdwO8TtyM9ESi22lYNmNs5CQXbQMTFqYHuKV5WD/wHASewW3vwfMuD45KRKbdmdYyamWfY/45Hqi0Najr5WeBHFv/dY/"
    "prJcvrEIqIlBpRs0VXsz6LJOm1geyJh0/v1Pvb/lDxDcY8pH6BCo5lbs1fepxbDEDWS48mFRb8slwHx6WX7D292nultp5SvE"
    "mUPwh+ysXJwgX7I7qO+hyR7c/3WCr2OicnfmfD23PaJxvCpe7jRTb66p2YrgQvl9bnqTbUH0TgR6Ua/F4oliM7q4wApyJzNO"
    "Qp40orGtaZCHOExiuxugW7dMYCUxYF7QV23Gn4Ugnf3qODak0UXNvMTJARrZ5cldkiyy+RdOrz71Loy81+60LL7pDSq4FU7M"
    "jhF0/xUl53EzF79FE04sg5Yz3LFMJ8O4ZlQ1TUJcyyJkum+ulwwtHUqJHTrs1TfhSbeGnLID8Cq76sAss3WPuxhfgJhMmPrb"
    "mPh1zxcRMOBq1Wl0SWSckPbYXFUN/gAAMmz8AiS2xOlh28/7Bs5RlZq+KO3IjF3elpa4feOJhTgAAfwX//MBABS8WQO26d8c"
    "AgAAAAAKWVo="
)
_LT_D1C4_SEED_B64_SHA256 = "99B92D07E3373F3FECDB1DC3172A10A7B48BD9D8150E466A18A397940278AD4E"
_LT_D1C4_XZ_SHA256 = "FDD9F49E227CD9D02A2B6EB02720BF408CCEADAEB668866A078D70B539ED4BC8"
_LT_D1C4_JSON_SHA256 = "326CFC0224B6C4E961DBCFFB06CE51959ABE28EDC88C5DDE9696B87DE3898538"
_LT_D1C4_FORM_ORDER = (
    "raw",
    "repr",
    "json-inner",
    "slash-json-inner",
    "unicode-lower",
    "unicode-upper",
    "byte-escape-lower",
    "byte-escape-upper",
    "utf8-hex-lower",
    "utf8-hex-upper",
    "base64",
)
_LT_D1C4_FIRST_OWNER_COUNTS = (85, 85, 40, 8, 85, 85, 85, 85, 85, 85, 84)
_LT_D1C4_TRANSPORT_ORDER = ("source", "argv", "environment", "stdout", "stderr")
_LT_D1C4_OUTPUT_METADATA = (
    (
        "representations",
        272_085,
        "3F0995BD0635EA39E050934BCC13E79479FE43170FE2060440B58FEDCE5FED70",
        19_629,
        "459B1E5F8110AD5FBBDD3FF37A832B349568C995AE3D9E6620709876456EE353",
        26_172,
        "E831790FF701F86C2A0C71C3C48AC71EFEEBDDDF78A42D054CC78ADFD45C8D26",
    ),
    (
        "token_manifest",
        11_773,
        "4F86FAEF75C65A1489E220DA31E4D15D16C289154E08F657A994739CEB11AFA7",
        6_664,
        "161BEDAEE53B5CBDF2DE55C35BE6495FDC372CF30B34E979C960C74C53DF6906",
        8_888,
        "F6914160AC1FBBDC343EE528052A1219F50BD165C3EE2C8091D0F851942137A8",
    ),
    (
        "transport_matrix",
        85_151,
        "95F201E066C68CC472E12E6164CC362B1DF62749B181672FD96828BF70675074",
        34_347,
        "9C6C072AB75787A9918406E060112B67822691758324F444D89E1944322AD279",
        45_796,
        "448C99939A2C469014564DA4F17DA49F5A2A547A92F459E89091613680D15D53",
    ),
    (
        "child_source",
        1_857,
        "ABB92D2FC785CD53D2959561BEC21096558A0BF2EE0F89D7DEDA487460A23EC4",
        586,
        "087EDEF35C2FEDCF05152E5B0FD0DA5BD7ED75EF0CD03B41B01964143964A4C8",
        784,
        "403C8A0905B980CA4C958EC30B8525E6935072ABBF68E1E13C4219845E131EE7",
    ),
    (
        "ast_manifest",
        555,
        "3C4DFDC084CA23CCAA90599EB2E74A5B71BEAC06B907D73093A479E3CECB1D87",
        189,
        "7D11B1A701A7AACA202C663E092E72B55F1FAB63CF0818CABF5408B6D3AD045E",
        252,
        "36C5A81BB2D252E636A1884708EF716DE5FE74CA6E205F8F6BF919A8A249CCC2",
    ),
)

_NodeKey = tuple[str, int, int]


def _http_path(count: int) -> str:
    return "\n".join(
        [
            _PREFIX,
            "let marker=-1;",
            "outer:while(true){",
            "switch(globalThis.pick){",
            *[
                f"case {index}:marker={index};fetch(endpoint);break outer;"
                for index in range(count - 1)
            ],
            f"default:marker={count - 1};fetch(endpoint);break outer;",
            "}",
            "}",
        ]
    )


def _materialize(source_spec: object) -> str:
    try:
        if type(source_spec) is not tuple or len(source_spec) != 2:
            return ""
        kind, value = cast(tuple[object, object], source_spec)
        if type(kind) is not str:
            return ""
        if kind == "tail":
            if type(value) is not str or not cast(str, value).isascii():
                return ""
            source = _PREFIX + cast(str, value)
        elif kind == "http_path":
            if type(value) is not int or not 1 <= cast(int, value) <= 64:
                return ""
            source = _http_path(cast(int, value))
        else:
            return ""
        if len(source.encode("utf-8")) > 4_096:
            return ""
        return source
    except BaseException:
        return ""


@dataclass(frozen=True, slots=True, repr=False)
class _Case:
    case_id: str
    family: str
    source_spec: tuple[str, object]
    source_bytes: int
    source_sha256: str
    expected_location: tuple[int, int] | None
    expected_occurrences: int
    expected_event_limit: int | None
    current_semantic_status: str
    node_profile: str
    admitted_body_activations: tuple[int, ...] | None

    @property
    def source(self) -> str:
        return _materialize(self.source_spec)

    def __repr__(self) -> str:
        return "_Case(<opaque>)"


_CASES = (
    _Case(
        "lt-w01-while-false-preserves-successor",
        "while",
        ("tail", '\nwhile(false){fetch("/api/dead")}\nfetch(endpoint);'),
        98,
        "B5669C04A44F5D151D1ED8229564A8D31A91019517AD130BDBE85F569DC3140B",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-w02-while-one-backedge-control",
        "while",
        ("tail", "\nlet i=0;while(i<1){i++}\nfetch(endpoint);"),
        89,
        "DDA3B3BB1D1A9F3F82944A9FBF7EE6B8120205C93EADC3B07D4CD56DC26575D0",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-w03-while-two-backedges",
        "while",
        ("tail", "\nlet i=0;while(i<2){i++}\nfetch(endpoint);"),
        89,
        "6B5FD4286E7D3DE37F1FAB1EB0485D1A387A8D1B377E21A4FB1D6FD70AE677E8",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-w04-while-state-backedge",
        "while",
        ("tail", "\nlet keep=true;while(keep){keep=false}\nfetch(endpoint);"),
        103,
        "6ED0FEA7677F12948C441C6791FD60B01774EC7B57A3541AAED540F66336C912",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-w05-while-unknown-stable-cycle",
        "while",
        ("tail", "\nwhile(globalThis.flag){void endpoint}\nfetch(endpoint);"),
        103,
        "7B53DFA34AB3FF2DC13C6DDE3ACAA6808D2B0605072BEE0B781D26A44F75BFAD",
        (3, 0),
        1,
        None,
        "PASS",
        "flag-false-then-true",
        None,
    ),
    _Case(
        "lt-w06-while-true-no-successor",
        "while",
        ("tail", "\nwhile(true){}\nfetch(endpoint);"),
        79,
        "738F0B5DF22CF69F3CE4C4E570A74A92A584F6CAA0604C9D3E1B2C35AC21BD6E",
        None,
        0,
        None,
        "PASS",
        "timeout-zero",
        None,
    ),
    _Case(
        "lt-w07-while-true-break-successor",
        "while",
        ("tail", "\nwhile(true){break}\nfetch(endpoint);"),
        84,
        "26283D2B6462695FC099EBA1F39DB3140341DFEE0F9320A4A4886601C58BD6AF",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-w08-fetch-before-infinite-while",
        "while",
        ("tail", "\nfetch(endpoint);\nwhile(true){}"),
        79,
        "42A8349ACCDDA356D5325CBB77F903FAFFB5735F9B36DC16FC131E846F8177E5",
        (2, 0),
        1,
        None,
        "PASS",
        "timeout-one",
        None,
    ),
    _Case(
        "lt-f01-for-false-preserves-successor",
        "for",
        ("tail", '\nfor(let i=0;i<0;i++){fetch("/api/dead")}\nfetch(endpoint);'),
        106,
        "CA7E7FBACD92517A470CE300B030570E0B7EB7D71EA0139DD47A47F342A5DA0D",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-f02-for-one-backedge-control",
        "for",
        ("tail", "\nfor(let i=0;i<1;i++){}\nfetch(endpoint);"),
        88,
        "5D6E77CC7D3FCDBAE1CAE7E19AC2BA2E6F434322878169C930EFF9DF5939F70E",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-f03-for-two-backedges",
        "for",
        ("tail", "\nfor(let i=0;i<2;i++){}\nfetch(endpoint);"),
        88,
        "10B0CC9CDF7B7B79247104B5B9188125C64C2C8D21920BFF559D7816292C1C2D",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-f04-for-continue-runs-update",
        "for",
        ("tail", "\nfor(let i=0;i<2;i++){continue}\nfetch(endpoint);"),
        96,
        "4793A4604C52349BBE7751E8825FFCB923748F3BAA64EE6E786E6622FC323D0A",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-f05-for-update-throw-caught",
        "for",
        (
            "tail",
            "\nfunction boom(){throw 0}\ntry{for(let i=0;i<2;(i++,boom())){}}catch{}\nfetch(endpoint);",
        ),
        134,
        "1D963C77E006A1174C7F0B6EC472E6DE9E4B150472925F0154F8A9D801FA408F",
        (4, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-f06-nested-labeled-break",
        "for",
        ("tail", "\nouter:for(;;){for(;;){break outer}}\nfetch(endpoint);"),
        101,
        "FA4C2995DAC0A2CF11179C355F2DA339DDDE2C81AC33C501240A56291494132F",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-f07-nested-labeled-continue",
        "for",
        ("tail", "\nouter:for(let i=0;i<2;i++){for(;;){continue outer}}\nfetch(endpoint);"),
        117,
        "91EA7D9E0ACE71646977DAA03A63FA38876DB682BA4D92B1B2021CC151CFAD2B",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-d01-do-while-false-control",
        "do",
        ("tail", "\ndo{}while(false)\nfetch(endpoint);"),
        82,
        "48BFDAD77E05CA1E23E2FEC50AE1B5543ED62CDCDF6CF3FA4B66BE22B93C3484",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-d02-do-while-two-backedges",
        "do",
        ("tail", "\nlet i=0;do{i++}while(i<2)\nfetch(endpoint);"),
        91,
        "2241E18A43E48B0556631CEFE4F7576C55BBBCBF3FD285FF0F5D6C6B3E21053D",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-d03-do-continue-runs-test",
        "do",
        ("tail", "\nlet i=0;do{i++;continue}while(i<2)\nfetch(endpoint);"),
        100,
        "555729E4BAEE1B0B467653E9C6AD14B96FE395341FE7ED70C8ADD0254F127891",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        None,
    ),
    _Case(
        "lt-d04-do-break-skips-test-http",
        "do",
        ("tail", '\ndo{break}while((fetch("/api/dead"),true))\nfetch(endpoint);'),
        107,
        "356D2C21EE29A67104950F464901C53F4DFD03D516FB85B8C91C5464FDA9EDE2",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-d05-do-throw-skips-test-caught",
        "do",
        ("tail", '\ntry{do{throw 0}while(fetch("/api/dead"))}catch{}\nfetch(endpoint);'),
        114,
        "CB478553CBC760137E95AA75BCBDDEFF359971F05DDAC597B5A18CD19C5EF4ED",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-a01-while-throw-caught-successor",
        "abrupt",
        ("tail", "\ntry{while(true){throw 0}}catch{}\nfetch(endpoint);"),
        98,
        "18B57ABA9A66C292412259E462DA270892BBC949E21B5C8CCE8FF816E437CC81",
        (3, 0),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-a02-finally-runs-on-loop-throw",
        "abrupt",
        ("tail", "\ntry{while(true){throw 0}}finally{fetch(endpoint)}"),
        98,
        "280353BAEAFA4C80C8B9F1823AE98106DFC4A7697D65326E7DD92B551F7D8C21",
        (2, 33),
        1,
        None,
        "PASS",
        "throw-one",
        None,
    ),
    _Case(
        "lt-a03-finally-throw-kills-successor",
        "abrupt",
        ("tail", "\ntry{while(true){break}}finally{throw 0}\nfetch(endpoint);"),
        105,
        "DD97FD525A2CEAE30E292C52524401ECF4BB46CED0AB41B28C91B415E8BF0E9F",
        None,
        0,
        None,
        "PASS",
        "throw-zero",
        None,
    ),
    _Case(
        "lt-a04-return-finally-fetches",
        "abrupt",
        (
            "tail",
            '\nfunction run(){try{while(true){return}}finally{fetch(endpoint)}fetch("/api/dead")}\nrun();',
        ),
        138,
        "5FA7C88ED1C3F25573EC476E46C8F3D0AECE84185C3EEC6B5460F4674469040B",
        (2, 47),
        1,
        None,
        "PASS",
        "default",
        None,
    ),
    _Case(
        "lt-a05-return-kills-loop-tail",
        "abrupt",
        ("tail", "\nfunction run(){while(true){return}fetch(endpoint)}\nrun();"),
        106,
        "4D68F2D8085B648AD7F19C1B5FF7077747ADF9F212008570FCFB052CB3FB496E",
        None,
        0,
        None,
        "PASS",
        "normal-zero",
        None,
    ),
    _Case(
        "lt-s01-for-unknown-stable-cycle",
        "stable",
        ("tail", "\nfor(;globalThis.flag;){void endpoint}\nfetch(endpoint);"),
        103,
        "2EA65363067055A71ACDE6A1B4B950EA0BC3BEC4712644CE13F37984C7D292E8",
        (3, 0),
        1,
        None,
        "PASS",
        "flag-false-then-true",
        None,
    ),
    _Case(
        "lt-s02-do-unknown-stable-cycle",
        "stable",
        ("tail", "\ndo{void endpoint}while(globalThis.flag)\nfetch(endpoint);"),
        105,
        "DDB3C739D9482C37EB56C8F6A6BD0A4F2739FBCD172C73BBA0DD9E91BA0FD468",
        (3, 0),
        1,
        None,
        "PASS",
        "flag-false-then-true",
        None,
    ),
    _Case(
        "lt-r01-while-three-http-occurrences",
        "repeat",
        ("tail", "\nlet i=0;while(i++<3){fetch(endpoint)}"),
        86,
        "18D280D9A25CA593AE95E1FDD6E042EE3CBCF77E209B390E982ADFBDC4637744",
        (2, 21),
        3,
        None,
        "FAIL",
        "normal-three",
        (3,),
    ),
    _Case(
        "lt-r02-for-three-http-occurrences",
        "repeat",
        ("tail", "\nfor(let i=0;i<3;i++){fetch(endpoint)}"),
        86,
        "95D7C27E8DE4446BA365EE11307543B605A751C002E9087C59E14EFE20292E07",
        (2, 21),
        3,
        None,
        "FAIL",
        "normal-three",
        (3,),
    ),
    _Case(
        "lt-r03-do-three-http-occurrences",
        "repeat",
        ("tail", "\nlet i=0;do{fetch(endpoint)}while(++i<3)"),
        88,
        "D811427D176DA4A8CC24EC8AE4EB744B8CD3C8B07821838BDA7B55CF01C83DAC",
        (2, 11),
        3,
        None,
        "FAIL",
        "normal-three",
        (3,),
    ),
    _Case(
        "lt-m01-while-monotone-64",
        "monotone",
        ("tail", "\nlet i=0;while(i<64){i++}\nfetch(endpoint);"),
        90,
        "16437BBA1A10EE203133BB4C0B1521123502B1D77ACB50FB0C24FD2F4D5A4162",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        (64,),
    ),
    _Case(
        "lt-m02-while-monotone-65",
        "monotone",
        ("tail", "\nlet i=0;while(i<65){i++}\nfetch(endpoint);"),
        90,
        "B320CC7CA28221371593D6B81538278AE552DE8095973CAD06C793134526CF7D",
        (3, 0),
        1,
        64,
        "FAIL",
        "default",
        (64,),
    ),
    _Case(
        "lt-m03-for-monotone-64",
        "monotone",
        ("tail", "\nfor(let i=0;i<64;i++){}\nfetch(endpoint);"),
        89,
        "628CE6CB2DB81FA9F54B10796EB5E67FBB8E14014D9DF60F14A5A8896A8D6F87",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        (64,),
    ),
    _Case(
        "lt-m04-for-monotone-65",
        "monotone",
        ("tail", "\nfor(let i=0;i<65;i++){}\nfetch(endpoint);"),
        89,
        "E211DACCD0D7E78F691C67D55CF3F5273B24FE24EFBE2FC611E56372536ABB1D",
        (3, 0),
        1,
        64,
        "FAIL",
        "default",
        (64,),
    ),
    _Case(
        "lt-m05-do-monotone-64",
        "monotone",
        ("tail", "\nlet i=0;do{i++}while(i<64)\nfetch(endpoint);"),
        92,
        "4201096F88543FC7EF78D138DCF5B1074F1A3CFBCC63C21124C9A65959DE634A",
        (3, 0),
        1,
        None,
        "FAIL",
        "default",
        (64,),
    ),
    _Case(
        "lt-m06-do-monotone-65",
        "monotone",
        ("tail", "\nlet i=0;do{i++}while(i<65)\nfetch(endpoint);"),
        92,
        "D0C172B9CCDB87D9C95390FE6A30FD3D0BE49DDCACA6CADA9B232F98D56F0180",
        (3, 0),
        1,
        64,
        "FAIL",
        "default",
        (64,),
    ),
    _Case(
        "lt-m07-cap-widening-no-fabricated-successor",
        "monotone",
        (
            "tail",
            '\nlet i=0;while(i<65){i++}\nfetch(endpoint);\nlet keep=true,j=0;while(keep){j++}\nfetch("/api/dead");',
        ),
        145,
        "23C51EED2D4093A01F8F30BCA9BECE0DC293ED49B1BE596B99E854C9FA24F377",
        (3, 0),
        1,
        64,
        "FAIL",
        "timeout-one",
        (64, 64),
    ),
    _Case(
        "lt-p01-loop-http-path-exact-32",
        "path",
        ("http_path", 32),
        1595,
        "5FE72845717666B7A89828CFD974DFE8D474167AABEF40BF39931567DC2CEE6E",
        (5, 16),
        32,
        None,
        "FAIL",
        "path-32",
        None,
    ),
    _Case(
        "lt-p02-loop-http-path-over-33",
        "path",
        ("http_path", 33),
        1642,
        "0082A46F3F8F7B4DE13996F089278FCAC9727CC7F689D0BEDC0F99C91F88BEF8",
        (5, 16),
        33,
        32,
        "PASS",
        "path-33",
        None,
    ),
    _Case(
        "lt-b01-three-loop-kinds-cap-singleton",
        "budget",
        (
            "tail",
            "\nlet i=0;while(i<65){i++}\nfor(let j=0;j<65;j++){}\nlet k=0;do{k++}while(k<65)\nfetch(endpoint);",
        ),
        141,
        "9839140CCDC3FB61E45F66C42F9E5EABF418F6B627155E5879117EBD82E8A2F1",
        (5, 0),
        1,
        64,
        "FAIL",
        "default",
        (64, 64, 64),
    ),
)

_STABLE_BOUNDED_IDS = frozenset(
    {
        "lt-w05-while-unknown-stable-cycle",
        "lt-w06-while-true-no-successor",
        "lt-w08-fetch-before-infinite-while",
        "lt-s01-for-unknown-stable-cycle",
        "lt-s02-do-unknown-stable-cycle",
    }
)
_DEAD_CONTROL_IDS = frozenset(
    {
        "lt-w01-while-false-preserves-successor",
        "lt-f01-for-false-preserves-successor",
        "lt-d04-do-break-skips-test-http",
        "lt-d05-do-throw-skips-test-caught",
        "lt-a04-return-finally-fetches",
        "lt-m07-cap-widening-no-fabricated-successor",
    }
)
_PARAM_IDS = tuple(f"case-{index:02d}" for index in range(len(_CASES)))
_PRIVATE_FAILURE_TOKENS = (
    *[case.case_id for case in _CASES],
    *[case.source for case in _CASES],
    _ENCODED,
    _DECODED,
    _DEAD,
    "fixture.js",
    "fixture-hash",
)
_ADMITTED_BODY_PROFILES = tuple(
    (index, case.admitted_body_activations)
    for index, case in enumerate(_CASES)
    if case.admitted_body_activations is not None
)
_ZERO_DIGEST = "0" * 64
_BODY_ACTIVATION_CARDINALITIES = tuple(
    3 if index == 39 else 2 if index in {13, 14, 36} else 1 for index in range(40)
)


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _forbidden_representations(value: str) -> tuple[str, ...]:
    encoded = value.encode("utf-8")
    json_inner = json.dumps(value, ensure_ascii=True)[1:-1]
    return tuple(
        dict.fromkeys(
            (
                value,
                repr(value),
                json_inner,
                json_inner.replace("/", "\\/"),
                "".join(f"\\u{ord(character):04x}" for character in value),
                "".join(f"\\u{ord(character):04X}" for character in value),
                "".join(f"\\x{ord(character):02x}" for character in value),
                "".join(f"\\x{ord(character):02X}" for character in value),
                encoded.hex(),
                encoded.hex().upper(),
                base64.b64encode(encoded).decode("ascii"),
            )
        )
    )


_PRIVATE_FAILURE_REPRESENTATIONS = tuple(
    dict.fromkeys(
        representation
        for forbidden in _PRIVATE_FAILURE_TOKENS
        for representation in _forbidden_representations(forbidden)
        if representation
    )
)


def _text_is_private(value: object, *, byte_limit: int) -> bool:
    if type(value) is not str:
        return False
    text = cast(str, value)
    try:
        if len(text.encode("utf-8")) > byte_limit:
            return False
        for representation in _PRIVATE_FAILURE_REPRESENTATIONS:
            if representation in text:
                return False
    except BaseException:
        return False
    return True


def _recursively_private_json(value: object) -> bool:
    pending = [value]
    visited: set[int] = set()
    remaining = 4_096
    while pending:
        remaining -= 1
        if remaining < 0:
            return False
        current = pending.pop()
        if type(current) is str:
            if not _text_is_private(current, byte_limit=4_096):
                return False
            continue
        if current is None or type(current) in {bool, int}:
            continue
        if type(current) not in {dict, list}:
            return False
        identity = id(current)
        if identity in visited:
            return False
        visited.add(identity)
        if type(current) is dict:
            mapping = cast(dict[object, object], current)
            if len(mapping) > 256 or any(type(key) is not str for key in mapping):
                return False
            for key, nested in mapping.items():
                pending.append(key)
                pending.append(nested)
        else:
            sequence = cast(list[object], current)
            if len(sequence) > 256:
                return False
            pending.extend(sequence)
    return True


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest().upper()


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789ABCDEF" for character in value)
    )


def _path_sites(count: int) -> tuple[tuple[int, int], ...]:
    return tuple(
        (line, 16 if index < 10 else 18) for index, line in enumerate(range(5, 5 + count - 1))
    ) + ((4 + count, 18),)


_PUBLIC: list[dict[str, Any]] = [
    {
        "decoded_value": _DECODED,
        "line": 1,
        "column": 20,
        "expression_range": [15, 47],
        "result_expression_ranges": [[15, 47]],
        "source_start": 20,
        "source_end": 46,
        "composed": False,
        "source_file_hash": "fixture-hash",
    }
]
_CONTRACT: dict[str, Any] = {
    "method": "GET",
    "url": _DECODED,
    "headers": {},
    "auth": None,
    "query_params": {},
    "body": {"kind": "none", "shape": {}, "raw_preview": None},
    "content_type": None,
    "confidence": "high",
    "notes": [],
}
# modify_plan F02 §14.2 (README §4.2): the additive request reconstruction of `fetch(endpoint)`.
_RECONSTRUCTION: dict[str, Any] = {
    "version": 1,
    "method": {"value": "GET", "source": "default"},
    "url": {
        "template": "/api/admin-export",
        "parts": [{"kind": "literal", "text": "/api/admin-export"}],
        "resolution": "page_relative",
        "variants": [],
        "variants_truncated": False,
        "absolute": [],
        "absolute_total": 0,
    },
    "query": [],
    "headers": [],
    "body": {"kind": "none", "text": None, "source": "literal", "variants": [], "truncated": False},
    "placeholders": [],
    "options": {"credentials": None, "mode": None, "cache": None, "redirect": None},
    "confidence": {"method": "high", "url": "high", "headers": "high", "body": "high"},
    "analysis_assumptions": [],
    "limits": {"query_truncated": False, "headers_truncated": False, "placeholders_truncated": False},
}


def _expected_row(
    location: tuple[int, int],
    call_sites: tuple[tuple[int, int], ...],
    source: str,
) -> dict[str, object]:
    line, column = location
    lines = source.splitlines(keepends=True)
    argument_sources = []
    for call_line, call_column in call_sites:
        start = sum(len(text) for text in lines[:call_line - 1]) + call_column
        assert source[start:start + len("fetch(endpoint)")] == "fetch(endpoint)"
        argument_sources.append([call_line, call_column, start + 6, start + 14])
    return {
        "rule_id": "endpoint-detector",
        "category": "endpoint",
        "severity": "info",
        "confidence": "high",
        "title": "API Endpoint: GET /api/admin-export",
        "description": "HTTP GET call to /api/admin-export",
        "extracted_value": _DECODED,
        "value_type": "api_endpoint",
        "line": line,
        "column": column,
        "ast_node_type": "CallExpression",
        "tags": ["http", "get"],
        "metadata": {
            "method": "GET",
            "function": "fetch",
            "base_url": "",
            "request_contract": _CONTRACT,
            "request_contract_variants": [_CONTRACT],
            "call_sites": [list(site) for site in call_sites],
            "url_argument_sources": argument_sources,
            "method_flip": ["POST", "PUT", "PATCH", "DELETE"],
            "methods_observed": ["GET"],
            "request_reconstruction": _RECONSTRUCTION,
        },
        "snippet_line": None,
    }


def _expected_occurrence(location: tuple[int, int]) -> dict[str, object]:
    line, column = location
    return {
        "name": "fetch",
        "full_name": "fetch",
        "line": line,
        "column": column,
        "kind": "fetch",
        "provenance": "global_fetch",
        "url": _DECODED,
        "url_confidence": "high",
    }


def _expected_event(limit: int) -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": limit,
    }


def _expected_snapshot(case: _Case) -> dict[str, object]:
    location = case.expected_location
    if location is None:
        call_sites: tuple[tuple[int, int], ...] = ()
        rows: list[dict[str, object]] = []
        occurrences: list[dict[str, object]] = []
    elif case.family == "path":
        count = cast(int, case.source_spec[1])
        call_sites = _path_sites(count)
        rows = [_expected_row(location, call_sites, case.source)]
        occurrences = [_expected_occurrence(site) for site in call_sites]
    else:
        call_sites = (location,)
        rows = [_expected_row(location, call_sites, case.source)]
        occurrences = [_expected_occurrence(location) for _ in range(case.expected_occurrences)]
    events = (
        [] if case.expected_event_limit is None else [_expected_event(case.expected_event_limit)]
    )
    if case.case_id in {
        "lt-w05-while-unknown-stable-cycle", "lt-s01-for-unknown-stable-cycle",
        "lt-s02-do-unknown-stable-cycle", "lt-p01-loop-http-path-exact-32",
        "lt-p02-loop-http-path-over-33",
    }:
        # The sealed source reads an ambient property before acquiring fetch.
        # A getter may replace it, even when its returned branch value is exact.
        rows, occurrences = [], []
        events = [{**_expected_event(0), "reason": "ambient_property_read_unresolved"}]
        if case.family == "path":
            events.append(_expected_event(32))
    return {
        "public": copy.deepcopy(_PUBLIC),
        "rows": rows,
        "occurrences": occurrences,
        "events": events,
    }


def _node_key(node: object) -> _NodeKey | None:
    if not isinstance(node, dict):
        return None
    node_type = node.get("type")
    node_range = node.get("range")
    if (
        not isinstance(node_type, str)
        or not isinstance(node_range, list)
        or len(node_range) != 2
        or type(node_range[0]) is not int
        or type(node_range[1]) is not int
    ):
        return None
    return node_type, node_range[0], node_range[1]


@dataclass(frozen=True, slots=True)
class _LoopKeys:
    statement_work: frozenset[_NodeKey]
    expression_work: frozenset[_NodeKey]
    bodies: tuple[_NodeKey, ...]


def _loop_keys(ast: dict[str, Any]) -> _LoopKeys:
    pending: list[object] = [ast]
    loops: list[dict[str, Any]] = []
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            if current.get("type") in {"WhileStatement", "ForStatement", "DoWhileStatement"}:
                loops.append(current)
            pending.extend(reversed(tuple(current.values())))
        elif isinstance(current, list):
            pending.extend(reversed(current))
    loops.sort(key=lambda node: cast(list[int], node["range"])[0])

    statements: set[_NodeKey] = set()
    expressions: set[_NodeKey] = set()
    bodies: list[_NodeKey] = []
    for loop in loops:
        body_key = _node_key(loop.get("body"))
        if body_key is None:
            return _LoopKeys(frozenset(), frozenset(), ())
        statements.add(body_key)
        bodies.append(body_key)
        for field in ("test", "update"):
            expression_key = _node_key(loop.get(field))
            if expression_key is not None:
                expressions.add(expression_key)
    return _LoopKeys(frozenset(statements), frozenset(expressions), tuple(bodies))


def _normalize_occurrence(call: FunctionCall, info: dict[str, Any]) -> dict[str, object]:
    return {
        "name": call.name,
        "full_name": call.full_name,
        "line": int(call.line or 0),
        "column": int(call.column or 0),
        "kind": info.get("kind"),
        "provenance": info.get("provenance"),
        "url": info.get("url"),
        "url_confidence": info.get("url_confidence"),
    }


class _InstrumentedEndpointDetector(EndpointDetector):
    def __init__(self, loop_keys: _LoopKeys) -> None:
        super().__init__()
        self._lt_statement_work = loop_keys.statement_work
        self._lt_expression_work = loop_keys.expression_work
        self._lt_body_indexes = {key: index for index, key in enumerate(loop_keys.bodies)}
        self.lt_work = 0
        self.lt_body_activations = [0 for _ in loop_keys.bodies]
        self.lt_occurrences: tuple[dict[str, object], ...] = ()

    def _build_http_provenance(
        self,
        ast: dict[str, Any],
        constants: dict[str, str],
        bool_constants: dict[str, bool],
        function_returns: dict[str, dict[str, Any]],
    ) -> tuple[
        dict[tuple[int, int], dict[str, Any]],
        list[tuple[FunctionCall, dict[str, Any]]],
    ]:
        call_info, occurrences = super()._build_http_provenance(
            ast,
            constants,
            bool_constants,
            function_returns,
        )
        self.lt_occurrences = tuple(_normalize_occurrence(call, info) for call, info in occurrences)
        return call_info, occurrences

    def _flow_visit_result(
        self,
        node: Any,
        env: list[dict[str, dict[str, Any]]],
        flow: dict[str, Any],
        *,
        depth: int,
        attached_labels: frozenset[str] = frozenset(),
    ) -> endpoints_module._FlowStatementEvaluation:
        key = _node_key(node)
        if key in self._lt_statement_work:
            self.lt_work += 1
            body_index = self._lt_body_indexes.get(cast(_NodeKey, key))
            if body_index is not None:
                self.lt_body_activations[body_index] += 1
        return super()._flow_visit_result(
            node,
            env,
            flow,
            depth=depth,
            attached_labels=attached_labels,
        )

    def _flow_eval_expr_result(
        self,
        node: Any,
        env: list[dict[str, dict[str, Any]]],
        flow: dict[str, Any],
        *,
        depth: int,
    ) -> endpoints_module._FlowExpressionEvaluation:
        if _node_key(node) in self._lt_expression_work:
            self.lt_work += 1
        return super()._flow_eval_expr_result(node, env, flow, depth=depth)


def _enum_value(value: object) -> object:
    enum_value = getattr(value, "value", None)
    return enum_value if isinstance(enum_value, str) else value


def _public_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in metadata.items()
        if not (isinstance(key, str) and key.startswith("\0"))
    }


def _result_snapshot(result: RuleResult) -> dict[str, object]:
    return {
        "rule_id": result.rule_id,
        "category": _enum_value(result.category),
        "severity": _enum_value(result.severity),
        "confidence": _enum_value(result.confidence),
        "title": result.title,
        "description": result.description,
        "extracted_value": result.extracted_value,
        "value_type": result.value_type,
        "line": result.line,
        "column": result.column,
        "ast_node_type": result.ast_node_type,
        "tags": result.tags,
        "metadata": _public_metadata(result.metadata),
        "snippet_line": result.snippet_line,
    }


@dataclass(frozen=True, slots=True, repr=False)
class _Observation:
    snapshot: dict[str, object]
    semantic_sha256: str
    work: int
    body_activations: tuple[int, ...]

    def __repr__(self) -> str:
        return "_Observation(<opaque>)"


def _observe_sensitive(source: str) -> _Observation:
    try:
        if type(source) is not str:
            return _invalid_observation()
        parsed = parse_js(source)
        if not parsed.success or parsed.partial or parsed.ast is None:
            return _invalid_observation()
        if not isinstance(parsed.ast, dict):
            return _invalid_observation()
        ast = cast(dict[str, Any], parsed.ast)
        ir = build_ir(ast, "fixture.js", "fixture-hash")
        context = AnalysisContext(
            file_url="fixture.js",
            file_hash="fixture-hash",
            source_content=source,
        )
        public = public_static_analysis(ir, context)
        public_snapshot = [
            {
                "decoded_value": candidate.decoded_value,
                "line": candidate.line,
                "column": candidate.column,
                "expression_range": candidate.expression_range,
                "result_expression_ranges": candidate.result_expression_ranges,
                "source_start": candidate.source_start,
                "source_end": candidate.source_end,
                "composed": candidate.composed,
                "source_file_hash": candidate.source_file_hash,
            }
            for candidate in public.atob_candidates
        ]
        detector = _InstrumentedEndpointDetector(_loop_keys(ast))
        rows = [
            _result_snapshot(result)
            for result in detector.match(ir, context)
            if result.value_type == "api_endpoint"
        ]
        raw_events = context.metadata.get("analysis_incomplete", [])
        if not isinstance(raw_events, list) or not all(
            isinstance(event, dict) for event in raw_events
        ):
            return _invalid_observation()
        snapshot = {
            "public": public_snapshot,
            "rows": rows,
            "occurrences": list(detector.lt_occurrences),
            "events": [dict(event) for event in raw_events],
        }
        normalized = cast(dict[str, object], json.loads(_canonical_bytes(snapshot)))
        return _Observation(
            snapshot=normalized,
            semantic_sha256=_sha256(normalized),
            work=detector.lt_work,
            body_activations=tuple(detector.lt_body_activations),
        )
    except BaseException:
        return _invalid_observation()


def _invalid_observation() -> _Observation:
    return _Observation(
        snapshot={},
        semantic_sha256=_ZERO_DIGEST,
        work=0,
        body_activations=(),
    )


def _observe(source: str) -> _Observation:
    try:
        return _observe_sensitive(source)
    except BaseException:
        return _invalid_observation()


@dataclass(frozen=True, slots=True)
class _SnapshotPrivacyObservation:
    dead_control_clean: bool
    events_private: bool


def _snapshot_privacy(
    case: _Case,
    observation: _Observation,
) -> _SnapshotPrivacyObservation:
    try:
        snapshot_bytes = _canonical_bytes(observation.snapshot)
        dead_control_clean = (
            case.case_id not in _DEAD_CONTROL_IDS or _DEAD.encode("ascii") not in snapshot_bytes
        )
        event_bytes = _canonical_bytes(observation.snapshot["events"])
        events_private = all(
            forbidden.encode("ascii") not in event_bytes
            for forbidden in (case.case_id, case.source, _ENCODED, _DECODED)
        )
        return _SnapshotPrivacyObservation(
            dead_control_clean=dead_control_clean,
            events_private=events_private,
        )
    except BaseException:
        return _SnapshotPrivacyObservation(
            dead_control_clean=False,
            events_private=False,
        )


def _semantic_aggregate(case_hashes: list[str]) -> str:
    preimage = [
        [case.case_id, case_hash] for case, case_hash in zip(_CASES, case_hashes, strict=True)
    ]
    return (
        hashlib.sha256(json.dumps(preimage, separators=(",", ":")).encode("ascii"))
        .hexdigest()
        .upper()
    )


def _expected_request(count: int = 1) -> list[list[object]]:
    return [["GET", _DECODED, []] for _ in range(count)]


def _expected_node_trace(case: _Case) -> list[list[object]]:
    profile = case.node_profile
    if type(profile) is not str:
        return []
    if profile == "default":
        return [[[], "normal", _expected_request()]]
    if profile == "flag-false-then-true":
        return [
            [[["flag", False]], "normal", _expected_request()],
            [[["flag", True]], "timeout", []],
        ]
    if profile in {"timeout-zero", "timeout-one"}:
        count = 1 if profile.endswith("one") else 0
        return [[[], "timeout", _expected_request(count)]]
    if profile in {"throw-zero", "throw-one"}:
        count = 1 if profile.endswith("one") else 0
        return [[[], "throw", _expected_request(count)]]
    if profile in {"normal-zero", "normal-three"}:
        count = 3 if profile.endswith("three") else 0
        return [[[], "normal", _expected_request(count)]]
    if not profile.startswith("path-"):
        return []
    try:
        count = int(profile.removeprefix("path-"))
    except (TypeError, ValueError):
        return []
    if not 1 <= count <= 64:
        return []
    return [[[["pick", value]], "normal", _expected_request()] for value in (*range(count - 1), -1)]


def _node_full_digest(traces: list[list[list[object]]]) -> str:
    preimage = [[case.case_id, trace] for case, trace in zip(_CASES, traces, strict=True)]
    return (
        hashlib.sha256(json.dumps(preimage, separators=(",", ":")).encode("ascii"))
        .hexdigest()
        .upper()
    )


def _node_case_digest(traces: list[list[list[object]]]) -> str:
    preimage: list[list[str]] = []
    for case, trace in zip(_CASES, traces, strict=True):
        status_and_requests = [[scenario[1], scenario[2]] for scenario in trace]
        preimage.append([case.case_id, _sha256(status_and_requests)])
    return (
        hashlib.sha256(json.dumps(preimage, separators=(",", ":")).encode("ascii"))
        .hexdigest()
        .upper()
    )


_NODE_WORKER = r"""
const crypto = require("node:crypto");
const fs = require("node:fs");
const vm = require("node:vm");

let digest = "0".repeat(64);
let exitCode = 0;
try {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  const source = payload[0];
  const scenarios = payload[1];
  const traces = [];
  for (const globals of scenarios) {
    const requests = [];
    const sandbox = {
      atob: value => Buffer.from(String(value), "base64").toString("binary"),
      fetch: url => {
        requests.push(["GET", String(url), []]);
        return Promise.resolve();
      },
    };
    Object.assign(sandbox, Object.fromEntries(globals));
    let status = "normal";
    try {
      vm.runInNewContext(source, sandbox, {timeout: 250});
    } catch (error) {
      status = error && error.code === "ERR_SCRIPT_EXECUTION_TIMEOUT" ? "timeout" : "throw";
    }
    traces.push([globals, status, requests]);
  }
  digest = crypto.createHash("sha256").update(JSON.stringify(traces), "utf8").digest("hex").toUpperCase();
} catch {
  exitCode = 1;
}
process.stdout.write(digest);
process.exitCode = exitCode;
"""


@dataclass(frozen=True, slots=True)
class _NodeDigestObservation:
    command_private: bool
    process_completed: bool
    timed_out: bool
    exception_free: bool
    returncode_ok: bool
    stderr_empty: bool
    stdout_bytes: int
    stdout_is_digest: bool
    digest: str


def _failed_node_observation(
    *,
    command_private: bool,
    timed_out: bool,
) -> _NodeDigestObservation:
    return _NodeDigestObservation(
        command_private=command_private,
        process_completed=False,
        timed_out=timed_out,
        exception_free=False,
        returncode_ok=False,
        stderr_empty=False,
        stdout_bytes=0,
        stdout_is_digest=False,
        digest=_ZERO_DIGEST,
    )


def _fresh_node_digest(case: _Case) -> _NodeDigestObservation:
    scenarios = [scenario[0] for scenario in _expected_node_trace(case)]
    payload = json.dumps([case.source, scenarios], separators=(",", ":"))
    command = ["node", "-e", _NODE_WORKER]
    command_is_private = all(
        forbidden not in argument for argument in command for forbidden in _PRIVATE_FAILURE_TOKENS
    )
    try:
        completed = subprocess.run(
            command,
            input=payload,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        return _failed_node_observation(
            command_private=command_is_private,
            timed_out=True,
        )
    except Exception:
        return _failed_node_observation(
            command_private=command_is_private,
            timed_out=False,
        )

    try:
        stderr_empty = isinstance(completed.stderr, str) and not completed.stderr
        stdout_is_text = isinstance(completed.stdout, str)
        stdout_bytes = min(len(completed.stdout.encode("utf-8")), 4_097) if stdout_is_text else 0
        stdout_is_digest = stdout_is_text and _is_digest(completed.stdout)
        digest = completed.stdout if stdout_is_digest else _ZERO_DIGEST
        return _NodeDigestObservation(
            command_private=command_is_private,
            process_completed=True,
            timed_out=False,
            exception_free=True,
            returncode_ok=completed.returncode == 0,
            stderr_empty=stderr_empty,
            stdout_bytes=stdout_bytes,
            stdout_is_digest=stdout_is_digest,
            digest=digest,
        )
    except Exception:
        return _failed_node_observation(
            command_private=command_is_private,
            timed_out=False,
        )


def _summary(observation: _Observation) -> list[object]:
    return [
        observation.semantic_sha256,
        observation.work,
        list(observation.body_activations),
    ]


def _evaluate_order(cases: tuple[_Case, ...]) -> dict[str, list[object]]:
    return {case.case_id: _summary(_observe(case.source)) for case in cases}


@dataclass(frozen=True, slots=True)
class _OrderedSummaryAuthority:
    structure_valid: bool
    hashes_valid: bool
    work_bounded: bool
    stable_work_bounded: bool
    body_values_valid: bool
    semantic_digest: str
    admitted_body_profiles_match: bool
    target_body_profiles_accepted: bool


def _invalid_ordered_summary_authority() -> _OrderedSummaryAuthority:
    return _OrderedSummaryAuthority(
        structure_valid=False,
        hashes_valid=False,
        work_bounded=False,
        stable_work_bounded=False,
        body_values_valid=False,
        semantic_digest=_ZERO_DIGEST,
        admitted_body_profiles_match=False,
        target_body_profiles_accepted=False,
    )


def _ordered_summary_authority(value: object) -> _OrderedSummaryAuthority:
    try:
        if not isinstance(value, list) or len(value) != len(_CASES):
            return _invalid_ordered_summary_authority()
        summaries: list[list[object]] = []
        for summary in value:
            if not isinstance(summary, list) or len(summary) != 3:
                return _invalid_ordered_summary_authority()
            summaries.append(summary)

        hashes_valid = all(_is_digest(summary[0]) for summary in summaries)
        work_bounded = all(
            type(summary[1]) is int and 0 < cast(int, summary[1]) <= 4_096 for summary in summaries
        )
        stable_work_bounded = all(
            case.case_id not in _STABLE_BOUNDED_IDS
            or (type(summary[1]) is int and 0 < cast(int, summary[1]) <= 8)
            for case, summary in zip(_CASES, summaries, strict=True)
        )
        body_values_valid = all(
            isinstance(summary[2], list)
            and all(type(count) is int for count in cast(list[object], summary[2]))
            for summary in summaries
        )
        semantic_digest = (
            _semantic_aggregate([cast(str, summary[0]) for summary in summaries])
            if hashes_valid
            else _ZERO_DIGEST
        )
        admitted_body_profiles_match = (
            len(_ADMITTED_BODY_PROFILES) == 11
            and body_values_valid
            and all(
                tuple(cast(list[int], summaries[index][2])) == expected
                for index, expected in _ADMITTED_BODY_PROFILES
            )
        )
        target_body_profiles_accepted = (
            semantic_digest != _EXPECTED_SEMANTIC_DIGEST or admitted_body_profiles_match
        )
        return _OrderedSummaryAuthority(
            structure_valid=True,
            hashes_valid=hashes_valid,
            work_bounded=work_bounded,
            stable_work_bounded=stable_work_bounded,
            body_values_valid=body_values_valid,
            semantic_digest=semantic_digest,
            admitted_body_profiles_match=admitted_body_profiles_match,
            target_body_profiles_accepted=target_body_profiles_accepted,
        )
    except Exception:
        return _invalid_ordered_summary_authority()


@dataclass(frozen=True, slots=True)
class _DeterminismObservation:
    evaluation_completed: bool
    exception_free: bool
    forward_repeat_equal: bool
    forward_reverse_equal: bool
    ordered: _OrderedSummaryAuthority


def _failed_determinism_observation() -> _DeterminismObservation:
    return _DeterminismObservation(
        evaluation_completed=False,
        exception_free=False,
        forward_repeat_equal=False,
        forward_reverse_equal=False,
        ordered=_invalid_ordered_summary_authority(),
    )


def _determinism_from_orders(
    forward: object,
    repeated: object,
    reverse: object,
) -> _DeterminismObservation:
    try:
        if (
            not isinstance(forward, dict)
            or not isinstance(repeated, dict)
            or not isinstance(reverse, dict)
        ):
            return _failed_determinism_observation()
        ordered = [forward[case.case_id] for case in _CASES]
        repeated_equal = hmac.compare_digest(
            _canonical_bytes(repeated),
            _canonical_bytes(forward),
        )
        reverse_equal = hmac.compare_digest(
            _canonical_bytes(reverse),
            _canonical_bytes(forward),
        )
        return _DeterminismObservation(
            evaluation_completed=True,
            exception_free=True,
            forward_repeat_equal=repeated_equal,
            forward_reverse_equal=reverse_equal,
            ordered=_ordered_summary_authority(ordered),
        )
    except Exception:
        return _failed_determinism_observation()


def _observe_determinism() -> _DeterminismObservation:
    try:
        forward = _evaluate_order(_CASES)
        repeated = _evaluate_order(_CASES)
        reverse = _evaluate_order(tuple(reversed(_CASES)))
    except Exception:
        return _failed_determinism_observation()
    return _determinism_from_orders(forward, repeated, reverse)


def _worker_payload(payload: object) -> dict[str, object]:
    invalid = {
        "completed": 0,
        "forward": [],
        "repeat_equal": False,
        "reverse_equal": False,
        "bounded": False,
    }
    if payload != {"orders": ["forward", "repeat", "reverse"], "version": 1}:
        return invalid
    try:
        forward = _evaluate_order(_CASES)
        repeated = _evaluate_order(_CASES)
        reverse = _evaluate_order(tuple(reversed(_CASES)))
    except BaseException:
        return invalid
    ordered = [forward[case.case_id] for case in _CASES]
    bounded = all(
        type(summary[1]) is int and 0 < cast(int, summary[1]) <= 4_096 for summary in ordered
    )
    return {
        "completed": len(_CASES) * 3,
        "forward": ordered,
        "repeat_equal": repeated == forward,
        "reverse_equal": reverse == forward,
        "bounded": bounded,
    }


_PYTHON_WORKER = r"""
import json
import runpy
import sys

try:
    namespace = runpy.run_path(sys.argv[1])
    result = namespace["_worker_payload"](json.load(sys.stdin))
except BaseException:
    result = {
        "completed": 0,
        "forward": [],
        "repeat_equal": False,
        "reverse_equal": False,
        "bounded": False,
    }
sys.stdout.write(json.dumps(
    result,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
    allow_nan=False,
))
"""


_CLEAN_WORKER_KEYS = frozenset({"bounded", "completed", "forward", "repeat_equal", "reverse_equal"})


def _clean_worker_schema_valid(value: object) -> bool:
    if type(value) is not dict:
        return False
    mapping = cast(dict[str, object], value)
    if frozenset(mapping) != _CLEAN_WORKER_KEYS:
        return False
    if type(mapping["completed"]) is not int:
        return False
    if any(type(mapping[key]) is not bool for key in ("bounded", "repeat_equal", "reverse_equal")):
        return False
    forward = mapping["forward"]
    if type(forward) is not list or len(forward) != len(_CASES):
        return False
    for summary, body_cardinality in zip(
        cast(list[object], forward),
        _BODY_ACTIVATION_CARDINALITIES,
        strict=True,
    ):
        if type(summary) is not list or len(cast(list[object], summary)) != 3:
            return False
        semantic_digest, work, body_activations = cast(list[object], summary)
        if type(semantic_digest) is not str or not _is_digest(semantic_digest):
            return False
        if type(work) is not int or not 0 < cast(int, work) <= 4_096:
            return False
        if type(body_activations) is not list or len(body_activations) != body_cardinality:
            return False
        if not all(
            type(count) is int and 0 <= cast(int, count) <= 64
            for count in cast(list[object], body_activations)
        ):
            return False
    return True


@dataclass(frozen=True, slots=True)
class _CleanWorkerObservation:
    command_private: bool
    process_completed: bool
    timed_out: bool
    exception_free: bool
    returncode_ok: bool
    stderr_empty: bool
    stdout_bytes: int
    stdout_bounded: bool
    output_private: bool
    json_parsed: bool
    json_is_object: bool
    schema_valid: bool
    completed_exactly: bool
    repeat_equal: bool
    reverse_equal: bool
    worker_bounded: bool
    ordered: _OrderedSummaryAuthority


def _failed_clean_worker_observation(
    *,
    command_private: bool,
    timed_out: bool,
) -> _CleanWorkerObservation:
    return _CleanWorkerObservation(
        command_private=command_private,
        process_completed=False,
        timed_out=timed_out,
        exception_free=False,
        returncode_ok=False,
        stderr_empty=False,
        stdout_bytes=0,
        stdout_bounded=False,
        output_private=False,
        json_parsed=False,
        json_is_object=False,
        schema_valid=False,
        completed_exactly=False,
        repeat_equal=False,
        reverse_equal=False,
        worker_bounded=False,
        ordered=_invalid_ordered_summary_authority(),
    )


def _clean_worker_from_result(
    result: object,
    *,
    command_private: bool = True,
    process_completed: bool = True,
    returncode_ok: bool = True,
    stderr_empty: bool = True,
    stdout_bytes: int = 0,
    stdout_bounded: bool = True,
    output_private: bool = True,
) -> _CleanWorkerObservation:
    try:
        json_is_object = type(result) is dict
        recursively_private = _recursively_private_json(result)
        schema_valid = recursively_private and _clean_worker_schema_valid(result)
        if not json_is_object:
            return _CleanWorkerObservation(
                command_private=command_private,
                process_completed=process_completed,
                timed_out=False,
                exception_free=True,
                returncode_ok=returncode_ok,
                stderr_empty=stderr_empty,
                stdout_bytes=stdout_bytes,
                stdout_bounded=stdout_bounded,
                output_private=output_private and recursively_private,
                json_parsed=True,
                json_is_object=False,
                schema_valid=False,
                completed_exactly=False,
                repeat_equal=False,
                reverse_equal=False,
                worker_bounded=False,
                ordered=_invalid_ordered_summary_authority(),
            )
        mapping = cast(dict[str, object], result)
        return _CleanWorkerObservation(
            command_private=command_private,
            process_completed=process_completed,
            timed_out=False,
            exception_free=True,
            returncode_ok=returncode_ok,
            stderr_empty=stderr_empty,
            stdout_bytes=stdout_bytes,
            stdout_bounded=stdout_bounded,
            output_private=output_private and recursively_private,
            json_parsed=True,
            json_is_object=True,
            schema_valid=schema_valid,
            completed_exactly=schema_valid and mapping["completed"] == 120,
            repeat_equal=schema_valid and mapping["repeat_equal"] is True,
            reverse_equal=schema_valid and mapping["reverse_equal"] is True,
            worker_bounded=schema_valid and mapping["bounded"] is True,
            ordered=(
                _ordered_summary_authority(mapping["forward"])
                if schema_valid
                else _invalid_ordered_summary_authority()
            ),
        )
    except Exception:
        return _failed_clean_worker_observation(
            command_private=command_private,
            timed_out=False,
        )


# The clean worker used to be bounded by a 15 s launch budget; one launch takes 5-11 s on an idle
# machine and several times longer with every core saturated, so the budget failed without any
# regression. A launch now only has a hang guard, and _observe_worker_work() proves the worker's
# work bounded by counting it instead of timing it.
_WORKER_HANG_GUARD_SECONDS = 600
# The two privacy probes run a child pytest on a probe file; their 15 s / 30 s limits were hang
# guards that a saturated machine exceeded (pytest start-up alone). They prove privacy through the
# child's exact output, never through its duration.
_PROBE_HANG_GUARD_SECONDS = 600
# Counted production calls (tests/fixtures/wpbf_counted_work.py) one observation may spend: linear in
# its source bytes and in its loop-statement work (the instrumented worklist counter `lt_work`),
# plus a fixed allowance for the parse/IR/detector pipeline. Measured maxima: about 1,400 calls per
# source byte, 6,400 per unit of loop-statement work and 72,000 for the smallest case, so no
# observation uses more than about a third of its bound.
_WORK_PER_SOURCE_BYTE = 4_096
_WORK_PER_LOOP_WORK_UNIT = 16_384
_WORK_PER_OBSERVATION = 262_144
# The authored 64-iteration counting loops (while, for, do) re-run at 16 and 32 iterations: an
# exactly iterated loop does the same counted work per iteration however long it runs (measured
# marginal growth 1.004x per doubling), so the marginal work of the second doubling may exceed the
# first's by at most this factor. A per-iteration cost that grows with the iterations already run
# (re-cloning every earlier header state) measures 1.52-1.58x and fails it.
_LOOP_LADDER_ITERATIONS = (16, 32, 64)
_MAX_LOOP_MARGINAL_GROWTH = 1.3


@dataclass(frozen=True, slots=True)
class _WorkerWorkObservation:
    measured: bool
    summaries_match_worker: bool
    forward_reverse_equal: bool
    work_bounded: bool
    loop_iterations_linear: bool


def _loop_ladder_linear(
    count_calls: Callable[[Callable[[], _Observation]], tuple[_Observation, int]],
) -> bool:
    """Marginal counted work per loop iteration is the same for 16 -> 32 and 32 -> 64 iterations."""
    ladder_cases = [
        case for case in _CASES if case.family == "monotone" and case.case_id.endswith("-64")
    ]
    if len(ladder_cases) != 3:
        return False
    first, middle, last = _LOOP_LADDER_ITERATIONS
    for case in ladder_cases:
        if case.source.count(f"i<{last}") != 1:
            return False
        steps = [
            count_calls(functools.partial(_observe, case.source.replace(f"i<{last}", f"i<{size}")))
            for size in _LOOP_LADDER_ITERATIONS
        ]
        loop_work = [observation.work for observation, _calls in steps]
        calls = [count for _observation, count in steps]
        if not loop_work[0] < loop_work[1] < loop_work[2]:
            return False
        first_marginal = (calls[1] - calls[0]) / (middle - first)
        second_marginal = (calls[2] - calls[1]) / (last - middle)
        if not 0 < second_marginal <= _MAX_LOOP_MARGINAL_GROWTH * first_marginal:
            return False
    return True


def _observe_worker_work(worker_semantic_digest: str) -> _WorkerWorkObservation:
    """Count the production work of the clean worker's observations in-process.

    A warm-up pass first absorbs one-time initialisation (it is no case's work); then every case
    is observed forward and reverse with its production calls counted. The summaries must
    aggregate to the worker's semantic digest, each case must do identical work in both orders,
    every observation must stay within its linear bound, and the counting loops must cost the
    same per iteration however many iterations they run.
    """
    # Imported here, not at module level: the clean worker and the runpy probes execute this
    # file in restricted children that must not load test-side instrumentation.
    from tests.fixtures.wpbf_counted_work import counted_production_calls

    failed = _WorkerWorkObservation(
        measured=False,
        summaries_match_worker=False,
        forward_reverse_equal=False,
        work_bounded=False,
        loop_iterations_linear=False,
    )
    try:
        _evaluate_order(_CASES)
        passes: list[dict[str, tuple[list[object], int, int]]] = []
        for cases in (_CASES, tuple(reversed(_CASES))):
            measured: dict[str, tuple[list[object], int, int]] = {}
            for case in cases:
                observation, calls = counted_production_calls(
                    functools.partial(_observe, case.source)
                )
                measured[case.case_id] = (_summary(observation), calls, observation.work)
            passes.append(measured)
        forward, reverse = passes
        ordered = [forward[case.case_id][0] for case in _CASES]
        if not all(_is_digest(summary[0]) for summary in ordered):
            return failed
        return _WorkerWorkObservation(
            measured=True,
            summaries_match_worker=hmac.compare_digest(
                _semantic_aggregate([cast(str, summary[0]) for summary in ordered]),
                worker_semantic_digest,
            ),
            forward_reverse_equal=forward == reverse,
            work_bounded=all(
                0
                < forward[case.case_id][1]
                <= _WORK_PER_SOURCE_BYTE * case.source_bytes
                + _WORK_PER_LOOP_WORK_UNIT * forward[case.case_id][2]
                + _WORK_PER_OBSERVATION
                for case in _CASES
            ),
            loop_iterations_linear=_loop_ladder_linear(counted_production_calls),
        )
    except Exception:
        return failed


def _run_clean_worker() -> _CleanWorkerObservation:
    payload = {"orders": ["forward", "repeat", "reverse"], "version": 1}
    stdin = _canonical_bytes(payload).decode("ascii")
    command = [sys.executable, "-B", "-c", _PYTHON_WORKER, str(Path(__file__).resolve())]
    command_is_private = all(
        forbidden not in argument for argument in command for forbidden in _PRIVATE_FAILURE_TOKENS
    )
    try:
        completed = subprocess.run(
            command,
            input=stdin,
            check=False,
            capture_output=True,
            text=True,
            timeout=_WORKER_HANG_GUARD_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return _failed_clean_worker_observation(
            command_private=command_is_private,
            timed_out=True,
        )
    except Exception:
        return _failed_clean_worker_observation(
            command_private=command_is_private,
            timed_out=False,
        )

    try:
        stderr_empty = type(completed.stderr) is str and not completed.stderr
        stdout_is_text = type(completed.stdout) is str
        stdout_bytes = min(len(completed.stdout.encode("utf-8")), 4_097) if stdout_is_text else 0
        stdout_bounded = stdout_is_text and stdout_bytes < 4_096
        output_private = stdout_is_text and _text_is_private(
            completed.stdout,
            byte_limit=4_095,
        )
        if not stdout_bounded or not output_private:
            return _CleanWorkerObservation(
                command_private=command_is_private,
                process_completed=True,
                timed_out=False,
                exception_free=True,
                returncode_ok=completed.returncode == 0,
                stderr_empty=stderr_empty,
                stdout_bytes=stdout_bytes,
                stdout_bounded=stdout_bounded,
                output_private=output_private,
                json_parsed=False,
                json_is_object=False,
                schema_valid=False,
                completed_exactly=False,
                repeat_equal=False,
                reverse_equal=False,
                worker_bounded=False,
                ordered=_invalid_ordered_summary_authority(),
            )
        try:
            result: object = json.loads(completed.stdout)
        except (json.JSONDecodeError, RecursionError, TypeError, ValueError):
            return _CleanWorkerObservation(
                command_private=command_is_private,
                process_completed=True,
                timed_out=False,
                exception_free=True,
                returncode_ok=completed.returncode == 0,
                stderr_empty=stderr_empty,
                stdout_bytes=stdout_bytes,
                stdout_bounded=True,
                output_private=True,
                json_parsed=False,
                json_is_object=False,
                schema_valid=False,
                completed_exactly=False,
                repeat_equal=False,
                reverse_equal=False,
                worker_bounded=False,
                ordered=_invalid_ordered_summary_authority(),
            )
        return _clean_worker_from_result(
            result,
            command_private=command_is_private,
            process_completed=True,
            returncode_ok=completed.returncode == 0,
            stderr_empty=stderr_empty,
            stdout_bytes=stdout_bytes,
            stdout_bounded=True,
            output_private=True,
        )
    except Exception:
        return _failed_clean_worker_observation(
            command_private=command_is_private,
            timed_out=False,
        )


def _clean_worker_observation_accepted(observation: _CleanWorkerObservation) -> bool:
    ordered = observation.ordered
    return (
        observation.command_private
        and observation.process_completed
        and not observation.timed_out
        and observation.exception_free
        and observation.returncode_ok
        and observation.stderr_empty
        and observation.stdout_bounded
        and observation.output_private
        and observation.json_parsed
        and observation.json_is_object
        and observation.schema_valid
        and observation.completed_exactly
        and observation.repeat_equal
        and observation.reverse_equal
        and observation.worker_bounded
        and ordered.structure_valid
        and ordered.hashes_valid
        and ordered.work_bounded
        and ordered.stable_work_bounded
        and ordered.body_values_valid
        and ordered.semantic_digest in {_CURRENT_SEMANTIC_DIGEST, _EXPECTED_SEMANTIC_DIGEST}
        and ordered.target_body_profiles_accepted
    )


def _valid_clean_worker_fixture() -> dict[str, object]:
    forward = []
    for case, body_cardinality in zip(
        _CASES,
        _BODY_ACTIVATION_CARDINALITIES,
        strict=True,
    ):
        body_activations = (
            list(case.admitted_body_activations)
            if case.admitted_body_activations is not None
            else [0] * body_cardinality
        )
        forward.append([_sha256(_expected_snapshot(case)), 1, body_activations])
    return {
        "bounded": True,
        "completed": 120,
        "forward": forward,
        "repeat_equal": True,
        "reverse_equal": True,
    }


def _clean_worker_schema_self_oracle() -> bool:
    try:
        valid = _valid_clean_worker_fixture()
        valid_bytes = len(_canonical_bytes(valid))
        if not _clean_worker_observation_accepted(
            _clean_worker_from_result(valid, stdout_bytes=valid_bytes)
        ):
            return False

        mutations: list[object] = [[], {"unexpected": True}]
        for key in _CLEAN_WORKER_KEYS:
            missing = copy.deepcopy(valid)
            del missing[key]
            mutations.append(missing)
        renamed = copy.deepcopy(valid)
        renamed["bound"] = renamed.pop("bounded")
        mutations.append(renamed)
        extra = copy.deepcopy(valid)
        extra["unexpected"] = False
        mutations.append(extra)

        for key, wrong_value in (
            ("completed", True),
            ("completed", 119),
            ("completed", 120.0),
            ("repeat_equal", 1),
            ("reverse_equal", "true"),
            ("bounded", 1),
        ):
            changed = copy.deepcopy(valid)
            changed[key] = wrong_value
            mutations.append(changed)

        wrong_forwards: tuple[object, ...] = (
            tuple(cast(list[object], valid["forward"])),
            cast(list[object], valid["forward"])[:-1],
            [*cast(list[object], valid["forward"]), cast(list[object], valid["forward"])[0]],
            {},
        )
        for wrong_forward in wrong_forwards:
            changed = copy.deepcopy(valid)
            changed["forward"] = wrong_forward
            mutations.append(changed)

        nested_mutations: tuple[tuple[int, object], ...] = (
            (0, tuple(cast(list[object], cast(list[object], valid["forward"])[0]))),
            (0, cast(list[object], cast(list[object], valid["forward"])[0])[:-1]),
            (0, [*cast(list[object], cast(list[object], valid["forward"])[0]), 0]),
        )
        for index, wrong_summary in nested_mutations:
            changed = copy.deepcopy(valid)
            cast(list[object], changed["forward"])[index] = wrong_summary
            mutations.append(changed)

        field_mutations: tuple[tuple[int, object], ...] = (
            (0, "a" * 64),
            (0, "A" * 63),
            (0, "G" * 64),
            (0, 0),
            (1, True),
            (1, 0),
            (1, 4_097),
            (1, 1.0),
            (2, (0,)),
            (2, []),
            (2, [0, 0]),
            (2, [True]),
            (2, [-1]),
            (2, [65]),
        )
        for field_index, wrong_field_value in field_mutations:
            changed = copy.deepcopy(valid)
            summary = cast(list[object], cast(list[object], changed["forward"])[0])
            summary[field_index] = wrong_field_value
            mutations.append(changed)

        if any(
            _clean_worker_observation_accepted(_clean_worker_from_result(mutation))
            for mutation in mutations
        ):
            return False

        for forbidden in _PRIVATE_FAILURE_TOKENS:
            unicode_value = "".join(f"\\u{ord(character):04x}" for character in forbidden)
            decoded = json.loads('{"nested":["' + unicode_value + '"]}')
            if _recursively_private_json(decoded):
                return False

        encoded_source = "".join(f"\\u{ord(character):04x}" for character in _CASES[0].source)
        unicode_extra = (
            _canonical_bytes(valid).decode("ascii")[:-1]
            + ',"ignored_source":"'
            + encoded_source
            + '"}'
        )
        decoded_extra = json.loads(unicode_extra)
        escaped_extra_rejected = _clean_worker_from_result(decoded_extra)
        return (
            _CASES[0].source not in unicode_extra
            and not _recursively_private_json(decoded_extra)
            and not escaped_extra_rejected.output_private
            and not escaped_extra_rejected.schema_valid
            and not _clean_worker_observation_accepted(escaped_extra_rejected)
        )
    except BaseException:
        return False


def _opaque_repr_self_oracle() -> bool:
    try:
        case = _CASES[0]
        observation = _observe(case.source)
        surfaces = (
            repr(case),
            repr(observation),
            repr((case, observation)),
            repr([case, observation]),
            repr({"case": case, "observation": observation}),
            repr(_CASES),
        )
        return (
            surfaces[0] == "_Case(<opaque>)"
            and surfaces[1] == "_Observation(<opaque>)"
            and surfaces
            == (
                repr(case),
                repr(observation),
                repr((case, observation)),
                repr([case, observation]),
                repr({"case": case, "observation": observation}),
                repr(_CASES),
            )
            and all(_text_is_private(surface, byte_limit=4_096) for surface in surfaces)
        )
    except BaseException:
        return False


@dataclass(frozen=True, slots=True, repr=False)
class _IdentityAuthority:
    case_count_exact: bool
    case_ids_unique: bool
    param_ids_exact: bool
    admitted_profile_count_exact: bool
    sources_unique: bool
    family_counts_exact: bool
    status_counts_exact: bool
    source_bytes_total_exact: bool
    source_shape_exact: bool
    source_lengths_exact: bool
    source_hashes_exact: bool
    source_manifest_digest_exact: bool
    semantic_digest_exact: bool
    node_scenario_count_exact: bool
    node_timeout_count_exact: bool
    node_full_digest_exact: bool
    node_case_digest_exact: bool
    event_bytes_exact: bool
    collection_count_exact: bool

    def __repr__(self) -> str:
        return "_IdentityAuthority(<opaque>)"


def _invalid_identity_authority() -> _IdentityAuthority:
    return _IdentityAuthority(
        case_count_exact=False,
        case_ids_unique=False,
        param_ids_exact=False,
        admitted_profile_count_exact=False,
        sources_unique=False,
        family_counts_exact=False,
        status_counts_exact=False,
        source_bytes_total_exact=False,
        source_shape_exact=False,
        source_lengths_exact=False,
        source_hashes_exact=False,
        source_manifest_digest_exact=False,
        semantic_digest_exact=False,
        node_scenario_count_exact=False,
        node_timeout_count_exact=False,
        node_full_digest_exact=False,
        node_case_digest_exact=False,
        event_bytes_exact=False,
        collection_count_exact=False,
    )


def _identity_bits(value: _IdentityAuthority) -> tuple[bool, ...]:
    if type(value) is not _IdentityAuthority:
        return (False,) * 19
    return (
        value.case_count_exact,
        value.case_ids_unique,
        value.param_ids_exact,
        value.admitted_profile_count_exact,
        value.sources_unique,
        value.family_counts_exact,
        value.status_counts_exact,
        value.source_bytes_total_exact,
        value.source_shape_exact,
        value.source_lengths_exact,
        value.source_hashes_exact,
        value.source_manifest_digest_exact,
        value.semantic_digest_exact,
        value.node_scenario_count_exact,
        value.node_timeout_count_exact,
        value.node_full_digest_exact,
        value.node_case_digest_exact,
        value.event_bytes_exact,
        value.collection_count_exact,
    )


def _identity_authority(*, forced_failure: int | None = None) -> _IdentityAuthority:
    if forced_failure is not None and (
        type(forced_failure) is not int or not 0 <= forced_failure <= 18
    ):
        return _invalid_identity_authority()
    try:
        sources = [case.source for case in _CASES]
        encoded_sources = [source.encode("utf-8") for source in sources]
        source_hashes = [
            [case.case_id, hashlib.sha256(source_bytes).hexdigest()]
            for case, source_bytes in zip(_CASES, encoded_sources, strict=True)
        ]
        source_digest = (
            hashlib.sha256(json.dumps(source_hashes, separators=(",", ":")).encode("ascii"))
            .hexdigest()
            .upper()
        )
        expected_hashes = [_sha256(_expected_snapshot(case)) for case in _CASES]
        traces = [_expected_node_trace(case) for case in _CASES]
        checks = (
            len(_CASES) == 40,
            len({case.case_id for case in _CASES}) == 40,
            _PARAM_IDS == tuple(f"case-{index:02d}" for index in range(40)),
            len(_ADMITTED_BODY_PROFILES) == 11,
            len(set(sources)) == 40,
            Counter(case.family for case in _CASES)
            == {
                "while": 8,
                "for": 7,
                "do": 5,
                "abrupt": 5,
                "stable": 2,
                "repeat": 3,
                "monotone": 7,
                "path": 2,
                "budget": 1,
            },
            Counter(case.current_semantic_status for case in _CASES) == {"PASS": 20, "FAIL": 20},
            sum(len(source_bytes) for source_bytes in encoded_sources) == 7_026,
            all(
                source.isascii() and "\r" not in source and not source.endswith("\n")
                for source in sources
            ),
            all(
                len(source_bytes) == case.source_bytes
                for case, source_bytes in zip(_CASES, encoded_sources, strict=True)
            ),
            all(
                hmac.compare_digest(source_hash.upper(), case.source_sha256)
                for case, (_, source_hash) in zip(_CASES, source_hashes, strict=True)
            ),
            hmac.compare_digest(source_digest, _SOURCE_DIGEST),
            hmac.compare_digest(
                _semantic_aggregate(expected_hashes),
                _EXPECTED_SEMANTIC_DIGEST,
            ),
            sum(len(trace) for trace in traces) == 106,
            sum(scenario[1] == "timeout" for trace in traces for scenario in trace) == 6,
            hmac.compare_digest(_node_full_digest(traces), _NODE_TRACE_DIGEST),
            hmac.compare_digest(_node_case_digest(traces), _NODE_CASE_DIGEST),
            len(_canonical_bytes(_expected_event(64))) == 162,
            1 + len(_CASES) + len(_CASES) + 1 + 1 == 83
            and _lt_external_authority_accepted(_lt_external_prelaunch_authority()),
        )
        gated = tuple(
            type(check) is bool and check and ordinal != forced_failure
            for ordinal, check in enumerate(checks)
        )
        return _IdentityAuthority(
            case_count_exact=gated[0],
            case_ids_unique=gated[1],
            param_ids_exact=gated[2],
            admitted_profile_count_exact=gated[3],
            sources_unique=gated[4],
            family_counts_exact=gated[5],
            status_counts_exact=gated[6],
            source_bytes_total_exact=gated[7],
            source_shape_exact=gated[8],
            source_lengths_exact=gated[9],
            source_hashes_exact=gated[10],
            source_manifest_digest_exact=gated[11],
            semantic_digest_exact=gated[12],
            node_scenario_count_exact=gated[13],
            node_timeout_count_exact=gated[14],
            node_full_digest_exact=gated[15],
            node_case_digest_exact=gated[16],
            event_bytes_exact=gated[17],
            collection_count_exact=gated[18],
        )
    except BaseException:
        return _invalid_identity_authority()


@dataclass(frozen=True, slots=True, repr=False)
class _MutationAuthority:
    event_digest_changes: bool
    snapshot_digests_change: bool
    metadata_filter_exact: bool
    node_status_digest_changes: bool
    node_request_digest_changes: bool
    determinism_body_mutation_rejected: bool
    worker_body_mutation_rejected: bool

    def __repr__(self) -> str:
        return "_MutationAuthority(<opaque>)"


def _invalid_mutation_authority() -> _MutationAuthority:
    return _MutationAuthority(False, False, False, False, False, False, False)


def _self_oracle_mutations() -> _MutationAuthority:
    try:
        baseline = _expected_snapshot(_CASES[0])
        baseline_hash = _sha256(baseline)
        mutations = []
        for mutation in (
            ("public", "decoded_value", "/api/changed"),
            ("rows", "title", "changed"),
            ("occurrences", "url_confidence", "low"),
        ):
            changed = copy.deepcopy(baseline)
            collection = cast(list[dict[str, object]], changed[mutation[0]])
            collection[0][mutation[1]] = mutation[2]
            mutations.append(changed)
        extra_metadata = copy.deepcopy(baseline)
        extra_rows = cast(list[dict[str, Any]], extra_metadata["rows"])
        cast(dict[str, object], extra_rows[0]["metadata"])["unexpected"] = True
        mutations.append(extra_metadata)

        event_snapshot = _expected_snapshot(_CASES[31])
        changed_event = copy.deepcopy(event_snapshot)
        events = cast(list[dict[str, object]], changed_event["events"])
        events[0]["limit"] = 63

        node_baseline = _expected_node_trace(_CASES[0])
        changed_status = copy.deepcopy(node_baseline)
        changed_status[0][1] = "throw"
        changed_request = copy.deepcopy(node_baseline)
        cast(list[list[object]], changed_request[0][2])[0][1] = "/api/changed"

        expected_summaries = [
            [
                _sha256(_expected_snapshot(case)),
                1,
                list(case.admitted_body_activations)
                if case.admitted_body_activations is not None
                else [0] * body_cardinality,
            ]
            for case, body_cardinality in zip(
                _CASES,
                _BODY_ACTIVATION_CARDINALITIES,
                strict=True,
            )
        ]
        mutated_summaries = copy.deepcopy(expected_summaries)
        for index, expected in _ADMITTED_BODY_PROFILES:
            mutated_summaries[index][2] = [999 for _ in expected]
        mutated_forward = {
            case.case_id: summary for case, summary in zip(_CASES, mutated_summaries, strict=True)
        }
        mutated_reverse = {
            _CASES[index].case_id: mutated_summaries[index]
            for index in reversed(range(len(_CASES)))
        }
        determinism_mutation = _determinism_from_orders(
            mutated_forward,
            copy.deepcopy(mutated_forward),
            mutated_reverse,
        )
        clean_worker_mutation = _clean_worker_from_result(
            {
                "completed": 120,
                "forward": copy.deepcopy(mutated_summaries),
                "repeat_equal": True,
                "reverse_equal": True,
                "bounded": True,
            }
        )
        return _MutationAuthority(
            event_digest_changes=_sha256(changed_event) != _sha256(event_snapshot),
            snapshot_digests_change=all(
                _sha256(mutation) != baseline_hash for mutation in mutations
            ),
            metadata_filter_exact=_public_metadata({"\0private": 1, "unexpected": 2})
            == {"unexpected": 2},
            node_status_digest_changes=_sha256(changed_status) != _sha256(node_baseline),
            node_request_digest_changes=_sha256(changed_request) != _sha256(node_baseline),
            determinism_body_mutation_rejected=(
                determinism_mutation.ordered.semantic_digest == _EXPECTED_SEMANTIC_DIGEST
                and not determinism_mutation.ordered.target_body_profiles_accepted
            ),
            worker_body_mutation_rejected=(
                not clean_worker_mutation.schema_valid
                and not _clean_worker_observation_accepted(clean_worker_mutation)
            ),
        )
    except BaseException:
        return _invalid_mutation_authority()


@dataclass(frozen=True, slots=True, repr=False)
class _ForcedGateObservation:
    ready: bool
    mutation_exact: bool
    forced_gate: bool

    def __repr__(self) -> str:
        return "_ForcedGateObservation(<opaque>)"


def _invalid_forced_gate_observation() -> _ForcedGateObservation:
    return _ForcedGateObservation(False, False, False)


def _forced_identity_failure(ordinal: int) -> _ForcedGateObservation:
    if type(ordinal) is not int or not 0 <= ordinal <= 18:
        return _invalid_forced_gate_observation()
    try:
        baseline = _identity_bits(_identity_authority())
        forced = _identity_bits(_identity_authority(forced_failure=ordinal))
        return _ForcedGateObservation(
            ready=len(baseline) == 19 and all(baseline),
            mutation_exact=(
                len(forced) == 19
                and not forced[ordinal]
                and all(value for index, value in enumerate(forced) if index != ordinal)
                and sum(forced) == 18
            ),
            forced_gate=all(forced),
        )
    except BaseException:
        return _invalid_forced_gate_observation()


def _malformed_materialization_specs() -> tuple[object, ...]:
    try:
        source = _CASES[0].source
        return (
            source,
            ("tail",),
            ("tail", source, _CASES[0].case_id),
            ("unknown", source),
            ("tail", _CASES[0]),
            ("tail", "x" * 4_097),
            ("http_path", True),
            ("http_path", source),
            ("http_path", 0),
            ("http_path", 65),
        )
    except BaseException:
        return ()


def _forced_materialization_failure(ordinal: int) -> _ForcedGateObservation:
    if type(ordinal) is not int or not 0 <= ordinal <= 9:
        return _invalid_forced_gate_observation()
    try:
        baseline = _materialize(_CASES[0].source_spec)
        baseline_hash = hashlib.sha256(baseline.encode("utf-8")).hexdigest().upper()
        malformed = tuple(
            _materialize(source_spec) == "" for source_spec in _malformed_materialization_specs()
        )
        gated = tuple(value and index != ordinal for index, value in enumerate(malformed))
        return _ForcedGateObservation(
            ready=(bool(baseline) and hmac.compare_digest(baseline_hash, _CASES[0].source_sha256)),
            mutation_exact=len(malformed) == 10 and all(malformed),
            forced_gate=len(gated) == 10 and all(gated),
        )
    except BaseException:
        return _invalid_forced_gate_observation()


_SHOWLOCALS_PROBE = """
import os
import runpy


def _opaque_values():
    namespace = runpy.run_path(os.environ["LT_AUTHORITY_PATH"])
    case = namespace["_CASES"][0]
    return case, namespace["_observe"](case.source)


def test_opaque_failure():
    case, observation = _opaque_values()
    container = (case, observation)
    assert False
"""


@dataclass(frozen=True, slots=True)
class _ShowlocalsObservation:
    process_completed: bool
    timed_out: bool
    returncode_exact: bool
    stderr_empty: bool
    output_bounded: bool
    output_private: bool
    opaque_case_present: bool
    opaque_observation_present: bool
    opaque_container_present: bool


def _failed_showlocals_observation(*, timed_out: bool) -> _ShowlocalsObservation:
    return _ShowlocalsObservation(
        process_completed=False,
        timed_out=timed_out,
        returncode_exact=False,
        stderr_empty=False,
        output_bounded=False,
        output_private=False,
        opaque_case_present=False,
        opaque_observation_present=False,
        opaque_container_present=False,
    )


def _run_showlocals_probe() -> _ShowlocalsObservation:
    if os.environ.get("LT_AUTHORITY_PROBE_CHILD") == "1":
        return _failed_showlocals_observation(timed_out=False)
    try:
        with tempfile.TemporaryDirectory(prefix="lt-opaque-") as temporary_directory:
            probe_path = Path(temporary_directory) / "test_opaque_probe.py"
            probe_path.write_text(_SHOWLOCALS_PROBE, encoding="ascii", newline="\n")
            environment = os.environ.copy()
            environment["LT_AUTHORITY_PATH"] = str(Path(__file__).resolve())
            environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            try:
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-m",
                        "pytest",
                        "-q",
                        "--showlocals",
                        "--tb=long",
                        "--color=no",
                        "-p",
                        "no:cacheprovider",
                        str(probe_path),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=_PROBE_HANG_GUARD_SECONDS,
                    env=environment,
                )
            except subprocess.TimeoutExpired:
                return _failed_showlocals_observation(timed_out=True)
            except BaseException:
                return _failed_showlocals_observation(timed_out=False)

            stdout_is_text = type(completed.stdout) is str
            stderr_empty = type(completed.stderr) is str and not completed.stderr
            stdout_bytes = (
                min(len(completed.stdout.encode("utf-8")), 16_385) if stdout_is_text else 0
            )
            return _ShowlocalsObservation(
                process_completed=True,
                timed_out=False,
                returncode_exact=completed.returncode == 1,
                stderr_empty=stderr_empty,
                output_bounded=stdout_is_text and stdout_bytes < 16_384,
                output_private=stdout_is_text
                and _text_is_private(completed.stdout, byte_limit=16_383),
                opaque_case_present=stdout_is_text and "_Case(<opaque>)" in completed.stdout,
                opaque_observation_present=stdout_is_text
                and "_Observation(<opaque>)" in completed.stdout,
                opaque_container_present=stdout_is_text
                and "(_Case(<opaque>), _Observation(<opaque>))" in completed.stdout,
            )
    except BaseException:
        return _failed_showlocals_observation(timed_out=False)


_FORCED_FAILURE_PROBE = r"""import os
import runpy

import pytest


def _load():
    namespace = runpy.run_path(os.environ["LT_AUTHORITY_PATH"])
    identity = namespace["_forced_identity_failure"]
    materialize = namespace["_forced_materialization_failure"]
    del namespace
    return identity, materialize


_IDENTITY, _MATERIALIZE = _load()


def _invoke(function, ordinal):
    try:
        observation = function(ordinal)
        ready = observation.ready
        mutation_exact = observation.mutation_exact
        forced_gate = observation.forced_gate
        if any(type(value) is not bool for value in (ready, mutation_exact, forced_gate)):
            return False, False, False
        return ready, mutation_exact, forced_gate
    except BaseException:
        return False, False, False


def _raise_failure(_ordinal):
    raise BaseException


_BOOTSTRAP_SAFE = (
    _invoke(None, 0) == (False, False, False)
    and _invoke(_raise_failure, 0) == (False, False, False)
)


def _invoke_identity(ordinal):
    if not _BOOTSTRAP_SAFE:
        return False, False, False
    return _invoke(_IDENTITY, ordinal)


def _invoke_materialize(ordinal):
    if not _BOOTSTRAP_SAFE:
        return False, False, False
    return _invoke(_MATERIALIZE, ordinal)


@pytest.mark.parametrize(
    "ordinal",
    tuple(range(19)),
    ids=tuple(f"identity-{ordinal:02d}" for ordinal in range(19)),
)
def test_identity_failure(ordinal):
    ready, mutation_exact, forced_gate = _invoke_identity(ordinal)
    assert ready
    assert mutation_exact
    assert forced_gate


@pytest.mark.parametrize(
    "ordinal",
    tuple(range(10)),
    ids=tuple(f"materialize-{ordinal:02d}" for ordinal in range(10)),
)
def test_materialization_failure(ordinal):
    ready, mutation_exact, forced_gate = _invoke_materialize(ordinal)
    assert ready
    assert mutation_exact
    assert forced_gate
"""

_PROBE_PLATFORM_ENV_KEYS = ("SYSTEMROOT", "WINDIR", "PATH", "PATHEXT")
_PROBE_REQUIRED_ENV_KEYS = frozenset(
    {
        "PATH",
        "TEMP",
        "TMP",
        "PYTHONPATH",
        "LT_AUTHORITY_PATH",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONHASHSEED",
        "LT_AUTHORITY_PROBE_CHILD",
    }
)
_PROBE_ALLOWED_ENV_KEYS = frozenset(
    {
        *_PROBE_PLATFORM_ENV_KEYS,
        *_PROBE_REQUIRED_ENV_KEYS,
    }
)


@dataclass(frozen=True, slots=True, repr=False)
class _FailureProbeObservation:
    process_completed: bool
    timed_out: bool
    returncode_exact: bool
    stderr_empty: bool
    output_bounded: bool
    output_private: bool
    probe_private: bool
    command_private: bool
    environment_private: bool
    node_ids_exact: bool
    failure_count_exact: bool
    final_gate_exact: bool
    scanner_attacks_rejected: bool
    invocation_attacks_rejected: bool
    sentinel_guard_exact: bool

    def __repr__(self) -> str:
        return "_FailureProbeObservation(<opaque>)"


def _failed_failure_probe_observation(*, timed_out: bool) -> _FailureProbeObservation:
    return _FailureProbeObservation(
        process_completed=False,
        timed_out=timed_out,
        returncode_exact=False,
        stderr_empty=False,
        output_bounded=False,
        output_private=False,
        probe_private=False,
        command_private=False,
        environment_private=False,
        node_ids_exact=False,
        failure_count_exact=False,
        final_gate_exact=False,
        scanner_attacks_rejected=False,
        invocation_attacks_rejected=False,
        sentinel_guard_exact=False,
    )


def _failure_probe_command() -> list[str]:
    return [
        sys.executable,
        "-B",
        "-m",
        "pytest",
        "-q",
        "--showlocals",
        "--tb=long",
        "--color=no",
        "-p",
        "no:cacheprovider",
        "-o",
        "addopts=",
        "--maxfail=29",
        "test_lt_failure_probe.py",
    ]


def _failure_probe_environment(temporary_directory: str) -> dict[str, str]:
    environment: dict[str, str] = {}
    for key in _PROBE_PLATFORM_ENV_KEYS:
        value = os.environ.get(key)
        if type(value) is str and value:
            environment[key] = value
    environment.update(
        {
            "TEMP": temporary_directory,
            "TMP": temporary_directory,
            "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src"),
            "LT_AUTHORITY_PATH": str(Path(__file__).resolve()),
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "LT_AUTHORITY_PROBE_CHILD": "1",
        }
    )
    return environment


def _probe_source_is_private(value: object) -> bool:
    try:
        return (
            type(value) is str
            and value == _FORCED_FAILURE_PROBE
            and cast(str, value).isascii()
            and len(cast(str, value).encode("ascii")) < 8_192
            and _text_is_private(value, byte_limit=8_191)
        )
    except BaseException:
        return False


def _probe_command_is_private(value: object) -> bool:
    try:
        if type(value) is not list:
            return False
        command = cast(list[object], value)
        return command == _failure_probe_command() and all(
            type(argument) is str and _text_is_private(argument, byte_limit=4_096)
            for argument in command
        )
    except BaseException:
        return False


def _probe_environment_is_private(value: object, *, temporary_directory: str) -> bool:
    try:
        if type(value) is not dict:
            return False
        environment = cast(dict[object, object], value)
        if (
            not _PROBE_REQUIRED_ENV_KEYS.issubset(environment)
            or not frozenset(environment).issubset(_PROBE_ALLOWED_ENV_KEYS)
            or any(
                type(key) is not str or type(item) is not str for key, item in environment.items()
            )
        ):
            return False
        expected = _failure_probe_environment(temporary_directory)
        return environment == expected and all(
            _text_is_private(key, byte_limit=256) and _text_is_private(item, byte_limit=8_192)
            for key, item in cast(dict[str, str], environment).items()
        )
    except BaseException:
        return False


def _probe_stdout_is_private(value: object) -> bool:
    try:
        if type(value) is not bytes or len(cast(bytes, value)) >= 65_536:
            return False
        text = cast(bytes, value).decode("utf-8", errors="strict")
        return _text_is_private(text, byte_limit=65_535)
    except BaseException:
        return False


def _probe_stderr_is_private(value: object) -> bool:
    try:
        if type(value) is not bytes or len(cast(bytes, value)) >= 8_192:
            return False
        text = cast(bytes, value).decode("utf-8", errors="strict")
        return _text_is_private(text, byte_limit=8_191)
    except BaseException:
        return False


def _probe_stderr_is_empty(value: object) -> bool:
    return type(value) is bytes and value == b""


def _probe_privacy_attack_self_oracle(
    *,
    temporary_directory: str,
    command: list[str],
    environment: dict[str, str],
) -> bool:
    try:
        if (
            not _probe_source_is_private(_FORCED_FAILURE_PROBE)
            or not _probe_command_is_private(command)
            or not _probe_environment_is_private(
                environment,
                temporary_directory=temporary_directory,
            )
            or not _probe_stdout_is_private(b"opaque")
            or not _probe_stderr_is_private(b"")
            or not _probe_stderr_is_empty(b"")
        ):
            return False
        for representation in _PRIVATE_FAILURE_REPRESENTATIONS:
            representation_limit = len(representation.encode("utf-8")) + 1
            if _text_is_private(representation, byte_limit=representation_limit):
                return False
            source_attack = _FORCED_FAILURE_PROBE + representation
            command_attack = [*command[:-1], representation, command[-1]]
            environment_attack = dict(environment)
            environment_attack["PATH"] = representation
            encoded_attack = representation.encode("utf-8")
            if any(
                (
                    _probe_source_is_private(source_attack),
                    _probe_command_is_private(command_attack),
                    _probe_environment_is_private(
                        environment_attack,
                        temporary_directory=temporary_directory,
                    ),
                    _probe_stdout_is_private(encoded_attack),
                    _probe_stderr_is_private(encoded_attack),
                    _probe_stderr_is_empty(encoded_attack),
                )
            ):
                return False
        return True
    except BaseException:
        return False


def _raise_forced_gate_failure(_ordinal: int) -> _ForcedGateObservation:
    raise BaseException


def _forced_observation_values(
    function: object,
    ordinal: object,
    observation: object,
) -> tuple[bool, bool, bool]:
    try:
        identity_call = function is _forced_identity_failure
        materialization_call = function is _forced_materialization_failure
        if (
            type(ordinal) is not int
            or not (
                (identity_call and 0 <= cast(int, ordinal) <= 18)
                or (materialization_call and 0 <= cast(int, ordinal) <= 9)
            )
            or type(observation) is not _ForcedGateObservation
        ):
            return False, False, False
        exact = cast(_ForcedGateObservation, observation)
        values = (exact.ready, exact.mutation_exact, exact.forced_gate)
        if any(type(value) is not bool for value in values):
            return False, False, False
        return values
    except BaseException:
        return False, False, False


def _invoke_forced_gate(function: object, ordinal: int) -> tuple[bool, bool, bool]:
    try:
        if type(ordinal) is not int or not (
            (function is _forced_identity_failure and 0 <= ordinal <= 18)
            or (function is _forced_materialization_failure and 0 <= ordinal <= 9)
        ):
            return False, False, False
        observation = cast(Any, function)(ordinal)
        return _forced_observation_values(function, ordinal, observation)
    except BaseException:
        return False, False, False


def _probe_invocation_attack_self_oracle() -> bool:
    try:
        invoked = [0]

        def forged_observation(_ordinal: int) -> _ForcedGateObservation:
            invoked[0] += 1
            return _ForcedGateObservation(True, True, False)

        def hardcoded_triple(_ordinal: int) -> tuple[bool, bool, bool]:
            invoked[0] += 1
            return True, True, False

        def raising(_ordinal: int) -> _ForcedGateObservation:
            invoked[0] += 1
            raise BaseException

        class BoundCallable:
            def invoke(self, _ordinal: int) -> _ForcedGateObservation:
                invoked[0] += 1
                return _ForcedGateObservation(True, True, False)

        class IntSubclass(int):
            pass

        wrapped_identity = functools.wraps(_forced_identity_failure)(forged_observation)
        rejected_callables: tuple[object, ...] = (
            None,
            _raise_forced_gate_failure,
            forged_observation,
            hardcoded_triple,
            raising,
            BoundCallable().invoke,
            functools.partial(_forced_identity_failure),
            wrapped_identity,
            lambda _ordinal: _CASES,
            lambda _ordinal: globals(),
            lambda _ordinal: _forced_identity_failure,
            lambda _ordinal: _CASES[0].source,
            lambda _ordinal: subprocess.CompletedProcess(
                [],
                0,
                stdout=_CASES[0].source,
                stderr="",
            ),
            lambda _ordinal: Path(__file__).resolve(),
        )
        rejected_ordinals: tuple[object, ...] = (
            True,
            False,
            -1,
            19,
            1.0,
            "0",
            IntSubclass(0),
        )
        return (
            _invoke_forced_gate(_forced_identity_failure, 0) == (True, True, False)
            and _invoke_forced_gate(_forced_materialization_failure, 0) == (True, True, False)
            and all(
                _invoke_forced_gate(cast(Any, function), 0) == (False, False, False)
                for function in rejected_callables
            )
            and all(
                _invoke_forced_gate(
                    _forced_identity_failure,
                    cast(int, ordinal),
                )
                == (False, False, False)
                for ordinal in rejected_ordinals
            )
            and _forced_observation_values(
                _forced_identity_failure,
                0,
                (True, True, False),
            )
            == (False, False, False)
            and _forced_observation_values(
                forged_observation,
                0,
                _ForcedGateObservation(True, True, False),
            )
            == (False, False, False)
            and invoked == [0]
        )
    except BaseException:
        return False


def _probe_child_sentinel(value: object) -> bool:
    return type(value) is str and value == "1"


def _probe_sentinel_guard_exact() -> bool:
    try:
        return (
            not _probe_child_sentinel(os.environ.get("LT_AUTHORITY_PROBE_CHILD"))
            and _probe_child_sentinel("1")
            and not any(_probe_child_sentinel(value) for value in (None, "", "0", "01", 1, True))
        )
    except BaseException:
        return False


_LT_D1C4_SEED_KEYS = frozenset(
    {
        "ast_manifest",
        "child_source",
        "codec",
        "form_order",
        "json_inners",
        "matrix_acceptance_bit_count",
        "matrix_acceptance_bits_base64",
        "matrix_transport_order",
        "outputs",
        "reprs",
        "tokens",
    }
)


@dataclass(frozen=True, slots=True, repr=False)
class _LTExternalSeed:
    exact: bool
    tokens: tuple[str, ...]
    reprs: tuple[str, ...]
    json_inners: tuple[str, ...]
    representations: tuple[str, ...]
    first_owners: tuple[int, ...]
    acceptance_bits: bytes
    child_source: str
    ast_manifest: str
    json_bytes: bytes
    raw_outputs: tuple[tuple[str, bytes], ...]

    def __repr__(self) -> str:
        return "_LTExternalSeed(<opaque>)"


def _invalid_lt_external_seed() -> _LTExternalSeed:
    return _LTExternalSeed(False, (), (), (), (), (), b"", "", "", b"", ())


@dataclass(frozen=True, slots=True, repr=False)
class _LTExternalAuthority:
    seed_exact: bool
    frozen_outputs_exact: bool
    live_outputs_exact: bool
    transport_exact: bool
    child_provenance_exact: bool
    mutations_exact: bool
    zero_side_effects: bool

    def __repr__(self) -> str:
        return "_LTExternalAuthority(<opaque>)"


def _invalid_lt_external_authority() -> _LTExternalAuthority:
    return _LTExternalAuthority(False, False, False, False, False, False, False)


def _lt_external_authority_bits(value: object) -> tuple[bool, ...]:
    if type(value) is not _LTExternalAuthority:
        return (False,) * 7
    authority = cast(_LTExternalAuthority, value)
    return (
        authority.seed_exact,
        authority.frozen_outputs_exact,
        authority.live_outputs_exact,
        authority.transport_exact,
        authority.child_provenance_exact,
        authority.mutations_exact,
        authority.zero_side_effects,
    )


def _lt_external_authority_accepted(value: object) -> bool:
    bits = _lt_external_authority_bits(value)
    return len(bits) == 7 and all(type(bit) is bool and bit for bit in bits)


def _byte_sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest().upper()


def _strict_json_object(value: bytes) -> dict[str, object] | None:
    def reject_constant(_value: str) -> object:
        raise ValueError

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        mapping: dict[str, object] = {}
        for key, item in pairs:
            if key in mapping:
                raise ValueError
            mapping[key] = item
        return mapping

    try:
        if type(value) is not bytes or not value or not value.isascii():
            return None
        decoded = value.decode("ascii", errors="strict")
        loaded: object = json.loads(
            decoded,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
        if type(loaded) is not dict:
            return None
        mapping = cast(dict[str, object], loaded)
        if not hmac.compare_digest(_canonical_bytes(mapping), value):
            return None
        return mapping
    except BaseException:
        return None


def _strict_xz_seed(
    value: bytes,
    *,
    expected_xz_sha256: str,
    expected_json_sha256: str,
) -> bytes:
    try:
        if (
            type(value) is not bytes
            or type(expected_xz_sha256) is not str
            or type(expected_json_sha256) is not str
            or not hmac.compare_digest(_byte_sha256(value), expected_xz_sha256)
        ):
            return b""
        decompressor = lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ,
            memlimit=128 * 1024 * 1024,
        )
        decoded = decompressor.decompress(value, max_length=31_232)
        if (
            not decompressor.eof
            or decompressor.needs_input
            or decompressor.unused_data
            or len(decoded) != 31_231
            or not decoded.isascii()
            or not hmac.compare_digest(_byte_sha256(decoded), expected_json_sha256)
        ):
            return b""
        return decoded
    except BaseException:
        return b""


def _xz_64m_rejected(value: bytes) -> bool:
    try:
        decompressor = lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ,
            memlimit=64 * 1024 * 1024,
        )
        decompressor.decompress(value, max_length=31_232)
    except lzma.LZMAError:
        return True
    except BaseException:
        return False
    return False


def _child_ast_manifest_bytes(source: object) -> bytes:
    try:
        if (
            type(source) is not str
            or not cast(str, source).isascii()
            or len(cast(str, source).encode("ascii")) >= 8_192
        ):
            return b""
        tree = python_ast.parse(cast(str, source), mode="exec")
        functions = [node for node in tree.body if type(node) is python_ast.FunctionDef]
        if len(functions) != 7:
            return b""
        rows: list[list[object]] = []
        for function in functions:
            arguments = [
                argument.arg
                for argument in (
                    *function.args.posonlyargs,
                    *function.args.args,
                    *function.args.kwonlyargs,
                )
            ]
            body_nodes = [
                nested for statement in function.body for nested in python_ast.walk(statement)
            ]
            stores = sorted(
                {
                    node.id
                    for node in body_nodes
                    if type(node) is python_ast.Name and type(node.ctx) is python_ast.Store
                }
            )
            deletes = sorted(
                {
                    node.id
                    for node in body_nodes
                    if type(node) is python_ast.Name and type(node.ctx) is python_ast.Del
                }
            )
            assertion_names = [
                node.test.id
                for node in body_nodes
                if type(node) is python_ast.Assert and type(node.test) is python_ast.Name
            ]
            rows.append(
                [
                    function.name,
                    arguments,
                    stores,
                    deletes,
                    assertion_names,
                ]
            )
        return _canonical_bytes(rows)
    except BaseException:
        return b""


def _lt_seed_forms(
    tokens: tuple[str, ...],
    reprs: tuple[str, ...],
    json_inners: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[int, ...], list[list[object]]]:
    representations: list[str] = []
    first_owners: list[int] = []
    token_manifest: list[list[object]] = []
    for token, frozen_repr, frozen_json_inner in zip(
        tokens,
        reprs,
        json_inners,
        strict=True,
    ):
        encoded = token.encode("utf-8")
        raw_forms = (
            token,
            frozen_repr,
            frozen_json_inner,
            frozen_json_inner.replace("/", "\\/"),
            "".join(f"\\u{ord(character):04x}" for character in token),
            "".join(f"\\u{ord(character):04X}" for character in token),
            "".join(f"\\x{ord(character):02x}" for character in token),
            "".join(f"\\x{ord(character):02X}" for character in token),
            encoded.hex(),
            encoded.hex().upper(),
            base64.b64encode(encoded).decode("ascii"),
        )
        local: list[tuple[int, str]] = []
        local_seen: set[str] = set()
        for family_index, representation in enumerate(raw_forms):
            if representation and representation not in local_seen:
                local_seen.add(representation)
                local.append((family_index, representation))
        local_values = [representation for _family, representation in local]
        token_manifest.append(
            [
                _byte_sha256(encoded),
                len(local_values),
                _byte_sha256(_canonical_bytes(local_values)),
            ]
        )
        global_seen = set(representations)
        for family_index, representation in local:
            if representation not in global_seen:
                global_seen.add(representation)
                representations.append(representation)
                first_owners.append(family_index)
    return tuple(representations), tuple(first_owners), token_manifest


def _transport_rows_from_bits(
    representations: tuple[str, ...],
    bits: bytes,
    bit_count: int,
) -> list[list[object]] | None:
    try:
        if (
            type(bits) is not bytes
            or type(bit_count) is not int
            or bit_count != 4_060
            or len(bits) != 508
            or bits[-1] & 0x0F
        ):
            return None
        values = tuple(
            bool(bits[index // 8] & (1 << (7 - index % 8))) for index in range(bit_count)
        )
        if len(representations) != 812 or len(values) != len(representations) * 5:
            return None
        return [
            [
                ordinal,
                _byte_sha256(representation.encode("utf-8")),
                list(values[ordinal * 5 : ordinal * 5 + 5]),
            ]
            for ordinal, representation in enumerate(representations)
        ]
    except BaseException:
        return None


def _acceptance_bits_exact(candidate: object, seed: _LTExternalSeed) -> bool:
    try:
        return (
            type(candidate) is bytes
            and type(seed) is _LTExternalSeed
            and seed.exact
            and hmac.compare_digest(cast(bytes, candidate), seed.acceptance_bits)
            and _transport_rows_from_bits(seed.representations, cast(bytes, candidate), 4_060)
            is not None
        )
    except BaseException:
        return False


def _lt_output_metadata_exact(raw_outputs: tuple[tuple[str, bytes], ...]) -> bool:
    try:
        if tuple(name for name, _raw in raw_outputs) != tuple(
            row[0] for row in _LT_D1C4_OUTPUT_METADATA
        ):
            return False
        for (name, raw), metadata in zip(
            raw_outputs,
            _LT_D1C4_OUTPUT_METADATA,
            strict=True,
        ):
            (
                expected_name,
                raw_length,
                raw_sha256,
                gzip_length,
                gzip_sha256,
                base64_length,
                base64_sha256,
            ) = metadata
            if name != expected_name:
                return False
            if not (
                len(raw) == raw_length
                and hmac.compare_digest(_byte_sha256(raw), raw_sha256)
            ):
                return False
            if _ZLIB_NG:
                # The frozen transport is stock zlib's level-9 stream. zlib-ng (CPython 3.14's
                # Windows builds) writes a different, equally valid DEFLATE stream for the same
                # raw bytes, so only stock zlib can reproduce the transport pins below.
                continue
            compressed = gzip.compress(raw, compresslevel=9, mtime=0)
            # CPython 3.12 delegates mtime=0 to zlib, whose gzip OS byte is
            # platform-specific. The frozen transport uses the portable 255
            # marker; the compressed payload, trailer and raw hashes stay exact.
            compressed = compressed[:9] + b"\xff" + compressed[10:]
            encoded = base64.b64encode(compressed)
            if not (
                len(compressed) == gzip_length
                and hmac.compare_digest(_byte_sha256(compressed), gzip_sha256)
                and len(encoded) == base64_length
                and hmac.compare_digest(_byte_sha256(encoded), base64_sha256)
            ):
                return False
        return True
    except BaseException:
        return False


def _lt_seed_from_json_bytes(value: bytes) -> _LTExternalSeed:
    try:
        payload = _strict_json_object(value)
        if payload is None or frozenset(payload) != _LT_D1C4_SEED_KEYS:
            return _invalid_lt_external_seed()
        if payload["codec"] != "bundleinspector-lt-d1c4-seed-v1":
            return _invalid_lt_external_seed()

        form_order = payload["form_order"]
        transport_order = payload["matrix_transport_order"]
        tokens_value = payload["tokens"]
        reprs_value = payload["reprs"]
        json_inners_value = payload["json_inners"]
        if (
            type(form_order) is not list
            or tuple(form_order) != _LT_D1C4_FORM_ORDER
            or type(transport_order) is not list
            or tuple(transport_order) != _LT_D1C4_TRANSPORT_ORDER
            or type(tokens_value) is not list
            or type(reprs_value) is not list
            or type(json_inners_value) is not list
            or not (len(tokens_value) == len(reprs_value) == len(json_inners_value) == 85)
            or any(
                type(item) is not str or not cast(str, item) or not cast(str, item).isascii()
                for collection in (tokens_value, reprs_value, json_inners_value)
                for item in cast(list[object], collection)
            )
        ):
            return _invalid_lt_external_seed()
        tokens = tuple(cast(list[str], tokens_value))
        reprs = tuple(cast(list[str], reprs_value))
        json_inners = tuple(cast(list[str], json_inners_value))
        if len(set(tokens)) != 85:
            return _invalid_lt_external_seed()

        representations, first_owners, token_manifest = _lt_seed_forms(
            tokens,
            reprs,
            json_inners,
        )
        if len(representations) != 812 or Counter(first_owners) != Counter(
            dict(enumerate(_LT_D1C4_FIRST_OWNER_COUNTS))
        ):
            return _invalid_lt_external_seed()

        bit_count = payload["matrix_acceptance_bit_count"]
        encoded_bits = payload["matrix_acceptance_bits_base64"]
        if (
            type(bit_count) is not int
            or bit_count != 4_060
            or type(encoded_bits) is not str
            or len(cast(str, encoded_bits)) != 680
            or not cast(str, encoded_bits).isascii()
        ):
            return _invalid_lt_external_seed()
        bits = base64.b64decode(cast(str, encoded_bits), validate=True)
        transport_rows = _transport_rows_from_bits(representations, bits, bit_count)
        if transport_rows is None:
            return _invalid_lt_external_seed()

        child_source = payload["child_source"]
        ast_manifest = payload["ast_manifest"]
        outputs = payload["outputs"]
        if (
            type(child_source) is not str
            or type(ast_manifest) is not str
            or not cast(str, child_source).isascii()
            or not cast(str, ast_manifest).isascii()
            or type(outputs) is not list
            or outputs != [list(row[:3]) for row in _LT_D1C4_OUTPUT_METADATA]
        ):
            return _invalid_lt_external_seed()
        child_source_text = cast(str, child_source)
        ast_manifest_text = cast(str, ast_manifest)
        ast_manifest_bytes = ast_manifest_text.encode("ascii")
        parsed_ast_manifest = _strict_json_object(ast_manifest_bytes)
        if parsed_ast_manifest is not None:
            return _invalid_lt_external_seed()
        try:
            ast_manifest_value: object = json.loads(ast_manifest_text)
        except BaseException:
            return _invalid_lt_external_seed()
        if (
            type(ast_manifest_value) is not list
            or not hmac.compare_digest(_canonical_bytes(ast_manifest_value), ast_manifest_bytes)
            or not hmac.compare_digest(
                _child_ast_manifest_bytes(child_source_text),
                ast_manifest_bytes,
            )
        ):
            return _invalid_lt_external_seed()

        raw_outputs = (
            ("representations", _canonical_bytes(list(representations))),
            ("token_manifest", _canonical_bytes(token_manifest)),
            ("transport_matrix", _canonical_bytes(transport_rows)),
            ("child_source", child_source_text.encode("ascii")),
            ("ast_manifest", ast_manifest_bytes),
        )
        if not _lt_output_metadata_exact(raw_outputs):
            return _invalid_lt_external_seed()
        return _LTExternalSeed(
            exact=True,
            tokens=tokens,
            reprs=reprs,
            json_inners=json_inners,
            representations=representations,
            first_owners=first_owners,
            acceptance_bits=bits,
            child_source=child_source_text,
            ast_manifest=ast_manifest_text,
            json_bytes=value,
            raw_outputs=raw_outputs,
        )
    except BaseException:
        return _invalid_lt_external_seed()


def _decode_lt_external_seed(value: object = _LT_D1C4_SEED_B64) -> _LTExternalSeed:
    try:
        if (
            type(value) is not str
            or len(cast(str, value)) != 4_140
            or not cast(str, value).isascii()
            or cast(str, value).strip() != value
            or any(character in cast(str, value) for character in "\r\n\t ")
            or not hmac.compare_digest(
                _byte_sha256(cast(str, value).encode("ascii")),
                _LT_D1C4_SEED_B64_SHA256,
            )
        ):
            return _invalid_lt_external_seed()
        compressed = base64.b64decode(cast(str, value), validate=True)
        if (
            len(compressed) != 3_104
            or not hmac.compare_digest(_byte_sha256(compressed), _LT_D1C4_XZ_SHA256)
            or not _xz_64m_rejected(compressed)
        ):
            return _invalid_lt_external_seed()
        decoded = _strict_xz_seed(
            compressed,
            expected_xz_sha256=_LT_D1C4_XZ_SHA256,
            expected_json_sha256=_LT_D1C4_JSON_SHA256,
        )
        if not decoded:
            return _invalid_lt_external_seed()
        return _lt_seed_from_json_bytes(decoded)
    except BaseException:
        return _invalid_lt_external_seed()


def _raw_outputs_equal(
    expected: tuple[tuple[str, bytes], ...],
    actual: tuple[tuple[str, bytes], ...],
) -> bool:
    try:
        return len(expected) == len(actual) == 5 and all(
            expected_name == actual_name
            and type(expected_raw) is bytes
            and type(actual_raw) is bytes
            and hmac.compare_digest(expected_raw, actual_raw)
            for (expected_name, expected_raw), (actual_name, actual_raw) in zip(
                expected,
                actual,
                strict=True,
            )
        )
    except BaseException:
        return False


def _prelaunch_temporary_directory_value() -> str:
    return str(Path(__file__).resolve().parent / ".lt-authority-prelaunch-unused")


def _live_transport_matrix(representations: tuple[str, ...]) -> bytes:
    try:
        temporary_directory = _prelaunch_temporary_directory_value()
        command = _failure_probe_command()
        environment = _failure_probe_environment(temporary_directory)
        rows: list[list[object]] = []
        for ordinal, representation in enumerate(representations):
            command_attack = [*command[:-1], representation, command[-1]]
            environment_attack = dict(environment)
            environment_attack["PATH"] = representation
            encoded = representation.encode("utf-8")
            acceptance = [
                _probe_source_is_private(_FORCED_FAILURE_PROBE + representation),
                _probe_command_is_private(command_attack),
                _probe_environment_is_private(
                    environment_attack,
                    temporary_directory=temporary_directory,
                ),
                _probe_stdout_is_private(encoded),
                _probe_stderr_is_private(encoded),
            ]
            if any(type(value) is not bool for value in acceptance):
                return b""
            rows.append([ordinal, _byte_sha256(encoded), acceptance])
        return _canonical_bytes(rows)
    except BaseException:
        return b""


def _live_lt_outputs(seed: _LTExternalSeed) -> tuple[tuple[str, bytes], ...]:
    try:
        if (
            type(seed) is not _LTExternalSeed
            or not seed.exact
            or tuple(_PRIVATE_FAILURE_TOKENS) != seed.tokens
            or tuple(repr(token) for token in _PRIVATE_FAILURE_TOKENS) != seed.reprs
            or tuple(
                json.dumps(token, ensure_ascii=True)[1:-1] for token in _PRIVATE_FAILURE_TOKENS
            )
            != seed.json_inners
        ):
            return ()
        representations = tuple(_PRIVATE_FAILURE_REPRESENTATIONS)
        token_manifest = [
            [
                _byte_sha256(token.encode("utf-8")),
                len(_forbidden_representations(token)),
                _byte_sha256(_canonical_bytes(list(_forbidden_representations(token)))),
            ]
            for token in _PRIVATE_FAILURE_TOKENS
        ]
        return (
            ("representations", _canonical_bytes(list(representations))),
            ("token_manifest", _canonical_bytes(token_manifest)),
            ("transport_matrix", _live_transport_matrix(representations)),
            ("child_source", _FORCED_FAILURE_PROBE.encode("ascii")),
            ("ast_manifest", _child_ast_manifest_bytes(_FORCED_FAILURE_PROBE)),
        )
    except BaseException:
        return ()


def _replace_raw_output(
    outputs: tuple[tuple[str, bytes], ...],
    name: str,
    replacement: bytes,
) -> tuple[tuple[str, bytes], ...]:
    return tuple(
        (output_name, replacement if output_name == name else raw) for output_name, raw in outputs
    )


def _raw_mutation_rejected(
    frozen: tuple[tuple[str, bytes], ...],
    name: str,
    replacement: bytes,
) -> bool:
    return not _raw_outputs_equal(frozen, _replace_raw_output(frozen, name, replacement))


def _lt_child_source_mutations(source: str) -> tuple[tuple[str, bool], ...]:
    mutations = (
        source.replace("def _load():", "def _load_changed():", 1),
        source.replace(
            "def _invoke(function, ordinal):",
            "def _invoke(function, ordinal_changed):",
            1,
        ),
        source.replace(
            "        observation = function(ordinal)", "        changed = function(ordinal)", 1
        ),
        source.replace("    del namespace\n", "", 1),
        source.replace("    assert ready\n", "    assert not ready\n", 1),
        source.replace(
            "        observation = function(ordinal)",
            "        raw_globals = function.__globals__\n        observation = function(ordinal)",
            1,
        ),
        source.replace(
            "def _load():",
            'def _load():\n    raw_argv = __import__("sys").argv',
            1,
        ),
        source.replace(
            "def _load():",
            "def _load():\n    raw_environment = os.environ",
            1,
        ),
        source.replace(
            "def _load():",
            'def _load():\n    raw_temp = os.environ.get("TEMP")',
            1,
        ),
        source.replace(
            '    identity = namespace["_forced_identity_failure"]',
            '    raw_source = namespace\n    identity = namespace["_forced_identity_failure"]',
            1,
        ),
        source.replace(
            "    return _invoke(_IDENTITY, ordinal)",
            "    return True, True, False",
            1,
        ),
        source.replace(
            "    return _invoke(_MATERIALIZE, ordinal)",
            "    return True, True, False",
            1,
        ),
        source.replace(
            "def _invoke(function, ordinal):\n    try:",
            "def _invoke(function, ordinal):\n    return True, True, False\n    try:",
            1,
        ),
        source + "\nraw_namespace = globals()\n",
    )
    expected_ast = _child_ast_manifest_bytes(source)
    return tuple(
        (
            mutation,
            mutation != source
            and not hmac.compare_digest(mutation.encode("ascii"), source.encode("ascii"))
            and (
                index >= 10
                or not hmac.compare_digest(_child_ast_manifest_bytes(mutation), expected_ast)
            ),
        )
        for index, mutation in enumerate(mutations)
    )


def _guarded_side_effect_transition(
    authority: object,
    temporary_directory_factory: object,
    writer: object,
    spawner: object,
) -> bool:
    if not _lt_external_authority_accepted(authority):
        return False
    if not all(callable(callback) for callback in (temporary_directory_factory, writer, spawner)):
        return False
    try:
        cast(Any, temporary_directory_factory)()
        cast(Any, writer)()
        cast(Any, spawner)()
        return True
    except BaseException:
        return False


def _lt_external_mutation_self_oracle(
    seed: _LTExternalSeed,
) -> tuple[bool, bool]:
    try:
        if type(seed) is not _LTExternalSeed or not seed.exact:
            return False, False
        frozen = seed.raw_outputs
        rejections: list[bool] = []

        family_rejections = tuple(
            _raw_mutation_rejected(
                frozen,
                "representations",
                _canonical_bytes(
                    [
                        representation
                        for representation, owner in zip(
                            seed.representations,
                            seed.first_owners,
                            strict=True,
                        )
                        if owner != family_index
                    ]
                ),
            )
            for family_index in range(len(_LT_D1C4_FIRST_OWNER_COUNTS))
        )
        rejections.extend(family_rejections)

        for name in ("representations", "token_manifest", "transport_matrix", "ast_manifest"):
            raw = dict(frozen)[name]
            value: object = json.loads(raw)
            if type(value) is not list or not value:
                return False, False
            sequence = cast(list[object], value)
            additions: dict[str, object] = {
                "representations": "lt-d1c4-added-representation",
                "token_manifest": ["0" * 64, 1, "1" * 64],
                "transport_matrix": [-1, "0" * 64, [False] * 5],
                "ast_manifest": ["added", [], [], [], []],
            }
            variants = (
                sequence[1:],
                [*sequence, sequence[0]],
                [*sequence, additions[name]],
                list(reversed(sequence)),
            )
            rejections.extend(
                _raw_mutation_rejected(frozen, name, _canonical_bytes(variant))
                for variant in variants
            )

        bits = seed.acceptance_bits
        bit_structure_rejections = (
            not _acceptance_bits_exact(bits[1:], seed),
            not _acceptance_bits_exact(bits + bits[:1], seed),
            not _acceptance_bits_exact(bits + b"\0", seed),
            not _acceptance_bits_exact(bits[1:] + b"\x80", seed),
            _transport_rows_from_bits(
                seed.representations,
                bits[:-1] + bytes([bits[-1] | 0x01]),
                4_060,
            )
            is None,
        )
        bit_flip_rejections = []
        for bit_index in range(4_060):
            changed = bytearray(bits)
            changed[bit_index // 8] ^= 1 << (7 - bit_index % 8)
            bit_flip_rejections.append(not _acceptance_bits_exact(bytes(changed), seed))
        rejections.extend(bit_structure_rejections)
        rejections.extend(bit_flip_rejections)

        malformed_base64 = (
            _LT_D1C4_SEED_B64[:-1],
            _LT_D1C4_SEED_B64 + "A",
            "!" + _LT_D1C4_SEED_B64[1:],
            _LT_D1C4_SEED_B64 + "\n",
        )
        rejections.extend(not _decode_lt_external_seed(value).exact for value in malformed_base64)

        compressed = base64.b64decode(_LT_D1C4_SEED_B64, validate=True)
        malformed_xz = compressed[:-1]
        trailing_xz = compressed + b"\0"
        rejections.extend(
            (
                not _strict_xz_seed(
                    malformed_xz,
                    expected_xz_sha256=_byte_sha256(malformed_xz),
                    expected_json_sha256=_LT_D1C4_JSON_SHA256,
                ),
                not _strict_xz_seed(
                    trailing_xz,
                    expected_xz_sha256=_byte_sha256(trailing_xz),
                    expected_json_sha256=_LT_D1C4_JSON_SHA256,
                ),
            )
        )

        payload = cast(dict[str, object], json.loads(seed.json_bytes))
        extra_key = copy.deepcopy(payload)
        extra_key["unexpected"] = False
        missing_key = copy.deepcopy(payload)
        del missing_key["codec"]
        changed_output = copy.deepcopy(payload)
        cast(list[list[object]], changed_output["outputs"])[0][1] = 272_084
        changed_padding = copy.deepcopy(payload)
        encoded_bits = cast(str, changed_padding["matrix_acceptance_bits_base64"])
        padding_bytes = bytearray(base64.b64decode(encoded_bits, validate=True))
        padding_bytes[-1] |= 0x01
        changed_padding["matrix_acceptance_bits_base64"] = base64.b64encode(padding_bytes).decode(
            "ascii"
        )
        duplicate_key = seed.json_bytes.replace(
            b"{",
            b'{"codec":"duplicate",',
            1,
        )
        noncanonical = seed.json_bytes + b" "
        json_mutations = (
            _canonical_bytes(extra_key),
            _canonical_bytes(missing_key),
            _canonical_bytes(changed_output),
            _canonical_bytes(changed_padding),
            duplicate_key,
            noncanonical,
        )
        rejections.extend(not _lt_seed_from_json_bytes(value).exact for value in json_mutations)

        child_mutations = _lt_child_source_mutations(seed.child_source)
        if len(child_mutations) != 14:
            return False, False
        for mutation, ast_changed in child_mutations:
            rejections.append(ast_changed)
            rejections.append(
                _raw_mutation_rejected(
                    frozen,
                    "child_source",
                    mutation.encode("ascii"),
                )
            )

        invalid = _invalid_lt_external_authority()
        invalid_bits = _lt_external_authority_bits(invalid)
        side_effect_counts = [0, 0, 0]

        def mark(index: int) -> None:
            side_effect_counts[index] += 1

        for rejected in rejections:
            candidate: _LTExternalAuthority = (
                invalid
                if rejected
                else _LTExternalAuthority(True, True, True, True, True, True, True)
            )
            if _guarded_side_effect_transition(
                candidate,
                functools.partial(mark, 0),
                functools.partial(mark, 1),
                functools.partial(mark, 2),
            ):
                return False, False
        mutation_exact = (
            len(family_rejections) == 11
            and all(family_rejections)
            and len(bit_flip_rejections) == 4_060
            and all(bit_flip_rejections)
            and len(rejections) == 4_132
            and all(rejections)
            and len(invalid_bits) == 7
            and not any(invalid_bits)
        )
        return mutation_exact, side_effect_counts == [0, 0, 0]
    except BaseException:
        return False, False


def _prelaunch_caps_exact() -> bool:
    try:
        temporary_directory = _prelaunch_temporary_directory_value()
        command = _failure_probe_command()
        environment = _failure_probe_environment(temporary_directory)
        return (
            type(temporary_directory) is str
            and Path(temporary_directory).is_absolute()
            and len(temporary_directory.encode("utf-8")) < 4_096
            and _text_is_private(temporary_directory, byte_limit=4_095)
            and _probe_source_is_private(_FORCED_FAILURE_PROBE)
            and _probe_command_is_private(command)
            and _probe_environment_is_private(
                environment,
                temporary_directory=temporary_directory,
            )
        )
    except BaseException:
        return False


@functools.lru_cache(maxsize=1)
def _lt_external_prelaunch_authority() -> _LTExternalAuthority:
    try:
        seed = _decode_lt_external_seed()
        if not seed.exact:
            return _invalid_lt_external_authority()
        live_outputs = _live_lt_outputs(seed)
        frozen_outputs_exact = _lt_output_metadata_exact(seed.raw_outputs)
        live_outputs_exact = _raw_outputs_equal(seed.raw_outputs, live_outputs)
        transport_exact = (
            len(seed.acceptance_bits) == 508
            and not any(seed.acceptance_bits)
            and len(dict(seed.raw_outputs)["transport_matrix"]) == 85_151
        )
        child_provenance_exact = (
            hmac.compare_digest(seed.child_source, _FORCED_FAILURE_PROBE)
            and hmac.compare_digest(seed.ast_manifest.encode("ascii"), live_outputs[-1][1])
            and _prelaunch_caps_exact()
        )
        mutations_exact, zero_side_effects = _lt_external_mutation_self_oracle(seed)
        checks = (
            seed.exact,
            frozen_outputs_exact,
            live_outputs_exact,
            transport_exact,
            child_provenance_exact,
            mutations_exact,
            zero_side_effects,
        )
        if not all(type(check) is bool and check for check in checks):
            return _invalid_lt_external_authority()
        return _LTExternalAuthority(*checks)
    except BaseException:
        return _invalid_lt_external_authority()


def _run_forced_gate_showlocals_probe() -> _FailureProbeObservation:
    if _probe_child_sentinel(os.environ.get("LT_AUTHORITY_PROBE_CHILD")):
        return _failed_failure_probe_observation(timed_out=False)
    external_authority = _lt_external_prelaunch_authority()
    invocation_attacks_rejected = _probe_invocation_attack_self_oracle()
    sentinel_guard_exact = _probe_sentinel_guard_exact()
    if not (
        _lt_external_authority_accepted(external_authority)
        and invocation_attacks_rejected
        and sentinel_guard_exact
    ):
        return _failed_failure_probe_observation(timed_out=False)
    try:
        with tempfile.TemporaryDirectory(prefix="lt-failure-") as temporary_directory:
            command = _failure_probe_command()
            environment = _failure_probe_environment(temporary_directory)
            probe_private = _probe_source_is_private(_FORCED_FAILURE_PROBE)
            command_private = _probe_command_is_private(command)
            environment_private = _probe_environment_is_private(
                environment,
                temporary_directory=temporary_directory,
            )
            scanner_attacks_rejected = _probe_privacy_attack_self_oracle(
                temporary_directory=temporary_directory,
                command=command,
                environment=environment,
            )
            if not all(
                (
                    probe_private,
                    command_private,
                    environment_private,
                    scanner_attacks_rejected,
                    invocation_attacks_rejected,
                    sentinel_guard_exact,
                )
            ):
                return _failed_failure_probe_observation(timed_out=False)

            probe_path = Path(temporary_directory) / "test_lt_failure_probe.py"
            probe_path.write_bytes(_FORCED_FAILURE_PROBE.encode("ascii"))
            try:
                completed = subprocess.run(
                    command,
                    cwd=temporary_directory,
                    check=False,
                    capture_output=True,
                    timeout=_PROBE_HANG_GUARD_SECONDS,
                    env=environment,
                )
            except subprocess.TimeoutExpired:
                return _failed_failure_probe_observation(timed_out=True)
            except BaseException:
                return _failed_failure_probe_observation(timed_out=False)

            stdout = completed.stdout
            stderr = completed.stderr
            stdout_private = _probe_stdout_is_private(stdout)
            stderr_private = _probe_stderr_is_private(stderr)
            stderr_empty = _probe_stderr_is_empty(stderr)
            if type(stdout) is not bytes:
                return _failed_failure_probe_observation(timed_out=False)
            try:
                text = stdout.decode("utf-8", errors="strict")
            except BaseException:
                return _failed_failure_probe_observation(timed_out=False)
            node_ids = tuple(
                [f"identity-{ordinal:02d}" for ordinal in range(19)]
                + [f"materialize-{ordinal:02d}" for ordinal in range(10)]
            )
            probe_private = probe_private and _probe_source_is_private(_FORCED_FAILURE_PROBE)
            command_private = command_private and _probe_command_is_private(command)
            environment_private = environment_private and _probe_environment_is_private(
                environment,
                temporary_directory=temporary_directory,
            )
            return _FailureProbeObservation(
                process_completed=True,
                timed_out=False,
                returncode_exact=completed.returncode == 1,
                stderr_empty=stderr_empty,
                output_bounded=len(stdout) < 65_536,
                output_private=stdout_private and stderr_private,
                probe_private=probe_private,
                command_private=command_private,
                environment_private=environment_private,
                node_ids_exact=all(text.count(f"[{node_id}]") == 2 for node_id in node_ids),
                failure_count_exact=(
                    text.count("29 failed in ") == 1
                    and " passed" not in text
                    and " skipped" not in text
                    and " deselected" not in text
                ),
                final_gate_exact=(
                    text.count(">       assert forced_gate") == 29
                    and ">       assert ready" not in text
                    and ">       assert mutation_exact" not in text
                    and text.count("forced_gate = False") == 29
                    and text.count("mutation_exact = True") == 29
                    and text.count("ready      = True") == 29
                ),
                scanner_attacks_rejected=scanner_attacks_rejected,
                invocation_attacks_rejected=invocation_attacks_rejected,
                sentinel_guard_exact=sentinel_guard_exact,
            )
    except BaseException:
        return _failed_failure_probe_observation(timed_out=False)


def _forced_gate_matrix_exact() -> tuple[bool, bool, bool]:
    try:
        identity = tuple(_forced_identity_failure(ordinal) for ordinal in range(19))
        materialization = tuple(_forced_materialization_failure(ordinal) for ordinal in range(10))
        identity_exact = len(identity) == 19 and all(
            observation.ready and observation.mutation_exact and not observation.forced_gate
            for observation in identity
        )
        materialization_exact = len(materialization) == 10 and all(
            observation.ready and observation.mutation_exact and not observation.forced_gate
            for observation in materialization
        )
        invalid_inputs_exact = all(
            not any(_identity_bits(_identity_authority(forced_failure=cast(int, value))))
            for value in (True, False, -1, 19, 1.0, "0")
        ) and all(
            _invoke_forced_gate(_forced_materialization_failure, cast(int, value))
            == (False, False, False)
            for value in (True, False, -1, 10, 1.0, "0")
        )
        return identity_exact, materialization_exact, invalid_inputs_exact
    except BaseException:
        return False, False, False


def test_loop_header_authority_identity_and_hashes() -> None:
    identity = _identity_authority()
    mutations = _self_oracle_mutations()
    opaque_repr_is_private = _opaque_repr_self_oracle()
    clean_worker_schema_is_strict = _clean_worker_schema_self_oracle()
    showlocals = _run_showlocals_probe()
    forced_showlocals = _run_forced_gate_showlocals_probe()
    forced_identity_exact, forced_materialization_exact, invalid_inputs_exact = (
        _forced_gate_matrix_exact()
    )

    assert identity.case_count_exact
    assert identity.case_ids_unique
    assert identity.param_ids_exact
    assert identity.admitted_profile_count_exact
    assert identity.sources_unique
    assert identity.family_counts_exact
    assert identity.status_counts_exact
    assert identity.source_bytes_total_exact
    assert identity.source_shape_exact
    assert identity.source_lengths_exact
    assert identity.source_hashes_exact
    assert identity.source_manifest_digest_exact
    assert identity.semantic_digest_exact
    assert identity.node_scenario_count_exact
    assert identity.node_timeout_count_exact
    assert identity.node_full_digest_exact
    assert identity.node_case_digest_exact
    assert identity.event_bytes_exact
    assert identity.collection_count_exact

    assert mutations.event_digest_changes
    assert mutations.snapshot_digests_change
    assert mutations.metadata_filter_exact
    assert mutations.node_status_digest_changes
    assert mutations.node_request_digest_changes
    assert mutations.determinism_body_mutation_rejected
    assert mutations.worker_body_mutation_rejected

    assert opaque_repr_is_private
    assert clean_worker_schema_is_strict
    assert showlocals.process_completed
    assert not showlocals.timed_out
    assert showlocals.returncode_exact
    assert showlocals.stderr_empty
    assert showlocals.output_bounded
    assert showlocals.output_private
    assert showlocals.opaque_case_present
    assert showlocals.opaque_observation_present
    assert showlocals.opaque_container_present

    assert forced_showlocals.process_completed
    assert not forced_showlocals.timed_out
    assert forced_showlocals.returncode_exact
    assert forced_showlocals.stderr_empty
    assert forced_showlocals.output_bounded
    assert forced_showlocals.output_private
    assert forced_showlocals.probe_private
    assert forced_showlocals.command_private
    assert forced_showlocals.environment_private
    assert forced_showlocals.node_ids_exact
    assert forced_showlocals.failure_count_exact
    assert forced_showlocals.final_gate_exact
    assert forced_showlocals.scanner_attacks_rejected
    assert forced_showlocals.invocation_attacks_rejected
    assert forced_showlocals.sentinel_guard_exact

    assert forced_identity_exact
    assert forced_materialization_exact
    assert invalid_inputs_exact


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=param_id) for case, param_id in zip(_CASES, _PARAM_IDS, strict=True)],
)
def test_loop_header_semantics(case: _Case) -> None:
    observation = _observe(case.source)
    expected_hash = _sha256(_expected_snapshot(case))
    actual_hash = observation.semantic_sha256
    assert hmac.compare_digest(actual_hash, expected_hash)
    assert 0 < observation.work <= 4_096
    if case.case_id in _STABLE_BOUNDED_IDS:
        assert observation.work <= 8
    if case.admitted_body_activations is not None:
        assert observation.body_activations == case.admitted_body_activations
    privacy = _snapshot_privacy(case, observation)
    assert privacy.dead_control_clean
    assert privacy.events_private


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=param_id) for case, param_id in zip(_CASES, _PARAM_IDS, strict=True)],
)
def test_loop_header_fresh_node_oracle(case: _Case) -> None:
    observation = _fresh_node_digest(case)
    expected_digest = _sha256(_expected_node_trace(case))
    assert observation.command_private
    assert observation.process_completed
    assert not observation.timed_out
    assert observation.exception_free
    assert observation.returncode_ok
    assert observation.stderr_empty
    assert observation.stdout_bytes == 64
    assert observation.stdout_is_digest
    assert hmac.compare_digest(observation.digest, expected_digest)


def test_loop_header_forward_repeat_reverse_determinism() -> None:
    observation = _observe_determinism()
    ordered = observation.ordered
    assert observation.evaluation_completed
    assert observation.exception_free
    assert observation.forward_repeat_equal
    assert observation.forward_reverse_equal
    assert ordered.structure_valid
    assert ordered.hashes_valid
    assert ordered.work_bounded
    assert ordered.stable_work_bounded
    assert ordered.body_values_valid
    assert ordered.semantic_digest in {
        _CURRENT_SEMANTIC_DIGEST,
        _EXPECTED_SEMANTIC_DIGEST,
    }
    assert ordered.target_body_profiles_accepted


def test_loop_header_clean_worker_is_bounded_deterministic_and_private() -> None:
    observation = _run_clean_worker()
    ordered = observation.ordered
    assert observation.command_private
    assert observation.process_completed
    assert not observation.timed_out
    assert observation.exception_free
    assert observation.returncode_ok
    assert observation.stderr_empty
    assert observation.stdout_bounded
    assert observation.stdout_bytes < 4_096
    assert observation.output_private
    assert observation.json_parsed
    assert observation.json_is_object
    assert observation.schema_valid
    assert observation.completed_exactly
    assert observation.repeat_equal
    assert observation.reverse_equal
    assert observation.worker_bounded
    assert observation.stdout_bytes == {
        _CURRENT_SEMANTIC_DIGEST: 3_095,
        _EXPECTED_SEMANTIC_DIGEST: 3_123,
    }.get(ordered.semantic_digest)
    assert ordered.structure_valid
    assert ordered.hashes_valid
    assert ordered.work_bounded
    assert ordered.stable_work_bounded
    assert ordered.body_values_valid
    assert ordered.semantic_digest in {
        _CURRENT_SEMANTIC_DIGEST,
        _EXPECTED_SEMANTIC_DIGEST,
    }
    assert ordered.target_body_profiles_accepted
    work = _observe_worker_work(ordered.semantic_digest)
    assert work.measured
    assert work.summaries_match_worker
    assert work.forward_reverse_equal
    assert work.work_bounded
    assert work.loop_iterations_linear
