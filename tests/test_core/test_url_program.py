"""URL program evaluation (F-03 §7): JavaScript string/number semantics, the regular-expression
subset, WHATWG URL resolution, conditional variants, and a differential fuzz against Node.js."""

import hashlib
import json
import random
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.core.url_program import (
    MAX_REGEX_LENGTH,
    JsArray,
    JsObject,
    ProgramEvaluationError,
    convert_js_regex,
    evaluate_program,
    evaluate_program_value,
    evaluate_program_values,
    evaluate_url,
    js_replace,
    program_node_count,
    program_variants,
    value_identity,
    variant_id,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine


def lit(text):
    return {"op": "lit", "text": text}


def num(value):
    return {"op": "num", "value": value}


def loc(part):
    return {"op": "loc", "part": part}


def concat(*items):
    return {"op": "concat", "items": list(items)}


# `NX.direct.api.PROVIDER_BASE_URL` of F-03 §2 (b1), as the location lane compiles it.
B1 = concat(
    loc("protocol"),
    lit("//"),
    loc("host"),
    lit("/"),
    {
        "op": "cond",
        "test": {
            "op": "gt",
            "left": {"op": "len", "of": {"op": "split", "of": loc("pathname"), "sep": "/"}},
            "right": num(2),
        },
        "then": concat(
            {
                "op": "replace",
                "of": loc("pathname"),
                "pattern": {"regex": r"^\/|\/$", "flags": "g"},
                "with": "",
            },
            lit("/"),
        ),
        "else": lit(""),
    },
    lit("service/extdirect"),
)


@pytest.mark.parametrize(
    ("page", "expected", "condition"),
    [
        # F-03 §7.4, verbatim.
        ("https://example.com/", "https://example.com/service/extdirect", "V2"),
        ("https://example.com/nexus/", "https://example.com/nexus/service/extdirect", "V1"),
        (
            "https://example.com/nexus/#browse/welcome",
            "https://example.com/nexus/service/extdirect",
            "V1",
        ),
        ("https://example.com/nexus", "https://example.com/service/extdirect", "V2"),
        ("https://example.com:8443/a/b/", "https://example.com:8443/a/b/service/extdirect", "V1"),
    ],
)
def test_section_7_4_table(page, expected, condition):
    branches = []
    assert evaluate_url(B1, page, branches=branches) == expected
    assert variant_id(B1, branches) == condition


def test_variants_are_ordered_true_first_and_choices_select_one():
    rows, truncated = program_variants(B1)
    assert rows == [(True,), (False,)] and not truncated
    page = "https://example.com/nexus/"
    assert evaluate_url(B1, page, variant_choices=(True,)) == "https://example.com/nexus/service/extdirect"
    # A test that can be evaluated must agree with the chosen branch.
    assert evaluate_url(B1, page, variant_choices=(False,)) is None
    unknown = {**B1, "items": [*B1["items"][:4], {**B1["items"][4], "test": {"op": "placeholder", "token": "t", "expr": "t"}}, B1["items"][5]]}
    assert evaluate_url(unknown, page) is None
    assert evaluate_url(unknown, page, variant_choices=(False,)) == "https://example.com/service/extdirect"
    assert variant_id(concat(lit("/x")), []) is None


def test_variants_are_truncated_at_eight():
    def nested(depth, path):
        if depth == 0:
            return lit("/" + path)
        test = {"op": "placeholder", "token": f"t{depth}", "expr": f"t{depth}"}
        return {
            "op": "cond", "test": test,
            "then": nested(depth - 1, path + "a"), "else": nested(depth - 1, path + "b"),
        }

    rows, truncated = program_variants(concat(loc("origin"), nested(4, "")))
    assert len(rows) == 8 and truncated
    assert rows[0] == (True, True, True, True)


@pytest.mark.parametrize(
    ("program", "expected"),
    [
        (concat(loc("origin"), lit("/api/v1")), "https://ex.test:8443/api/v1"),
        ({"op": "index", "of": {"op": "split", "of": loc("href"), "sep": "#"}, "index": 0}, "https://ex.test:8443/a/b.html?q=1"),
        ({"op": "len", "of": {"op": "split", "of": loc("pathname"), "sep": "/", "limit": 2}}, 2),
        ({"op": "slice", "of": loc("pathname"), "args": [num(0), num(-5)]}, "/a/b"),
        ({"op": "substring", "of": loc("pathname"), "args": [num(5), num(1)]}, "a/b."),
        ({"op": "substr", "of": loc("pathname"), "args": [num(-6), num(2)]}, "b."),
        ({"op": "indexOf", "of": loc("pathname"), "args": [lit("/"), num(1)]}, 2),
        ({"op": "lastIndexOf", "of": loc("pathname"), "args": [lit("/")]}, 2),
        ({"op": "startsWith", "of": loc("pathname"), "args": [lit("/a")]}, True),
        ({"op": "endsWith", "of": loc("pathname"), "args": [lit(".html")]}, True),
        ({"op": "includes", "of": loc("search"), "args": [lit("q=")]}, True),
        ({"op": "upper", "of": loc("hostname")}, "EX.TEST"),
        ({"op": "add", "left": loc("port"), "right": num(1)}, "84431"),
        ({"op": "sub", "left": loc("port"), "right": num(1)}, 8442),
        ({"op": "eq", "left": loc("port"), "right": num(8443), "strict": False}, True),
        ({"op": "eq", "left": loc("port"), "right": num(8443)}, False),
        ({"op": "ne", "left": lit(""), "right": num(0), "strict": False}, False),
        ({"op": "eq", "left": {"op": "not", "of": num(0)}, "right": num(1), "strict": False}, True),
        ({"op": "gt", "left": lit("10"), "right": lit("9")}, False),
        ({"op": "gt", "left": lit("10"), "right": num(9)}, True),
        ({"op": "lt", "left": lit("x"), "right": num(1)}, False),
        ({"op": "or", "left": loc("hash"), "right": lit("#none")}, "#frag"),
        ({"op": "or", "left": {"op": "slice", "of": loc("hash"), "args": [num(9)]}, "right": lit("#none")}, "#none"),
        ({"op": "and", "left": loc("search"), "right": lit("yes")}, "yes"),
        ({"op": "prop", "of": {"op": "url", "rel": lit("../c?d#e"), "base": loc("href")}, "part": "pathname"}, "/c"),
        ({"op": "url", "rel": lit("api/x"), "base": loc("baseURI")}, "https://ex.test:8443/a/api/x"),
        (concat(lit("v"), num(2)), "v2"),
    ],
)
def test_operations_follow_javascript(program, expected):
    page = "https://ex.test:8443/a/b.html?q=1#frag"
    if isinstance(expected, str) and not expected.startswith("https://"):
        assert evaluate_program(program, page) == expected
    elif isinstance(expected, str):
        assert evaluate_url(program, page) == expected
    else:
        wrapped = concat(lit(""), program)
        assert evaluate_program(wrapped, page) == json.dumps(expected)


def test_program_values_keep_their_javascript_type():
    page = "https://example.com/nexus/"
    assert evaluate_program_value(num(50), page) == 50 and type(evaluate_program_value(num(50), page)) is int
    assert evaluate_program_value({"op": "not", "of": num(0)}, page) is True
    assert evaluate_program_value(lit("50"), page) == "50"
    assert evaluate_program_value(concat(lit("a"), loc("host")), page) == "aexample.com"
    # The string form is what `evaluate_program` gives for the same programs.
    assert evaluate_program(num(50), page) == "50"
    assert evaluate_program({"op": "not", "of": num(0)}, page) == "true"
    # A URL object is not a value a request takes; an array is one.
    assert evaluate_program({"op": "url", "rel": lit("https://a.test/x")}, page) == "https://a.test/x"
    assert evaluate_program_value({"op": "url", "rel": lit("https://a.test/x")}, page) is None
    assert evaluate_program({"op": "split", "of": lit("a,b"), "sep": ","}, page) == "a,b"
    assert evaluate_program_value({"op": "split", "of": lit("a,b"), "sep": ","}, page) == JsArray(("a", "b"))
    assert evaluate_program_value({"op": "placeholder", "token": "x", "expr": "x"}, page) is None
    assert evaluate_program_value(num(50), "not a url") is None
    assert evaluate_program_value(B1, page, variant_choices=(True,)) == "https://example.com/nexus/service/extdirect"
    assert evaluate_program_value(B1, page, variant_choices=(False,)) is None


def test_document_base_url_is_an_additive_keyword():
    program = {"op": "url", "rel": lit("api/x"), "base": loc("baseURI")}
    page = "https://ex.test/app/index.html"
    assert evaluate_url(program, page) == "https://ex.test/app/api/x"
    assert evaluate_url(program, page, document_base_url="https://ex.test/root/") == "https://ex.test/root/api/x"
    assert evaluate_url(program, page, document_base_url="not a url") is None


@pytest.mark.parametrize(
    "program",
    [
        {"op": "placeholder", "token": "x", "expr": "x"},
        {"op": "url", "rel": lit("javascript:alert(1)")},
        {"op": "url", "rel": lit("http://[bad"), "base": loc("href")},
        {"op": "sub", "left": lit("1.5"), "right": num(1)},
        {"op": "add", "left": num(2**53 - 1), "right": num(1)},
        {"op": "lower", "of": lit("Ä")},
        {"op": "index", "of": loc("pathname"), "index": 99},
        {"op": "replace", "of": loc("pathname"), "pattern": {"regex": "(?<=a)b", "flags": ""}, "with": ""},
        {"op": "unknown", "of": loc("href")},
        {"op": "lit", "text": 3},
    ],
)
def test_unreproduced_semantics_fail_instead_of_guessing(program):
    assert evaluate_url(concat(loc("origin"), program), "https://ex.test/a/b") is None


def test_loose_and_strict_equality_with_coercion():
    page = "https://ex.test/"

    def equal(left, right, strict):
        program = {"op": "cond", "test": {"op": "eq", "left": left, "right": right, "strict": strict}, "then": lit("T"), "else": lit("F")}
        return evaluate_program(program, page)

    assert equal(lit("1"), num(1), False) == "T"
    assert equal(lit("1"), num(1), True) == "F"
    assert equal({"op": "not", "of": num(0)}, num(1), False) == "T"
    assert equal(lit(" 2 "), num(2), False) == "T"
    assert equal(lit("x"), num(0), False) == "F"
    assert equal(loc("port"), lit(""), True) == "T"
    # `"0x10" == 16` is true in JavaScript; non-decimal numeric strings are not reproduced.
    assert equal(lit("0x10"), num(16), False) is None


@pytest.mark.parametrize(
    ("source", "flags", "subject", "replacement", "expected"),
    [
        (r"^\/|\/$", "g", "/a/b/", "", "a/b"),
        (r"[?#].*$", "", "/p?q#h", "", "/p"),
        (r"(\w+)-(\w+)", "", "ab-cd", "$2-$1", "cd-ab"),
        (r"b", "g", "abcb", "[$&|$`|$']", "a[b|a|cb]c[b|abc|]"),
        (r"x*", "g", "abc", "-", "-a-b-c-"),
        (r"B", "gi", "abcb", "$$", "a$c$"),
        (r"^c", "gm", "ab\ncd", "X", "ab\nXd"),
        (r"[^]", "", "a", "z", "z"),
        (r"[]", "", "a", "z", "a"),
        (r"\x41\u0042", "", "AB", "ok", "ok"),
        (r"a{2,3}", "", "aaaa", "x", "xa"),
        (r".", "g", "a\nb", "_", "_\n_"),
        (r"\d\s\w", "", "1 a", "ok", "ok"),
    ],
)
def test_regex_subset_matches_javascript(source, flags, subject, replacement, expected):
    assert js_replace(subject, {"regex": source, "flags": flags}, replacement) == expected


@pytest.mark.parametrize(
    ("source", "flags"),
    [
        (r"(?<=a)b", ""),
        (r"(?<!a)b", ""),
        (r"a(?=b)", ""),
        (r"(?<name>a)", ""),
        (r"(a)\1", ""),
        (r"\bword", ""),
        (r"a", "u"),
        (r"a", "y"),
        (r"a", "s"),
        (r"a", "gg"),
        (r"[\D]", ""),
        (r"a{2000}", ""),
        ("é", "i"),
        ("a" * (MAX_REGEX_LENGTH + 1), ""),
        (r"\ud800", ""),
        (r"(", ""),
    ],
)
def test_regex_outside_the_subset_is_rejected(source, flags):
    with pytest.raises(ProgramEvaluationError):
        convert_js_regex(source, flags)


def test_regex_has_a_time_limit():
    with pytest.raises(ProgramEvaluationError, match="timeout"):
        js_replace("a" * 28 + "!", {"regex": "(a|aa)+$", "flags": ""}, "Z")


def test_string_patterns_replace_the_first_occurrence_with_substitutions():
    assert js_replace("/a/a/", "a", "[$&]") == "/[a]/a/"
    assert js_replace("/a/", "z", "y") == "/a/"


def test_program_node_count_is_bounded():
    assert program_node_count(B1) == 17
    wide = concat(*[lit("x")] * 300)
    assert program_node_count(wide) is None
    assert evaluate_url(wide, "https://ex.test/") is None


# ------------------------------------------------------------------------------------------------
# Differential fuzz against JavaScript (F-03 §13 item 10)

FUZZ_EXPRESSIONS = [
    "window.location.protocol + '//' + window.location.host + '/' + (window.location.pathname.split('/').length > 2 ? window.location.pathname.replace(/^\\/|\\/$/g, '') + '/' : '') + 'service/extdirect'",
    'location.origin + "/api/v1"',
    "`${location.protocol}//${location.hostname}:${location.port}/x`",
    'location.href.split("#")[0] + "?a=1"',
    'location.pathname.substring(0, location.pathname.lastIndexOf("/") + 1) + "rest"',
    'new URL("api/x", document.baseURI)',
    'location.protocol + "//" + location.hostname + (location.port ? ":" + location.port : "") + "/api"',
    'location.href.replace(/[?#].*$/, "") + "/x"',
    'location.origin + location.pathname.toLowerCase().slice(0, 8) + "/q"',
    'location.pathname.indexOf("/admin") === 0 ? location.origin + "/admin/api" : location.origin + "/api"',
    'location.origin + "/" + location.hostname.split(".")[0] + "/api"',
    'location.port == 8080 ? location.origin + "/dev" : location.origin + "/prod"',
    'location.origin + (location.search.length > 1 ? "/q" + location.search : "/n") + location.hash.substr(1, 3)',
    'new URL(location.href).origin + "/u"',
    'location.origin + "/" + location.pathname.replace(/[^a-z]/gi, "-") + "z"',
]


def _compiled_program(expression):
    source = f"var apiBaseUrl = {expression};"
    parsed = parse_js(source)
    assert parsed.success
    file_hash = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast, "https://cdn.test/app.js", file_hash)
    context = AnalysisContext("https://cdn.test/app.js", file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    (finding,) = [f for f in engine.analyze(ir, context) if f.value_type == "base_url"]
    return finding.metadata["url_resolution"]["program"]


def _random_pages(count, seed=20261210):
    generator = random.Random(seed)
    hosts = ["example.com", "sub.example.co.uk", "127.0.0.1", "localhost", "[::1]", "xn--bcher-kva.example"]
    ports = ["", ":80", ":443", ":8080", ":8443"]
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456789-_.~"
    pages = []
    for _ in range(count):
        segments = [
            "".join(generator.choice(alphabet) for _ in range(generator.randint(1, 8)))
            for _ in range(generator.randint(0, 4))
        ]
        if segments and generator.random() < 0.2:
            segments[-1] = "index.html"
        if generator.random() < 0.15:
            segments.append("a%20b")
        path = "/" + "/".join(segments) + ("/" if segments and generator.random() < 0.5 else "")
        query = generator.choice(["", "", "?", "?a=1", "?a=1&b=x/y"])
        fragment = generator.choice(["", "", "#", "#browse/welcome", "#x?y"])
        scheme = generator.choice(["http", "https"])
        pages.append(f"{scheme}://{generator.choice(hosts)}{generator.choice(ports)}{path}{query}{fragment}")
    return pages


NODE_SCRIPT = r"""
const fs = require('node:fs');
const {pages, expressions} = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = [];
for (const page of pages) {
  const url = new URL(page);
  const location = {href: url.href, origin: url.origin, protocol: url.protocol, host: url.host,
    hostname: url.hostname, port: url.port, pathname: url.pathname, search: url.search,
    hash: url.hash, toString() { return url.href; }};
  const document = {baseURI: url.href, URL: url.href, documentURI: url.href, location};
  const window = {location, document};
  out.push(expressions.map(expression => {
    try {
      const value = new Function('location', 'document', 'window', 'return (' + expression + ');')(location, document, window);
      return new URL(String(value), url.href).href;
    } catch (error) {
      return null;
    }
  }));
}
process.stdout.write(JSON.stringify(out));
"""


def test_evaluator_matches_javascript_on_random_pages():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not on PATH: the evaluator fuzz compares with real JavaScript (F-03 §13 item 10)")
    programs = [_compiled_program(expression) for expression in FUZZ_EXPRESSIONS]
    pages = _random_pages(1000)
    result = subprocess.run(
        [node, "-e", NODE_SCRIPT],
        input=json.dumps({"pages": pages, "expressions": FUZZ_EXPRESSIONS}),
        text=True, capture_output=True, check=True, timeout=120,
    )
    expected = json.loads(result.stdout)
    compared = 0
    for page, row in zip(pages, expected, strict=True):
        for expression, program, javascript in zip(FUZZ_EXPRESSIONS, programs, row, strict=True):
            python = evaluate_url(program, page)
            assert python == javascript, (page, expression)
            compared += 1
    assert compared == len(pages) * len(FUZZ_EXPRESSIONS)


NULL = {"op": "null"}


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (0.5, "0.5"),
        (5e-05, "0.00005"),
        (1e-06, "0.000001"),
        (1e-07, "1e-7"),
        (1.5e-07, "1.5e-7"),
        (123.456, "123.456"),
        (-0.25, "-0.25"),
        (1e21, "1e+21"),
        (9007199254740992.0, "9007199254740992"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
    ],
)
def test_doubles_convert_as_javascript_numbers(value, text):
    page = "https://ex.test/"
    assert evaluate_program(concat(lit("v="), num(value)), page) == "v=" + text
    assert evaluate_program_value(num(value), page) == value


def test_double_arithmetic_comparison_and_truthiness_follow_ieee_numbers():
    page = "https://ex.test/"
    assert evaluate_program({"op": "add", "left": num(0.1), "right": num(0.2)}, page) == "0.30000000000000004"
    # A whole result is a safe integer again.
    total = evaluate_program_value({"op": "add", "left": num(0.5), "right": num(0.5)}, page)
    assert total == 1 and type(total) is int
    assert evaluate_program_value({"op": "sub", "left": num(1), "right": num(0.25)}, page) == 0.75
    assert evaluate_program_value({"op": "gt", "left": num(0.5), "right": num(0)}, page) is True
    assert evaluate_program(
        {"op": "cond", "test": num(0.5), "then": lit("T"), "else": lit("F")}, page,
    ) == "T"
    # An overflow to Infinity is not reproduced.
    assert evaluate_program_value({"op": "add", "left": num(1e308), "right": num(1e308)}, page) is None


@pytest.mark.parametrize("value", [1.0, -0.0, float("inf"), float("nan"), True, "1", None, 2**53])
def test_a_number_is_a_safe_integer_or_a_finite_double_that_is_not_one(value):
    assert evaluate_program_value(num(value), "https://ex.test/") is None


def test_null_is_a_value_with_javascript_semantics():
    page = "https://ex.test/"
    assert evaluate_program_values(NULL, page) == (None,)
    assert evaluate_program_values({"op": "placeholder", "token": "x", "expr": "x"}, page) is None
    assert evaluate_program(concat(lit("v="), NULL), page) == "v=null"
    assert evaluate_program_value({"op": "add", "left": NULL, "right": num(1)}, page) == 1
    assert evaluate_program({"op": "cond", "test": NULL, "then": lit("T"), "else": lit("F")}, page) == "F"

    def equal(left, right, strict):
        return evaluate_program_value({"op": "eq", "left": left, "right": right, "strict": strict}, page)

    assert equal(NULL, NULL, True) is True and equal(NULL, NULL, False) is True
    # `null == 0` and `null == ""` are false in JavaScript.
    assert equal(NULL, num(0), False) is False and equal(NULL, lit(""), False) is False
    assert equal(NULL, num(0), True) is False


def test_arrays_and_objects_are_values_in_javascript_property_order():
    page = "https://ex.test/"
    array = {"op": "array", "items": [lit("p"), NULL, num(1.5), {"op": "array", "items": [num(1), num(2)]}]}
    assert evaluate_program_value(array, page) == JsArray(("p", None, 1.5, JsArray((1, 2))))
    # `Array.prototype.join`: a null item is empty, a nested array is joined.
    assert evaluate_program(concat(lit("a="), array), page) == "a=p,,1.5,1,2"
    obj = {"op": "object", "entries": [
        ["b", lit("x")], ["10", num(1)], ["a", array], ["b", lit("y")], ["2", {"op": "not", "of": num(0)}],
    ]}
    value = evaluate_program_value(obj, page)
    # Array-index keys ascending, then creation order; a later `b` keeps the first position.
    assert value == JsObject((
        ("2", True), ("10", 1), ("b", "y"), ("a", JsArray(("p", None, 1.5, JsArray((1, 2))))),
    ))
    assert evaluate_program(concat(lit("o="), obj), page) == "o=[object Object]"
    assert evaluate_program({"op": "cond", "test": obj, "then": lit("T"), "else": lit("F")}, page) == "T"
    # Object identity is not modelled.
    assert evaluate_program_value({"op": "eq", "left": obj, "right": obj, "strict": True}, page) is None


@pytest.mark.parametrize(
    "program",
    [
        {"op": "object", "entries": [["__proto__", num(1)]]},
        {"op": "object", "entries": [["toJSON", lit("x")]]},
        {"op": "object", "entries": [["toString", lit("x")]]},
        {"op": "object", "entries": [["valueOf", lit("x")]]},
        {"op": "object", "entries": [["a"]]},
        {"op": "object", "entries": [[1, num(1)]]},
        {"op": "object", "entries": {"a": num(1)}},
        {"op": "array", "items": "x"},
        {"op": "array", "items": [{"op": "placeholder", "token": "x", "expr": "x"}]},
        {"op": "encode", "fn": "escape", "of": lit("a")},
        {"op": "encode", "fn": "component", "of": lit("\ud800")},
    ],
)
def test_malformed_or_unreproduced_structured_values_are_no_value(program):
    assert evaluate_program_values(program, "https://ex.test/") is None


@pytest.mark.parametrize(
    ("function", "text", "encoded"),
    [
        ("component", "a b&c/é😀", "a%20b%26c%2F%C3%A9%F0%9F%98%80"),
        ("component", "-_.!~*'()", "-_.!~*'()"),
        ("component", ";,/?:@&=+$#", "%3B%2C%2F%3F%3A%40%26%3D%2B%24%23"),
        ("uri", "https://x.test/a b?q=1&r=é#h", "https://x.test/a%20b?q=1&r=%C3%A9#h"),
        ("uri", "[]%", "%5B%5D%25"),
    ],
)
def test_encode_matches_encode_uri_component_and_encode_uri(function, text, encoded):
    page = "https://ex.test/"
    assert evaluate_program({"op": "encode", "fn": function, "of": lit(text)}, page) == encoded


def test_an_encoded_location_part_concretizes_per_page():
    program = concat(lit("/login?next="), {"op": "encode", "fn": "component", "of": loc("href")})
    assert program_node_count(program) == 4
    assert evaluate_url(program, "https://app.test/a?b=1") == (
        "https://app.test/login?next=https%3A%2F%2Fapp.test%2Fa%3Fb%3D1"
    )


def test_value_identity_tells_javascript_values_apart():
    assert value_identity(True) != value_identity(1)
    assert value_identity(None) != value_identity("null")
    assert value_identity(JsArray((True,))) != value_identity(JsArray((1,)))
    assert value_identity(JsObject((("a", 1),))) == value_identity(JsObject((("a", 1),)))
    assert value_identity(JsObject((("a", 1),))) != value_identity(JsObject((("a", "1"),)))
