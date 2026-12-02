"""FIX-RX hostile-input corpus: target-controlled values and statements for the totality tests.

Every value is embedded as a JavaScript string literal (``json.dumps``: ASCII, so lone surrogates
and controls become ``\\uXXXX`` escapes the parsers decode) into realistic contexts that route it
into each detector's code paths, next to anchors every run must still report: a GitHub token
(secret), ``fetch("/api/v1/users")`` (endpoint) and ``innerHTML = location.hash`` (sink).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import ParseResult, parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

# Assembled from fragments (repository convention, see fake_secrets.py): no contiguous token.
SECRET = "gh" "p_" "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
ENDPOINT = "/api/v1/users"
SINK = "innerHTML="
ENDPOINT_VALUE_TYPES = frozenset({"api_endpoint", "request_site_candidate", "api_path"})

ANCHOR_SOURCE = f'''
var githubKey = "{SECRET}";
fetch("{ENDPOINT}");
document.getElementById("out").innerHTML = location.hash;
var jenkins = "https://jenkins.corp.umbrella-internal.net/job/deploy";
if (ldClient.variation("new-checkout-flow", false)) {{ console.log("x"); }}
const routes = [{{ path: "/admin/users", component: AdminUsers }}];
var dbg = "/actuator/env";
var fd = new FormData(); fd.append("file", input.files[0]);
fetch("/api/upload", {{ method: "POST", body: fd }});
'''

# (rule id, value type, value) every complete parse of a hostile file still reports: one per
# registered built-in detector that has a natural anchor.
COMPLETE_PARSE_ANCHORS = frozenset(
    {
        ("secret-detector", "github_pat", SECRET),
        ("sink-detector", "dom_html_sink", SINK),
        ("taint-flow-detector", "taint_flow", "URL/location -> innerhtml="),
        ("domain-detector", "internal_domain", "jenkins.corp.umbrella-internal.net"),
        ("flag-detector", "flag_sdk", "new-checkout-flow"),
        ("route-detector", "client_route", "/admin/users"),
        ("debug-detector", "actuator_endpoint", "/actuator/env"),
        ("upload-detector", "file_upload", "new FormData()"),
    }
)

BUILTIN_RULE_IDS = frozenset(
    {
        "endpoint-detector",
        "secret-detector",
        "public-config-detector",
        "domain-detector",
        "flag-detector",
        "debug-detector",
        "chunk-analyzer",
        "route-detector",
        "sink-detector",
        "upload-detector",
        "taint-flow-detector",
    }
)

# Non-ASCII code points are spelled with chr() so this file stays ASCII (no raw bidi controls).
_HIGH = chr(0xD800)
_LOW = chr(0xDFFF)
_PAIR = chr(0xD83D) + chr(0xDE00)  # an escaped pair: two code points on the legacy parse path
_NUL = chr(0)

# name -> target-controlled string value (each one failed or degraded some path before FIX-RX, or
# guards a sibling of such a path).
HOSTILE_VALUES: dict[str, str] = {
    "regex_repeat_overflow": "a{4294967296}+",
    "regex_range_overflow": "x{1,4294967296}",
    "regex_nested_set": "[[a-z]]x+",
    "regex_set_operations": "[a&&b]|[a--b]|[a~~b]|[a||b]",
    "regex_flag_conflict": "(?u)(?a)x+",
    "regex_locale_flag": "(?L)x+",
    "regex_deep_groups": "(" * 250 + "a" + ")" * 250,
    "regex_redos_shape": "(a+)+$",
    "digits_5000": "9" * 5000,
    "url_port_digits_5000": "https://example.com:" + "9" * 5000 + "/api/x",
    "url_port_overflow": "https://example.com:99999/api/x",
    "url_port_alpha": "https://example.com:abc/api/x",
    "url_ipv6_unclosed": "http://[::1/api/x",
    "url_ipv6_unopened": "http://::1]/api/x",
    "url_ipv6_invalid": "http://[zz::1]/api/x",
    "url_ipv6_embedded_v4": "http://[::ffff:127.0.0.1]/api/x",
    "url_ipv4_overflow": "http://999.999.999.999/api/x",
    "url_userinfo_bracket": "https://user:pa[ss@host.example.com/api/x",
    "url_backslashes": "https:" + chr(92) * 2 + "evil.example.com" + chr(92) + "api" + chr(92) + "x",
    "url_nul_host": "https://exa" + _NUL + "mple.com/api/x",
    "url_idn_label_64": "https://" + "a" * 64 + ".example.com/api/x",
    "url_idn_empty_label": "https://a..example.com/api/x",
    "url_idn_bad_punycode": "https://xn--zz-zzzzzzzzz.com/api/x",
    "url_idn_unicode_label_64": "https://" + chr(0xFC) * 64 + ".example.com/api/x",
    "url_idn_dot_variants": "https://example" + chr(0x3002) + "com" + chr(0xFF0E) + "/api/x",
    "url_data_bad_base64": "data:text/javascript;base64,!!!@@@",
    "url_percent_invalid": "/api/%zz%E0%A4%A/users",
    "url_percent_surrogate": "/api/%ED%A0%80/x",
    "base64_invalid": "Z2hw$$$===",
    "base64_padding": "Z2hwX=",
    "json_huge_int": "[" + "1" * 5000 + "]",
    "json_nan": '{"a": NaN, "b": Infinity}',
    "json_deep_small": "[" * 2000 + "]" * 2000,
    "nul": "a" + _NUL + "b",
    "lone_high_surrogate": _HIGH,
    "lone_low_surrogate": _LOW,
    "escaped_surrogate_pair": _PAIR,
    "reversed_surrogate_pair": _PAIR[::-1],
    "surrogate_in_secret": "gh" "p_" + _HIGH + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6",
    "surrogate_in_path": "/api/" + _HIGH + "/users",
    "surrogate_in_host": "https://ex" + _HIGH + "ample.com/api/x",
    "bidi_override": chr(0x202E) + "/api/admin" + chr(0x202C),
    "zero_width": chr(0x200B) + chr(0x200C) + chr(0x200D) + chr(0xFEFF),
    "line_separators": "a" + chr(0x2028) + "b" + chr(0x2029) + "c",
    "noncharacters": chr(0xFFFE) + chr(0xFFFF) + chr(0x10FFFF),
    "c1_controls": chr(0x80) + chr(0x85) + chr(0x9F),
}

# Size pathologies: each value once, in the one context that routes it to the detector it stresses
# (the full context matrix would multiply megabytes of source).
LARGE_HOSTILE_VALUES: dict[str, tuple[str, str]] = {
    "line_1mb": ("A" * 1_000_000, "var pattern = {V};"),
    "secretish_1mb": ("gh" "p_" + "A" * 1_000_000, "var cfg = {{apiKey: {V}}};"),
    "url_200k": ("https://example.com/api/" + "a" * 200_000, "fetch({V});"),
    "host_dots_50k": ("https://" + "a." * 50_000 + "com/api/x", "fetch({V});"),
    "json_deep_50k": ("[" * 50_000 + "]" * 50_000, "var j = JSON.parse({V});"),
    "base64_400k": ("QUFB" * 100_000, "var t = atob({V});"),
}

CONTEXTS: tuple[str, ...] = (
    "var pattern = {V};",
    "var re1 = new RegExp({V}); var re2 = RegExp({V}, 'g');",
    "var cfg = {{regex: {V}, pattern: {V}, validation: {V}, mask: {V}}};",
    "fetch({V}); axios.get({V}); axios.post({V}, {{}});",
    "$.ajax({{url: {V}, type: 'POST'}}); $.getJSON({V});",
    "var x = new XMLHttpRequest(); x.open('GET', {V}); x.send();",
    "new WebSocket({V}); new EventSource({V}); navigator.sendBeacon({V}, 'x');",
    "import({V}).then(function (m) {{}});",
    "var u = new URL({V}); var u2 = new URL({V}, location.href);",
    "location.href = {V}; window.open({V}); location.assign({V});",
    "var api = axios.create({{baseURL: {V}}}); api.get('/users');",
    "var cfg2 = {{baseURL: {V}, apiUrl: {V}, endpoint: {V}, host: {V}, domain: {V}, url: {V}, path: {V}}};",
    "var creds = {{apiKey: {V}, token: {V}, password: {V}, secret: {V}, accessKeyId: {V}, dsn: {V}}};",
    "var ui = {{icon: {V}, color: {V}, accept: {V}, contentType: {V}, alphabet: {V}, mimeType: {V}}};",
    "fetch('/api/v2/' + {V} + '/items'); fetch(`/api/v3/${{{V}}}/x`); fetch(''.concat({V}, '/q'));",
    "var t = atob({V}); var j = JSON.parse({V}); var d = decodeURIComponent({V}); var e = unescape({V});",
    "el.innerHTML = location.search + {V}; el.setAttribute({V}, location.hash);",
    "if (ldClient.variation({V}, false)) {{}} var on = featureFlags[{V}];",
    "const r2 = [{{path: {V}, component: X}}, {{path: '/a', children: [{{path: {V}}}]}}]; router.push({V});",
    "if (user.role === {V}) {{ fetch('/api/admin/x'); }}",
    "self.__BUILD_MANIFEST = {{'/': [{V}], '/admin/[id]': [{V}], sortedPages: [{V}, '/_app']}};",
    "__webpack_require__.p = {V}; __webpack_require__.u = function (e) {{ return 'static/js/' + ({{1: {V}, 2: 'x'}}[e] || e) + '.' + {{1: {V}, 2: 'abc123'}}[e] + '.chunk.js'; }};",
    "var s = document.createElement('script'); s.src = {V}; document.head.appendChild(s);",
    "var io_ = io({V}, {{path: {V}}}); var sock = io.connect({V});",
    "var conn = 'postgres://user:' + {V} + '@db.internal:5432/app'; var mongo = {V};",
    "var base = process.env.API_URL || {V};",
    "window.addEventListener('message', function (e) {{ if (e.origin === {V}) {{ el.innerHTML = e.data; }} }});",
    "var form = new FormData(); form.append({V}, file); input.accept = {V};",
    "importScripts({V}); new Worker({V}); navigator.serviceWorker.register({V});",
    "const k = {{[{V}]: {V}}}; k[{V}] = {V}; var key = {V}; var api_key = {V};",
)


@dataclass(frozen=True)
class RawStatement:
    """A hostile JavaScript statement (not a string literal) and what it may degrade."""

    source: str
    # False when the statement is invalid JavaScript or nests deeper than the structural
    # projection's depth cap: the parse is then partial by design and only the anchors every
    # degraded analysis keeps (secret, endpoint in any lane, sink) are required.
    complete: bool = True


_F5000 = "f" * 5000
_D5000 = "9" * 5000
_F1200 = "f" * 1200
_D400 = "9" * 400

RAW_STATEMENTS: dict[str, RawStatement] = {
    "hex_literal_5000": RawStatement(f"var n = 0x{_F5000}; var s = '' + n;"),
    "binary_literal_20000": RawStatement("var n = 0b" + "1" * 20000 + ";"),
    "octal_literal_7000": RawStatement("var n = 0o" + "7" * 7000 + ";"),
    "legacy_octal_7000": RawStatement("var n = 0" + "7" * 7000 + ";"),
    "decimal_literal_5000": RawStatement(f"var n = {_D5000}; var s = String(n);"),
    # Printable but beyond the double range: the structural path kept an exact int that made the
    # endpoint detector's float() raise OverflowError.
    "decimal_literal_400_arithmetic": RawStatement(
        f"var n = {_D400}; fetch('/api/n/' + (n * 2)); if ({_D400} > 1) {{ fetch('/api/cmp'); }}"
    ),
    "hex_literal_1200_arithmetic": RawStatement(
        f"var h = 0x{_F1200}; fetch('/api/h/' + (h - 1));"
    ),
    "bigint_literal_400": RawStatement(f"var b = {_D400}n; fetch('/api/b/' + (b * 2n));"),
    "infinite_literals": RawStatement("var a = 1e999, b = -1e999, c = 1.7976931348623159e308;"),
    "huge_object_keys": RawStatement(f"var o = {{0x{_F5000}: 'a', {_D5000}: 'b', 1e999: 'c'}};"),
    "huge_index_and_fetch": RawStatement(f"var a = arr[0x{_F5000}]; fetch('/api/n/' + 0x{_F5000});"),
    "huge_float_fetch": RawStatement("fetch('/api/f/' + 1e999); fetch('/api/g/' + (0 / 0));"),
    "huge_chunk_map": RawStatement(
        "__webpack_require__.u = function (e) { return 'static/js/' + ({'" + _D5000 + "': 'admin'}[e] || e)"
        " + '.' + {'" + _D5000 + "': 'abc123'}[e] + '.chunk.js'; };"
    ),
    "intrinsics_out_of_range": RawStatement(
        "var s = String.fromCharCode(0x110000, -1, 1e100); var c = 'abc'.charCodeAt(1e100);"
        " var r = 'x'.repeat(1e9); var p = 'z'.padStart(1e10, 'a');"
    ),
    "invalid_atob_and_uri": RawStatement(
        "try { atob('Z2hw$$$==='); decodeURIComponent('%E0%A4%A'); } catch (e) {}"
    ),
    "regex_constructors": RawStatement(
        "var r1 = new RegExp('a{4294967296}+'); var r2 = new RegExp('[[a-z]]', 'u');"
    ),
    "nul_raw_literals": RawStatement("var z = 'a\x00b'; var t = `c\x00d`; /* \x00 */ var r = /e\x00f/;"),
    "lone_surrogate_escapes": RawStatement(
        "var a = '\\ud800'; var b = '\\uDE00\\uD83D';"
        " var k2 = 'gh' + 'p_\\ud800A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6';"
    ),
    "deep_arrays_5000": RawStatement("var d = " + "[" * 5000 + "]" * 5000 + ";", complete=False),
    "deep_parentheses_5000": RawStatement("var d = " + "(" * 5000 + "1" + ")" * 5000 + ";", complete=False),
    "deep_blocks_3000": RawStatement("if (a) {" * 3000 + "}" * 3000, complete=False),
    "invalid_numeric_separator": RawStatement("var n = 0x_ff;", complete=False),
    "invalid_label_escape": RawStatement("\\u{FFFFFF}: for (;;) { break; }", complete=False),
}


@dataclass
class Analysis:
    """One in-process RuleEngine run (finding_diff-equivalent: parse -> IR -> engine)."""

    parse: ParseResult | None
    findings: list[Finding] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    error: BaseException | None = None
    seconds: float = 0.0

    @property
    def rule_errors(self) -> list[dict[str, Any]]:
        return [event for event in self.events if event.get("reason") == "rule_execution_error"]

    @property
    def found(self) -> set[tuple[str, str, str]]:
        return {
            (finding.rule_id, finding.value_type, finding.extracted_value)
            for finding in self.findings
        }

    def endpoint_present(self, value: str) -> bool:
        return any(
            finding.extracted_value == value and finding.value_type in ENDPOINT_VALUE_TYPES
            for finding in self.findings
        )


def js_string_literal(value: str) -> str:
    """The value as a JavaScript string literal (ASCII; lone surrogates as escapes)."""
    return json.dumps(value)


def embed(value: str, contexts: tuple[str, ...] = CONTEXTS) -> str:
    literal = js_string_literal(value)
    return ANCHOR_SOURCE + "\n".join(context.format(V=literal) for context in contexts) + "\n"


def new_engine() -> RuleEngine:
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    return engine


def analyze(source: str, *, hinted: bool, engine: RuleEngine | None = None) -> Analysis:
    engine = engine or new_engine()
    started = time.perf_counter()
    parsed: ParseResult | None = None
    try:
        parsed = parse_js(source, language_hint="javascript") if hinted else parse_js(source)
        ir = build_ir(parsed.ast, "https://example.com/static/js/app.js", "fixrx")
        context = AnalysisContext(
            file_url="https://example.com/static/js/app.js",
            file_hash="fixrx",
            source_content=source,
            is_first_party=True,
        )
        findings = engine.analyze(ir, context)
    except Exception as error:  # the totality tests report it as a failure
        return Analysis(parse=parsed, error=error, seconds=time.perf_counter() - started)
    events = [
        event for event in context.metadata.get("analysis_incomplete", []) if isinstance(event, dict)
    ]
    return Analysis(
        parse=parsed, findings=findings, events=events, seconds=time.perf_counter() - started
    )
