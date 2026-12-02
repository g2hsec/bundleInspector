"""Main HTTP flow follows primitive abrupt completion and JS string ordering."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated


def _scan(source: str, *, expected_reasons: tuple[str, ...] = ()) -> list[str]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext("abrupt.js", "abrupt-hash", source)
    findings = list(authenticated(EndpointDetector().match(
        build_ir(parsed.ast, context.file_url, context.file_hash), context,
    ), context.source_content))
    assert context.metadata.get("analysis_incomplete", []) == [
        {
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": reason,
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        }
        for reason in expected_reasons
    ]
    return [row.extracted_value for row in findings if row.value_type == "api_endpoint"]


def _caught(expression: str, prefix: str = "") -> str:
    return prefix + f"try{{{expression};fetch('/normal')}}catch{{fetch('/catch')}}fetch('/after');"


_EXACT_CASES = [
    ("bigint-number", _caught("1n+1"), ["/catch", "/after"]),
    ("number-bigint", _caught("1+1n"), ["/catch", "/after"]),
    ("bigint-boolean", _caught("1n+true"), ["/catch", "/after"]),
    ("bigint-null", _caught("1n+null"), ["/catch", "/after"]),
    ("bigint-undefined", _caught("1n+(void 0)"), ["/catch", "/after"]),
    ("bigint-unary-plus", _caught("+1n"), ["/catch", "/after"]),
    ("bigint-compound", _caught("n+=1", "let n=1n;"), ["/catch", "/after"]),
    ("bigint-alias", _caught("other+1", "let n=1n;let other=n;"), ["/catch", "/after"]),
    ("bigint-property", _caught("box.n+1", "let box={n:1n};"), ["/catch", "/after"]),
    ("bigint-parameter-return", _caught("pass(1n)+1", "function pass(n){return n}"), ["/catch", "/after"]),
    ("bigint-plus-bigint", _caught("1n+2n"), ["/normal", "/after"]),
    ("bigint-negation", _caught("-1n"), ["/normal", "/after"]),
    ("bigint-string", _caught("1n+'x'"), ["/normal", "/after"]),
    ("string-bigint", _caught("'x'+1n"), ["/normal", "/after"]),
    ("bigint-compound-normal", _caught("n+=2n", "let n=1n;"), ["/normal", "/after"]),
    ("bigint-compound-retains-kind", _caught("n+=2n;n+1", "let n=1n;"), ["/catch", "/after"]),
    ("bigint-unary-retains-kind", _caught("(-1n)+1"), ["/catch", "/after"]),
    ("bigint-nested-retains-kind", _caught("(1n+2n)+1"), ["/catch", "/after"]),
    ("bigint-rhs-once", "let hits=0;try{1n+(hits++,fetch('/rhs'),1);fetch('/dead')}catch{fetch('/hits/'+hits)}", ["/rhs", "/hits/1"]),
    ("bigint-finally", "try{1n+1;fetch('/dead')}catch{fetch('/catch')}finally{fetch('/finally')}", ["/catch", "/finally"]),
    ("bigint-uncaught", "1n+1;fetch('/dead');", []),
    ("bigint-nested-string-abrupt", _caught("fetch('/api/'+(1n+1))"), ["/catch", "/after"]),
    ("bigint-nested-unary-abrupt", _caught("fetch('/api/'+(-(1n+1)))"), ["/catch", "/after"]),
    ("bigint-nested-unary-plus-abrupt", _caught("fetch('/api/'+(+(1n+1)))"), ["/catch", "/after"]),
    ("bigint-nested-bitwise-abrupt", _caught("fetch('/api/'+(~(1n+1)))"), ["/catch", "/after"]),
    ("bigint-rhs-abrupt-before-left-conversion", "let n=0;const box={valueOf(){n++;return 1}};try{box+(1n+1);fetch('/dead')}catch{fetch('/n/'+n)}", ["/n/0"]),
    ("bigint-nested-rhs-effects", "let n=0;try{fetch('/api/'+(1n+(n++,1)));fetch('/dead')}catch{fetch('/n/'+n)}", ["/n/1"]),
    ("const-simple", _caught("n=2", "const n=1;"), ["/catch", "/after"]),
    ("const-compound", _caught("n+=2", "const n=1;"), ["/catch", "/after"]),
    ("const-rhs-once", "const n=1;let hits=0;try{n=(hits++,fetch('/rhs'),2);fetch('/dead')}catch{fetch('/n/'+n);fetch('/hits/'+hits)}", ["/rhs", "/n/1", "/hits/1"]),
    ("const-rhs-throw", "const n=1;function rhs(){fetch('/rhs');throw 0}try{n=rhs();fetch('/dead')}catch{fetch('/n/'+n)}", ["/rhs", "/n/1"]),
    ("const-update", _caught("n++", "const n=1;"), ["/catch", "/after"]),
    ("const-bigint-update", _caught("n++", "const n=1n;"), ["/catch", "/after"]),
    ("const-object-update", _caught("n++", "const n={};"), ["/catch", "/after"]),
    ("const-array-declaration", _caught("n=2", "const [n]=[1];"), ["/catch", "/after"]),
    ("const-object-declaration", _caught("n=2", "const {n}={n:1};"), ["/catch", "/after"]),
    ("const-pattern-assignment", _caught("[n]=[2]", "const n=1;"), ["/catch", "/after"]),
    ("const-object-pattern-assignment", _caught("({n}={n:2})", "const n=1;"), ["/catch", "/after"]),
    ("const-logical-taken", _caught("n&&=2", "const n=1;"), ["/catch", "/after"]),
    ("const-logical-skipped", _caught("n||=2", "const n=1;"), ["/normal", "/after"]),
    ("const-nullish-skipped", _caught("n??=2", "const n=1;"), ["/normal", "/after"]),
    ("mutable-let", _caught("n=2;n+=2", "let n=1;"), ["/normal", "/after"]),
    ("mutable-shadow", "const n=1;{let n=2;n+=1;fetch('/inner/'+n)}fetch('/outer/'+n)", ["/inner/3", "/outer/1"]),
    ("mutable-parameter", "const n=1;function run(n){n+=1;fetch('/inner/'+n)}run(2);fetch('/outer/'+n)", ["/inner/3", "/outer/1"]),
    ("const-object-property", _caught("box.n=2", "const box={n:1};"), ["/normal", "/after"]),
    ("mutable-alias", _caught("n=2;n++", "const original=1;let n=original;"), ["/normal", "/after"]),
    ("mutable-var-alias", _caught("n=2;n++", "const original=1;var n=original;"), ["/normal", "/after"]),
    ("mutable-parameter-const-value", "const n=1;function run(value){value++;fetch('/inner/'+value)}run(n);fetch('/outer/'+n)", ["/inner/2", "/outer/1"]),
    ("mutable-pattern-alias", _caught("n=2;n++", "const original=1;let [n]=[original];"), ["/normal", "/after"]),
    ("mutable-assigned-const-value", _caught("n=original;n++", "const original=1;let n=2;"), ["/normal", "/after"]),
    ("const-mutable-initializer", _caught("n=2", "let original=1;const n=original;"), ["/catch", "/after"]),
    ("const-return-initializer", _caught("n=2", "function value(){return 1}const n=value();"), ["/catch", "/after"]),
    ("const-member-initializer", _caught("n=2", "let box={n:1};const n=box.n;"), ["/catch", "/after"]),
    ("const-nested-pattern", _caught("n=2", "const {box:[n]}={box:[1]};"), ["/catch", "/after"]),
    ("const-default-pattern", _caught("n=2", "const [n=1]=[];"), ["/catch", "/after"]),
    ("const-rest-pattern", _caught("n=[]", "const [...n]=[1];"), ["/catch", "/after"]),
    ("const-captured-write", "const n=1;function write(){n=2}try{write();fetch('/dead')}catch{fetch('/n/'+n)}", ["/n/1"]),
    ("const-iteration", "for(const n of [1]){try{n=2;fetch('/dead')}catch{fetch('/n/'+n)}}", ["/n/1"]),
    ("bigint-member-compound", _caught("box.n+=1", "let box={n:1n};"), ["/catch", "/after"]),
    ("bigint-catch-state", "let n=1n;try{n+=1;fetch('/dead')}catch{try{n+1;fetch('/also-dead')}catch{fetch('/still-bigint')}}", ["/still-bigint"]),
    ("bigint-member-retains-kind", _caught("box.n+=2n;box.n+1", "let box={n:1n};"), ["/catch", "/after"]),
    ("bigint-update-retains-kind", _caught("n++;n+1", "let n=1n;"), ["/catch", "/after"]),
    ("bigint-postfix-retains-kind", _caught("(n++)+1", "let n=1n;"), ["/catch", "/after"]),
    ("bigint-prefix-retains-kind", _caught("(++n)+1", "let n=1n;"), ["/catch", "/after"]),
    ("bigint-update-normal", _caught("n++", "let n=1n;"), ["/normal", "/after"]),
    ("tdz-simple-rhs-first", "{try{n=(fetch('/rhs'),2);fetch('/dead')}catch{fetch('/catch')}let n=1}", ["/rhs", "/catch"]),
    ("tdz-compound-rhs-skipped", "{try{n+=(fetch('/rhs'),2);fetch('/dead')}catch{fetch('/catch')}let n=1}", ["/catch"]),
]

for _operator in ("<", "<=", ">", ">="):
    for _name, _left, _right in (
        ("astral-bmp", "'\\u{10000}'", "'\\uE000'"),
        ("bmp-astral", "'\\uE000'", "'\\u{10000}'"),
        ("equal", "'\\u{10000}'", "'\\u{10000}'"),
        ("lone-surrogate", "'\\uD800'", "'\\u{10000}'"),
        ("ascii", "'abc'", "'abd'"),
    ):
        _EXACT_CASES.append((
            f"utf16-{_name}-{_operator}",
            f"if({_left}{_operator}{_right})fetch('/yes');else fetch('/no');",
            None,
        ))


@pytest.fixture(scope="module")
def oracle() -> dict[str, list[str]]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the independent completion oracle")
    worker = """
const fs=require('node:fs'),vm=require('node:vm');
const cases=JSON.parse(fs.readFileSync(0,'utf8'));
const out=Object.fromEntries(cases.map(([name,source])=>{
  const calls=[];
  try { vm.runInNewContext(source,{fetch(value){calls.push(String(value))}},{timeout:1000}); }
  catch(error) { if(error.name!=='TypeError'&&error.name!=='ReferenceError')throw error; }
  return [name,calls];
}));
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", worker], input=json.dumps([(name, source) for name, source, _ in _EXACT_CASES]),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("case", _EXACT_CASES, ids=[case[0] for case in _EXACT_CASES])
def test_known_completion_and_string_order_match_node(case, oracle):
    name, source, expected = case
    if expected is not None:
        assert oracle[name] == expected
    assert _scan(source) == oracle[name]


def _scan_ambient_completion(source: str, *, coercion: bool = False) -> list[str]:
    # Keep the original host-read case: its getter can replace ambient fetch.
    reasons = ("ambient_property_read_unresolved",)
    if coercion:
        reasons += ("implicit_coercion_unresolved",)
    assert _scan(source, expected_reasons=reasons) == []
    # The completion assertion requires an acquired transport to survive that Get.
    controlled = "const completionSend=fetch;" + source.replace("fetch(", "completionSend(")
    return _scan(controlled, expected_reasons=reasons)


@pytest.mark.parametrize("expression", ["1n+value", "+value"])
def test_unknown_primitive_keeps_normal_and_throw_paths(expression):
    source = _caught(expression, "let value=globalThis.input;")
    assert set(_scan_ambient_completion(source, coercion=True)) == {
        "/normal", "/catch", "/after",
    }


def test_unknown_const_logical_assignment_keeps_skipped_and_throw_paths():
    source = _caught("n&&=(fetch('/rhs'),2)", "const n=globalThis.input;")
    assert set(_scan_ambient_completion(source)) == {"/rhs", "/normal", "/catch", "/after"}


@pytest.mark.parametrize("assignment", ["1n+rhs()", "n=rhs()"])
def test_rhs_abrupt_and_normal_environments_reach_the_catch(assignment):
    source = (
        "let side=0;const n=1;"
        "function rhs(){'use strict';if(globalThis.pick){side=1;throw 0}side=2;return 3}"
        f"try{{{assignment};fetch('/dead')}}catch{{fetch('/side/'+side)}}"
    )
    actual = set(_scan_ambient_completion(source))
    # The unknown ambient property can itself throw before either branch writes side.
    assert actual == {"/side/0", "/side/1", "/side/2"}


@pytest.mark.parametrize("prefix", [
    "const n=globalThis.pick?1:2;",
    "const n={};if(globalThis.pick)n.x=1;else n.x=2;",
])
def test_const_owner_survives_value_and_state_joins(prefix):
    assert set(_scan_ambient_completion(_caught("n=3", prefix))) == {"/catch", "/after"}


@pytest.mark.parametrize("expression,normal", [
    ("+rhs()", False), ("-rhs()", True),
    ("+(1n+rhs())", False), ("-(1n+rhs())", True),
    ("+(+rhs())", False), ("-(-rhs())", True),
])
def test_unary_bigint_preserves_each_argument_completion(expression, normal):
    source = (
        "let side=0;function rhs(){'use strict';if(globalThis.pick){side=1;throw 0}side=2;return 3n}"
        f"try{{{expression};fetch('/normal')}}catch{{fetch('/side/'+side)}}"
    )
    assert set(_scan_ambient_completion(source)) == (
        {"/normal", "/side/0", "/side/1"} if normal
        else {"/side/0", "/side/1", "/side/2"}
    )


@pytest.mark.parametrize("expression", ["1n+rhs()", "rhs()+1n", "+rhs()", "-rhs()"])
def test_arithmetic_preserves_argument_exits_when_all_paths_throw(expression):
    source = (
        "let side=0;function rhs(){'use strict';if(globalThis.pick){side=1;throw 1n}side=2;throw 2n}"
        f"try{{{expression};fetch('/dead')}}catch{{fetch('/side/'+side)}}"
    )
    assert set(_scan_ambient_completion(source)) == {"/side/0", "/side/1", "/side/2"}
