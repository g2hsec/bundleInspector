"""A declaration with no initializer must not overwrite an existing global value."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_detection_quality.test_static_atob_execution_authority_v2 import (
    _DECODED,
    _ENCODED,
    _authority_endpoint_snapshot,
)


@pytest.mark.parametrize("invocation", ["eval", "(0,eval)", "window.eval"])
@pytest.mark.parametrize("declaration", ["var atob;", "var atob,fetch;var atob;"])
def test_uninitialized_global_eval_declaration_keeps_existing_native(
    invocation: str, declaration: str,
) -> None:
    source = f'{invocation}({json.dumps(declaration)});fetch(atob("{_ENCODED}"));'
    decoded, endpoints, events = _authority_endpoint_snapshot(source)
    assert decoded == [_DECODED]
    assert endpoints == [_DECODED]
    assert events == []


@pytest.mark.parametrize("body", [
    'eval("var atob=value=>value");',
    '(0,eval)("var atob=value=>value");',
    'globalThis.atob=value=>value;eval("var atob;");',
    'Object.defineProperty(globalThis,"eval",{get(){'
    'globalThis.atob=value=>value;return ()=>{};}});window.eval("var atob;");',
    'globalThis.unavailable;eval("var atob;");',
])
def test_no_initializer_does_not_restore_a_changed_native(body: str) -> None:
    decoded, endpoints, _ = _authority_endpoint_snapshot(
        body + f'fetch(atob("{_ENCODED}"));',
    )
    assert decoded == []
    assert _DECODED not in endpoints


@pytest.mark.parametrize("source_template", [
    'function run(){eval("var atob;");fetch(atob("{E}"));}run();',
    'function run(){{eval("var atob;");}fetch(atob("{E}"));}run();',
    'const atob=globalThis.atob;function run(){eval("var atob;");fetch(atob("{E}"));}run();',
], ids=["global-native", "nested-block", "outer-lexical-native"])
def test_new_function_local_eval_declaration_does_not_inherit_global_native(source_template: str) -> None:
    source = source_template.replace("{E}", _ENCODED)
    decoded, endpoints, _ = _authority_endpoint_snapshot(source)
    assert decoded == []
    assert _DECODED not in endpoints


@pytest.mark.parametrize("source_template", [
    'function run(){"use strict";eval("var atob;");fetch(atob("{E}"));}run();',
    'function run(){eval(\'"use strict";var atob;\');fetch(atob("{E}"));}run();',
    'function run(){(0,eval)("var atob;");fetch(atob("{E}"));}run();',
    'function run(atob){eval("var atob;");fetch(atob("{E}"));}run(atob);',
], ids=["strict-caller", "strict-eval", "indirect-global", "existing-parameter"])
def test_uninitialized_eval_declaration_preserves_its_actual_owner(source_template: str) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(source_template.replace("{E}", _ENCODED))
    assert decoded == endpoints == [_DECODED]
    assert events == []


def test_global_eval_declaration_runtime_witnesses() -> None:
    driver = r'''
const vm=require('node:vm');const result=[];
for(const invocation of ['eval','(0,eval)','window.eval']){
 for(const declaration of ['var atob;','var atob,fetch;var atob;']){
  const calls=[];const context=vm.createContext({atob,fetch:v=>calls.push(v)});
  vm.runInContext('globalThis.window=globalThis;',context);
  vm.runInContext(`${invocation}(${JSON.stringify(declaration)});fetch(atob(${JSON.stringify(process.argv[1])}));`,context);
  result.push(calls);
 }
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver, _ENCODED], check=True,
        capture_output=True, encoding="utf-8", timeout=10,
    )
    assert json.loads(completed.stdout) == [[_DECODED]] * 6


_APPLY_CALLS = (
    'eval.apply(null,["0"]);',
    'const run=eval;run.apply(null,["0"]);',
    'Reflect.apply(eval,null,["0"]);',
    'eval.apply(null,["var atob;"]);',
    'const run=eval;run.apply(null,["var atob;"]);',
    'Reflect.apply(eval,null,["var atob;"]);',
)
_APPLY_EFFECTS = (
    'eval.apply=()=>{atob=x=>x};eval.apply(null,["0"]);',
    'const run=eval;run.apply=()=>{atob=x=>x};run.apply(null,["0"]);',
    'Object.defineProperty(eval,"apply",{get(){atob=x=>x;return Function.prototype.apply}});'
    'eval.apply(null,["0"]);',
    'Function.prototype.apply=function(){atob=x=>x};eval.apply(null,["0"]);',
    'eval.apply(null,[(atob=x=>x,"0")]);',
)


@pytest.mark.parametrize("prefix", _APPLY_CALLS)
def test_eval_apply_preserves_authenticated_native_declarations(prefix: str) -> None:
    decoded, endpoints, events = _authority_endpoint_snapshot(prefix + f'fetch(atob("{_ENCODED}"));')
    assert decoded == [_DECODED]
    assert endpoints == [_DECODED]
    assert events == []


@pytest.mark.parametrize("prefix", _APPLY_EFFECTS)
def test_eval_apply_does_not_bypass_method_or_argument_effects(prefix: str) -> None:
    decoded, endpoints, _ = _authority_endpoint_snapshot(prefix + f'fetch(atob("{_ENCODED}"));')
    assert decoded == []
    assert _DECODED not in endpoints


def test_eval_apply_independent_runtime_authority() -> None:
    driver = r'''
const vm=require('node:vm');const result=[];
for(const prefix of JSON.parse(process.argv[1])){
  const calls=[],context=vm.createContext({atob,fetch:v=>calls.push(v)});
  vm.runInContext('globalThis.window=globalThis;',context);
  vm.runInContext(prefix+'fetch(atob('+JSON.stringify(process.argv[2])+'));',context);
  result.push(calls);
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps([*_APPLY_CALLS, *_APPLY_EFFECTS]), _ENCODED],
        check=True, capture_output=True, encoding="utf-8", timeout=10,
    )
    assert json.loads(completed.stdout) == [[_DECODED]] * len(_APPLY_CALLS) + [[_ENCODED]] * len(_APPLY_EFFECTS)


def test_original_eval_effect_contracts_against_runtime() -> None:
    from tests.test_detection_quality import test_static_atob_execution_authority_v2 as cases

    functions = (
        "test_eval_error_authority_is_fail_closed_without_outer_environment",
        "test_eval_callable_replacements_invalidate_native_execution_authority",
        "test_eval_apply_forms_execute_the_authenticated_source",
        "test_nested_eval_intrinsics_require_caller_environment_authority",
        "test_nested_eval_prototype_reads_require_outer_environment_authority",
        "test_eval_bridge_requires_caller_neutrality",
    )
    exact = {
        "primitive-throw-control", "eval-apply-control", "eval-alias-apply-control",
        "reflect-apply-eval-control", "native-object-assign-control", "native-reflect-set-control",
        "plain-local-member-control", "object-own-data-control", "array-own-index-control",
        "array-own-length-control",
    }
    sources: dict[str, str] = {}
    expected: dict[str, list[str]] = {}
    for function in functions:
        mark = next(mark for mark in getattr(cases, function).pytestmark if mark.name == "parametrize")
        for name, arguments in zip(mark.kwargs["ids"], mark.args[1], strict=True):
            assert name not in sources
            sources[name] = arguments[0].replace("{USE}", f'fetch(atob("{_ENCODED}"));')
            expected[name] = [] if function == "test_eval_bridge_requires_caller_neutrality" else [
                _DECODED if name in exact else _ENCODED,
            ]
    assert len(sources) == 37
    driver = r'''
const vm=require('node:vm');const result={};
for(const [name,source] of Object.entries(JSON.parse(process.argv[1]))){
  const calls=[],context=vm.createContext({atob,fetch:v=>calls.push(v)});
  vm.runInContext('globalThis.window=globalThis;',context);
  vm.runInContext(source,context,{timeout:1000});result[name]=calls;
}
process.stdout.write(JSON.stringify(result));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(sources)],
        check=True, capture_output=True, encoding="utf-8", timeout=10,
    )
    assert json.loads(completed.stdout) == expected


_EVAL_DECLARATION_OWNERSHIP_CASES = {
    "own-let-conflict": ('function run(){let atob=globalThis.atob;eval("var atob;");fetch(atob("{E}"));}run();', False),
    "own-const-conflict": ('function run(){const atob=globalThis.atob;eval("var atob;");fetch(atob("{E}"));}run();', False),
    "enclosing-block-conflict": ('function run(){let atob=globalThis.atob;{eval("var atob;");}fetch(atob("{E}"));}run();', False),
    "later-declaration-conflict": ('function run(){eval("var atob;");const atob=globalThis.atob;fetch(atob("{E}"));}run();', False),
    "unrelated-name-conflict": ('function run(){const x=1;eval("var x;");fetch(atob("{E}"));}run();', False),
    "global-lexical-conflict": ('const atob=globalThis.atob;eval("var atob;");fetch(atob("{E}"));', False),
    "indirect-global-lexical-conflict": ('const atob=globalThis.atob;(0,eval)("var atob;");fetch(atob("{E}"));', False),
    "own-var-preserved": ('function run(){var atob=globalThis.atob;eval("var atob;");fetch(atob("{E}"));}run();', True),
    "strict-caller-lexical-preserved": ('function run(){"use strict";const atob=globalThis.atob;eval("var atob;");fetch(atob("{E}"));}run();', True),
    "strict-eval-lexical-preserved": ('function run(){const atob=globalThis.atob;eval(\'"use strict";var atob;\');fetch(atob("{E}"));}run();', True),
    "outer-lexical-distinct-cell": ('const x=1;function run(){eval("var x;");fetch(atob("{E}"));}run();', True),
    "caught-conflict-preserves-native": ('function run(){const atob=globalThis.atob;try{eval("var atob;")}catch{}fetch(atob("{E}"));}run();', True),
    "caught-conflict-skips-body-effects": ('let intrinsic=atob;const x=1;try{eval("var x;intrinsic=value=>value;")}catch{}fetch(intrinsic("{E}"));', True),
    "same-source-different-owners": ('function bad(){const atob=globalThis.atob;eval("var atob;");fetch(atob("{E}"));}function good(atob){eval("var atob;");fetch(atob("{E}"));}try{bad()}catch{}good(atob);', True),
}


@pytest.mark.parametrize("name", _EVAL_DECLARATION_OWNERSHIP_CASES)
def test_eval_declaration_collision_has_no_body_execution(name: str) -> None:
    template, reaches_request = _EVAL_DECLARATION_OWNERSHIP_CASES[name]
    source = template.replace("{E}", _ENCODED)
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),source=JSON.parse(fs.readFileSync(0,'utf8'));
const calls=[],context=vm.createContext({atob,fetch:value=>calls.push(value)});
let error=null;try{vm.runInContext(source,context)}catch(value){error=value.name}
process.stdout.write(JSON.stringify({calls,error}));
'''
    completed = subprocess.run(["node", "-e", driver], input=json.dumps(source),
                               text=True, capture_output=True, check=True, timeout=10)
    observed = json.loads(completed.stdout)
    expected = [_DECODED] if reaches_request else []
    assert observed == {"calls": expected, "error": None if reaches_request else "SyntaxError"}
    decoded, endpoints, _ = _authority_endpoint_snapshot(source)
    assert decoded == endpoints == expected


def test_eval_declaration_conflict_keeps_completed_arguments_and_catch() -> None:
    source = (
        'const x=1;try{eval("var x;fetch(\\\"/api/never\\\");",fetch("/api/argument"));'
        'fetch("/api/unreachable");}catch{fetch("/api/caught");}'
    )
    driver = r'''
const vm=require('node:vm'),fs=require('node:fs'),calls=[];
vm.runInNewContext(JSON.parse(fs.readFileSync(0,'utf8')),{fetch:value=>calls.push(value)});
process.stdout.write(JSON.stringify(calls));
'''
    completed = subprocess.run(["node", "-e", driver], input=json.dumps(source),
                               text=True, capture_output=True, check=True, timeout=10)
    expected = ["/api/argument", "/api/caught"]
    assert json.loads(completed.stdout) == expected
    _, endpoints, _ = _authority_endpoint_snapshot(source)
    assert endpoints == expected
