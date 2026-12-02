"""Web IDL receiver checks precede atob's argument conversion and native body."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_ENCODED = "L2FwaS9yZWNlaXZlcg=="
_CASES = {
    "object": (f"atob.call({{}},'{_ENCODED}');", []),
    "array": (f"atob.call([], '{_ENCODED}');", []),
    "boolean": (f"atob.call(false, '{_ENCODED}');", []),
    "number": (f"atob.call(1, '{_ENCODED}');", []),
    "string": (f"atob.call('x', '{_ENCODED}');", []),
    "function": (f"atob.call(function(){{}}, '{_ENCODED}');", []),
    "held-native": (f"const box={{decode:atob}};box.decode('{_ENCODED}');", []),
    "held-native-optional": (f"const box={{decode:atob}};box.decode?.('{_ENCODED}');", []),
    "apply": (f"atob.apply({{}},['{_ENCODED}']);", []),
    "bound": (f"const decode=atob.bind({{}});decode('{_ENCODED}');", []),
    "bound-ignores-call-receiver": (
        f"const decode=atob.bind({{}});decode.call(null,'{_ENCODED}');", [],
    ),
    "argument-prefix": (f"atob.call({{}},'{_ENCODED}',send('/argument'));", ["/argument"]),
    "no-input-coercion": ("atob.call({}, {toString(){send('/coercion');return 'YQ=='}});", []),
    "caught": (f"try{{atob.call({{}},'{_ENCODED}')}}catch{{send('/caught')}}", ["/caught", "/after"]),
    "finally": (f"try{{atob.call({{}},'{_ENCODED}')}}finally{{send('/finally')}}", ["/finally"]),
    "bare": (f"atob('{_ENCODED}');", ["/after"]),
    "null": (f"atob.call(null,'{_ENCODED}');", ["/after"]),
    "undefined": (f"atob.call(undefined,'{_ENCODED}');", ["/after"]),
    "global": (f"atob.call(globalThis,'{_ENCODED}');", ["/after"]),
    "global-member": (f"globalThis.atob('{_ENCODED}');", ["/after"]),
    "bound-global": (f"const decode=atob.bind(globalThis);decode('{_ENCODED}');", ["/after"]),
    "custom-control": ("const atob=function(){return 'a'};atob.call({});", ["/after"]),
    "own-method-control": ("atob.call=function(){return 'a'};atob.call({});", ["/after"]),
}

_UNION_PREFIX = "const decode=flag?atob.bind({}):atob.bind([]);"
_CORRELATED_UNION_PREFIX = (
    "const condition=flag;let decode=atob.bind(null);"
    "if(condition)decode=atob.bind({});if(!condition)decode=atob.bind([]);"
)
_UNION_CASES = {
    "bound-scalar": (_UNION_PREFIX + f"decode('{_ENCODED}');", []),
    "object-member": (
        f"const box={{decode:atob}};if(flag)box.decode=atob.bind({{}});box.decode('{_ENCODED}');", [],
    ),
    "array-member": (f"const box=[atob];if(flag)box[0]=atob.bind({{}});box[0]('{_ENCODED}');", []),
    "explicit-call": (_UNION_PREFIX + f"decode.call(null,'{_ENCODED}');", []),
    "argument-prefix": (_UNION_PREFIX + f"decode('{_ENCODED}',send('/argument'));", ["/argument"]),
    "caught": (_UNION_PREFIX + f"try{{decode('{_ENCODED}')}}catch{{send('/caught')}}", ["/caught", "/after"]),
    "no-input-coercion": (_UNION_PREFIX + "decode({toString(){send('/coercion');return 'YQ=='}});", []),
    "valid-control": (f"const decode=flag?atob.bind(null):atob.bind(window);decode('{_ENCODED}');", ["/after"]),
    "bound-prefix-preserved": (
        f"const decode=flag?atob.bind(null,'{_ENCODED}'):atob.bind(window,'{_ENCODED}');decode();",
        ["/after"],
    ),
    "correlated-invalid": (_CORRELATED_UNION_PREFIX + f"decode('{_ENCODED}');", []),
    "correlated-argument-prefix": (
        _CORRELATED_UNION_PREFIX + f"decode('{_ENCODED}',send('/argument'));", ["/argument"],
    ),
    "correlated-caught": (
        _CORRELATED_UNION_PREFIX + f"try{{decode('{_ENCODED}')}}catch{{send('/caught')}}", ["/caught", "/after"],
    ),
    "correlated-no-input-coercion": (
        _CORRELATED_UNION_PREFIX + "decode({toString(){send('/coercion');return 'YQ=='}});", [],
    ),
    "bound-no-input-coercion": (
        "const input={toString(){send('/coercion');return 'YQ=='}};"
        "const decode=flag?atob.bind({},input):atob.bind([],input);decode();", [],
    ),
    "apply-no-input-coercion": (
        _UNION_PREFIX + "decode.apply(null,[{toString(){send('/coercion');return 'YQ=='}}]);", [],
    ),
}


@pytest.mark.parametrize("source,expected", _UNION_CASES.values(), ids=_UNION_CASES)
def test_all_native_receiver_alternatives_preserve_completion(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot(
        'import{flag}from"fixture-controls";const send=fetch;' + source + "send('/after');",
    )
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_native_receiver_union_runtime_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const result={};
(async()=>{
 for(const [name,source] of Object.entries(JSON.parse(process.argv[1]))){
  result[name]=[];
  for(const flag of [false,true]){
   const calls=[];const context=vm.createContext({nativeAtob:atob,fetch:v=>calls.push(String(v))});
   vm.runInContext(`globalThis.window=globalThis;globalThis.atob=function(value){
     'use strict';if(this!==undefined&&this!==null&&this!==globalThis)throw new TypeError();
     return nativeAtob(value);
   };`,context);
   const controls=new vm.SyntheticModule(['flag'],function(){this.setExport('flag',flag);},{context});
   const module=new vm.SourceTextModule('import{flag}from"fixture-controls";const send=fetch;'+source+"send('/after');",{context});
   await module.link(()=>controls);
   try{await module.evaluate({timeout:1000});}catch(error){if(error.name!=='TypeError')throw error;}
   result[name].push(calls);
  }
 }
 process.stdout.write(JSON.stringify(result));
})().catch(error=>{process.stderr.write(error.stack);process.exitCode=1;});
'''
    run = subprocess.run(
        ["node", "--experimental-vm-modules", "--no-warnings", "-e", driver,
         json.dumps({name: source for name, (source, _) in _UNION_CASES.items()})],
        capture_output=True, encoding="utf-8", check=True, timeout=10,
    )
    assert json.loads(run.stdout) == {
        name: [expected, expected] for name, (_source, expected) in _UNION_CASES.items()
    }


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_native_atob_receiver_completion(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot("const send=fetch;" + source + "send('/after');")
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_native_atob_receiver_browser_oracle() -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Chromium is not installed for the Web IDL receiver oracle")
        browser = playwright.chromium.launch(headless=True)
        try:
            observed = {}
            for name, (source, _expected) in _CASES.items():
                page = browser.new_page()
                try:
                    observed[name] = page.evaluate("""source => {
                        const calls=[];
                        globalThis.fetch=value=>calls.push(String(value));
                        try { new Function('const send=fetch;'+source+"send('/after');")(); }
                        catch (error) { if (error.name !== 'TypeError') throw error; }
                        return calls;
                    }""", source)
                finally:
                    page.close()
            assert observed == {name: expected for name, (_source, expected) in _CASES.items()}
        finally:
            browser.close()
