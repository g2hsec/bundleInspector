"""Independent execution controls for the array/eval authority matrix."""

from __future__ import annotations

import json
import subprocess

from tests.test_detection_quality.test_static_atob_execution_authority_v2 import (
    _ARRAY_STATE_CASES,
    _DECODED,
    _ENCODED,
    _EVAL_EFFECT_CASES,
    _array_state_targets,
)


def test_array_and_eval_runtime_targets_include_custom_and_deleted_values() -> None:
    cases = []
    expected = {}
    for enabled in (False, True):
        for case in _ARRAY_STATE_CASES:
            targets = _array_state_targets(case)
            if case.name in {"callable_conditional_write", "callable_unknown_index_write"}:
                targets = ("/safe",) if enabled else ()
            elif case.name in {"value_conditional_write", "value_unknown_index_write"}:
                targets = ("/safe",) if enabled else (_DECODED,)
            key = f"array:{case.name}:{enabled}"
            cases.append([key, case.source(), enabled])
            expected[key] = list(targets)
        for case in _EVAL_EFFECT_CASES:
            if case.expect_endpoint:
                targets = (_DECODED,)
            elif case.name in {"direct_delete", "direct_update"}:
                targets = ()
            elif case.name.startswith("dynamic_") or case.name == "unknown_branch_mutation":
                targets = (_ENCODED,) if enabled else (_DECODED,)
            elif case.name == "modern_optional_unknown_host_getter":
                targets = (_DECODED,)
            else:
                targets = (_ENCODED,)
            key = f"eval:{case.name}:{enabled}"
            cases.append([key, case.source(), enabled])
            expected[key] = list(targets)
    driver = r'''
const vm=require('node:vm');const result={};
for(const [key,source,enabled] of JSON.parse(process.argv[1])){
 const hits=[];const context=vm.createContext({nativeAtob:globalThis.atob,
   fetch:value=>hits.push(String(value)),flag:enabled,index:enabled?0:1,
   runtimeSource:enabled?'window.atob=value=>value':'void 0'});
 vm.runInContext(`globalThis.window=globalThis;globalThis.atob=function(value){
   'use strict';if(this!==undefined&&this!==null&&this!==globalThis)throw new TypeError();
   return nativeAtob(value);
 }`,context);
 try{vm.runInContext(source,context,{timeout:1000})}catch(error){
   if(!['TypeError','ReferenceError'].includes(error.name))throw error;
 }
 result[key]=hits;
}
process.stdout.write(JSON.stringify(result));
'''
    result = subprocess.run(
        ["node", "-e", driver, json.dumps(cases)],
        capture_output=True, text=True, check=True, timeout=15,
    )
    assert json.loads(result.stdout) == expected
