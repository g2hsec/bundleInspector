"""Source-visible Function.prototype mutations retain method acquisition order."""

from __future__ import annotations

import json
import subprocess

import pytest

from tests.test_rules.test_endpoint_capture_runtime_authority import _scanner_snapshot

_ENCODED = "L2FwaS9wcm90b3R5cGU="
_CASES = {
    "read": ("const p=Function.prototype;const original=p.call;fetch('/read');", ["/read"]),
    "call-custom": (f"Function.prototype.call=()=>'/custom';fetch(atob.call(null,'{_ENCODED}'));", ["/custom"]),
    "apply-custom": (f"Function.prototype.apply=()=>'/custom';fetch(atob.apply(null,['{_ENCODED}']));", ["/custom"]),
    "bind-custom": (f"Function.prototype.bind=()=>()=>'/custom';fetch(atob.bind(null)('{_ENCODED}'));", ["/custom"]),
    "captured-call": (f"const invoke=atob.call.bind(atob);Function.prototype.call=()=>'/custom';fetch(invoke(null,'{_ENCODED}'));", ["/api/prototype"]),
    "callee-before-argument": (f"const p=Function.prototype;fetch(atob.call((p.call=()=>'/custom',null),'{_ENCODED}'));", ["/api/prototype"]),
    "next-call": (f"const p=Function.prototype;fetch(atob.call((p.call=()=>'/custom',null),'{_ENCODED}'));fetch(atob.call(null,'{_ENCODED}'));", ["/api/prototype", "/custom"]),
    "restore": (f"const p=Function.prototype,original=p.call;p.call=()=>'/custom';p.call=original;fetch(atob.call(null,'{_ENCODED}'));", ["/api/prototype"]),
    "descriptor": (f"Object.defineProperty(Function.prototype,'call',{{value:()=>'/descriptor'}});fetch(atob.call(null,'{_ENCODED}'));", ["/descriptor"]),
    "delete": (f"delete Function.prototype.call;try{{atob.call(null,'{_ENCODED}')}}catch{{fetch('/caught')}}", ["/caught"]),
    "own-wins": (f"atob.call=()=>'/own';Function.prototype.call=()=>'/prototype';fetch(atob.call(null,'{_ENCODED}'));", ["/own"]),
    "own-delete-inherits": (f"atob.call=()=>'/own';Function.prototype.call=()=>'/prototype';delete atob.call;fetch(atob.call(null,'{_ENCODED}'));", ["/prototype"]),
    "shadow": (f"const Function={{prototype:{{}}}};Function.prototype.call=()=>'/custom';fetch(atob.call(null,'{_ENCODED}'));", ["/api/prototype"]),
    "borrowed-call": (f"const p=Function.prototype;fetch(p.call.call(atob,null,'{_ENCODED}'));", ["/api/prototype"]),
    "borrowed-apply": (f"const p=Function.prototype;fetch(p.apply.call(atob,null,['{_ENCODED}']));", ["/api/prototype"]),
    "bound-native-call": (f"const invoke=Function.prototype.call.bind(atob);fetch(invoke(null,'{_ENCODED}'));", ["/api/prototype"]),
    "bound-native-apply": (f"const invoke=Function.prototype.apply.bind(atob);fetch(invoke(null,['{_ENCODED}']));", ["/api/prototype"]),
    "bound-native-bind": (f"const bind=Function.prototype.bind.bind(atob);fetch(bind(null)('{_ENCODED}'));", ["/api/prototype"]),
    "own-borrowed-apply": (f"atob.call=Function.prototype.apply;fetch(atob.call(null,['{_ENCODED}']));", ["/api/prototype"]),
    "prototype-borrowed-apply": (f"const p=Function.prototype;p.call=p.apply;fetch(atob.call(null,['{_ENCODED}']));", ["/api/prototype"]),
    "legacy-custom": ("function value(v){return v}Function.prototype.call=()=>'/custom';fetch(value.call(null,'/native'));", ["/custom"]),
    "getter": (f"Object.defineProperty(Function.prototype,'call',{{get(){{return ()=>'/getter'}}}});fetch(atob.call(null,'{_ENCODED}'));", ["/getter"]),
    "noncallable-before-vector-get": ("const apply=Function.prototype.apply;const vector={get length(){fetch('/wrong')}};try{apply.call(1,null,vector)}catch{fetch('/caught')}", ["/caught"]),
    "saved-native-after-replacement": (f"const call=Function.prototype.call;Function.prototype.call=()=>'/custom';const invoke=call.bind(atob);fetch(invoke(null,'{_ENCODED}'));", ["/api/prototype"]),
    "replacement-before-save": (f"Function.prototype.call=()=>'/custom';const invoke=Function.prototype.call.bind(atob);fetch(invoke(null,'{_ENCODED}'));", ["/custom"]),
    "saved-native-bind-after-replacement": (f"const bind=Function.prototype.bind.bind(atob);Function.prototype.bind=()=>()=>'/custom';fetch(bind(null)('{_ENCODED}'));", ["/api/prototype"]),
    "custom-bound-bind": (f"Function.prototype.bind=()=>()=>'/custom';const bind=Function.prototype.bind.bind(atob);try{{fetch(bind(null)('{_ENCODED}'))}}catch{{fetch('/caught')}}", ["/caught"]),
    "cross-name-custom": (f"Function.prototype.apply=()=>'/custom';atob.call=Function.prototype.apply;fetch(atob.call(null,['{_ENCODED}']));", ["/custom"]),
    "cross-name-restored": (f"const apply=Function.prototype.apply;Function.prototype.apply=()=>'/custom';atob.call=apply;fetch(atob.call(null,['{_ENCODED}']));", ["/api/prototype"]),
    "reflect-missing-call": (f"atob.call=Reflect.call;try{{atob.call(null,'{_ENCODED}')}}catch{{fetch('/caught')}}", ["/caught"]),
    "prototype-readonly": (f"Object.defineProperty(Function.prototype,'call',{{writable:false}});Function.prototype.call=()=>'/custom';fetch(atob.call(null,'{_ENCODED}'));", ["/api/prototype"]),
}


@pytest.mark.parametrize("source,expected", _CASES.values(), ids=_CASES)
def test_function_prototype_dispatch(source: str, expected: list[str]) -> None:
    rows, _events = _scanner_snapshot(source)
    assert sorted(value for value, _confidence in rows) == sorted(expected)


def test_function_prototype_node_oracle() -> None:
    driver = r'''
const vm=require('node:vm');const cases=JSON.parse(process.argv[1]);const results={};
for(const [name,[source]] of Object.entries(cases)){
 const calls=[];const context=vm.createContext({nativeAtob:atob,fetch:value=>calls.push(String(value))});
 vm.runInContext('globalThis.atob=function(value){return nativeAtob(value)}',context);
 vm.runInContext(source,context,{timeout:1000});results[name]=calls;
}
process.stdout.write(JSON.stringify(results));
'''
    completed = subprocess.run(
        ["node", "-e", driver, json.dumps(_CASES)], check=True, capture_output=True,
        text=True, timeout=10,
    )
    assert json.loads(completed.stdout) == {name: expected for name, (_source, expected) in _CASES.items()}


@pytest.mark.parametrize("prefix", ["", "Function.prototype.bind=()=>()=>'/custom';"])
def test_axios_bind_requires_the_acquired_native_method(prefix: str) -> None:
    source = "import axios from 'axios';" + prefix + "const bound=axios.get.bind(axios);bound('/wrong');"
    rows, events = _scanner_snapshot(source)
    assert rows == ()
    assert any(event["reason"] == "ambient_property_read_unresolved" for event in events)


def test_captured_bind_and_apply_keep_axios_method_identity() -> None:
    source = (
        "import axios from 'axios';const bind=Function.prototype.bind,apply=Reflect.apply;"
        "const bound=apply(bind,axios.get,[axios]);apply(bound,null,['/right']);"
    )
    rows, events = _scanner_snapshot(source)
    assert rows == (("/right", "high"),)
    assert [event["reason"] for event in events] == ["ambient_property_read_unresolved"]


@pytest.mark.parametrize("declaration", [
    "const target=fetch;",
    "import axios from 'axios';const target=axios;",
    "import axios from 'axios';const target=axios.create({});",
])
def test_opaque_bind_lookup_cannot_restore_transport_identity(declaration: str) -> None:
    source = declaration + "globalThis.input;const bound=target.bind(null);bound('/wrong');"
    rows, events = _scanner_snapshot(source)
    assert rows == ()
    assert any(event["reason"] == "ambient_property_read_unresolved" for event in events)
