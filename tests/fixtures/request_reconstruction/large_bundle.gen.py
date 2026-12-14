"""Generate a diverse webpack-5 chunk of a chosen byte size (F02 §3.3, §6.3, §9.3).

Modules mix the shapes of production bundles -- functions, classes, object literals with
many property names, string tables, member calls, conditionals -- with module-local binding
names, so the unique name count grows with the size (about 11,000 names per MiB). The user
example of F02 §1 sits at the start or the end. ``build(target_bytes)`` is deterministic;
``python large_bundle.gen.py <bytes> <out.js>`` writes a file. Nothing large is committed.
"""

from __future__ import annotations

import sys

USER_EXAMPLE_MODULE = (
    '7001:(e,t,n)=>{"use strict";n.d(t,{Z:()=>Ee,Y:()=>Oe});'
    'const ue="https://api.example.com/v1",Ge="group-7";'
    'const Ee=async(l,i)=>{const I=await fetch("".concat(ue,"/lan001A05"),'
    '{method:"POST",headers:{"Content-Type":"application/json","Group-Seq":Ge},'
    'body:l,signal:i});return I.json()};'
    'const Oe=async e=>{const A={page:1,size:2,prompt_title:[e]},'
    't=await fetch("".concat(ue,"/prompt001A03"),{method:"POST",'
    'headers:{"Content-Type":"application/json","Group-Seq":Ge},body:JSON.stringify(A)});'
    'return t.json()}}'
)
_PREFIX = '"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[592],{'
_SUFFIX = "}]);\n"


def _name(module_index: int, slot: int) -> str:
    return f"m{module_index:x}_{slot}"


def _module(module_index: int) -> str:
    n = [_name(module_index, slot) for slot in range(11)]
    key = f"k{module_index % 997}"
    return (
        f"{20_000 + module_index}:(e,t,r)=>{{\"use strict\";r.d(t,{{A:()=>{n[0]},B:()=>{n[1]}}});"
        f"var {n[2]}=r(4{module_index % 89}),{n[3]}={{{key}:\"label-{module_index}\","
        f"order:{module_index % 31},enabled:!{module_index % 2},tags:[\"t{module_index % 13}\",\"ui\"]}};"
        f"function {n[0]}({n[4]},{n[5]}){{const {n[6]}={n[4]}.map(({n[7]})=>({{id:{n[7]}.id,"
        f"value:{n[7]}.value*{module_index % 7 + 1},{key}:{n[3]}.{key}}}));"
        f"return {n[5]}?{n[6]}.filter(({n[8]})=>{n[8]}.value>{module_index % 50}):{n[6]}}}"
        f"class {n[1]} extends {n[2]}.Component{{constructor({n[9]}){{super({n[9]});"
        f"this.state={{open:!1,count:{module_index % 9},title:\"Panel {module_index}\"}}}}"
        f"render(){{const {n[10]}=this.state;return {n[2]}.createElement(\"div\","
        f"{{className:\"panel-{module_index % 211}\",\"data-id\":{module_index}}},{n[10]}.title)}}}}}}"
    )


def build(target_bytes: int, *, call_position: str = "end") -> str:
    """Return a chunk of at least ``target_bytes`` bytes containing the F02 §1 example."""
    if call_position not in {"start", "end"}:
        raise ValueError("call_position must be 'start' or 'end'")
    modules: list[str] = []
    size = len(_PREFIX) + len(_SUFFIX) + len(USER_EXAMPLE_MODULE) + 1
    module_index = 0
    while size < target_bytes:
        module = _module(module_index)
        modules.append(module)
        size += len(module) + 1
        module_index += 1
    if call_position == "start":
        modules.insert(0, USER_EXAMPLE_MODULE)
    else:
        modules.append(USER_EXAMPLE_MODULE)
    return _PREFIX + ",".join(modules) + _SUFFIX


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: large_bundle.gen.py <bytes> <out.js>")
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as handle:
        handle.write(build(int(sys.argv[1])))
