"""Generate a webpack-5 chunk with a chosen number of unique binding names (F02 §3.3, §6.3).

``build(unique_names)`` returns the source; it is deterministic. The user example of F02 §1
(``fetch("".concat(ue, "/lan001A05"), {method: "POST", ...})``) sits at the start or the
end of the chunk. Run ``python large_identifiers.gen.py <unique_names> <out.js>`` to write a
file; the tests call ``build`` directly, so no large file is committed.
"""

from __future__ import annotations

import sys

NAMES_PER_MODULE = 40

USER_EXAMPLE_MODULE = (
    '7001:(e,t,n)=>{"use strict";n.d(t,{Z:()=>Ee});'
    'const ue="https://api.example.com/v1",Ge="group-7";'
    'const Ee=async(l,i)=>{const I=await fetch("".concat(ue,"/lan001A05"),'
    '{method:"POST",headers:{"Content-Type":"application/json","Group-Seq":Ge},'
    'body:l,signal:i});return I.json()}}'
)


def binding_name(index: int) -> str:
    """A short, unique, non-reserved JavaScript identifier for ``index``."""
    digits = "abcdefghijklmnopqrstuvwxyz"
    text = ""
    value = index
    while True:
        text = digits[value % 26] + text
        value //= 26
        if value == 0:
            break
    return f"q{text}"


def _filler_module(module_id: int, first: int, count: int) -> str:
    names = [binding_name(first + offset) for offset in range(count)]
    declarations = ",".join(f"{name}={first + offset}" for offset, name in enumerate(names))
    total = "+".join(names)
    return f"{module_id}:(e,t,n)=>{{var {declarations};e.exports={total}}}"


def build(unique_names: int, *, call_position: str = "end") -> str:
    """Return a chunk declaring ``unique_names`` distinct binding names plus the example."""
    if call_position not in {"start", "end"}:
        raise ValueError("call_position must be 'start' or 'end'")
    modules: list[str] = []
    for module_index, first in enumerate(range(0, unique_names, NAMES_PER_MODULE)):
        count = min(NAMES_PER_MODULE, unique_names - first)
        modules.append(_filler_module(10_000 + module_index, first, count))
    if call_position == "start":
        modules.insert(0, USER_EXAMPLE_MODULE)
    else:
        modules.append(USER_EXAMPLE_MODULE)
    return (
        '"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[179],{'
        + ",".join(modules)
        + "}]);\n"
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: large_identifiers.gen.py <unique_names> <out.js>")
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as handle:
        handle.write(build(int(sys.argv[1])))
