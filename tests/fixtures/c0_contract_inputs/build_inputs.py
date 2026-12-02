"""Deterministic, inert, exact-1-MiB C0 source inputs; never executes JavaScript."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SIZE = 1_048_576
CASES = {
    "js": ("input.js", "javascript", "tree-sitter-javascript"),
    "ts": ("input.ts", "typescript", "tree-sitter-typescript"),
    "tsx": ("input.tsx", "tsx", "tree-sitter-tsx"),
    "js_minified": ("input.min.js", "javascript", "tree-sitter-javascript"),
}
PROBE = (
    'fetch("https://fixture.invalid/api/wp00/c0", {\n'
    '  method: "POST",\n'
    '  headers: { "Content-Type": "application/json" },\n'
    '  body: JSON.stringify({ displayName: "fixture" })\n'
    '});\n'
)
MINIFIED_PROBE = (
    'fetch("https://fixture.invalid/api/wp00/c0",{method:"POST",'
    'headers:{"Content-Type":"application/json"},'
    'body:JSON.stringify({displayName:"fixture"})});'
)


def build(case_id: str) -> bytes:
    if case_id not in CASES:
        raise ValueError("unknown_case")
    if case_id == "ts":
        # Reuse the existing generator with a smaller budget; the new probe means
        # this input is NOT the unchanged historical TS component reference.
        sys.path.insert(0, str(ROOT))
        from scripts.benchmark_detection import build_modern_source

        source = PROBE + build_modern_source(SIZE - len(PROBE.encode("utf-8")))
        return source.encode("utf-8")
    compact = case_id == "js_minified"
    pieces = [MINIFIED_PROBE if compact else PROBE]
    used = len(pieces[0])
    index = 0
    while True:
        if case_id == "tsx":
            block = (f'const View{index:06d} = () => <span data-index={{{index}}}>'
                     f'resource-{index:06d}</span>;\n')
        elif compact:
            block = f'const row_{index:06d}={{id:{index},label:"resource-{index:06d}",active:true}};'
        else:
            block = f'const row_{index:06d} = {{ id: {index}, label: "resource-{index:06d}", active: true }};\n'
        if used + len(block) > SIZE - 4:
            break
        pieces.append(block)
        used += len(block)
        index += 1
    pieces.append("/*" + "x" * (SIZE - used - 4) + "*/")
    return "".join(pieces).encode("utf-8")


def inventory() -> list[dict]:
    result = []
    for case_id, (filename, hint, backend) in CASES.items():
        data = build(case_id)
        result.append({"id": case_id, "filename": filename, "language_hint": hint,
                       "expected_parser": backend, "bytes": len(data),
                       "sha256": hashlib.sha256(data).hexdigest(),
                       "newline_count": data.count(b"\n"),
                       "tail_comment_bytes": len(data) - data.rfind(b"/*")})
    return result


if __name__ == "__main__":
    print(json.dumps(inventory(), indent=2))
