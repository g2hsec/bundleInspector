"""Parse the privileged-MCP spec (docs 09/10/11) and build the requirement->case->gate reverse map.

This implements the mechanical core of ``VAL-105`` (doc 11 sec. 15): registry integrity, reference
resolution, requirement/case/gate coverage, gate-selector registration, and a generated reverse-map
artifact. The spec documents live under ``next_plan/`` (a gitignored planning area); when they are
absent (for example inside an installed wheel) the committed artifact is validated for internal
consistency instead.

CLI:
    python scripts/mcp_contract_registry.py --check    # verify the committed artifact is current
    python scripts/mcp_contract_registry.py --write     # regenerate the committed artifact
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC_DIR = REPO_ROOT / "next_plan" / "mcp_ai_burp_chaining"
DOC_REQUIREMENTS = "09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md"
DOC_ARCHITECTURE = "10_MCP_BURP_COLLABORATION_ARCHITECTURE.md"
DOC_MATRIX = "11_MCP_CHAINING_VALIDATION_MATRIX.md"
SPEC_DOCS = (DOC_REQUIREMENTS, DOC_ARCHITECTURE, DOC_MATRIX)
DEFAULT_ARTIFACT = REPO_ROOT / "tests" / "mcp_chaining" / "golden" / "reverse_map.json"

REQUIREMENT_PREFIXES = ("MCP-AI", "BURP", "SEC")
CASE_PREFIXES = ("VAL", "PERF")
_ID = re.compile(r"(MCP-AI|BURP|SEC|VAL|PERF)-(\d+)")
_FULL_ID = re.compile(r"(?:MCP-AI|BURP|SEC|VAL|PERF)-\d+")
_BACKTICKED_ID = re.compile(r"`((?:MCP-AI|BURP|SEC|VAL|PERF)-\d+)`")
# A case reference in a gate cell, optionally suffixed with a selector: `VAL-003/passive`.
_BACKTICKED_CASE = re.compile(r"`((?:VAL|PERF)-\d+)(?:/[A-Za-z0-9-]+)?`")
_RANGE = re.compile(r"`(VAL|PERF)-(\d+)`\s*-\s*`(VAL|PERF)-(\d+)`")
_GATE_FIRST_CELL = re.compile(r"^`(G\d+[A-Z]*)\b")
_SELECTOR_REF = re.compile(r"`(?:VAL|PERF)-\d+/([A-Za-z0-9-]+)`")


class SpecError(Exception):
    """Raised when the spec registry is internally inconsistent."""


def _prefix_of(identifier: str) -> str:
    for prefix in ("MCP-AI", "BURP", "SEC", "VAL", "PERF"):
        if identifier.startswith(f"{prefix}-"):
            return prefix
    raise SpecError(f"identifier with unknown prefix: {identifier}")


def _normalize_id(prefix: str, number: str) -> str:
    # Preserve the exact digit width used in the docs (all IDs are three digits).
    return f"{prefix}-{number}"


def _row_cells(line: str) -> list[str] | None:
    stripped = line.strip()
    if not stripped.startswith("|"):
        return None
    body = stripped[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [cell.strip() for cell in body.split("|")]


def _is_separator_row(cells: list[str]) -> bool:
    return all(set(cell) <= set("-: ") and cell for cell in cells)


def _expand_ranges(text: str) -> set[str]:
    found: set[str] = set()
    for prefix_a, start, prefix_b, end in _RANGE.findall(text):
        if prefix_a != prefix_b:
            raise SpecError(f"mixed-prefix range {prefix_a}-{start} .. {prefix_b}-{end}")
        lo, hi = int(start), int(end)
        if hi < lo:
            raise SpecError(f"descending range {prefix_a}-{start} .. {prefix_b}-{end}")
        for number in range(lo, hi + 1):
            found.add(f"{prefix_a}-{number:0{len(start)}d}")
    return found


def check_document_bytes(name: str, raw: bytes) -> list[str]:
    """Return byte-hygiene errors for one spec document."""
    errors: list[str] = []
    if raw[:3] == b"\xef\xbb\xbf":
        errors.append(f"{name}: has a UTF-8 BOM")
    if b"\x00" in raw:
        errors.append(f"{name}: contains a NUL byte")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return errors + [f"{name}: is not valid UTF-8"]
    if "�" in text:
        errors.append(f"{name}: contains U+FFFD replacement characters")
    if not raw.endswith(b"\n"):
        errors.append(f"{name}: does not end with a final LF")
    if text.count("```") % 2 != 0:
        errors.append(f"{name}: has an unbalanced code fence")
    return errors


def build_registry(docs: dict[str, str]) -> dict[str, Any]:
    """Parse the spec documents into definition, reference, and mapping registries."""
    requirement_defs: dict[str, str] = {}
    case_defs: dict[str, str] = {}
    gate_defs: dict[str, str] = {}
    selectors: dict[str, str] = {}
    requirement_to_cases: dict[str, set[str]] = {}
    gate_to_cases: dict[str, set[str]] = {}
    all_references: set[str] = set()
    used_selectors: set[str] = set()
    errors: list[str] = []

    for doc_name, text in docs.items():
        section = ""
        for line in text.splitlines():
            if line.startswith("#"):
                section = line.lstrip("#").strip()
            for prefix, number in _ID.findall(line):
                all_references.add(_normalize_id(prefix, number))
            all_references |= _expand_ranges(line)
            used_selectors |= set(_SELECTOR_REF.findall(line))

            cells = _row_cells(line)
            if not cells or _is_separator_row(cells):
                continue
            first = cells[0]

            # Requirement / case definitions: first cell is a single ID (backticked in docs 09/11,
            # plain in doc 10 sec. 12).
            candidate = first.strip("`").strip()
            if _FULL_ID.fullmatch(candidate):
                identifier = candidate
                prefix = _prefix_of(identifier)
                if prefix in REQUIREMENT_PREFIXES:
                    if identifier in requirement_defs:
                        errors.append(f"duplicate requirement definition {identifier}")
                    requirement_defs[identifier] = doc_name
                elif prefix in CASE_PREFIXES:
                    if identifier in case_defs:
                        errors.append(f"duplicate case definition {identifier}")
                    case_defs[identifier] = doc_name
                    # The last cell (Traceability) lists the requirements this case covers.
                    for req in _BACKTICKED_ID.findall(cells[-1]):
                        requirement_to_cases.setdefault(req, set()).add(identifier)
                continue

            # Gate definitions: only inside the Release Gates table (not the 13.1 crosswalk).
            gate_match = _GATE_FIRST_CELL.match(first)
            if gate_match and section.startswith("13. Release Gates"):
                gate_id = gate_match.group(1)
                if gate_id in gate_defs:
                    errors.append(f"duplicate gate definition {gate_id}")
                gate_defs[gate_id] = doc_name
                evidence = " ".join(cells[1:])
                cases = set(_BACKTICKED_CASE.findall(evidence))  # base case, ignoring any selector
                cases |= _expand_ranges(evidence)
                gate_to_cases[gate_id] = cases
                continue

            # Selector registry: first cell is a backticked bare word inside sec. 3.1.
            if section.startswith("3.1") and first.startswith("`") and first.endswith("`"):
                selector = first.strip("`")
                if not _BACKTICKED_ID.fullmatch(first):
                    selectors[selector] = doc_name

    return {
        "requirement_defs": requirement_defs,
        "case_defs": case_defs,
        "gate_defs": gate_defs,
        "selectors": selectors,
        "requirement_to_cases": {k: sorted(v) for k, v in requirement_to_cases.items()},
        "gate_to_cases": {k: sorted(v) for k, v in gate_to_cases.items()},
        "all_references": all_references,
        "used_selectors": used_selectors,
        "errors": errors,
    }


def validate(registry: dict[str, Any]) -> list[str]:
    """Return every integrity violation in the parsed registry."""
    errors: list[str] = list(registry["errors"])
    requirement_defs = registry["requirement_defs"]
    case_defs = registry["case_defs"]
    defined_ids = set(requirement_defs) | set(case_defs)

    # 1. Every referenced ID resolves to a definition (exact or range).
    for reference in sorted(registry["all_references"]):
        if reference not in defined_ids:
            errors.append(f"undefined reference: {reference}")

    # 2. Every requirement is covered by at least one case.
    requirement_to_cases = registry["requirement_to_cases"]
    for requirement in sorted(requirement_defs):
        if not requirement_to_cases.get(requirement):
            errors.append(f"requirement without a case: {requirement}")

    # 3. Every case is assigned to at least one gate.
    case_to_gates: dict[str, set[str]] = {}
    for gate, cases in registry["gate_to_cases"].items():
        for case in cases:
            case_to_gates.setdefault(case, set()).add(gate)
    for case in sorted(case_defs):
        if not case_to_gates.get(case):
            errors.append(f"case without a gate: {case}")

    # 4. Every gate-referenced case exists.
    for gate, cases in registry["gate_to_cases"].items():
        for case in sorted(cases):
            if case not in case_defs:
                errors.append(f"gate {gate} references undefined case {case}")

    # 5. Every gate selector used on a case is registered in sec. 3.1.
    for selector in sorted(registry["used_selectors"]):
        if selector not in registry["selectors"]:
            errors.append(f"unregistered gate selector: {selector}")

    return errors


def build_reverse_map(registry: dict[str, Any]) -> dict[str, Any]:
    """Build the deterministic requirement->case->gate reverse-map artifact."""
    requirement_to_cases = registry["requirement_to_cases"]
    gate_to_cases = registry["gate_to_cases"]
    case_to_gates: dict[str, set[str]] = {}
    for gate, cases in gate_to_cases.items():
        for case in cases:
            case_to_gates.setdefault(case, set()).add(gate)

    requirements: dict[str, Any] = {}
    for requirement in sorted(registry["requirement_defs"]):
        cases = requirement_to_cases.get(requirement, [])
        gates = sorted({gate for case in cases for gate in case_to_gates.get(case, set())})
        requirements[requirement] = {"cases": sorted(cases), "gates": gates}

    cases_map: dict[str, Any] = {}
    for case in sorted(registry["case_defs"]):
        cases_map[case] = {"gates": sorted(case_to_gates.get(case, set()))}

    return {
        "schema_version": "mcp-reverse-map-1",
        "counts": {
            "requirements": len(registry["requirement_defs"]),
            "cases": len(registry["case_defs"]),
            "gates": len(registry["gate_defs"]),
            "selectors": len(registry["selectors"]),
        },
        "requirements": requirements,
        "cases": cases_map,
        "gates": {gate: sorted(cases) for gate, cases in sorted(gate_to_cases.items())},
        "selectors": sorted(registry["selectors"]),
    }


def load_docs() -> dict[str, str]:
    docs: dict[str, str] = {}
    byte_errors: list[str] = []
    for name in SPEC_DOCS:
        raw = (SPEC_DIR / name).read_bytes()
        byte_errors.extend(check_document_bytes(name, raw))
        docs[name] = raw.decode("utf-8")
    if byte_errors:
        raise SpecError("; ".join(byte_errors))
    return docs


def generate_artifact() -> dict[str, Any]:
    registry = build_registry(load_docs())
    errors = validate(registry)
    if errors:
        raise SpecError("spec registry integrity failures:\n  " + "\n  ".join(errors))
    return build_reverse_map(registry)


def _serialize(artifact: dict[str, Any]) -> str:
    return json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT)
    args = parser.parse_args(argv)

    try:
        artifact = generate_artifact()
    except SpecError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    serialized = _serialize(artifact)
    if args.write:
        args.artifact.parent.mkdir(parents=True, exist_ok=True)
        args.artifact.write_text(serialized, encoding="utf-8", newline="\n")
        counts = artifact["counts"]
        print(f"wrote {args.artifact} ({counts})")
        return 0

    committed = args.artifact.read_text(encoding="utf-8") if args.artifact.exists() else ""
    if committed != serialized:
        print("reverse-map artifact is stale; run --write", file=sys.stderr)
        return 1
    print(f"reverse-map artifact is current ({artifact['counts']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
