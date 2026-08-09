"""VAL-105 — spec registry and claim integrity for docs 09/10/11.

Validates that the ``MCP-AI-*`` / ``BURP-*`` / ``SEC-*`` / ``VAL-*`` / ``PERF-*`` registries are
internally consistent (unique IDs, resolvable references, full requirement->case and case->gate
coverage, registered selectors) and that the committed reverse-map artifact is current.

The spec lives under ``next_plan/`` (a gitignored planning area). When it is absent — e.g. inside an
installed wheel — the committed reverse-map artifact is validated for internal consistency instead of
being regenerated.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts import mcp_contract_registry as registry

ARTIFACT = Path(__file__).parent / "golden" / "reverse_map.json"
_DOCS_PRESENT = registry.SPEC_DIR.is_dir() and all(
    (registry.SPEC_DIR / name).is_file() for name in registry.SPEC_DOCS
)
_needs_docs = pytest.mark.skipif(not _DOCS_PRESENT, reason="spec docs absent (installed context)")


def _golden() -> dict[str, object]:
    return json.loads(ARTIFACT.read_text(encoding="utf-8"))


# --- Doc-present integrity (source tree) --------------------------------------------------------


@_needs_docs
def test_spec_documents_are_byte_clean() -> None:
    errors: list[str] = []
    for name in registry.SPEC_DOCS:
        errors.extend(registry.check_document_bytes(name, (registry.SPEC_DIR / name).read_bytes()))
    assert errors == []


@_needs_docs
def test_registry_has_no_integrity_violations() -> None:
    parsed = registry.build_registry(registry.load_docs())
    assert registry.validate(parsed) == []


@_needs_docs
def test_expected_registry_counts() -> None:
    parsed = registry.build_registry(registry.load_docs())
    prefixes = {"MCP-AI": 0, "BURP": 0, "SEC": 0}
    for identifier in parsed["requirement_defs"]:
        prefixes[registry._prefix_of(identifier)] += 1
    assert prefixes == {"MCP-AI": 35, "BURP": 14, "SEC": 14}
    assert len(parsed["case_defs"]) == 127
    assert len(parsed["gate_defs"]) == 17
    assert len(parsed["selectors"]) == 9


@_needs_docs
def test_reverse_map_artifact_is_current() -> None:
    expected = registry._serialize(registry.generate_artifact())
    assert ARTIFACT.read_text(encoding="utf-8") == expected, (
        "reverse-map artifact is stale; run: python scripts/mcp_contract_registry.py --write"
    )


# --- Golden self-consistency (always runs, incl. installed context) -----------------------------


def test_reverse_map_counts_match_its_contents() -> None:
    golden = _golden()
    counts = golden["counts"]
    assert counts["requirements"] == len(golden["requirements"]) == 63
    assert counts["cases"] == len(golden["cases"]) == 127
    assert counts["gates"] == len(golden["gates"]) == 17
    assert counts["selectors"] == len(golden["selectors"]) == 9


def test_every_case_is_gated_and_every_gate_case_is_defined() -> None:
    golden = _golden()
    case_ids = set(golden["cases"])
    gate_ids = set(golden["gates"])
    for case_id, entry in golden["cases"].items():
        assert entry["gates"], f"{case_id} has no gate"
        assert set(entry["gates"]) <= gate_ids
    for gate_id, cases in golden["gates"].items():
        assert set(cases) <= case_ids, f"{gate_id} references an undefined case"


def test_every_requirement_has_cases_and_gates() -> None:
    golden = _golden()
    case_ids = set(golden["cases"])
    gate_ids = set(golden["gates"])
    for requirement_id, entry in golden["requirements"].items():
        assert entry["cases"], f"{requirement_id} has no case"
        assert entry["gates"], f"{requirement_id} has no gate"
        assert set(entry["cases"]) <= case_ids
        assert set(entry["gates"]) <= gate_ids


def test_g0_contract_gate_blocks_on_the_foundation_cases() -> None:
    golden = _golden()
    assert {"VAL-030", "VAL-031", "VAL-105"} <= set(golden["gates"]["G0"])


def test_val_105_is_a_g0_contract_case() -> None:
    golden = _golden()
    assert "G0" in golden["cases"]["VAL-105"]["gates"]
