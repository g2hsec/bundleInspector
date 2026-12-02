"""Shared helpers for the endpoint evidence-lane tests.

Lane A is a request (``api_endpoint`` / ``websocket_url``). A Lane A row published under
the documented external-code assumption carries the ``provenance-assumed`` tag, a
confidence of at most medium and ``provenance_assumptions`` metadata. Lane B is an
unverified ``request_site_candidate``. Lane C is a URL or path literal clue.

``authenticated`` is the entry point for tests that compare the detector against a
hostile-host oracle: such an oracle describes exactly what is authenticated, so the rows
that rely on the assumption are verified separately and removed before the comparison.
Their exact values are pinned per analyzed source in
``wpa_assumed_lane_expectations.json``. A source without a record must publish none, so
a proven negative (lexical shadowing, an explicit in-file replacement, dead code) that
starts to publish an assumed row fails here.

Regenerating the record after an intended behavior change::

    BI_WPA_RECORD_ASSUMED_LANE=<empty directory> python -m pytest <affected tests>
    python -m tests.fixtures.wpa_lane_support merge <that directory>
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections.abc import Iterable
from functools import cache
from pathlib import Path
from typing import Any

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import Confidence

ASSUMED_TAG = "provenance-assumed"
ASSUMPTION = "external_code_preserves_network_globals"
LANE_A_TYPES = frozenset({"api_endpoint", "websocket_url"})
LITERAL_TYPES = frozenset({"api_path", "full_url"})
# Reasons of events that record a cap which drops items: they never carry the flag.
LOSSY_REASONS = frozenset({"http_occurrence_budget_exhausted", "websocket_url_variant_budget_exhausted"})

_EXPECTATIONS = Path(__file__).with_name("wpa_assumed_lane_expectations.json")
_RECORD_ENV = "BI_WPA_RECORD_ASSUMED_LANE"
_MAX_KEY = 2_000
_TEXT_TOKEN = re.compile(r"[A-Za-z0-9]{4,}")


def analyze(
    source: str, *, file_url: str = "wpa-fixture.js", language_hint: str | None = None,
) -> tuple[list[RuleResult], AnalysisContext]:
    """Run only the endpoint detector over one complete, authenticated parse."""
    parsed = parse_js(source, language_hint=language_hint) if language_hint else parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url=file_url, file_hash="wpa-fixture-hash", source_content=source)
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    return list(EndpointDetector().match(ir, context)), context


def is_assumed(result: Any) -> bool:
    return ASSUMED_TAG in (result.tags or ())


def method_of(result: Any) -> str:
    metadata = result.metadata or {}
    return str(metadata.get("method") or metadata.get("expected_method") or "")


def assert_assumed_contract(result: Any, source: str | None = None) -> None:
    """The documented shape of a Lane A row that relies on the environment assumption."""
    assert result.value_type in LANE_A_TYPES
    assert ASSUMED_TAG in result.tags
    assert result.metadata["provenance_assumptions"] == [ASSUMPTION]
    assert result.confidence in {Confidence.LOW, Confidence.MEDIUM}
    if result.value_type == "api_endpoint":
        contract = result.metadata["request_contract"]
        assert contract["url"] == result.extracted_value
        assert contract["confidence"] in {"low", "medium"}
    if source is not None and "<" not in result.extracted_value:
        # A projection never invents text: every word of the target is spelled in the source.
        for token in _TEXT_TOKEN.findall(result.extracted_value.replace("${dynamic}", " ")):
            assert token in source, (token, result.extracted_value)


def source_key(source: str) -> str:
    """Record key of one analyzed source; long sources are keyed by digest."""
    if len(source) <= _MAX_KEY:
        return source
    return "sha256:" + hashlib.sha256(source.encode("utf-8")).hexdigest()


@cache
def _recorded() -> dict[str, list[list[str]]]:
    payload = json.loads(_EXPECTATIONS.read_text(encoding="utf-8"))
    sources = payload["sources"]
    assert isinstance(sources, dict)
    return sources


def _row(result: Any) -> list[str]:
    return [result.value_type, result.extracted_value, method_of(result), result.confidence.value]


def authenticated(results: Iterable[Any], source: str | None) -> list[Any]:
    """Return the results that do not rely on the external-code assumption.

    Every row that does is checked against its contract, and the rows as a whole against
    the record for this exact source (none when the source has no record, and none for
    an analysis that was given no source text).
    """
    kept: list[Any] = []
    rows: list[list[str]] = []
    for result in results:
        if is_assumed(result):
            assert_assumed_contract(result, source)
            rows.append(_row(result))
        else:
            kept.append(result)
    rows.sort()
    if source is None:
        assert rows == []
        return kept
    directory = os.environ.get(_RECORD_ENV)
    if directory:
        part = Path(directory) / f"{os.getpid()}.jsonl"
        with part.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"key": source_key(source), "rows": rows}) + "\n")
    else:
        assert rows == _recorded().get(source_key(source), []), (
            "rows published under the external-code assumption changed for this source",
            rows,
        )
    return kept


def strict(results: list[RuleResult]) -> list[tuple[str, str]]:
    """Authenticated requests that do not rely on the environment assumption."""
    return [
        (item.extracted_value, method_of(item))
        for item in results
        if item.value_type in LANE_A_TYPES and not is_assumed(item)
    ]


def assumed(results: list[RuleResult]) -> list[tuple[str, str]]:
    """Requests published under the environment assumption (each one contract-checked)."""
    rows = []
    for item in results:
        if item.value_type in LANE_A_TYPES and is_assumed(item):
            assert_assumed_contract(item)
            rows.append((item.extracted_value, method_of(item)))
    return rows


def candidates(results: list[RuleResult]) -> list[tuple[str, str, str]]:
    """Unverified request sites as (value, method, family); never a replay contract."""
    rows = []
    for item in results:
        if item.value_type != "request_site_candidate":
            continue
        assert "request_contract" not in item.metadata
        assert item.confidence == Confidence.LOW
        rows.append((item.extracted_value, method_of(item), str(item.metadata["request_family"])))
    return rows


def literals(results: list[RuleResult]) -> list[tuple[str, str]]:
    return [(item.value_type, item.extracted_value) for item in results if item.value_type in LITERAL_TYPES]


def lane_a(results: list[RuleResult]) -> list[tuple[str, str]]:
    return [
        (item.extracted_value, method_of(item)) for item in results if item.value_type in LANE_A_TYPES
    ]


def events(context: AnalysisContext) -> list[dict[str, Any]]:
    raw = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw, list)
    return [event for event in raw if isinstance(event, dict)]


def merge_recorded(directory: Path) -> int:
    """Merge recorded parts into the expectation file; identical sources must agree."""
    merged: dict[str, list[list[str]]] = dict(_recorded()) if _EXPECTATIONS.exists() else {}
    seen: dict[str, list[list[str]]] = {}
    for part in sorted(directory.glob("*.jsonl")):
        for line in part.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            key, rows = entry["key"], entry["rows"]
            if key in seen and seen[key] != rows:
                raise SystemExit(f"conflicting rows recorded for one source: {key[:120]!r}")
            seen[key] = rows
    for key, rows in seen.items():
        if rows:
            merged[key] = rows
        else:
            merged.pop(key, None)
    payload = {
        "schema": 1,
        "description": (
            "Lane A rows published under the external-code assumption, per analyzed source: "
            "[value_type, value, method, confidence]. Sources without a record publish none."
        ),
        "sources": dict(sorted(merged.items())),
    }
    _EXPECTATIONS.write_text(json.dumps(payload, indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    return len(merged)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "merge":
        raise SystemExit("usage: python -m tests.fixtures.wpa_lane_support merge <directory>")
    print(f"{merge_recorded(Path(sys.argv[2]))} source(s) recorded")
