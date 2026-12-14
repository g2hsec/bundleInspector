"""F04 §10.3: the base64 rescan's share of analysis time on large inputs.

The rescan runs last in `RuleEngine.analyze`, after every rule, on the same input and analysis
context; with it disabled nothing else changes. Its cost is therefore the increase in analysis
time it causes, measured here directly: the analysis with the rescan disabled is the baseline,
and the rescan step is timed on that same analyzed input (median of several runs, one process).
"""

from __future__ import annotations

import base64
import hashlib
import json
import statistics
import time

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from tests.test_detection_quality.test_wpb_large_bundle_canary import _bundle

_FILE = "https://app.example.com/static/bundle.js"
_RUNS = 5


def _engine(enabled: bool) -> RuleEngine:
    engine = RuleEngine(Config(rules={"base64_rescan": {"enabled": enabled}}).rules)
    engine.register_defaults()
    return engine


def _rescan_share(source: str) -> tuple[float, int]:
    """(median rescan time / baseline analysis time, findings the rescan added)."""
    digest = hashlib.sha256(source.encode()).hexdigest()
    context = AnalysisContext(_FILE, digest, source, True)
    ir = build_ir(parse_js(source).ast, _FILE, digest)
    started = time.perf_counter()
    findings = _engine(False).analyze(ir, context)
    baseline = time.perf_counter() - started
    rescanning = _engine(True)
    times, added = [], 0
    for _ in range(_RUNS):
        rows = list(findings)
        started = time.perf_counter()
        result = rescanning._rescan_base64(ir, context, rows)
        times.append(time.perf_counter() - started)
        added = len(result) - len(findings)
    return statistics.median(times) / baseline, added


def _sri_and_encoded_json_bundle() -> str:
    entries = []
    for index in range(10_000):
        integrity = base64.b64encode(hashlib.sha384(str(index).encode()).digest()).decode()
        entries.append(f'{{src:"/static/js/c{index}.js",integrity:"sha384-{integrity}"}}')
    for index in range(1_000):
        document = {"id": index, "next": f"https://cfg.example.com/api/items/{index}", "on": True}
        entries.append('"' + base64.b64encode(json.dumps(document).encode()).decode() + '"')
    return "var manifest=[" + ",\n".join(entries) + "];"


def test_large_bundle_rescan_costs_at_most_15_percent() -> None:
    share, added = _rescan_share(_bundle())
    assert added == 0  # the bundle holds no base64 text: the cost is the candidate scan alone
    assert share <= 0.15, f"base64 rescan took {share:.1%} of the large-bundle analysis time"


def test_sri_and_encoded_json_rescan_costs_at_most_30_percent() -> None:
    share, added = _rescan_share(_sri_and_encoded_json_bundle())
    assert added == 1_000  # every encoded document was decoded and analyzed
    assert share <= 0.30, f"base64 rescan took {share:.1%} of the synthetic bundle analysis time"
