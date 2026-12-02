"""FIX-A2: a deterministic provenance-walk charge.

The work charge counts semantic operations only: evaluation steps and the abstract containers that
the walk's own state duplications copy. Every outcome set that becomes exits, clones or
continuations is iterated in one fixed order, so the hash seed of the process, the heap layout and
a rebound clone function leave the walk, its charge and the point where its bound stops it
unchanged. A copy that only a replaced clone seam takes is not charged.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import bundleInspector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import (
    _FLOW_NORMAL,
    _FLOW_THROW,
    EndpointDetector,
    _flow_abrupt_first,
    _flow_ordered_intersection,
    _flow_ordered_outcomes,
    _flow_ordered_union,
    _FlowCompletion,
)

# Seed-dependent before FIX-A2 (work 436 under PYTHONHASHSEED 0-2, 448 under 3).
_SERVICE_WORKER = (
    'self.addEventListener("fetch",function(e){if(e.request.url.indexOf("/api/v1/offline-sync")>-1){}});'
    'fetch("/api/v1/sw/register",{method:"POST"});\n'
)

_BRANCHES = (
    "function load(id, mode) {\n"
    "  var url = '/api/items/' + id;\n"
    "  if (mode) { url += '?full=1'; } else { url += '?brief=1'; }\n"
    "  for (var i = 0; i < 3; i++) { if (i === mode) { break; } }\n"
    "  try { return fetch(url, { method: mode ? 'POST' : 'GET' }); } catch (e) { return null; }\n"
    "}\n"
    "load(window.itemId, window.mode);\n"
)

def _prepare(source: str) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=source)
    return build_ir(parsed.ast, context.file_url, digest), context


def _analyze(source: str, detector: EndpointDetector | None = None):
    """Rows of one match, its context, the detector and the number of walk steps it charged."""
    ir, context = _prepare(source)
    active = detector or EndpointDetector()
    charges = [0]
    native = EndpointDetector._flow_charge

    def counted(self: EndpointDetector, flow: dict[str, Any]) -> None:
        charges[0] += 1
        native(self, flow)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(EndpointDetector, "_flow_charge", counted)
        rows = sorted(
            (item.value_type, item.extracted_value, item.confidence.value, str((item.metadata or {}).get("method")))
            for item in active.match(ir, context)
        )
    return rows, context, active, charges[0]


# ---------------------------------------------------------------------------- canonical order


def test_outcome_sets_are_ordered_abrupt_first_and_by_name() -> None:
    assert _flow_ordered_outcomes(frozenset({"normal", "throw", "suspend"})) == ["suspend", "throw", "normal"]
    assert _flow_abrupt_first({"throw", "normal"}) == ["throw", "normal"]
    labelled = _FlowCompletion("break", "outer")
    assert _flow_ordered_outcomes(frozenset({_FLOW_NORMAL, _FLOW_THROW, labelled})) == [
        labelled, _FLOW_THROW, _FLOW_NORMAL,
    ]


def test_join_names_follow_map_order() -> None:
    left = {"b": 1, "a": 2, "c": 3}
    right = {"d": 4, "a": 5, "b": 6}
    assert _flow_ordered_union(left, right) == ["b", "a", "c", "d"]
    assert _flow_ordered_intersection(left, right) == ["b", "a"]


_CHILD = r"""
import hashlib, sys
import bundleInspector.rules.detectors.endpoints as ep
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
source = sys.stdin.read()
meter = ep._FLOW_CLONE_METER
charge = ep.EndpointDetector._flow_charge
trace = hashlib.sha256()
base = [0]
def recorded(self, flow):
    trace.update((meter.containers - base[0]).to_bytes(8, "little", signed=True))
    return charge(self, flow)
ep.EndpointDetector._flow_charge = recorded
parsed = parse_js(source)
ir = build_ir(parsed.ast, "f.js", "h")
context = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)
detector = ep.EndpointDetector()
base[0] = meter.containers
rows = sorted(f"{r.value_type}|{r.extracted_value}" for r in detector.match(ir, context))
print(detector._flow_work, trace.hexdigest(), hashlib.sha256("\n".join(rows).encode()).hexdigest())
"""


def test_walk_is_identical_under_every_process_hash_seed() -> None:
    package_root = str(Path(bundleInspector.__file__).resolve().parents[1])
    processes = []
    for seed in ("0", "1", "2", "3", "4", "5"):
        environment = dict(os.environ, PYTHONHASHSEED=seed, PYTHONDONTWRITEBYTECODE="1")
        environment["PYTHONPATH"] = os.pathsep.join(filter(None, (package_root, os.environ.get("PYTHONPATH"))))
        processes.append(subprocess.Popen(
            [sys.executable, "-c", _CHILD], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, env=environment,
        ))
    outputs = set()
    for process in processes:
        stdout, stderr = process.communicate(_SERVICE_WORKER, timeout=300)
        assert process.returncode == 0, stderr[-2000:]
        outputs.add(stdout.strip())
    assert len(outputs) == 1, outputs
    assert int(next(iter(outputs)).split()[0]) > 0


def test_rebound_clone_function_does_not_change_the_charge(monkeypatch: pytest.MonkeyPatch) -> None:
    native_rows, _, native, native_charges = _analyze(_BRANCHES)
    defensive: list[int] = []
    original_uncharged = endpoint_module._flow_uncharged

    def counted(meter_mark: int, value: Any) -> Any:
        defensive.append(1)
        return original_uncharged(meter_mark, value)

    original_clone = endpoint_module._clone_flow_graph
    monkeypatch.setattr(endpoint_module, "_clone_flow_graph", lambda value: original_clone(value))
    monkeypatch.setattr(endpoint_module, "_flow_uncharged", counted)
    rebound_rows, _, rebound, rebound_charges = _analyze(_BRANCHES)

    assert defensive, "the rebound clone must take the defensive copy path"
    assert native_charges > 0
    assert (rebound._flow_work, rebound_charges) == (native._flow_work, native_charges)
    assert rebound_rows == native_rows
    assert ("api_endpoint", "${dynamic}", "low", "POST") in native_rows


def test_heap_layout_does_not_change_the_charge(monkeypatch: pytest.MonkeyPatch) -> None:
    def walk_trace() -> tuple[int, str, list[Any]]:
        trace = hashlib.sha256()
        charge = EndpointDetector._flow_charge
        start = endpoint_module._FLOW_CLONE_METER.containers

        def recorded(self: EndpointDetector, flow: dict[str, Any]) -> None:
            trace.update((endpoint_module._FLOW_CLONE_METER.containers - start).to_bytes(8, "little", signed=True))
            charge(self, flow)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(EndpointDetector, "_flow_charge", recorded)
            ir, context = _prepare(_BRANCHES)
            detector = EndpointDetector()
            rows = sorted((r.value_type, r.extracted_value) for r in detector.match(ir, context))
        return detector._flow_work, trace.hexdigest(), rows

    plain = walk_trace()
    held: list[list[object]] = []

    class AllocatingMeter:
        def __init__(self, containers: int) -> None:
            self._containers = containers

        @property
        def containers(self) -> int:
            return self._containers

        @containers.setter
        def containers(self, value: int) -> None:
            held.append([object() for _ in range(7)])
            self._containers = value

    monkeypatch.setattr(
        endpoint_module, "_FLOW_CLONE_METER", AllocatingMeter(endpoint_module._FLOW_CLONE_METER.containers),
    )
    ballast = [[object(), object(), object()] for _ in range(50_000)]
    perturbed = walk_trace()
    assert ballast and held
    assert perturbed == plain
