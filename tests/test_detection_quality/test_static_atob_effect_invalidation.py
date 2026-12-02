"""Mutable decoder authority must survive only effects that preserve its cell."""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine

ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
DECODED = "/api/admin-export"
PREFIX = (
    "let intrinsic=atob;const decode=value=>intrinsic(value);"
    "function mutate(){intrinsic=value=>value}"
)
SUFFIX = f'window.atob=value=>value;fetch(decode("{ENCODED}"));'


@pytest.mark.parametrize("whole_engine", [False, True], ids=["detector", "engine"])
@pytest.mark.parametrize(
    ("source", "decoded"),
    [
        pytest.param(
            PREFIX + "const box={mutate};globalThis.run(box.mutate);" + SUFFIX,
            False, id="opaque-member",
        ),
        pytest.param(
            PREFIX + "globalThis.run({nested:{callbacks:[mutate]}});" + SUFFIX,
            False, id="opaque-nested-aggregate",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;'
            '(0,eval)("intrinsic=value=>value");'
            f'nativeFetch(intrinsic("{ENCODED}"));',
            False, id="indirect-eval-global-lexical",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;eval(globalThis.code);'
            f'nativeFetch(intrinsic("{ENCODED}"));',
            False, id="unknown-direct-eval",
        ),
        pytest.param(
            'const nativeFetch=fetch;function outer(){let intrinsic=atob;'
            '(0,eval)("intrinsic=value=>value");window.atob=value=>value;'
            f'nativeFetch(intrinsic("{ENCODED}"));' + '}outer();',
            True, id="indirect-eval-function-local-control",
        ),
        pytest.param(
            'const nativeFetch=fetch;const intrinsic=atob;window.atob=value=>value;'
            f'nativeFetch(intrinsic("{ENCODED}"));',
            True, id="immutable-snapshot-control",
        ),
        pytest.param(
            PREFIX + "const box={mutate};box.self=box;globalThis.run(box);" + SUFFIX,
            False, id="cyclic-callback-aggregate",
        ),
        pytest.param(
            PREFIX + "const box={};box.self=box;globalThis.run(box);" + SUFFIX,
            # The global receiver can invoke the global mutate function or
            # replace fetch even though the explicit argument has no callback.
            False, id="cyclic-noncallback-global-receiver",
        ),
        pytest.param(
            'const nativeFetch=fetch;function outer(){let intrinsic=atob;'
            'const decode=value=>intrinsic(value);const box={};box.self=box;'
            'globalThis.run(box);'
            f'nativeFetch(decode("{ENCODED}"));' + '}outer();',
            True, id="cyclic-noncallback-private-cell-control",
        ),
        pytest.param(
            PREFIX + "globalThis.run(globalThis.callbacks);" + SUFFIX,
            False, id="unknown-callback-graph",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;function outer(){'
            'const decode=value=>intrinsic(value);(0,eval)("intrinsic=value=>value");'
            f'nativeFetch(decode("{ENCODED}"));' + '}outer();',
            False, id="indirect-eval-global-cell-local-decoder",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;function outer(){'
            'let intrinsic=atob;const decode=value=>intrinsic(value);'
            '(0,eval)("intrinsic=value=>value");'
            f'nativeFetch(decode("{ENCODED}"));' + '}outer();',
            True, id="indirect-eval-shadowed-cell-control",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;'
            '{let intrinsic=value=>value;eval("intrinsic=value=>value");}'
            f'nativeFetch(intrinsic("{ENCODED}"));',
            True, id="direct-eval-shadowed-cell-control",
        ),
        pytest.param(
            PREFIX + "const later=setTimeout;later(mutate,0);" + SUFFIX,
            True, id="native-scheduler-alias",
        ),
        pytest.param(
            PREFIX + "setTimeout(()=>{},{valueOf(){mutate();return 0}});" + SUFFIX,
            False, id="timer-delay-coercion",
        ),
        pytest.param(
            PREFIX + 'window.addEventListener("x",()=>{},{get capture(){mutate();return false}});'
            + SUFFIX,
            False, id="listener-options-getter",
        ),
        pytest.param(
            PREFIX + "globalThis.replaceScheduler();setTimeout(mutate,0);" + SUFFIX,
            False, id="opaque-scheduler-replacement",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;const box={decode:v=>intrinsic(v)};'
            f'eval(globalThis.code);nativeFetch(box.decode("{ENCODED}"));',
            False, id="object-held-decoder-eval",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;const decode=(v=>intrinsic(v)).bind(null);'
            f'eval(globalThis.code);nativeFetch(decode("{ENCODED}"));',
            False, id="bound-decoder-eval",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;function mutate(){intrinsic=v=>v}'
            'function outer(){const intrinsic=atob;globalThis.run(mutate)}outer();'
            f'nativeFetch(intrinsic("{ENCODED}"));',
            False, id="opaque-global-writer-local-shadow",
        ),
        pytest.param(
            'const nativeFetch=fetch;let intrinsic=atob;function mutate(){intrinsic=v=>v}'
            'function outer(){let intrinsic=atob;const decode=v=>intrinsic(v);globalThis.run(mutate);'
            f'nativeFetch(decode("{ENCODED}"));' + '}outer();',
            True, id="opaque-global-writer-local-cell-preserved",
        ),
        pytest.param(
            PREFIX + "window.atob=value=>value;setTimeout(mutate,0);" + SUFFIX,
            True, id="atob-replacement-does-not-replace-timer",
        ),
        pytest.param(
            PREFIX + "window.queueMicrotask=setTimeout;queueMicrotask(()=>{},{valueOf(){mutate();return 0}});"
            + SUFFIX,
            False, id="native-scheduler-reassignment-coerces-delay",
        ),
        pytest.param(
            PREFIX + "window.setTimeout=queueMicrotask;setTimeout(()=>{},{valueOf(){mutate();return 0}});"
            + SUFFIX,
            True, id="native-scheduler-reassignment-keeps-function-identity",
        ),
    ],
)
def test_effect_invalidates_exact_decode_authority(
    source: str, decoded: bool, whole_engine: bool,
) -> None:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "effect.js", "effect-hash")
    context = AnalysisContext("effect.js", "effect-hash", source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    endpoints = [finding for finding in findings if finding.value_type == "api_endpoint"]
    assert sum(finding.extracted_value == DECODED for finding in endpoints) == int(decoded)
    if decoded:
        assert next(f for f in endpoints if f.extracted_value == DECODED).confidence.value == "high"
    if "globalThis.callbacks" in source:
        assert any(
            event.get("reason") == "escaped_callback_graph_unresolved"
            for event in context.metadata.get("analysis_incomplete", [])
        )
