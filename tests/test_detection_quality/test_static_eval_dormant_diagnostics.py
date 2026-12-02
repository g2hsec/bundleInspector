"""Only proven unused declarations may omit scope-local eval ambiguity."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis


def _snapshot(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "dormant-eval.js", "dormant-eval-hash")
    context = AnalysisContext(
        file_url=ir.file_url,
        file_hash=ir.file_hash,
        source_content=source,
    )
    analysis = public_static_analysis(ir, context)
    return analysis, context.metadata.get("analysis_incomplete", [])


@pytest.mark.parametrize(
    "source",
    [
        "function unused(){eval('opaque()')}",
        ";function unused(){eval('opaque()')};function other(){};",
        "async function unused(){eval('opaque()')}",
        "function* unused(){eval('opaque()')}",
        "function unused(value=eval('opaque()')){}",
        "function run(){eval('opaque()')}function outer(){function run(){}}",
    ],
    ids=[
        "named", "declarations-and-empty", "async", "generator", "parameter-default",
        "unrelated-shadow",
    ],
)
def test_unused_declaration_only_eval_has_no_activation_diagnostic(source: str) -> None:
    analysis, events = _snapshot(source)

    assert analysis.atob_candidates == ()
    assert events == []


@pytest.mark.parametrize(
    "source",
    [
        "eval('opaque()');",
        "function run(){eval('opaque()')}run();",
        "function run(){eval('opaque()')}[0].forEach(run);",
        "function run(){eval('opaque()')}run();[0].forEach(run);",
        "function run(){eval('opaque()')}opaque(run);",
        "function run(){eval('opaque()')}const alias=run;alias();",
        "function run(){eval('opaque()')}globalThis.saved=run;",
        "export function run(){eval('opaque()')}",
        "function run(){eval('opaque()')}function other(){run()}",
        "function run(){eval('opaque()')}function run(){}",
        "function outer(){function inner(){eval('opaque()')}}",
        "'use strict';function unused(){eval('opaque()')}",
        "function run(){eval('opaque()')}run=()=>{};",
    ],
    ids=[
        "root", "direct-invocation", "unsupported-native-callback", "mixed-invocation",
        "opaque-callback", "alias", "store", "export", "referenced-by-unused-function",
        "duplicate-binding", "nested", "directive", "write",
    ],
)
def test_unproven_eval_activation_retains_ambiguity(source: str) -> None:
    analysis, events = _snapshot(source)

    assert analysis.atob_candidates == ()
    assert events == [{
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_eval_scope",
        "reason": "static_atob_origin_ambiguous",
        "partial_results": True,
        "limit": 256,
    }]


def test_unused_declaration_keeps_eval_work_limit_diagnostic() -> None:
    body = "".join(f"eval('const value{index}={index}');" for index in range(257))
    analysis, events = _snapshot(f"function unused(){{{body}}}")

    assert analysis.atob_candidates == ()
    assert events == [{
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_eval_scope",
        "reason": "eval_scope_limit_exhausted",
        "partial_results": True,
        "limit": 256,
    }]
