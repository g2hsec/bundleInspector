"""Private eval receipt identity and lifecycle, independent of live JS proof.

These tests deliberately exercise the receipt factories as the native adapter
would. They do not claim that constructing a receipt proves eval/atob execution.
The endpoint integration owns that separate proof and its semantic oracle tests.
"""

from __future__ import annotations

import base64
import hashlib
import json
from asyncio import CancelledError
from dataclasses import replace

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.eval_consumption import (
    begin_eval_endpoint_execution,
    capture_eval_result_finding,
    eval_consumption_scope,
    qualified_eval_consumptions,
    register_eval_endpoint_consumption,
    register_eval_secret_result,
)
from bundleInspector.rules.eval_projection import _registered_eval_snapshot
from bundleInspector.rules.semantic_evidence import (
    capture_trusted_endpoint_finding_authority,
    semantic_context_filter_decisions,
)
from bundleInspector.storage.models import Category, Confidence, Severity

_TOKEN = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
_DECODED = "/api/export?access_token=" + _TOKEN
_ENCODED = base64.b64encode(_DECODED.encode()).decode()
_BODY = f'fetch(atob("{_ENCODED}"))'
_SOURCE = f"eval({json.dumps(_BODY)});"


def _inputs(source=_SOURCE):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "eval-receipt.js", "eval-receipt-hash")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    analysis = public_static_analysis(ir, context)
    snapshot = _registered_eval_snapshot(analysis, ir, context)
    assert snapshot is not None
    return ir, context, snapshot, snapshot.projections[0]


def _results(projection):
    start = _DECODED.index(_TOKEN)
    secret = RuleResult(
        rule_id="secret-detector", category=Category.SECRET, severity=Severity.MEDIUM,
        confidence=Confidence.HIGH, title="Potential", description="Receipt fixture",
        extracted_value=projection.encoded_value, value_type="potential_secret",
        line=projection.line, column=projection.column, ast_node_type="CallExpression",
        tags=["secret", "entropy", "encoded-source", "static-transform-atob"],
        metadata={
            "static_transform": "atob", "static_composed": True,
            "source_start": projection.source_start, "source_end": projection.source_end,
            "resolved_match_start": 0, "resolved_match_end": len(projection.encoded_value),
            "transformed_match_start": start, "transformed_match_end": len(_DECODED),
            "decoded_value_length": len(_DECODED),
            "decoded_value_sha256": hashlib.sha256(_DECODED.encode()).hexdigest(),
            "decoded_match_length": len(_TOKEN),
            "decoded_match_sha256": hashlib.sha256(_TOKEN.encode()).hexdigest(),
            "entropy": 4.7,
            "decoded_source_provenance": {
                "version": 1, "coordinate_space": "unicode_code_point",
                "file_hash": projection.source_file_hash, "value_start": 0,
                "value_end": len(projection.encoded_value),
                "source_spans": [span.model_dump() for span in projection.decoded_source_spans],
            },
        },
    )
    endpoint = RuleResult(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.INFO,
        confidence=Confidence.HIGH, title="Fetch", description="Receipt fixture",
        extracted_value=projection.decoded_value, value_type="api_endpoint",
        line=projection.line, column=projection.column, ast_node_type="CallExpression",
        metadata={"function": "fetch", "call_sites": [(projection.line, projection.column)]},
    )
    return endpoint, secret


def _execution(ir, context, projection, detector):
    return begin_eval_endpoint_execution(
        ir, context, detector, projection, caller_context=object(),
        eval_form=projection.execution.eval_form, strict=projection.execution.strict,
    )


def _register_endpoint(ir, context, projection, execution, result, **overrides):
    consumer = next(
        node for node in projection.region.nodes
        if node.node_type == "CallExpression" and node is not projection.call
    )
    arguments = {
        "operand": projection.call, "consumer": consumer,
        "decoded_value": projection.decoded_value,
        "input_spans": projection.decoded_source_spans,
        "input_slices": projection.outer_literal_slices,
    }
    arguments.update(overrides)
    return register_eval_endpoint_consumption(
        ir, context, execution, projection, result, **arguments,
    )


def _capture(ir, context, projection):
    endpoint, secret = _results(projection)
    detector, secret_detector = EndpointDetector(), SecretDetector()
    execution = _execution(ir, context, projection, detector)
    assert execution is not None
    assert _register_endpoint(ir, context, projection, execution, endpoint)
    assert register_eval_secret_result(
        ir, context, projection, secret,
        match_start=_DECODED.index(_TOKEN), match_end=len(_DECODED),
    )
    endpoint_finding = detector.to_finding(endpoint, context)
    secret_finding = secret_detector.to_finding(secret, context)
    authority = capture_trusted_endpoint_finding_authority(endpoint_finding)
    assert authority is not None
    capture_eval_result_finding(
        ir, context, detector, endpoint, endpoint_finding, endpoint_authority=authority,
    )
    capture_eval_result_finding(ir, context, secret_detector, secret, secret_finding)
    return [endpoint_finding, secret_finding], {id(endpoint_finding): authority}


def _decisions(ir, context, findings, authorities):
    return semantic_context_filter_decisions(
        findings, ir=ir, source_content=context.source_content,
        analysis_file_hash=context.file_hash, analysis_metadata=context.metadata,
        analysis_context=context, trusted_endpoint_finding_authorities=authorities,
    ).secret_occurrence_decisions


def test_registered_receipts_protect_only_the_exact_transformed_credential():
    ir, context, snapshot, projection = _inputs()
    with eval_consumption_scope(ir, context):
        findings, authorities = _capture(ir, context, projection)
        endpoints, secrets = qualified_eval_consumptions(
            ir, context, snapshot, findings, authorities, spend=lambda: True,
        )
        assert len(endpoints) == len(secrets) == 1
        decisions = _decisions(ir, context, findings, authorities)
        assert decisions.protected_finding_ids == {findings[1].id}
        assert decisions.suppressed_finding_ids == frozenset()
        assert all("receipt" not in key and "projection" not in key for row in findings for key in row.metadata)
    assert qualified_eval_consumptions(ir, context, snapshot, findings, authorities, spend=lambda: True) == ((), ())


@pytest.mark.parametrize("alteration", ["copied-finding", "secret-metadata", "endpoint-value", "missing-authority", "copied-authority"])
def test_changed_or_untrusted_finding_cannot_inherit_a_join(alteration):
    ir, context, snapshot, projection = _inputs()
    with eval_consumption_scope(ir, context):
        findings, authorities = _capture(ir, context, projection)
        if alteration == "copied-finding":
            findings[1] = findings[1].model_copy(deep=True)
        elif alteration == "secret-metadata":
            findings[1].metadata["transformed_match_start"] = 0
        elif alteration == "endpoint-value":
            findings[0].extracted_value = "/unrelated"
        elif alteration == "missing-authority":
            authorities.clear()
        else:
            authorities[id(findings[0])] = replace(authorities[id(findings[0])])
        assert _decisions(ir, context, findings, authorities).protected_finding_ids == frozenset()


@pytest.mark.parametrize("alteration", ["projection", "execution", "operand", "consumer", "origin", "value"])
def test_receipt_factories_decline_copied_or_mismatched_native_handles(alteration):
    ir, context, _snapshot, projection = _inputs()
    with eval_consumption_scope(ir, context):
        detector = EndpointDetector()
        endpoint, secret = _results(projection)
        execution = _execution(ir, context, projection, detector)
        assert execution is not None
        if alteration == "projection":
            assert _execution(ir, context, replace(projection), detector) is None
            assert not register_eval_secret_result(ir, context, replace(projection), secret, match_start=0, match_end=1)
        elif alteration == "execution":
            assert not _register_endpoint(ir, context, projection, replace(execution), endpoint)
        else:
            overrides = {
                "operand": {"operand": replace(projection.call)},
                "consumer": {"consumer": replace(projection.call)},
                "origin": {"input_slices": tuple(replace(part) for part in projection.outer_literal_slices)},
                "value": {"decoded_value": "/unrelated"},
            }
            assert not _register_endpoint(ir, context, projection, execution, endpoint, **overrides[alteration])


def test_copied_or_mutated_result_is_not_joined_at_conversion():
    ir, context, snapshot, projection = _inputs()
    with eval_consumption_scope(ir, context):
        _endpoint, secret = _results(projection)
        assert register_eval_secret_result(ir, context, projection, secret, match_start=0, match_end=1)
        detector = SecretDetector()
        copied = replace(secret)
        copied_finding = detector.to_finding(copied, context)
        capture_eval_result_finding(ir, context, detector, copied, copied_finding)
        secret.metadata["transformed_match_start"] = 1
        changed_finding = detector.to_finding(secret, context)
        capture_eval_result_finding(ir, context, detector, secret, changed_finding)
        assert qualified_eval_consumptions(
            ir, context, snapshot, [copied_finding, changed_finding], {}, spend=lambda: True,
        ) == ((), ())


@pytest.mark.parametrize("alteration", ["new-context", "changed-source", "changed-url", "new-ir", "reentry"])
def test_source_context_and_invocation_lifetimes_do_not_transfer_receipts(alteration):
    ir, context, snapshot, projection = _inputs()
    with eval_consumption_scope(ir, context):
        findings, authorities = _capture(ir, context, projection)
        if alteration == "new-context":
            context = AnalysisContext(ir.file_url, ir.file_hash, context.source_content)
        elif alteration == "changed-source":
            context.source_content += "/*changed*/"
        elif alteration == "changed-url":
            context.file_url = "different.js"
        elif alteration == "new-ir":
            ir = ir.model_copy()
        else:
            with eval_consumption_scope(ir, context):
                pass
        assert qualified_eval_consumptions(ir, context, snapshot, findings, authorities, spend=lambda: True) == ((), ())


def test_no_active_scope_and_shared_budget_exhaustion_grant_nothing(monkeypatch):
    import bundleInspector.rules.eval_consumption as module

    ir, context, snapshot, projection = _inputs()
    endpoint, secret = _results(projection)
    assert _execution(ir, context, projection, EndpointDetector()) is None
    assert not register_eval_secret_result(ir, context, projection, secret, match_start=0, match_end=1)
    with eval_consumption_scope(ir, context):
        findings, authorities = _capture(ir, context, projection)
        monkeypatch.setattr(module, "MAX_EVAL_CONSUMPTION_WORK", 0)
        assert qualified_eval_consumptions(ir, context, snapshot, findings, authorities, spend=lambda: True) == ((), ())
        assert any(event["reason"] == "eval_consumption_work_limit" for event in context.metadata["analysis_incomplete"])


@pytest.mark.parametrize("error", [RuntimeError("filter failed"), CancelledError("cancelled")])
def test_engine_scope_expires_after_filter_exception_or_cancellation(error):
    ir, context, snapshot, projection = _inputs()
    engine = RuleEngine(Config().rules)
    captured = []

    class FailingFilter:
        def filter_findings(self, findings, **kwargs):
            rows, authorities = _capture(ir, context, projection)
            captured.extend([rows, authorities])
            raise error

    engine._context_filter = FailingFilter()
    if isinstance(error, Exception):
        # FIX-RX: a failing filter no longer takes every finding of the file with it; the findings
        # are kept unfiltered and the skipped filtering is disclosed. The receipt scope still ends.
        assert engine.analyze(ir, context) == []
        assert any(
            event.get("reason") == "context_filter_failed"
            for event in context.metadata["analysis_incomplete"]
        )
    else:
        with pytest.raises(type(error)) as raised:
            engine.analyze(ir, context)
        assert raised.value is error
    rows, authorities = captured
    assert qualified_eval_consumptions(ir, context, snapshot, rows, authorities, spend=lambda: True) == ((), ())


def _observe_engine_semantic_join(monkeypatch, ir, context):
    import bundleInspector.rules.context_filter as filter_module
    import bundleInspector.rules.eval_consumption as receipt_module

    observed = []
    original = filter_module.semantic_context_filter_decisions

    def record(findings, **kwargs):
        decisions = original(findings, **kwargs)
        snapshot = receipt_module._snapshot(ir, context)
        assert snapshot is not None
        endpoints, secrets = qualified_eval_consumptions(
            ir, context, snapshot, findings,
            kwargs["trusted_endpoint_finding_authorities"], spend=lambda: True,
        )
        observed.append((
            receipt_module._registry(ir, context), endpoints, secrets,
            decisions.secret_occurrence_decisions,
        ))
        return decisions

    monkeypatch.setattr(filter_module, "semantic_context_filter_decisions", record)
    return observed


@pytest.mark.parametrize("form", ["direct", "indirect", "completion"])
@pytest.mark.parametrize("reverse_rules", [False, True])
def test_actual_engine_receipts_preserve_order_warm_reuse_and_expiry(monkeypatch, form, reverse_rules):
    source = {
        "direct": _SOURCE,
        "indirect": f"(0,eval)({json.dumps(_BODY)});",
        "completion": f"fetch(eval({json.dumps(f'atob({_ENCODED!r})')}));",
    }[form]
    ir, context, snapshot, _projection = _inputs(source)
    observed = _observe_engine_semantic_join(monkeypatch, ir, context)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    engine.rules = [EndpointDetector(), SecretDetector()]
    if reverse_rules:
        engine.rules.reverse()
    previous_registry = None
    for _ in range(2):
        findings = engine.analyze(ir, context)
        registry, endpoints, secrets, decisions = observed[-1]
        assert registry is not previous_registry and not registry.active
        previous_registry = registry
        assert len(endpoints) == len(secrets) == 1
        assert decisions.protected_finding_ids == {secrets[0].finding.id}
        assert decisions.suppressed_finding_ids == frozenset()
        assert secrets[0].finding in findings
        assert [row.extracted_value for row in findings if row.category is Category.ENDPOINT] == [
            _DECODED,
        ]
        assert qualified_eval_consumptions(
            ir, context, snapshot, findings, {}, spend=lambda: True,
        ) == ((), ())
        assert all("receipt" not in key and "projection" not in key for row in findings for key in row.metadata)


@pytest.mark.parametrize("unavailable", ["disabled", "failed", "no-consumer"])
def test_actual_engine_requires_endpoint_receipt_and_retains_raw_use(monkeypatch, unavailable):
    body = f'atob("{_ENCODED}")' if unavailable == "no-consumer" else _BODY
    # A separately consumed original literal remains a raw finding even when an
    # equal encoded value has a registered nested transformed occurrence.
    source = f"eval({json.dumps(body)});\nconst raw={json.dumps(_ENCODED)};sink(raw);"
    ir, context, _snapshot, _projection = _inputs(source)
    observed = _observe_engine_semantic_join(monkeypatch, ir, context)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    endpoint = EndpointDetector()
    engine.rules = [endpoint, SecretDetector()]
    if unavailable == "disabled":
        endpoint.enabled = False
    elif unavailable == "failed":
        def fail(_self, _ir, _context):
            raise RuntimeError("native endpoint unavailable")

        monkeypatch.setattr(EndpointDetector, "match", fail)
    findings = engine.analyze(ir, context)
    _registry, endpoints, secrets, decisions = observed[-1]
    assert not endpoints and len(secrets) == 1
    assert decisions.protected_finding_ids == decisions.suppressed_finding_ids == frozenset()
    assert any(row.extracted_value == _ENCODED and row.metadata.get("static_transform") == "atob"
               for row in findings)
    assert any(row.extracted_value == _ENCODED and row.metadata.get("static_transform") is None
               for row in findings)
