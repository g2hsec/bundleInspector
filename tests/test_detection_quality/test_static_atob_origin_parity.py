"""Cross-detector parity for one statically proven browser-atob origin."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.eval_projection import _registered_eval_snapshot
from bundleInspector.storage.models import Category, Finding
from tests.fixtures.wpa_lane_support import authenticated

_HTTP_ENDPOINT = "/api/admin-export"
_WEBSOCKET_ENDPOINT = "wss://api.example.test/socket"
_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
_AWS_ENDPOINT = f"/api/export?access_token={_AWS_KEY}"
_GENERIC_TOKEN = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"

# The full engine publishes these counters even when no safe-role suppression occurs.
# Public static candidate collection alone does not run SecretDetector.
_EXPECTED_ENGINE_METADATA = {
    "secret_suppression_counts": {
        "safe_http_target_path": 0,
        "safe_query_parameter_name": 0,
        "safe_enum_or_status_value": 0,
        "safe_crypto_alphabet": 0,
        "safe_babel_field_name": 0,
    },
}


@dataclass(frozen=True, slots=True)
class _AtobForm:
    name: str
    source_template: str
    proven: bool = True

    def source(self, *, sink: str, encoded: str) -> str:
        return self.source_template.replace("{S}", sink).replace("{E}", encoded)


@dataclass(frozen=True, slots=True)
class _Payload:
    name: str
    decoded: str
    sink: str
    target_type: str
    expected_target: str
    provider_type: str | None = None

    @property
    def encoded(self) -> str:
        return base64.b64encode(self.decoded.encode("ascii")).decode("ascii")


_ATOB_FORMS = (
    _AtobForm("direct", '{S}(atob("{E}"));'),
    _AtobForm("window", '{S}(window.atob("{E}"));'),
    _AtobForm("self", '{S}(self.atob("{E}"));'),
    _AtobForm("global_this", '{S}(globalThis.atob("{E}"));'),
    _AtobForm("window_optional_member", '{S}(window?.atob("{E}"));'),
    _AtobForm("optional_call", '{S}(atob?.("{E}"));'),
    _AtobForm("window_optional_call", '{S}(window.atob?.("{E}"));'),
    _AtobForm("window_both_optional", '{S}(window?.atob?.("{E}"));'),
    _AtobForm("sequence", '{S}((0,atob)("{E}"));'),
    _AtobForm("optional_sequence", '{S}((0,atob)?.("{E}"));'),
    _AtobForm("call", '{S}(atob.call(null,"{E}"));'),
    _AtobForm("optional_atob_call", '{S}(atob?.call(null,"{E}"));'),
    _AtobForm("optional_call_member", '{S}(atob.call?.(null,"{E}"));'),
    _AtobForm("window_call", '{S}(window.atob.call(null,"{E}"));'),
    _AtobForm("window_optional_atob_call", '{S}(window.atob?.call(null,"{E}"));'),
    _AtobForm("window_optional_call_member", '{S}(window.atob.call?.(null,"{E}"));'),
    _AtobForm("bind_invoke", '{S}(atob.bind(null)("{E}"));'),
    _AtobForm("optional_atob_bind", '{S}(atob?.bind(null)("{E}"));'),
    _AtobForm("optional_bind_member", '{S}(atob.bind?.(null)("{E}"));'),
    _AtobForm("optional_bound_invoke", '{S}(atob.bind(null)?.("{E}"));'),
    _AtobForm("bound_alias", 'const decode=atob.bind(null);{S}(decode("{E}"));'),
    _AtobForm(
        "bound_alias_optional",
        'const decode=atob.bind(null);{S}(decode?.("{E}"));',
    ),
    _AtobForm(
        "prebound_argument",
        'const decode=atob.bind(null,"{E}");{S}(decode());',
    ),
    _AtobForm("alias", 'const decode=atob;{S}(decode("{E}"));'),
    _AtobForm("alias_optional", 'const decode=atob;{S}(decode?.("{E}"));'),
    _AtobForm("member_alias", 'const decode=window.atob;{S}(decode("{E}"));'),
    _AtobForm(
        "member_alias_optional",
        'const decode=window.atob;{S}(decode?.("{E}"));',
    ),
    _AtobForm(
        "alias_chain",
        'const first=atob;const decode=first;{S}(decode("{E}"));',
    ),
    _AtobForm(
        "destructured_alias",
        'const {atob:decode}=window;{S}(decode("{E}"));',
    ),
    _AtobForm("computed_member", '{S}(window["at"+"ob"]("{E}"));'),
    _AtobForm("window_sequence", '{S}((0,window.atob)("{E}"));'),
    _AtobForm(
        "function_helper",
        'function decode(value){return atob(value)}{S}(decode("{E}"));',
    ),
    _AtobForm(
        "function_optional_helper",
        'function decode(value){return atob?.(value)}{S}(decode("{E}"));',
    ),
    _AtobForm(
        "arrow_helper",
        'const decode=value=>atob(value);{S}(decode("{E}"));',
    ),
    _AtobForm(
        "arrow_optional_helper",
        'const decode=value=>atob?.(value);{S}(decode("{E}"));',
    ),
    _AtobForm(
        "function_alias_helper",
        'function decode(value){const fn=atob;return fn(value)}{S}(decode("{E}"));',
    ),
    _AtobForm(
        "parameter_helper",
        'function use(fn,value){return fn(value)}{S}(use(atob,"{E}"));',
    ),
    _AtobForm(
        "parameter_optional_helper",
        'function use(fn,value){return fn?.(value)}{S}(use(atob,"{E}"));',
    ),
    _AtobForm(
        "returned_callable",
        'function codec(){return atob}{S}(codec()("{E}"));',
    ),
    _AtobForm(
        "returned_callable_optional",
        'function codec(){return atob}{S}(codec()?.("{E}"));',
    ),
    _AtobForm(
        "object_callable",
        'const codecs={decode:atob};{S}(codecs.decode("{E}"));',
        proven=False,
    ),
    _AtobForm(
        "object_callable_optional",
        'const codecs={decode:atob};{S}(codecs.decode?.("{E}"));',
        proven=False,
    ),
    _AtobForm(
        "object_value",
        'const values={endpoint:atob("{E}")};{S}(values.endpoint);',
    ),
    _AtobForm(
        "object_value_optional",
        'const values={endpoint:atob?.("{E}")};{S}(values.endpoint);',
    ),
    _AtobForm(
        "array_callable",
        'const codecs=[atob];{S}(codecs[0]("{E}"));',
        proven=False,
    ),
    _AtobForm(
        "array_callable_optional",
        'const codecs=[atob];{S}(codecs[0]?.("{E}"));',
        proven=False,
    ),
    _AtobForm(
        "array_value",
        'const values=[atob("{E}")];{S}(values[0]);',
    ),
    _AtobForm(
        "array_value_optional",
        'const values=[atob?.("{E}")];{S}(values[0]);',
    ),
    _AtobForm("iife_helper", '{S}((value=>atob(value))("{E}"));'),
    _AtobForm(
        "unknown_optional_helper",
        'const decode=globalThis.getDecoder;{S}(decode?.("{E}"));',
        proven=False,
    ),
)

assert len(_ATOB_FORMS) == 50

_PAYLOADS = (
    _Payload(
        "http",
        _HTTP_ENDPOINT,
        "fetch",
        "api_endpoint",
        _HTTP_ENDPOINT,
    ),
    _Payload(
        "websocket",
        _WEBSOCKET_ENDPOINT,
        "new WebSocket",
        "websocket_url",
        _WEBSOCKET_ENDPOINT,
    ),
    _Payload(
        "aws_query",
        _AWS_ENDPOINT,
        "fetch",
        "api_endpoint",
        _AWS_ENDPOINT,
        provider_type="aws_access_key",
    ),
)

_CREDENTIAL_FORMS = tuple(form for form in _ATOB_FORMS if form.proven)
assert len(_CREDENTIAL_FORMS) == 45

_ORDINARY_FORMS = tuple(
    form
    for form in _ATOB_FORMS
    if form.name
    in {
        "direct",
        "window",
        "self",
        "window_optional_member",
        "optional_call",
        "window_optional_call",
        "window_both_optional",
        "optional_call_member",
        "call",
        "bind_invoke",
        "optional_bind_member",
        "alias_optional",
        "function_optional_helper",
        "parameter_optional_helper",
        "returned_callable_optional",
        "destructured_alias",
        "computed_member",
        "object_value_optional",
        "array_value_optional",
        "iife_helper",
    }
)
assert len(_ORDINARY_FORMS) == 20


def _analyze(source: str, *, reverse_rule_order: bool = False) -> tuple[list[Finding], dict]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "atob-origin.js", "atob-origin-hash")
    context = AnalysisContext(
        file_url="atob-origin.js",
        file_hash="atob-origin-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    return authenticated(engine.analyze(ir, context), context.source_content), context.metadata


def _atob_candidates(source: str):
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "atob-origin.js", "atob-origin-hash")
    context = AnalysisContext(
        file_url="atob-origin.js",
        file_hash="atob-origin-hash",
        source_content=source,
    )
    return public_static_analysis(ir, context).atob_candidates, context.metadata


_EVAL_SCOPE_EVENTS = [{
    "component": "public_config_detector", "rule_id": "public-config-detector",
    "phase": "static_eval_scope", "reason": "static_atob_origin_ambiguous",
    "partial_results": True, "limit": 256,
}]


def _http_events(*reasons, limit=0):
    return [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": limit,
        "coverage_preserved": True,
    } for reason in reasons]


def _engine_metadata(events):
    return {**_EXPECTED_ENGINE_METADATA, "analysis_incomplete": events} if events else _EXPECTED_ENGINE_METADATA


def _eval_projections(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "atob-origin.js", "atob-origin-hash")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    analysis = public_static_analysis(ir, context)
    # Eval regions have distinct coordinates and private execution/consumption
    # receipts. They must never become ordinary public AST-origin candidates.
    assert analysis.atob_candidates == ()
    snapshot = _registered_eval_snapshot(analysis, ir, context)
    return snapshot.projections if snapshot is not None else (), context.metadata


def _findings(findings: list[Finding], value_type: str) -> list[Finding]:
    return [finding for finding in findings if finding.value_type == value_type]


def _secret_findings(findings: list[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.category is Category.SECRET]


def _canonical_snapshot(findings: list[Finding]) -> tuple[str, ...]:
    return tuple(
        sorted(
            json.dumps(
                finding.model_dump(
                    mode="json",
                    exclude={"id", "created_at"},
                ),
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            for finding in findings
        )
    )


def _assert_transformed_secret(
    finding: Finding,
    *,
    encoded: str,
    decoded: str,
    matched: str,
) -> None:
    assert finding.extracted_value == encoded
    metadata = finding.metadata
    assert metadata.get("static_transform") == "atob"
    assert metadata.get("decoded_value_length") == len(decoded)
    assert (
        metadata.get("decoded_value_sha256") == hashlib.sha256(decoded.encode("utf-8")).hexdigest()
    )
    assert metadata.get("decoded_match_length") == len(matched)
    assert (
        metadata.get("decoded_match_sha256") == hashlib.sha256(matched.encode("utf-8")).hexdigest()
    )
    assert metadata.get("transformed_match_start") == decoded.index(matched)
    assert metadata.get("transformed_match_end") == decoded.index(matched) + len(matched)
    source_start = metadata.get("source_start")
    source_end = metadata.get("source_end")
    assert isinstance(source_start, int)
    assert isinstance(source_end, int)
    assert 0 <= source_start < source_end
    provenance = metadata.get("decoded_source_provenance")
    assert isinstance(provenance, dict)
    assert provenance.get("version") == 1
    assert provenance.get("file_hash") == "atob-origin-hash"
    spans = provenance.get("source_spans")
    assert isinstance(spans, list)
    assert spans
    assert all(
        isinstance(span, dict)
        and isinstance(span.get("source_start"), int)
        and isinstance(span.get("source_end"), int)
        and span["source_start"] < span["source_end"]
        for span in spans
    )


@pytest.mark.parametrize("form", _ATOB_FORMS, ids=lambda form: form.name)
@pytest.mark.parametrize("payload", _PAYLOADS, ids=lambda payload: payload.name)
def test_shared_atob_origin_has_exact_endpoint_and_secret_semantics(
    form: _AtobForm,
    payload: _Payload,
) -> None:
    source = form.source(sink=payload.sink, encoded=payload.encoded)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _engine_metadata(
        _http_events("ambient_property_read_unresolved") if form.name == "unknown_optional_helper" else [],
    )
    targets = _findings(findings, payload.target_type)
    secrets = _secret_findings(findings)

    if not form.proven:
        assert payload.expected_target not in [finding.extracted_value for finding in targets]
        # F04 §8: the static lane owns a literal passed to an unproven `atob` alias; only a
        # literal passed to an unknown decoder is decoded, by the base64 rescan.
        rescanned = bool(payload.provider_type) and form.name == "unknown_optional_helper"
        raw = [finding for finding in secrets if "decoded_payload" not in finding.metadata]
        assert len(raw) == 1
        assert raw[0].value_type == "potential_secret"
        assert raw[0].extracted_value == payload.encoded
        assert not any("static-transform-atob" in finding.tags for finding in secrets)
        assert [
            finding.metadata["static_transform"] for finding in _findings(findings, "aws_access_key")
        ] == (["base64_literal"] if rescanned else [])
        return

    assert [finding.extracted_value for finding in targets] == [payload.expected_target]
    if payload.provider_type is None:
        assert secrets == []
        return

    assert len(secrets) == 1
    provider = secrets[0]
    assert provider.value_type == payload.provider_type
    assert set(provider.tags) == {
        "secret",
        payload.provider_type,
        "encoded-source",
        "static-transform-atob",
    }
    _assert_transformed_secret(
        provider,
        encoded=payload.encoded,
        decoded=payload.decoded,
        matched=_AWS_KEY,
    )


@pytest.mark.parametrize("form", _CREDENTIAL_FORMS, ids=lambda form: form.name)
@pytest.mark.parametrize(
    ("sink", "decoded", "target_type", "expected_target"),
    [
        (
            "fetch",
            f"/api/export?access_token={_GENERIC_TOKEN}",
            "api_endpoint",
            f"/api/export?access_token={_GENERIC_TOKEN}",
        ),
        (
            "new WebSocket",
            f"wss://api.example.test/socket?access_token={_GENERIC_TOKEN}",
            "websocket_url",
            f"wss://api.example.test/socket?access_token={_GENERIC_TOKEN}",
        ),
    ],
    ids=["http", "websocket"],
)
def test_credential_slot_preserves_original_and_rule_order_invariance(
    form: _AtobForm,
    sink: str,
    decoded: str,
    target_type: str,
    expected_target: str,
) -> None:
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    source = form.source(sink=sink, encoded=encoded)
    forward, forward_metadata = _analyze(source)
    reverse, reverse_metadata = _analyze(source, reverse_rule_order=True)

    assert _canonical_snapshot(forward) == _canonical_snapshot(reverse)
    assert forward_metadata == reverse_metadata == _EXPECTED_ENGINE_METADATA
    assert [finding.extracted_value for finding in _findings(forward, target_type)] == [
        expected_target
    ]
    secrets = _secret_findings(forward)
    assert len(secrets) == 1
    potential = secrets[0]
    assert potential.value_type == "potential_secret"
    assert set(potential.tags) == {
        "secret",
        "entropy",
        "encoded-source",
        "static-transform-atob",
    }
    _assert_transformed_secret(
        potential,
        encoded=encoded,
        decoded=decoded,
        matched=_GENERIC_TOKEN,
    )
    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in forward],
        allow_nan=False,
        sort_keys=True,
    )
    assert decoded in serialized
    assert _GENERIC_TOKEN in serialized


def test_uninvoked_helper_body_creates_no_atob_origin() -> None:
    decoded = f"/api/export?access_token={_GENERIC_TOKEN}"
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    source = f'function decode(){{return atob("{encoded}")}}'
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert candidates == ()
    assert candidate_metadata == {}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _EXPECTED_ENGINE_METADATA
    assert decoded not in [
        finding.extracted_value for finding in _findings(findings, "api_endpoint")
    ]
    secrets = _secret_findings(findings)
    assert len(secrets) == 1
    assert secrets[0].value_type == "potential_secret"
    assert secrets[0].extracted_value == encoded
    assert secrets[0].metadata.get("static_transform") is None
    assert "static-transform-atob" not in secrets[0].tags


def test_one_helper_range_retains_two_distinct_invocation_origins() -> None:
    http_encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    websocket_encoded = base64.b64encode(_WEBSOCKET_ENDPOINT.encode("ascii")).decode("ascii")
    source = (
        "function decode(value){return atob(value)}"
        f'fetch(decode("{http_encoded}"));'
        f'new WebSocket(decode("{websocket_encoded}"));'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert [candidate.decoded_value for candidate in candidates] == [
        _HTTP_ENDPOINT,
        _WEBSOCKET_ENDPOINT,
    ]
    assert len({candidate.expression_range for candidate in candidates}) == 1
    assert candidate_metadata == {}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _EXPECTED_ENGINE_METADATA
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [
        _HTTP_ENDPOINT
    ]
    assert [finding.extracted_value for finding in _findings(findings, "websocket_url")] == [
        _WEBSOCKET_ENDPOINT
    ]
    assert _secret_findings(findings) == []


def test_helper_results_do_not_cross_contaminate_sink_or_taint_consumers() -> None:
    inner_encoded = base64.b64encode(b"innerHTML").decode("ascii")
    outer_encoded = base64.b64encode(b"outerHTML").decode("ascii")
    source = (
        "function decode(value){return atob(value)}"
        f'document.body[decode("{inner_encoded}")]=location.hash;'
        f'document.body[decode("{outer_encoded}")]=location.search;'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    # The host body getter runs before each computed decoder lookup and can
    # replace global atob; neither decoded property is an authenticated sink.
    assert candidates == ()
    assert [event["reason"] for event in candidate_metadata["analysis_incomplete"]] == [
        "static_atob_effect_authority_unresolved",
    ]
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata
    assert metadata["secret_suppression_counts"] == _EXPECTED_ENGINE_METADATA["secret_suppression_counts"]
    assert [event["reason"] for event in metadata["analysis_incomplete"]] == [
        "static_atob_effect_authority_unresolved", "ambient_property_read_unresolved",
        "escaped_callback_graph_unresolved", "member_update_semantics_unresolved",
    ]
    assert findings == []


def test_local_body_and_immutable_decoder_keep_distinct_helper_results() -> None:
    inner_encoded = base64.b64encode(b"innerHTML").decode("ascii")
    outer_encoded = base64.b64encode(b"outerHTML").decode("ascii")
    source = (
        "const document={body:{}};const native=atob;"
        "function decode(value){return native(value)}"
        f'document.body[decode("{inner_encoded}")]=location.hash;'
        f'document.body[decode("{outer_encoded}")]=location.search;'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    assert [candidate.decoded_value for candidate in candidates] == ["innerHTML", "outerHTML"]
    assert len({candidate.expression_range for candidate in candidates}) == 1
    assert all(len(candidate.result_expression_ranges) == 1 for candidate in candidates)
    assert len({candidate.result_expression_ranges[0] for candidate in candidates}) == 2
    assert candidate_metadata == {}
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(source, reverse_rule_order=True)
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    # F03 §5: `location.hash` and `location.search` are known page-location values, so the
    # endpoint walk records no unresolved ambient read for them.
    assert metadata == reversed_metadata == _engine_metadata(())
    assert _secret_findings(findings) == []


@pytest.mark.parametrize(
    "source_template",
    [
        'const left="{L}";const right="{R}";fetch(atob(left+right));',
        (
            "function decode(value){return atob(value)}"
            'const left="{L}";const right="{R}";fetch(decode(left+right));'
        ),
    ],
    ids=["direct-composed", "helper-parameter-composed"],
)
def test_composed_credential_origin_retains_ordered_multispan_authority(
    source_template: str,
) -> None:
    decoded = f"/api/export?access_token={_GENERIC_TOKEN}"
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    split = len(encoded) // 2
    source = source_template.replace("{L}", encoded[:split]).replace(
        "{R}",
        encoded[split:],
    )
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _EXPECTED_ENGINE_METADATA
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [
        f"/api/export?access_token={_GENERIC_TOKEN}"
    ]
    secrets = _secret_findings(findings)
    assert len(secrets) == 1
    potential = secrets[0]
    assert potential.value_type == "potential_secret"
    _assert_transformed_secret(
        potential,
        encoded=encoded,
        decoded=decoded,
        matched=_GENERIC_TOKEN,
    )
    provenance = potential.metadata["decoded_source_provenance"]
    spans = provenance["source_spans"]
    assert len(spans) >= 2
    assert [span["value_start"] for span in spans] == sorted(span["value_start"] for span in spans)
    assert spans[0]["value_start"] == 0
    assert spans[-1]["value_end"] == len(encoded)


@pytest.mark.parametrize(
    "source_template",
    [
        "eval('fetch(atob(\"{E}\"))');",
        "(0,eval)('fetch(atob(\"{E}\"))');",
        "eval?.('fetch(atob(\"{E}\"))');",
    ],
    ids=["direct", "indirect", "optional"],
)
def test_static_eval_body_uses_outer_string_provenance(
    source_template: str,
) -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = source_template.replace("{E}", encoded)
    candidates, candidate_metadata = _eval_projections(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert [candidate.decoded_value for candidate in candidates] == [_HTTP_ENDPOINT]
    assert all(candidate.source_file_hash == "atob-origin-hash" for candidate in candidates)
    assert all(candidate.decoded_source_spans for candidate in candidates)
    assert candidate_metadata == {"analysis_incomplete": _EVAL_SCOPE_EVENTS}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _engine_metadata(_EVAL_SCOPE_EVENTS)
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [
        _HTTP_ENDPOINT
    ]
    assert _secret_findings(findings) == []


def test_static_eval_decode_without_typed_consumer_never_synthesizes_endpoint() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    eval_source = f'const decoded=atob("{encoded}")'
    source = f"eval({json.dumps(eval_source)});"
    candidates, candidate_metadata = _eval_projections(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert [candidate.decoded_value for candidate in candidates] == [_HTTP_ENDPOINT]
    assert candidate_metadata == {"analysis_incomplete": _EVAL_SCOPE_EVENTS}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _engine_metadata(_EVAL_SCOPE_EVENTS)
    assert _findings(findings, "api_endpoint") == []
    assert _secret_findings(findings) == []


def test_static_eval_completion_value_has_exact_outer_consumer_range() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    eval_source = f'atob("{encoded}")'
    source = f"fetch(eval({json.dumps(eval_source)}));"
    candidates, candidate_metadata = _eval_projections(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert [candidate.decoded_value for candidate in candidates] == [_HTTP_ENDPOINT]
    assert all(len(candidate.result_nodes) == 1 and candidate.completion_node is not None for candidate in candidates)
    assert candidate_metadata == {"analysis_incomplete": _EVAL_SCOPE_EVENTS}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _engine_metadata(_EVAL_SCOPE_EVENTS)
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [
        _HTTP_ENDPOINT
    ]
    assert _secret_findings(findings) == []


def test_static_eval_inside_uninvoked_helper_is_not_executed() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = f"function deferred(){{eval('fetch(atob(\"{encoded}\"))')}}"
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)

    assert candidates == ()
    assert candidate_metadata == {}
    assert _findings(findings, "api_endpoint") == []
    assert metadata == _engine_metadata(_http_events('eval_effect_ambiguous', limit=1024))


@pytest.mark.parametrize(
    ("source_template", "expect_endpoint"),
    [
        (
            "eval('const atob=value=>value;fetch(atob(\"{E}\"))');",
            False,
        ),
        (
            "eval('window.atob=value=>value;fetch(atob(\"{E}\"))');",
            False,
        ),
        (
            "eval('fetch(atob(\"{E}\"));window.atob=value=>value');",
            True,
        ),
        (
            ("function run(){const atob=value=>value;eval('fetch(atob(\"{E}\"))')}run();"),
            False,
        ),
        (
            ("function run(){const atob=value=>value;(0,eval)('fetch(atob(\"{E}\"))')}run();"),
            True,
        ),
        (
            ("function run(){const atob=value=>value;eval?.('fetch(atob(\"{E}\"))')}run();"),
            True,
        ),
    ],
    ids=[
        "eval-local-shadow",
        "global-mutation-before-nested-fetch",
        "nested-fetch-before-global-mutation",
        "direct-eval-inherits-outer-shadow",
        "indirect-eval-uses-global",
        "optional-eval-uses-global",
    ],
)
def test_static_eval_body_preserves_lexical_and_execution_order(
    source_template: str,
    expect_endpoint: bool,
) -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = source_template.replace("{E}", encoded)
    candidates, candidate_metadata = _eval_projections(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    expected = [_HTTP_ENDPOINT] if expect_endpoint else []
    assert [candidate.decoded_value for candidate in candidates] == expected
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == expected
    assert candidate_metadata == {"analysis_incomplete": _EVAL_SCOPE_EVENTS}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _engine_metadata(
        _EVAL_SCOPE_EVENTS + (_http_events("exposed_callable_capture_unresolved")
        if "function run()" in source and ";eval(" in source else []),
    )


def test_helper_invocation_snapshot_changes_only_after_intrinsic_mutation() -> None:
    first = "/api/before-mutation"
    second = "/api/after-mutation"
    first_encoded = base64.b64encode(first.encode("ascii")).decode("ascii")
    second_encoded = base64.b64encode(second.encode("ascii")).decode("ascii")
    source = (
        "function decode(value){return atob(value)}"
        f'fetch(decode("{first_encoded}"));'
        'window.atob=value=>"/safe";'
        f'fetch(decode("{second_encoded}"));'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert [candidate.decoded_value for candidate in candidates] == [first]
    assert candidate_metadata == {}
    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _EXPECTED_ENGINE_METADATA
    endpoints = [finding.extracted_value for finding in _findings(findings, "api_endpoint")]
    assert endpoints.count(first) == 1
    assert second not in endpoints
    secrets = _secret_findings(findings)
    assert len(secrets) == 1
    assert secrets[0].value_type == "potential_secret"
    assert secrets[0].extracted_value == second_encoded
    assert secrets[0].metadata.get("static_transform") is None
    assert "static-transform-atob" not in secrets[0].tags


def test_constructor_primitive_atob_return_is_not_the_new_expression_value() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = (
        "function Codec(value){return atob(value)}"
        f'fetch(new Codec("{encoded}"));'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)

    assert [candidate.decoded_value for candidate in candidates] == [_HTTP_ENDPOINT]
    new_start = source.index("new Codec")
    new_end = source.index(")", new_start) + 1
    assert all(
        (new_start, new_end) not in candidate.result_expression_ranges
        for candidate in candidates
    )
    assert _HTTP_ENDPOINT not in [
        finding.extracted_value for finding in _findings(findings, "api_endpoint")
    ]
    assert candidate_metadata == {}
    assert metadata == _engine_metadata(_http_events('implicit_coercion_unresolved', limit=0))


def test_constructor_body_typed_consumer_still_uses_atob_origin() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = (
        "function Codec(value){fetch(atob(value))}"
        f'new Codec("{encoded}");'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)

    assert [candidate.decoded_value for candidate in candidates] == [_HTTP_ENDPOINT]
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [
        _HTTP_ENDPOINT
    ]
    assert candidate_metadata == {}
    assert metadata == _EXPECTED_ENGINE_METADATA


def test_constructor_explicit_object_return_preserves_nested_atob_value() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = (
        "function Codec(value){return {endpoint:atob(value)}}"
        f'const result=new Codec("{encoded}");fetch(result.endpoint);'
    )
    candidates, candidate_metadata = _atob_candidates(source)
    findings, metadata = _analyze(source)

    assert [candidate.decoded_value for candidate in candidates] == [_HTTP_ENDPOINT]
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [
        _HTTP_ENDPOINT
    ]
    assert candidate_metadata == {}
    assert metadata == _EXPECTED_ENGINE_METADATA


def test_helper_result_projection_preserves_inner_typed_side_effects() -> None:
    encoded = base64.b64encode(_HTTP_ENDPOINT.encode("ascii")).decode("ascii")
    source = (
        'function decode(value){fetch("/api/inner-effect");return atob(value)}'
        f'fetch(decode("{encoded}"));'
    )
    findings, metadata = _analyze(source)

    assert sorted(
        finding.extracted_value for finding in _findings(findings, "api_endpoint")
    ) == ["/api/admin-export", "/api/inner-effect"]
    assert metadata == _EXPECTED_ENGINE_METADATA


@pytest.mark.parametrize("form", _ORDINARY_FORMS, ids=lambda form: form.name)
@pytest.mark.parametrize("query_name", ["mode", "page_token", "paginationToken", "code"])
def test_ordinary_encoded_query_slots_remain_non_secret(
    form: _AtobForm,
    query_name: str,
) -> None:
    decoded = f"/api/callback?{query_name}=full"
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    source = form.source(sink="fetch", encoded=encoded)
    findings, metadata = _analyze(source)
    reversed_findings, reversed_metadata = _analyze(
        source,
        reverse_rule_order=True,
    )

    assert _canonical_snapshot(findings) == _canonical_snapshot(reversed_findings)
    assert metadata == reversed_metadata == _EXPECTED_ENGINE_METADATA
    assert [finding.extracted_value for finding in _findings(findings, "api_endpoint")] == [decoded]
    assert _secret_findings(findings) == []



def test_original_encoded_credential_snippet_keeps_standard_line_limit() -> None:
    decoded = f"/api/export?access_token={_GENERIC_TOKEN}"
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    call = f'fetch(atob("{encoded}"));'
    source = call + " // " + "padding" * 200
    findings, _metadata = _analyze(source)
    endpoint = next(finding for finding in findings if finding.value_type == "api_endpoint")
    assert endpoint.extracted_value == decoded
    assert endpoint.evidence.snippet.startswith(call)
    assert endpoint.evidence.snippet == source[:500] + "..."
    assert len(endpoint.evidence.snippet) == 503
