"""Paired FP/FN controls for structurally proven public entropy roles."""

from __future__ import annotations

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import semantic_evidence
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.storage.models import Finding
from tests.fixtures.fake_secrets import FAKE_AWS_ACCESS_KEY

_OPAQUE_TOKEN = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"
_DOCUMENT_FILTER_VALUES = (
    "not_deleted,proofreading_completed",
    "not_deleted,not_migration_completed",
    "not_deleted,migration_tried",
    "not_migration_completed",
)
_DOCUMENT_FILTER_EXPRESSIONS = (
    '(B=d.DocumentFilter||(d.DocumentFilter={})).all="not_deleted"',
    'B.trash="deleted"',
    f'B.proofread="{_DOCUMENT_FILTER_VALUES[0]}"',
    f'B.allNotMigrated="{_DOCUMENT_FILTER_VALUES[1]}"',
    f'B.archived="{_DOCUMENT_FILTER_VALUES[2]}"',
    'B.migrationTried="migration_tried"',
    f'B.notMigrationCompleted="{_DOCUMENT_FILTER_VALUES[3]}"',
)
_DOCUMENT_FILTER_SEQUENCE_PREFIX = (
    '(p=(d=h||(h={})).OrderBy||(d.OrderBy={}))[p.Updated=0]="Updated",'
    'p[p.Created=1]="Created",p[p.Any=2]="Any",'
)
_DOCUMENT_FILTER_FACTORY_PROFILE = (
    "m.exports;m.default;"
    "r(101);r(102);r(103);r(104);r(105);r(106);r(107);"
)


def _document_filter_factory_source(
    *,
    expressions: tuple[str, ...] = _DOCUMENT_FILTER_EXPRESSIONS,
    separator: str = ",",
    registration: str = "r.d(e,{slot:()=>h});",
    factory_profile: str = _DOCUMENT_FILTER_FACTORY_PROFILE,
    class_setup: str = 'const l=class{};l.kind="public";',
    host_declaration: str = "let h=l;",
    tail: str = "",
) -> str:
    return (
        "const factory=function(m,e,r){"
        + registration
        + factory_profile
        + class_setup
        + host_declaration
        + "var d,p,B;"
        + _DOCUMENT_FILTER_SEQUENCE_PREFIX
        + separator.join(expressions)
        + ";"
        + tail
        + "};"
    )


_DOCUMENT_FILTER_SOURCE = _document_filter_factory_source()


def _append_document_filter_tail(source: str, tail: str) -> str:
    assert source.endswith("};")
    return source[:-2] + tail + "};"


def _document_filter_with_tail(tail: str) -> str:
    return _append_document_filter_tail(_DOCUMENT_FILTER_SOURCE, tail)


def _document_filter_with_target_values(values: tuple[str, str, str, str]) -> str:
    source = _DOCUMENT_FILTER_SOURCE
    for property_name, original, replacement in zip(
        ("proofread", "allNotMigrated", "archived", "notMigrationCompleted"),
        _DOCUMENT_FILTER_VALUES,
        values,
        strict=True,
    ):
        source = source.replace(
            f'B.{property_name}="{original}"',
            f'B.{property_name}="{replacement}"',
        )
    return source


def _secret_findings(source: str) -> list[Finding]:
    findings, _context = _scan(source)
    return findings


def _scan(source: str) -> tuple[list[Finding], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "safe-role.js", "safe-role-hash")
    context = AnalysisContext(
        file_url="safe-role.js",
        file_hash="safe-role-hash",
        source_content=source,
    )
    return list(SecretDetector().match(ir, context)), context


def _potential_values(source: str) -> set[str]:
    return {
        finding.extracted_value
        for finding in _secret_findings(source)
        if finding.value_type == "potential_secret"
    }


def _secret_values(source: str) -> set[str]:
    return {finding.extracted_value for finding in _secret_findings(source)}


@pytest.mark.parametrize(
    ("case_id", "source", "public_values"),
    [
        (
            "css-paint",
            'const theme={fill:"var(--surface-interactive-selected)",'
            'stroke:"url(#checkout-gradient-primary)"};',
            {"var(--surface-interactive-selected)", "url(#checkout-gradient-primary)"},
        ),
        (
            "jsx-icon-attribute",
            'const node=<i data-icon="ChevronCircleLeft24FilledX9"/>;',
            {"ChevronCircleLeft24FilledX9"},
        ),
        (
            "telemetry-label",
            'analytics.track("checkout_payment_authorization_completed_v2");',
            {"checkout_payment_authorization_completed_v2"},
        ),
        (
            "mime-constant",
            'const MIME_TYPES={json:"application/problem+json;charset=utf-8"};',
            {"application/problem+json;charset=utf-8"},
        ),
        (
            "runtime-alphabet",
            'const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";',
            {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"},
        ),
        (
            "regexp-grammar",
            'const matcher=new RegExp("^[A-Za-z0-9_-]{24,64}$");',
            {"^[A-Za-z0-9_-]{24,64}$"},
        ),
        (
            "public-state-catalog",
            'const STATES={ready:"CHECKOUT_REVIEW_READY_V2",'
            'pending:"CHECKOUT_PAYMENT_PENDING_V2"};',
            {"CHECKOUT_REVIEW_READY_V2", "CHECKOUT_PAYMENT_PENDING_V2"},
        ),
        (
            "public-json",
            'const payload="{\\"state\\":\\"CHECKOUT_REVIEW_READY_V2\\",'
            '\\"mime\\":\\"application/json\\"}";',
            {'{"state":"CHECKOUT_REVIEW_READY_V2","mime":"application/json"}'},
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_proven_public_roles_do_not_emit_entropy_findings(
    case_id: str,
    source: str,
    public_values: set[str],
) -> None:
    assert not (_potential_values(source) & public_values), case_id


@pytest.mark.parametrize(
    ("case_id", "source", "secret"),
    [
        (
            "opaque-fill-is-not-paint",
            f'const theme={{fill:"{_OPAQUE_TOKEN}"}};',
            _OPAQUE_TOKEN,
        ),
        (
            "icon-lookalike-without-icon-role",
            'const node=<i data-secret="ChevronCircleLeft24FilledX9"/>;',
            "ChevronCircleLeft24FilledX9",
        ),
        (
            "regexp-without-regex-grammar",
            f'const matcher=new RegExp("{_OPAQUE_TOKEN}");',
            _OPAQUE_TOKEN,
        ),
        (
            "credential-bearing-json",
            f'const payload="{{\\"clientSecret\\":\\"{_OPAQUE_TOKEN}\\"}}";',
            f'{{"clientSecret":"{_OPAQUE_TOKEN}"}}',
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_safe_role_controls_retain_opaque_or_credential_candidates(
    case_id: str,
    source: str,
    secret: str,
) -> None:
    assert secret in _secret_values(source), case_id


def test_provider_inside_json_remains_authoritative() -> None:
    source = f'const payload="{{\\"value\\":\\"{FAKE_AWS_ACCESS_KEY}\\"}}";'
    findings = _secret_findings(source)

    assert any(
        finding.value_type == "aws_access_key" and finding.extracted_value == FAKE_AWS_ACCESS_KEY
        for finding in findings
    )


def test_actual_document_filter_shape_suppresses_exactly_four_public_values() -> None:
    findings, context = _scan(_DOCUMENT_FILTER_SOURCE)

    assert not ({finding.extracted_value for finding in findings} & set(_DOCUMENT_FILTER_VALUES))
    assert context.metadata["secret_suppression_counts"]["safe_enum_or_status_value"] == 4
    assert len(findings) == 0


def test_document_filter_occurrence_cache_replay_is_budget_atomic() -> None:
    parsed = parse_js(_DOCUMENT_FILTER_SOURCE)
    assert parsed.success and parsed.ast is not None
    analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
        findings=[],
        ir=build_ir(parsed.ast, "safe-role.js", "safe-role-hash"),
        source_content=_DOCUMENT_FILTER_SOURCE,
        analysis_file_hash="safe-role-hash",
        analysis_metadata={},
    )
    assert analyzer.prepare()
    loader_binding = next(
        binding
        for records in analyzer.bindings.values()
        for binding in records
        if binding.kind == "parameter" and binding.name == "r"
    )
    cached = analyzer._exact_lexical_occurrences(loader_binding)
    assert cached is not None
    cached_entry = analyzer._exact_lexical_occurrence_cache[id(loader_binding)]
    replay_cost = max(1, len(cached))
    analyzer._relation_work = (
        semantic_evidence.MAX_SEMANTIC_RELATION_WORK - replay_cost + 1
    )
    work_before_replay = analyzer.relation_work

    assert analyzer._exact_lexical_occurrences(loader_binding) is None
    assert analyzer.relation_work == work_before_replay
    assert analyzer._exact_lexical_occurrence_cache[id(loader_binding)] is cached_entry


def test_document_filter_dynamic_owner_scan_is_budgeted_atomically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner_count = 48
    candidate_count = 3
    source = "".join(
        f'function noise{index}(){{eval("x");}}' for index in range(owner_count)
    ) + "".join(
        _DOCUMENT_FILTER_SOURCE.replace(
            "const factory=",
            f"const factory{index}=",
            1,
        )
        for index in range(candidate_count)
    )

    def prepared_analyzer() -> tuple[
        semantic_evidence._SemanticEvidenceAnalyzer,
        dict[str, object],
    ]:
        parsed = parse_js(source)
        assert parsed.success and parsed.ast is not None
        metadata: dict[str, object] = {}
        analyzer = semantic_evidence._SemanticEvidenceAnalyzer(
            findings=[],
            ir=build_ir(parsed.ast, "safe-role.js", "safe-role-hash"),
            source_content=source,
            analysis_file_hash="safe-role-hash",
            analysis_metadata=metadata,
        )
        assert analyzer.prepare()
        analyzer._relation_work = 0
        return analyzer, metadata

    def candidates(
        analyzer: semantic_evidence._SemanticEvidenceAnalyzer,
    ) -> tuple[dict[str, object], ...]:
        return tuple(
            node
            for node in analyzer.nodes
            if semantic_evidence._safe_maybe_document_filter_carrier(node)
        )

    baseline, _baseline_metadata = prepared_analyzer()
    hazard_count = len(baseline.dynamic_scope_hazard_owners)
    assert hazard_count >= owner_count
    baseline_candidates = candidates(baseline)
    assert len(baseline_candidates) == candidate_count
    baseline.dynamic_scope_hazard_owners.clear()
    baseline_spend = baseline._spend_relation_work
    baseline_calls = 0

    def counted_baseline_spend(units: int = 1) -> bool:
        nonlocal baseline_calls
        baseline_calls += 1
        return baseline_spend(units)

    baseline._spend_relation_work = counted_baseline_spend
    baseline_literals = baseline._document_filter_safe_literals(baseline_candidates)
    assert baseline_literals is not None
    assert len(baseline_literals) == candidate_count * len(_DOCUMENT_FILTER_VALUES)
    required_work = baseline.relation_work + hazard_count * candidate_count

    capped, capped_metadata = prepared_analyzer()
    capped_candidates = candidates(capped)
    monkeypatch.setattr(
        semantic_evidence,
        "MAX_SEMANTIC_RELATION_WORK",
        required_work - 1,
    )
    capped_spend = capped._spend_relation_work
    capped_calls = 0

    def counted_capped_spend(units: int = 1) -> bool:
        nonlocal capped_calls
        capped_calls += 1
        return capped_spend(units)

    capped._spend_relation_work = counted_capped_spend
    assert capped._document_filter_safe_literals(capped_candidates) is None
    assert capped.work_exhausted
    assert capped_calls <= baseline_calls
    events = capped_metadata.get("analysis_incomplete")
    assert isinstance(events, list) and len(events) == 1
    assert events[0]["reason"] == "semantic_relation_work_cap"


def test_document_filter_ignores_nested_host_shadows_and_property_tokens() -> None:
    source = _DOCUMENT_FILTER_SOURCE.replace(
        "let h=l;",
        'const shadow=()=>{let h=0;const l=class{};return [h,l];};'
        'const tokens={h:"short",l:"short"};let h=l;',
    )
    findings, context = _scan(source)

    assert not ({finding.extracted_value for finding in findings} & set(_DOCUMENT_FILTER_VALUES))
    assert context.metadata["secret_suppression_counts"]["safe_enum_or_status_value"] == 4


@pytest.mark.parametrize(
    ("case_id", "source"),
    [
        (
            "generic-statements",
            _document_filter_factory_source(separator=";"),
        ),
        (
            "wrong-namespace",
            _DOCUMENT_FILTER_SOURCE.replace(".DocumentFilter", ".CredentialFilter"),
        ),
        (
            "wrong-webpack-loader",
            _DOCUMENT_FILTER_SOURCE.replace("r.d(e,", "m.d(e,"),
        ),
        (
            "wrong-webpack-export-argument",
            _DOCUMENT_FILTER_SOURCE.replace("r.d(e,", "r.d(m,"),
        ),
        (
            "rebound-webpack-loader",
            _DOCUMENT_FILTER_SOURCE.replace("r.d(e,", "r=globalThis;r.d(e,"),
        ),
        (
            "duplicate-webpack-getter",
            _DOCUMENT_FILTER_SOURCE.replace(
                "{slot:()=>h}",
                "{slot:()=>h,duplicate:()=>h}",
            ),
        ),
        (
            "extra-predeclaration-capture",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "consume(()=>h);const l=class{};",
            ),
        ),
        (
            "extra-postdeclaration-capture",
            _document_filter_with_tail("consume(()=>h);"),
        ),
        (
            "predeclaration-class-capture",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "consume(()=>l);const l=class{};",
            ),
        ),
        (
            "predeclaration-class-write",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "l=class{};const l=class{};",
            ),
        ),
        (
            "predeclaration-class-member-write",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                'l.kind="premature";const l=class{};',
            ),
        ),
        (
            "predeclaration-namespace-capture",
            _DOCUMENT_FILTER_SOURCE.replace("var d,p,B;", "consume(()=>d);var d,p,B;"),
        ),
        (
            "predeclaration-namespace-write",
            _DOCUMENT_FILTER_SOURCE.replace("var d,p,B;", "d={};var d,p,B;"),
        ),
        (
            "predeclaration-carrier-capture",
            _DOCUMENT_FILTER_SOURCE.replace("var d,p,B;", "consume(()=>B);var d,p,B;"),
        ),
        (
            "predeclaration-carrier-write",
            _DOCUMENT_FILTER_SOURCE.replace("var d,p,B;", "B={};var d,p,B;"),
        ),
        (
            "loader-alias",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "const loader=r;const l=class{};",
            ),
        ),
        (
            "loader-d-overwrite",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "r.d=evil;const l=class{};",
            ),
        ),
        (
            "loader-d-mutator",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                'Object.defineProperty(r,"d",{value:evil});const l=class{};',
            ),
        ),
        (
            "loader-dynamic-mutation",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "r[name]=evil;const l=class{};",
            ),
        ),
        (
            "export-alias",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "const exported=e;const l=class{};",
            ),
        ),
        (
            "export-map-duplicate",
            _DOCUMENT_FILTER_SOURCE.replace(
                "{slot:()=>h}",
                "{slot:()=>h,slot:()=>0}",
            ),
        ),
        (
            "export-map-spread",
            _DOCUMENT_FILTER_SOURCE.replace(
                "{slot:()=>h}",
                "{slot:()=>h,...extra}",
            ),
        ),
        (
            "export-map-computed",
            _DOCUMENT_FILTER_SOURCE.replace("{slot:()=>h}", '{["slot"]:()=>h}'),
        ),
        (
            "export-map-getter",
            _DOCUMENT_FILTER_SOURCE.replace(
                "{slot:()=>h}",
                "{get slot(){return h}}",
            ),
        ),
        (
            "export-map-method",
            _DOCUMENT_FILTER_SOURCE.replace(
                "{slot:()=>h}",
                "{slot(){return h}}",
            ),
        ),
        (
            "nested-arguments",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                "const nested=()=>arguments;const l=class{};",
            ),
        ),
        (
            "nested-dynamic-scope",
            _DOCUMENT_FILTER_SOURCE.replace(
                "const l=class{};",
                'const nested=()=>eval("x");const l=class{};',
            ),
        ),
        (
            "shadowed-namespace",
            _DOCUMENT_FILTER_SOURCE.replace(
                "var d,p,B;",
                "var p;const nested=function(d){var B;",
            )[:-2]
            + "};};",
        ),
        (
            "script-global-carrier",
            'const l=class{};l.kind="public";let h=l;var d,p,B;'
            + _DOCUMENT_FILTER_SEQUENCE_PREFIX
            + ",".join(_DOCUMENT_FILTER_EXPRESSIONS)
            + ";globalThis.B=B;",
        ),
        (
            "unresolved-host",
            _document_filter_factory_source(host_declaration=""),
        ),
        ("class-call", _DOCUMENT_FILTER_SOURCE.replace("let h=l;", "l();let h=l;")),
        (
            "class-return",
            _DOCUMENT_FILTER_SOURCE.replace("let h=l;", "if(flag)return l;let h=l;"),
        ),
        (
            "class-rebind",
            _DOCUMENT_FILTER_SOURCE.replace(
                'l.kind="public";',
                'l.kind="public";l=class{};',
            ),
        ),
        ("dynamic-factory", _document_filter_with_tail('eval("h=globalThis");')),
        ("extra-carrier-write", _document_filter_with_tail("B={};")),
        (
            "computed-schema-write",
            _DOCUMENT_FILTER_SOURCE.replace("B.proofread=", 'B["proofread"]='),
        ),
        ("extra-read", _document_filter_with_tail("void B.proofread;")),
        ("call-escape", _document_filter_with_tail("consume(B);")),
        ("return-escape", _document_filter_with_tail("return B;")),
        (
            "closure-escape",
            _document_filter_with_tail("const escaped=()=>B;consume(escaped);"),
        ),
        (
            "credential-schema",
            _DOCUMENT_FILTER_SOURCE.replace("B.proofread=", "B.apiKey="),
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_document_filter_lookalikes_retain_candidates(
    case_id: str,
    source: str,
) -> None:
    assert set(_DOCUMENT_FILTER_VALUES) <= _secret_values(source), case_id


def test_document_filter_roles_are_occurrence_scoped_against_same_byte_api_keys() -> None:
    source = _document_filter_with_target_values(
        (_OPAQUE_TOKEN, "pending", "archive", "none")
    )
    source = _append_document_filter_tail(
        source,
        f'const credentials={{apiKey:"{_OPAQUE_TOKEN}"}};',
    )
    findings, _context = _scan(source)

    assert _OPAQUE_TOKEN in {finding.extracted_value for finding in findings}


def test_document_filter_provider_credential_wins_over_exact_safe_schema() -> None:
    source = _document_filter_with_target_values(
        (FAKE_AWS_ACCESS_KEY, "pending", "archive", "none")
    )
    findings, context = _scan(source)

    assert any(
        finding.value_type == "aws_access_key"
        and finding.extracted_value == FAKE_AWS_ACCESS_KEY
        for finding in findings
    )
    assert context.metadata["secret_suppression_counts"]["safe_enum_or_status_value"] == 0


@pytest.mark.parametrize(
    ("case_id", "value", "safe_source", "control_source", "counter_key"),
    [
        (
            "http-target-path",
            "v2/payment-methods/confirm",
            'post(this._url, "v2/payment-methods/confirm");',
            'cache.get("v2/payment-methods/confirm");',
            "safe_http_target_path",
        ),
        (
            "query-parameter-name",
            f"updatedAtGreaterThan_{_OPAQUE_TOKEN}",
            f'queryParam("updatedAtGreaterThan_{_OPAQUE_TOKEN}", String(value));',
            f'queryParam("publicName", "updatedAtGreaterThan_{_OPAQUE_TOKEN}");',
            "safe_query_parameter_name",
        ),
        (
            "enum-member-value",
            _OPAQUE_TOKEN,
            f'const DocumentFilter={{NOT_DELETED:"{_OPAQUE_TOKEN}"}};',
            f'const credentials={{apiKey:"{_OPAQUE_TOKEN}"}};',
            "safe_enum_or_status_value",
        ),
        (
            "status-comparison-value",
            _OPAQUE_TOKEN,
            f'if (action === "{_OPAQUE_TOKEN}") close();',
            f'if (token === "{_OPAQUE_TOKEN}") authenticate();',
            "safe_enum_or_status_value",
        ),
        (
            "hex-alphabet",
            "0123456789abcdef",
            'const HEX_CHARS="0123456789abcdef".split("");',
            'const checksum="0123456789abcdef";',
            "safe_crypto_alphabet",
        ),
        (
            "babel-instance-field-name",
            f"_{_OPAQUE_TOKEN}",
            f'(0, _defineProperty)(this, "_{_OPAQUE_TOKEN}", void 0);',
            f'(0, _defineProperty)(this, "_{_OPAQUE_TOKEN}", 42);',
            "safe_babel_field_name",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_m01_safe_roles_suppress_only_the_proven_occurrence(
    case_id: str,
    value: str,
    safe_source: str,
    control_source: str,
    counter_key: str,
) -> None:
    safe_findings, context = _scan(safe_source)
    control_findings = _secret_findings(control_source)

    assert value not in {finding.extracted_value for finding in safe_findings}, case_id
    assert value in {finding.extracted_value for finding in control_findings}, case_id

    counters = context.metadata["secret_suppression_counts"]
    assert counters[counter_key] == 1
    assert set(counters) == {
        "safe_http_target_path",
        "safe_query_parameter_name",
        "safe_enum_or_status_value",
        "safe_crypto_alphabet",
        "safe_babel_field_name",
    }
    serialized = json.dumps(counters, sort_keys=True)
    assert value not in serialized
    assert "safe-role.js" not in serialized
    assert "safe-role-hash" not in serialized


def test_m01_credential_slot_wins_over_enum_table_shape() -> None:
    source = f'const Status={{apiKey:"{_OPAQUE_TOKEN}", READY:"review_ready"}};'

    assert _OPAQUE_TOKEN in _secret_values(source)


def test_exact_ten_enum_status_occurrences_suppress_and_paired_controls_survive() -> None:
    tokens = tuple(
        f"{chr(ord('a') + index)}{_OPAQUE_TOKEN[1:]}"
        for index in range(10)
    )
    safe_sources = (
        _document_filter_with_target_values(tokens[:4]),
        f'if (action === "{tokens[4]}") close();',
        f'if (status === "{tokens[5]}") close();',
        f'switch(result){{case "{tokens[6]}": close();break;}}',
        f'const Status={{READY:"{tokens[7]}"}};',
        f'const NotificationAction={{OPEN:"{tokens[8]}"}};',
        f'const value=Status["{tokens[9]}"];',
    )

    safe_emissions: list[Finding] = []
    suppression_count = 0
    serialized_counters: list[str] = []
    for source in safe_sources:
        findings, context = _scan(source)
        safe_emissions.extend(
            finding for finding in findings if finding.extracted_value in tokens
        )
        counters = context.metadata["secret_suppression_counts"]
        suppression_count += counters["safe_enum_or_status_value"]
        serialized_counters.append(json.dumps(counters, sort_keys=True))

    control_source = ";".join(
        f'const credentials{index}={{apiKey:"{token}"}}'
        for index, token in enumerate(tokens)
    )
    control_findings, control_context = _scan(control_source)
    paired_controls = [
        finding for finding in control_findings if finding.extracted_value in tokens
    ]

    assert safe_emissions == []
    assert suppression_count == 10
    assert len(paired_controls) == 10
    assert {finding.extracted_value for finding in paired_controls} == set(tokens)
    assert all(finding.value_type != "potential_secret" for finding in paired_controls)
    assert control_context.metadata["secret_suppression_counts"][
        "safe_enum_or_status_value"
    ] == 0
    assert all(
        token not in serialized
        for token in tokens
        for serialized in serialized_counters
    )
    assert all("safe-role.js" not in serialized for serialized in serialized_counters)
    assert all("safe-role-hash" not in serialized for serialized in serialized_counters)
