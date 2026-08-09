"""Request-contract validation must follow the shared Finding semantic boundary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)
from bundleInspector.validation import metrics as metrics_module
from bundleInspector.validation.metrics import (
    CorpusError,
    Prediction,
    load_manifest,
    run_corpus,
)


def _finding(
    *,
    category: Category,
    value_type: str,
    value: str,
    metadata: dict[str, object],
) -> Finding:
    return Finding(
        id=f"finding-{category.value}-{value_type}",
        rule_id="validation.synthetic",
        category=category,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Synthetic validation finding",
        evidence=Evidence(
            file_url="file:///validation-contract.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value=value,
        value_type=value_type,
        metadata=metadata,
    )


def _write_manifest(
    root: Path,
    *,
    case_id: str,
    labels: list[dict[str, object]],
    evaluated_categories: list[str] | None = None,
) -> None:
    (root / "case.js").write_text("const harmless = true;\n", encoding="utf-8")
    manifest = {
        "case_id": case_id,
        "asset": "case.js",
        "language": "javascript",
        "parser_expectation": "full_ast",
        "labels": labels,
        "forbidden": [],
        "evaluated_categories": evaluated_categories or ["endpoint"],
        "negative_opportunities": {},
        "completeness": {"must_not_be_partial": True},
    }
    (root / "manifest.jsonl").write_text(
        json.dumps(manifest) + "\n",
        encoding="utf-8",
    )


def test_prediction_projects_only_the_shared_replayable_http_contract() -> None:
    request_contract = {
        "method": "POST",
        "headers": {"X-Mode": "one"},
    }
    finding = _finding(
        category=Category.ENDPOINT,
        value_type="api_endpoint",
        value="/api/items",
        metadata={
            "method": "DELETE",
            "contract": {"method": "PATCH"},
            "request_contract": request_contract,
        },
    )

    prediction = Prediction.from_finding(finding)

    assert prediction.method == "POST"
    assert prediction.contract == request_contract


@pytest.mark.parametrize(
    ("category", "value_type", "value"),
    [
        (Category.ENDPOINT, "client_route", "/admin"),
        (Category.ENDPOINT, "websocket_url", "wss://example.test/socket"),
        (Category.SECRET, "potential_secret", "opaque-secret"),
    ],
)
def test_prediction_discards_forged_contracts_from_non_replayable_findings(
    category: Category,
    value_type: str,
    value: str,
) -> None:
    finding = _finding(
        category=category,
        value_type=value_type,
        value=value,
        metadata={
            "method": "DELETE",
            "contract": {"method": "PATCH"},
            "request_contract": {"method": "POST"},
        },
    )

    prediction = Prediction.from_finding(finding)

    assert prediction.method == ""
    assert prediction.contract == {}


@pytest.mark.parametrize(
    "label",
    [
        {
            "category": "endpoint",
            "subtype": "client_route",
            "value": "/admin",
            "method": "POST",
        },
        {
            "category": "endpoint",
            "subtype": "websocket_url",
            "value": "wss://example.test/socket",
            "contract": {"method": "GET"},
        },
        {
            "category": "secret",
            "subtype": "potential_secret",
            "value": "opaque-secret",
            "contract": {"headers": {"X-Mode": "one"}},
        },
        {
            "category": "endpoint",
            "subtype": "dynamic_import",
            "value": "./feature.js",
            "method": "GET",
        },
        {
            "category": "endpoint",
            "value": "/ambiguous",
            "contract": {"method": "GET"},
        },
        {
            "category": "endpoint",
            "subtype": "*",
            "value": "/wildcard",
            "method": "GET",
        },
    ],
)
def test_manifest_rejects_contract_expectations_outside_replayable_http(
    tmp_path: Path,
    label: dict[str, object],
) -> None:
    _write_manifest(
        tmp_path,
        case_id="invalid-contract-label",
        labels=[label],
        evaluated_categories=[str(label["category"])],
    )

    with pytest.raises(
        CorpusError,
        match="request-contract expectations require a replayable HTTP endpoint subtype",
    ):
        load_manifest(tmp_path)


@pytest.mark.parametrize(
    "label",
    [
        {
            "category": "endpoint",
            "subtype": "api_endpoint",
            "value": "/api/items",
            "contract": {"method": "POST", "headers": {"X-Mode": "one"}},
        },
        {
            "category": "endpoint",
            "value": "/api/legacy-method-label",
            "method": "GET",
        },
        {
            "category": "endpoint",
            "subtype": "client_route",
            "value": "/admin",
        },
    ],
)
def test_manifest_retains_replayable_and_contract_free_controls(
    tmp_path: Path,
    label: dict[str, object],
) -> None:
    _write_manifest(
        tmp_path,
        case_id="valid-contract-label",
        labels=[label],
    )

    cases = load_manifest(tmp_path)

    assert len(cases) == 1
    assert len(cases[0].labels) == 1


def test_corpus_explicitly_fails_a_matched_route_with_a_forged_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_manifest(
        tmp_path,
        case_id="forged-route-contract",
        labels=[
            {
                "category": "endpoint",
                "subtype": "client_route",
                "value": "/admin",
            }
        ],
    )
    forged_route = _finding(
        category=Category.ENDPOINT,
        value_type="client_route",
        value="/admin",
        metadata={"request_contract": {"method": "POST"}},
    )

    class ForgedRouteRuleEngine:
        def __init__(self, _config: object) -> None:
            pass

        def register_defaults(self) -> None:
            pass

        def analyze(
            self,
            _ir: object,
            _context: AnalysisContext,
        ) -> list[Finding]:
            return [forged_route]

    monkeypatch.setattr(metrics_module, "RuleEngine", ForgedRouteRuleEngine)

    result = run_corpus(tmp_path)

    assert not result.passed
    assert result.metrics["endpoint"].tp == 1
    assert result.metrics["endpoint"].fp == 0
    assert result.metrics["endpoint"].fn == 0
    assert result.forbidden_hits == [
        "forged-route-contract: non-replayable finding carried request_contract metadata"
    ]


def test_corpus_fails_an_unevaluated_non_http_finding_with_a_raw_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_manifest(
        tmp_path,
        case_id="unevaluated-secret-contract",
        labels=[],
        evaluated_categories=["endpoint"],
    )
    forged_secret = _finding(
        category=Category.SECRET,
        value_type="potential_secret",
        value="opaque-secret",
        metadata={"request_contract": {"method": "POST"}},
    )

    class ForgedSecretRuleEngine:
        def __init__(self, _config: object) -> None:
            pass

        def register_defaults(self) -> None:
            pass

        def analyze(
            self,
            _ir: object,
            _context: AnalysisContext,
        ) -> list[Finding]:
            return [forged_secret]

    monkeypatch.setattr(metrics_module, "RuleEngine", ForgedSecretRuleEngine)

    result = run_corpus(tmp_path)

    assert not result.passed
    assert result.prediction_count == 0
    assert result.forbidden_hits == [
        "unevaluated-secret-contract: non-replayable finding carried request_contract metadata"
    ]
