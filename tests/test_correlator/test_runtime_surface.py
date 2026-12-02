from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.correlator.runtime_surface import surface_runtime_endpoints
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
)


@pytest.mark.parametrize(("categories", "minimum", "expected"), [
    (["secret"], "low", set()), ([], "low", set()),
    (["endpoint"], "high", {"ok", "socket"}),
    (["endpoint"], "medium", {"ok", "socket", "error"}),
])
def test_runtime_findings_obey_final_rule_selection(categories, minimum, expected):
    rules = Config(rules={"enabled_categories": categories, "min_confidence": minimum}).rules
    host = "review.invalid"
    facts = {("GET", f"https://{host}/ok"): {"response_success"},
             ("GET", f"https://{host}/error"): {"response_server_error"}}
    rows = []
    added = surface_runtime_endpoints(rows, facts, [f"wss://{host}/socket"], rules,
                                      primary_hosts={host}, observed_request_evidence=facts)
    assert added == len(expected)
    assert {f.extracted_value.rsplit("/", 1)[-1] for f in rows} == expected


def _relative_finding(asset_url: str) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        title="Static endpoint",
        evidence=Evidence(file_url=asset_url, file_hash="a" * 64, line=1),
        extracted_value="/api/live",
        value_type="api_endpoint",
        metadata={"method": "GET"},
    )


def test_runtime_surface_uses_closed_http_response_evidence_lattice() -> None:
    findings = []
    observed = {
        ("GET", "https://example.com/api/success"),
        ("GET", "https://example.com/api/redirect"),
        ("GET", "https://example.com/api/auth"),
        ("GET", "https://example.com/api/absent"),
        ("GET", "https://example.com/api/server"),
    }
    evidence = {
        ("GET", "https://example.com/api/success"): frozenset(
            {"response_success", "response_absent"}
        ),
        ("GET", "https://example.com/api/redirect"): frozenset(
            {"response_redirect"}
        ),
        ("GET", "https://example.com/api/auth"): frozenset({"response_auth"}),
        ("GET", "https://example.com/api/absent"): frozenset({"response_absent"}),
        ("GET", "https://example.com/api/server"): frozenset(
            {"response_server_error"}
        ),
    }

    added = surface_runtime_endpoints(
        findings,
        observed,
        set(),
        Config().rules,
        primary_hosts={"https://example.com:443"},
        observed_request_evidence=evidence,
    )

    by_path = {finding.extracted_value.rsplit("/", 1)[-1]: finding for finding in findings}
    assert added == 4
    assert set(by_path) == {"success", "redirect", "auth", "server"}
    assert by_path["success"].confidence is Confidence.HIGH
    assert by_path["redirect"].confidence is Confidence.HIGH
    assert by_path["auth"].confidence is Confidence.HIGH
    assert by_path["server"].confidence is Confidence.MEDIUM
    assert "replayable" not in by_path["server"].description.lower()
    assert by_path["success"].metadata["runtime_response_evidence"] == [
        "response_absent",
        "response_success",
    ]


def test_runtime_surface_scrubs_http_and_websocket_credentials_defensively() -> None:
    findings = []
    raw_http = (
        "POST",
        "https://user:password@example.com/api/private?access_token=secret#fragment",
    )
    raw_ws = "wss://user:password@example.com/socket/private?access_token=secret#part"

    added = surface_runtime_endpoints(
        findings,
        {raw_http},
        {raw_ws},
        Config().rules,
        primary_hosts={"https://example.com", "wss://example.com"},
        observed_request_evidence={raw_http: frozenset({"response_success"})},
    )

    assert added == 2
    values = {finding.extracted_value for finding in findings}
    assert values == {
        "https://example.com/api/private",
        "wss://example.com/socket/private",
    }
    assert "password" not in repr(findings)
    assert "access_token" not in repr(findings)


def test_runtime_surface_origin_identity_normalizes_default_ports_idna_and_ipv6() -> None:
    findings = []
    observed = {
        ("GET", "https://example.com:443/api/default"),
        ("GET", "https://b\u00fccher.example/api/idna"),
        ("GET", "https://[2001:db8::1]:443/api/ipv6"),
        ("GET", "http://example.com/api/wrong-scheme"),
    }

    surface_runtime_endpoints(
        findings,
        observed,
        set(),
        Config().rules,
        primary_hosts={
            "https://example.com",
            "https://xn--bcher-kva.example:443",
            "https://[2001:db8::1]",
        },
    )

    values = {finding.extracted_value for finding in findings}
    assert "https://example.com/api/default" in values
    assert "https://xn--bcher-kva.example/api/idna" in values
    assert "https://[2001:db8::1]/api/ipv6" in values
    assert not any("wrong-scheme" in value for value in values)


def test_runtime_surface_relative_static_dedup_is_scoped_to_asset_origin() -> None:
    findings = [_relative_finding("https://a.example/assets/app.js")]

    added = surface_runtime_endpoints(
        findings,
        {("GET", "https://b.example/api/live")},
        set(),
        Config().rules,
        primary_hosts={"https://a.example", "https://b.example"},
    )

    assert added == 1
    assert findings[-1].extracted_value == "https://b.example/api/live"


def test_runtime_surface_relative_static_dedup_prefers_page_load_context() -> None:
    static = _relative_finding("https://cdn.example/assets/app.js")
    static.metadata["load_context"] = "https://app.example/dashboard"
    findings = [static]

    added = surface_runtime_endpoints(
        findings,
        {("GET", "https://app.example/api/live")},
        set(),
        Config().rules,
        primary_hosts={"https://app.example", "https://cdn.example"},
    )

    assert added == 0
    assert findings == [static]


def test_runtime_surface_missing_relative_provenance_suppresses_duplicate_conservatively() -> None:
    findings = [_relative_finding("bundle.js")]

    added = surface_runtime_endpoints(
        findings,
        {("GET", "https://b.example/api/live")},
        set(),
        Config().rules,
        primary_hosts={"https://a.example", "https://b.example"},
    )

    assert added == 0


def test_runtime_surface_rejects_relative_runtime_identity_without_mutation() -> None:
    findings: list[Finding] = []
    original_findings = list(findings)

    added = surface_runtime_endpoints(
        findings,
        {("DELETE", "/api/private")},
        set(),
        Config().rules,
        primary_hosts={"https://app.example"},
    )

    assert added == 0
    assert findings == original_findings


def test_runtime_surface_rejects_third_party_runtime_identity_without_mutation() -> None:
    findings: list[Finding] = []
    original_findings = list(findings)

    added = surface_runtime_endpoints(
        findings,
        {("DELETE", "https://third-party.example/api/private")},
        set(),
        Config().rules,
        primary_hosts={"https://app.example"},
    )

    assert added == 0
    assert findings == original_findings


@pytest.mark.parametrize("reverse", [False, True])
def test_runtime_surface_joins_query_variant_evidence_independent_of_order(
    reverse: bool,
) -> None:
    absent = (
        ("GET", "https://example.com/api/join?attempt=absent"),
        frozenset({"response_absent"}),
    )
    success = (
        ("GET", "https://example.com/api/join?attempt=success"),
        frozenset({"response_success"}),
    )
    records = [absent, success]
    if reverse:
        records.reverse()
    evidence = dict(records)
    findings: list[Finding] = []

    added = surface_runtime_endpoints(
        findings,
        set(evidence),
        set(),
        Config().rules,
        primary_hosts={"https://example.com"},
        observed_request_evidence=evidence,
    )

    assert added == 1
    assert findings[0].confidence is Confidence.HIGH
    assert findings[0].metadata["runtime_response_evidence"] == [
        "response_absent",
        "response_success",
    ]
