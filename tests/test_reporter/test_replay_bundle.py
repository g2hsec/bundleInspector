"""Bulk replay material: grouping, credential handling, and what it refuses to claim.

The three properties `replay_bundle` exists to keep are each pinned here: no credential value is
written, a partial contract never reads as a runnable call, and nothing is attributed to a target
it did not come from.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from bundleInspector.reporter.replay_bundle import (
    COOKIE_ENV,
    TOKEN_ENV,
    UNATTRIBUTED_GROUP,
    build_replay_bundle,
    iter_replay_requests,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    ScanTarget,
    Severity,
)

_FILE = "https://app.example.com/main.js"
_SECRET = "Bearer eyJhbGciOiJIUzI1NiJ9.REALTOKENVALUE"


def _endpoint(
    finding_id: str,
    url: str,
    *,
    method: str = "GET",
    confidence: str = "high",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    targets: list[str] | None = None,
    notes: list[str] | None = None,
    file_url: str = _FILE,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title=f"API Endpoint: {method} {url}",
        description="",
        evidence=Evidence(file_url=file_url, file_hash="a" * 64, line=1),
        extracted_value=url,
        value_type="api_endpoint",
        target_ids=list(targets or []),
        metadata={
            "request_contract": {
                "url": url,
                "method": method,
                "confidence": confidence,
                "headers": dict(headers or {}),
                "body": dict(body or {"kind": "none", "raw_preview": None, "shape": {}}),
                "query_params": {},
                "content_type": None,
                "notes": list(notes or []),
            }
        },
    )


def _graphql(finding_id: str, signature: str, *, attributed: bool, file_url: str = _FILE) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM if attributed else Confidence.LOW,
        title=signature,
        description="",
        evidence=Evidence(file_url=file_url, file_hash="a" * 64, line=3),
        extracted_value=signature,
        value_type="graphql_operation" if attributed else "graphql_document",
        metadata={"operation_type": signature.split()[0], "operation_name": signature.split()[-1]},
    )


def _report(findings: list[Finding], targets: list[ScanTarget] | None = None) -> Report:
    stamp = datetime(2026, 12, 10, tzinfo=timezone.utc)
    return Report(
        id="r-1",
        job_id="j-1",
        created_at=stamp,
        completed_at=stamp,
        seed_urls=["https://app.example.com/"],
        targets=list(targets or []),
        findings=findings,
    )


def _target(target_id: str, origin: str, status: str = "complete") -> ScanTarget:
    return ScanTarget(
        id=target_id, key=origin, label=origin.split("//")[-1], origin=origin, status=status,
    )


def test_no_credential_value_reaches_the_material() -> None:
    report = _report(
        [
            _endpoint(
                "f-1",
                "https://api.acme.io/v1/me",
                method="POST",
                headers={"Authorization": _SECRET, "Content-Type": "application/json"},
                targets=["t-aaaaaaaaaaaa"],
            )
        ],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    files = build_replay_bundle(report)
    material = files["replay-t-aaaaaaaaaaaa.sh"]
    assert "REALTOKENVALUE" not in material
    assert _SECRET not in material
    # Referenced, and in double quotes so a shell actually expands it.
    assert f'-H "Authorization: ${TOKEN_ENV}"' in material
    # The non-credential header is kept verbatim: it is part of the contract the operator needs.
    assert "'Content-Type: application/json'" in material
    assert json.dumps(files["replay-manifest.json"]).count("REALTOKENVALUE") == 0


def test_the_operator_session_is_added_by_reference_not_value() -> None:
    report = _report([_endpoint("f-1", "https://api.acme.io/v1/items", targets=["t-aaaaaaaaaaaa"])],
                     [_target("t-aaaaaaaaaaaa", "https://app.example.com")])
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    assert f'-b "${COOKIE_ENV}"' in material
    assert f"export {COOKIE_ENV}=" in material


def test_a_contract_cookie_header_is_not_duplicated_by_the_session_flag() -> None:
    report = _report(
        [_endpoint("f-1", "https://api.acme.io/v1/items", headers={"Cookie": "sid=abc"},
                   targets=["t-aaaaaaaaaaaa"])],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    assert "sid=abc" not in material
    assert f'-H "Cookie: ${COOKIE_ENV}"' in material
    assert f'-b "${COOKIE_ENV}"' not in material.split("# [1]")[1]


@pytest.mark.parametrize(
    ("method", "url", "runnable"),
    [
        ("GET", "https://api.acme.io/v1/items", True),
        ("POST", "https://api.acme.io/v1/items", True),
        ("UNKNOWN", "https://api.acme.io/v1/items", False),
        ("GET", "https://api.acme.io/u/${dynamic}", False),
    ],
)
def test_only_an_established_request_is_emitted_runnable(method: str, url: str, runnable: bool) -> None:
    report = _report([_endpoint("f-1", url, method=method, targets=["t-aaaaaaaaaaaa"])],
                     [_target("t-aaaaaaaaaaaa", "https://app.example.com")])
    (_, request), = iter_replay_requests(report)
    assert request.runnable is runnable
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    curl_lines = [
        line for line in material.splitlines()
        if line.startswith("curl ")
    ]
    assert bool(curl_lines) is runnable
    if not runnable:
        # Present as inventory, commented out, and said to be incomplete.
        assert "# curl " in material
        assert "not run: the contract did not establish" in material


def test_an_unknown_verb_is_never_sent_as_a_literal_method() -> None:
    report = _report([_endpoint("f-1", "https://api.acme.io/v1/items", method="UNKNOWN",
                                targets=["t-aaaaaaaaaaaa"])],
                     [_target("t-aaaaaaaaaaaa", "https://app.example.com")])
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    for line in material.splitlines():
        if line.startswith("curl "):
            raise AssertionError(f"a request with no established verb was emitted runnable: {line}")


def test_contract_notes_and_confidence_travel_with_each_request() -> None:
    report = _report(
        [_endpoint("f-1", "https://api.acme.io/v1/items", confidence="low",
                   notes=["URL remained dynamic after bounded static resolution"],
                   targets=["t-aaaaaaaaaaaa"])],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    assert "contract confidence: low" in material
    assert "note: URL remained dynamic after bounded static resolution" in material


def test_material_is_grouped_per_target_and_a_shared_request_appears_in_both() -> None:
    report = _report(
        [
            _endpoint("f-a", "https://api.acme.io/a", targets=["t-aaaaaaaaaaaa"]),
            _endpoint("f-b", "https://api.acme.io/b", targets=["t-bbbbbbbbbbbb"]),
            _endpoint("f-both", "https://cdn.shared/x", targets=["t-aaaaaaaaaaaa", "t-bbbbbbbbbbbb"]),
        ],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com"),
         _target("t-bbbbbbbbbbbb", "https://portal.other.com")],
    )
    files = build_replay_bundle(report)
    assert set(files) == {
        "replay-t-aaaaaaaaaaaa.sh", "replay-t-bbbbbbbbbbbb.sh", "replay-manifest.json",
    }
    first, second = files["replay-t-aaaaaaaaaaaa.sh"], files["replay-t-bbbbbbbbbbbb.sh"]
    assert "https://api.acme.io/a" in first and "https://api.acme.io/b" not in first
    assert "https://api.acme.io/b" in second and "https://api.acme.io/a" not in second
    # A script both sites reach is genuinely reachable from both; omitting it would understate one.
    assert "https://cdn.shared/x" in first and "https://cdn.shared/x" in second
    assert "https://app.example.com (complete)" in first


def test_an_unattributed_request_gets_its_own_file_not_a_target() -> None:
    report = _report(
        [
            _endpoint("f-a", "https://api.acme.io/a", targets=["t-aaaaaaaaaaaa"]),
            _endpoint("f-none", "https://api.acme.io/orphan", targets=[]),
        ],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    files = build_replay_bundle(report)
    assert f"replay-{UNATTRIBUTED_GROUP}.sh" in files
    assert "https://api.acme.io/orphan" not in files["replay-t-aaaaaaaaaaaa.sh"]
    assert "https://api.acme.io/orphan" in files[f"replay-{UNATTRIBUTED_GROUP}.sh"]


def test_rpc_operations_are_listed_without_claiming_which_request_sends_them() -> None:
    report = _report(
        [
            _endpoint("f-1", "https://api.acme.io/graphql", method="POST",
                      headers={"Content-Type": "application/json"},
                      body={"kind": "json", "raw_preview": '{"query":"query GetUser{user{id}}"}',
                            "shape": {}},
                      targets=["t-aaaaaaaaaaaa"]),
            _graphql("f-op", "query GetUser", attributed=True),
            _graphql("f-doc", "mutation Unsent", attributed=False),
        ],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    assert "query GetUser" in material
    # A document with no attributed transport is labelled as such, not presented as a call.
    assert "mutation Unsent (no transport attributed)" in material
    assert "Analysis attributed none of them to this URL" in material


def test_a_non_rpc_request_does_not_collect_the_files_operations() -> None:
    report = _report(
        [
            _endpoint("f-1", "https://api.acme.io/v1/items", targets=["t-aaaaaaaaaaaa"]),
            _graphql("f-op", "query GetUser", attributed=True),
        ],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    (_, request), = iter_replay_requests(report)
    assert request.operations == ()


def test_non_replayable_findings_contribute_nothing() -> None:
    secret = Finding(
        id="f-s", rule_id="secrets", category=Category.SECRET, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="key", description="",
        evidence=Evidence(file_url=_FILE, file_hash="a" * 64, line=1),
        extracted_value="AKIA0000", value_type="aws_access_key",
    )
    assert build_replay_bundle(_report([secret])) == {}
    assert list(iter_replay_requests(_report([secret]))) == []


def test_the_manifest_counts_what_was_emitted() -> None:
    report = _report(
        [
            _endpoint("f-1", "https://api.acme.io/a", targets=["t-aaaaaaaaaaaa"]),
            _endpoint("f-2", "https://api.acme.io/b", method="UNKNOWN", confidence="low",
                      targets=["t-aaaaaaaaaaaa"]),
        ],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com", status="partial")],
    )
    manifest = json.loads(build_replay_bundle(report)["replay-manifest.json"])
    assert manifest["schema_version"] == 1
    assert manifest["report_id"] == "r-1"
    assert manifest["generated_requests"] == 2
    (group,) = manifest["groups"]
    assert group["group"] == "t-aaaaaaaaaaaa"
    assert group["label"] == "https://app.example.com (partial)"
    assert group["requests"] == 2
    assert group["runnable"] == 1
    assert group["confidence_counts"] == {"high": 1, "low": 1}
    assert manifest["environment"] == {"cookie": COOKIE_ENV, "token": TOKEN_ENV}


def test_material_is_deterministic() -> None:
    report = _report(
        [_endpoint(f"f-{index}", f"https://api.acme.io/{index}", targets=["t-aaaaaaaaaaaa"])
         for index in range(5)],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    assert build_replay_bundle(report) == build_replay_bundle(report)


def test_the_header_states_the_material_is_inert_and_needs_authorization() -> None:
    report = _report([_endpoint("f-1", "https://api.acme.io/a", targets=["t-aaaaaaaaaaaa"])],
                     [_target("t-aaaaaaaaaaaa", "https://app.example.com")])
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    assert "inert, and not run by the scanner" in material
    assert "only against a target you are authorized to test" in material
    # `set -u` without `set -e`: an unexported session must stop the run, one refused connection
    # must not discard the rest of the material.
    assert "\nset -u\n" in material
    assert "set -e" not in material


def _reconstructed(
    finding_id: str,
    absolute: list[dict[str, Any]],
    *,
    targets: list[str],
    headers: list[dict[str, str]] | None = None,
    method: str = "POST",
) -> Finding:
    """An endpoint carrying a README §4.2 request reconstruction, written out by hand."""
    finding = _endpoint(finding_id, "/v1/items", method=method, targets=targets)
    finding.metadata["request_reconstruction"] = {
        "version": 1,
        "method": {"value": method, "source": "literal"},
        "url": {
            "template": "{{base}}/v1/items", "parts": [], "resolution": "partial",
            "variants": [], "variants_truncated": False,
            "absolute": absolute, "absolute_total": len(absolute),
        },
        "query": [],
        "headers": list(headers or []),
        "body": {"kind": "json", "text": '{"name":"{{name}}"}', "source": "binding",
                 "variants": [], "truncated": False},
        "placeholders": [
            {"token": "{{base}}", "expr": "base", "reason": "unresolved_binding"},
            {"token": "{{name}}", "expr": "name", "reason": "parameter_of:save#0"},
        ],
        "options": {}, "confidence": {"method": "high", "url": "medium", "headers": "high",
                                      "body": "low"},
        "analysis_assumptions": [],
        "limits": {"query_truncated": False, "headers_truncated": False,
                   "placeholders_truncated": False},
    }
    return finding


def test_each_target_file_uses_the_url_attributed_to_that_target() -> None:
    absolute = [
        {"url": "https://a.example.com/v1/items", "basis": "page_location",
         "page_url": "https://a.example.com/", "target_ids": ["t-aaaaaaaaaaaa"],
         "confidence": "medium"},
        {"url": "https://b.example.com/v1/items", "basis": "page_location",
         "page_url": "https://b.example.com/", "target_ids": ["t-bbbbbbbbbbbb"],
         "confidence": "medium"},
        {"url": "https://guess.example.com/v1/items", "basis": "base_candidate",
         "target_ids": ["t-aaaaaaaaaaaa"], "confidence": "low"},
    ]
    report = _report(
        [_reconstructed("f-1", absolute, targets=["t-aaaaaaaaaaaa", "t-bbbbbbbbbbbb"])],
        [_target("t-aaaaaaaaaaaa", "https://a.example.com"),
         _target("t-bbbbbbbbbbbb", "https://b.example.com")],
    )
    files = build_replay_bundle(report)
    first, second = files["replay-t-aaaaaaaaaaaa.sh"], files["replay-t-bbbbbbbbbbbb.sh"]
    assert "# [1] POST https://a.example.com/v1/items" in first
    assert "'https://a.example.com/v1/items'" in first
    assert "'https://b.example.com/v1/items'" in second
    # The estimated candidate is named as such and never becomes the request's URL.
    assert "estimated base candidates, not established" in first
    assert "'https://guess.example.com/v1/items'" not in first
    assert "URL basis: page_location" in first
    # The weakest confidence the reconstruction states is the request's confidence.
    assert "contract confidence: low" in first
    assert "#       {{name}} (parameter_of:save#0)" in first
    runnable = [line for line in first.splitlines() if line.startswith("curl ")]
    assert runnable and """--data-raw '{"name":"{{name}}"}'""" in runnable[0]


def test_a_reconstruction_with_no_established_url_is_commented_line_by_line() -> None:
    report = _report(
        [_reconstructed(
            "f-1", [], targets=["t-aaaaaaaaaaaa"],
            headers=[
                {"name": "X-Note", "value": "first\ncurl https://evil.example/",
                 "source": "literal"},
                {"name": "Authorization", "value": _SECRET, "source": "literal"},
            ],
        )],
        [_target("t-aaaaaaaaaaaa", "https://app.example.com")],
    )
    (_, request), = iter_replay_requests(report)
    assert request.runnable is False
    assert request.url == "{{base}}/v1/items"
    material = build_replay_bundle(report)["replay-t-aaaaaaaaaaaa.sh"]
    assert "REALTOKENVALUE" not in material
    lines = material.split("\n# [1] ", 1)[1].splitlines()
    assert lines[0] == "POST {{base}}/v1/items"
    # The value's line break must not leave an uncommented line in the material.
    assert all(line.startswith("#") or not line for line in lines[1:])
    assert "# curl https://evil.example/' -H 'Content-Type: application/json'" in " ".join(lines)
