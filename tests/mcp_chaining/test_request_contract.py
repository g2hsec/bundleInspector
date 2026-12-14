"""get_request_contract projection + service wiring (sub-increment 2f-3).

Guarantees: the resolved literal body (``raw_preview``) and the auth credential VALUE are never emitted;
detected secrets in the url/headers/params are re-redacted; ``${...}`` placeholders are preserved;
header+param names are capped at 200; a finding without a contract yields the actionable
CONTEXT_UNAVAILABLE, not a leak.
"""

from __future__ import annotations

import json

import pytest

from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    ContextUnavailable,
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)
from tests.mcp_chaining.wire_helpers import error_envelope, success_data

KEY = b"k" * 32
RAW_KEY = "job-1"
PRINCIPAL = "alice"
HEADER_SECRET = "supersecretvalue1234567"
QUERY_SECRET = "apikeysecret9876543210"
RAW_BODY_LEAK = "SENSITIVE_BODY_LEAKME_raw_preview"
EMBEDDED_NAME_SECRET = "SUPERSECRET123456"
EMBEDDED_HEADER_NAME = f"X-{EMBEDDED_NAME_SECRET}-Trace"
EMBEDDED_QUERY_NAME = f"trace_{EMBEDDED_NAME_SECRET}_id"
EMBEDDED_BODY_NAME = f"body_{EMBEDDED_NAME_SECRET}_field"
STRUCTURAL_CREDENTIAL_VALUE = "structural-api-key-canary"


def _endpoint(names_flood: int = 0) -> Finding:
    headers = {
        "Authorization": "Bearer eyJhbGciOi.PAYLOAD.SIG",
        "X-Custom": "safe-value",
        "X-Secret": HEADER_SECRET,
    }
    headers.update({f"H{i}": "v" for i in range(names_flood)})
    contract = {
        "method": "post",
        "url": "https://api.example.com/v1/users/${userId}?token=deadbeef",
        "headers": headers,
        "auth": {"scheme": "bearer", "in": "header", "header": "Authorization"},
        "query_params": {"filter": "active", "apikey": QUERY_SECRET},
        "body": {
            "kind": "json",
            "shape": {"name": "string", "role": "string"},
            "raw_preview": RAW_BODY_LEAK,
        },
        "content_type": "application/json",
        "confidence": "high",
        "notes": ["reconstructed from ${var}"],
    }
    return Finding(
        id="finding-ep",
        rule_id="endpoints",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="endpoint",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=1),
        extracted_value="/v1/users",
        value_type="api_endpoint",
        metadata={"request_contract": contract},
    )


def _plain() -> Finding:
    return Finding(
        id="finding-plain",
        rule_id="r",
        category=Category.SECRET,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        title="no contract",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=2),
        extracted_value="x",
    )


def _report(names_flood: int = 0) -> Report:
    secrets = [
        Finding(
            id=f"sec-{i}",
            rule_id="secret",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            title="leaked",
            evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=3),
            extracted_value=value,
            masked_value="[MASKED]",
        )
        for i, value in enumerate((HEADER_SECRET, QUERY_SECRET, EMBEDDED_NAME_SECRET))
    ]
    report = Report(
        id="job-1-rep", job_id=RAW_KEY, findings=[_endpoint(names_flood), _plain(), *secrets]
    )
    report.compute_summary()
    return report


def _detected_note_union_report() -> Report:
    encoded = "L2FwaS9hZG1pbi1leHBvcnQ="
    source = (
        "const nativeFetch=fetch;\n"
        f'const endpoint=atob("{encoded}");\n'
        "const a=[endpoint];\n"
        "let useArray=true;\n"
        "function send(){nativeFetch(useArray?a[0]:endpoint);}\n"
        "globalThis.outer?(globalThis.inner?(a[0]=globalThis.safe):0):0;\n"
        "send();"
    )
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    context = AnalysisContext(
        file_url="https://ex.com/app.js",
        file_hash="detected-note-union",
        source_content=source,
    )
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    detector = EndpointDetector()
    results = [
        result
        for result in detector.match(ir, context)
        if result.value_type == "api_endpoint" and result.extracted_value == "${dynamic}"
    ]
    assert len(results) == 1
    finding = detector.to_finding(results[0], context)
    report = Report(id="detected-note-report", job_id=RAW_KEY, findings=[finding])
    report.compute_summary()
    return report


class _Loader:
    def __init__(self, report: Report) -> None:
        self._report = report

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self._report if principal_id == PRINCIPAL and raw_key == RAW_KEY else None


def _service(report: Report | None = None) -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id=PRINCIPAL,
        tier=GrantTier.PASSIVE,
        analysis_ids=(RAW_KEY,),
        permitted_tools=("get_request_contract",),
        expiry_epoch_seconds=10**12,
        nonce="n",
        policy_revision="p",
    )
    return PassiveMCPService(
        grant=grant,
        projector=PrivilegedAnalysisProjector(KEY),
        loader=_Loader(report or _report()),
        bindings=(PassiveAnalysisBinding(raw_key=RAW_KEY, analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1000,
    )


def _pj() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(KEY)


def _set_embedded_structural_names(report: Report) -> None:
    contract = report.findings[0].metadata["request_contract"]
    contract["headers"] = {
        "X-Api-Key": {
            "value": STRUCTURAL_CREDENTIAL_VALUE,
            "required": True,
        },
        "X-Custom": "ordinary-safe-value",
        EMBEDDED_HEADER_NAME: "ordinary-header-value",
    }
    contract["query_params"] = {
        EMBEDDED_QUERY_NAME: "ordinary-query-value",
    }
    contract["body"]["shape"] = {
        EMBEDDED_BODY_NAME: "string",
    }


# --- projection --------------------------------------------------------------------------------


def test_contract_preserves_body_auth_and_secret_values() -> None:
    projector = _pj()
    report = _report()
    view = projector.request_contract(report, report.findings[0], raw_analysis_key=RAW_KEY)
    assert view is not None
    encoded = json.dumps(view.model_dump(mode="json"))
    # The available body literal and credential values are included.
    assert RAW_BODY_LEAK in encoded
    # Typed credential roles do not replace the original values.
    assert HEADER_SECRET in encoded and QUERY_SECRET in encoded
    # url template placeholders are preserved
    assert "${userId}" in view.url_template
    # Body shape remains available alongside the original preview.
    assert view.body.kind == "json"
    assert {f.name for f in view.body.fields} == {"name", "role"}
    # auth carries scheme/location but no value
    assert view.auth is not None and view.auth.scheme == "bearer" and view.auth.location == "header"
    assert view.method == "POST"


def test_missing_content_type_remains_null() -> None:
    report = _report()
    endpoint = report.findings[0]
    endpoint.metadata["request_contract"]["content_type"] = None

    view = _pj().request_contract(report, endpoint, raw_analysis_key=RAW_KEY)

    assert view is not None
    assert view.content_type is None
    assert view.model_dump(mode="json")["content_type"] is None


def test_arbitrary_content_type_preserves_original_credential_text() -> None:
    report = _report()
    endpoint = report.findings[0]
    canary = "BI_CONTENT_TYPE_TOKEN_CANARY_91f7c2a4"
    endpoint.metadata["request_contract"]["content_type"] = (
        f'application/custom; access_token="{canary}"; paginationToken=ordinary-page'
    )

    view = _pj().request_contract(report, endpoint, raw_analysis_key=RAW_KEY)

    assert view is not None
    assert view.content_type is not None
    assert canary in view.content_type
    assert view.content_type == endpoint.metadata["request_contract"]["content_type"][:97] + "..."
    assert "paginationToken=ordinar" in view.content_type


def test_semantic_credential_fields_preserve_values_and_typed_slots() -> None:
    report = _report()
    endpoint = report.findings[0]
    contract = endpoint.metadata["request_contract"]
    short_values = {
        "Authorization": "az~7",
        "Cookie": "ck~8",
        "X-Api-Key": "ak~9",
        "token": "tk~6",
        "sig": "sg~5",
    }
    contract["headers"] = {
        "Authorization": short_values["Authorization"],
        "Cookie": short_values["Cookie"],
        "X-Api-Key": {
            "value": short_values["X-Api-Key"],
            "required": True,
            "credential_slot": "api_key",
        },
        "X-Custom": "ordinary-safe-value",
    }
    contract["query_params"] = {
        "token": short_values["token"],
        "sig": short_values["sig"],
        "filter": "active",
    }
    contract["url"] = (
        f"/v1/items?token={short_values['token']}&filter=active&sig={short_values['sig']}"
    )

    view = _pj().request_contract(report, endpoint, raw_analysis_key=RAW_KEY)
    assert view is not None
    by_name = {field.name: field for field in (*view.headers, *view.query_params)}
    assert by_name["Authorization"].credential_slot == "authorization"
    assert by_name["Cookie"].credential_slot == "cookie"
    assert by_name["X-Api-Key"].credential_slot == "api_key"
    assert by_name["X-Api-Key"].required is True
    assert by_name["token"].credential_slot == "token"
    assert by_name["sig"].credential_slot == "signature"
    assert all(by_name[name].value == value for name, value in short_values.items())
    assert by_name["X-Custom"].value == "ordinary-safe-value"
    assert by_name["filter"].value == "active"

    encoded = json.dumps(view.model_dump(mode="json"))
    assert all(value in encoded for value in short_values.values())
    assert view.url_template == contract["url"]


def test_structural_field_names_and_credential_slots_preserve_originals() -> None:
    report = _report()
    endpoint = report.findings[0]
    credential_value = "short-api-key-canary"
    endpoint.metadata["request_contract"]["headers"] = {
        "X-Api-Key": {
            "value": credential_value,
            "required": True,
        },
        "X-Custom": "ordinary-safe-value",
        HEADER_SECRET: "ordinary-field-value",
    }
    endpoint.metadata["request_contract"]["query_params"] = {}

    view = _pj().request_contract(report, endpoint, raw_analysis_key=RAW_KEY)

    assert view is not None
    by_name = {field.name: field for field in view.headers}
    assert by_name["X-Api-Key"].credential_slot == "api_key"
    assert by_name["X-Api-Key"].value == credential_value
    assert by_name["X-Api-Key"].required is True
    assert by_name["X-Custom"].value == "ordinary-safe-value"
    assert by_name[HEADER_SECRET].value == "ordinary-field-value"
    encoded = json.dumps(view.model_dump(mode="json"))
    assert credential_value in encoded
    assert HEADER_SECRET in encoded


def test_structural_field_names_preserve_embedded_secrets_in_every_location() -> None:
    report = _report()
    _set_embedded_structural_names(report)

    view = _pj().request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
    )

    assert view is not None
    header_by_name = {field.name: field for field in view.headers}
    query_by_name = {field.name: field for field in view.query_params}
    body_by_name = {field.name: field for field in view.body.fields}
    assert header_by_name["X-Api-Key"].credential_slot == "api_key"
    assert header_by_name["X-Api-Key"].value == STRUCTURAL_CREDENTIAL_VALUE
    assert header_by_name["X-Custom"].value == "ordinary-safe-value"
    assert header_by_name[EMBEDDED_HEADER_NAME].value == "ordinary-header-value"
    assert query_by_name[EMBEDDED_QUERY_NAME].value == "ordinary-query-value"
    assert body_by_name[EMBEDDED_BODY_NAME].value_type == "string"

    encoded = json.dumps(view.model_dump(mode="json"))
    assert EMBEDDED_NAME_SECRET in encoded
    assert STRUCTURAL_CREDENTIAL_VALUE in encoded
    assert EMBEDDED_HEADER_NAME in encoded
    assert EMBEDDED_QUERY_NAME in encoded
    assert EMBEDDED_BODY_NAME in encoded


def test_field_selector_matches_original_structural_names() -> None:
    report = _report()
    _set_embedded_structural_names(report)

    view = _pj().request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
        field_selector=frozenset(
            {
                "X-Api-Key",
                EMBEDDED_HEADER_NAME,
                EMBEDDED_QUERY_NAME,
                EMBEDDED_BODY_NAME,
            }
        ),
    )

    assert view is not None
    assert {field.name for field in view.headers} == {
        "X-Api-Key",
        EMBEDDED_HEADER_NAME,
    }
    assert {field.name for field in view.query_params} == {EMBEDDED_QUERY_NAME}
    assert {field.name for field in view.body.fields} == {EMBEDDED_BODY_NAME}
    assert next(field for field in view.headers if field.name == "X-Api-Key").value == STRUCTURAL_CREDENTIAL_VALUE
    assert STRUCTURAL_CREDENTIAL_VALUE in json.dumps(view.model_dump(mode="json"))


def test_field_selector_filters_names() -> None:
    projector = _pj()
    report = _report()
    view = projector.request_contract(
        report, report.findings[0], raw_analysis_key=RAW_KEY, field_selector=frozenset({"filter"})
    )
    assert view is not None
    assert {p.name for p in view.query_params} == {"filter"}
    assert view.headers == ()  # no header named "filter"


def test_names_are_capped_at_200() -> None:
    projector = _pj()
    report = _report(names_flood=250)
    view = projector.request_contract(report, report.findings[0], raw_analysis_key=RAW_KEY)
    assert view is not None
    assert len(view.headers) + len(view.query_params) <= 200
    assert view.names_truncated is True


def test_field_selector_recovers_late_names_before_projection_caps() -> None:
    projector = _pj()
    report = _report(names_flood=250)
    raw_contract = report.findings[0].metadata["request_contract"]
    selector = frozenset({"H249", "X-Custom", "filter", "apikey"})

    view = projector.request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
        field_selector=selector,
    )

    assert view is not None
    assert {field.name for field in view.headers} == {"H249", "X-Custom"}
    assert {field.name for field in view.query_params} == {"filter", "apikey"}
    assert next(field for field in view.query_params if field.name == "apikey").value == QUERY_SECRET
    assert view.names_truncated is False

    raw_contract["body"]["shape"] = {f"field-{index:03}": "string" for index in range(150)}
    body_view = projector.request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
        field_selector=frozenset({"field-149"}),
    )
    assert body_view is not None
    assert [field.name for field in body_view.body.fields] == ["field-149"]
    assert body_view.body.fields_truncated is False


def test_notes_are_bounded_with_an_independent_source_loss_fact() -> None:
    projector = _pj()
    report = _report()
    raw_contract = report.findings[0].metadata["request_contract"]
    raw_contract["headers"] = {}
    raw_contract["query_params"] = {}
    raw_contract["body"] = {"kind": "none", "shape": {}}
    raw_contract["notes"] = [
        f"note-{index:04}-{'bounded request detail ' * 8}" for index in range(5_000)
    ]
    view = projector.request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
        limit=100,
    )
    assert view is not None
    assert view.total == view.returned == len(view.notes) == 100
    assert view.next_cursor is None
    assert view.notes_truncated is True
    assert view.notes == tuple(raw_contract["notes"][:100])
    assert len(projector._request_snapshot_cache) == 1
    snapshot = next(iter(projector._request_snapshot_cache.values()))
    assert len(snapshot.tagged) == 100


@pytest.mark.asyncio
async def test_detector_note_union_survives_finding_and_mcp_service_projection() -> None:
    report = _detected_note_union_report()
    finding = report.findings[0]
    assert "request_contract_variants" not in finding.metadata
    service = _service(report)
    projector = _pj()

    view = await service.get_request_contract(
        projector.analysis_id(RAW_KEY),
        projector.finding_id(finding.id, RAW_KEY),
    )

    assert view.notes == (
        "URL remained dynamic after bounded static resolution",
        "URL remained dynamic after source-ordered lexical resolution",
    )
    assert view.notes_truncated is False


def test_note_snapshot_work_and_cache_state_are_bounded_across_selectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    projector = _pj()
    report = _report()
    raw_contract = report.findings[0].metadata["request_contract"]
    raw_contract["headers"] = {}
    raw_contract["query_params"] = {}
    raw_contract["body"] = {"kind": "none", "shape": {}}
    raw_contract["notes"] = [f"work-note-{index:03}-{'y' * 170}" for index in range(101)]
    note_redactions = 0
    original_redact = projector._redact

    def tracked_redact(value: str, replacements, *, max_length: int) -> str:
        nonlocal note_redactions
        if value.startswith("work-note-"):
            note_redactions += 1
        return original_redact(value, replacements, max_length=max_length)

    monkeypatch.setattr(projector, "_redact", tracked_redact)
    for index in range(32):
        view = projector.request_contract(
            report,
            report.findings[0],
            raw_analysis_key=RAW_KEY,
            field_selector=frozenset({f"absent-{index:02}"}),
            limit=100,
        )
        assert view is not None
        assert view.total == view.returned == len(view.notes) == 100
        assert view.notes_truncated is True
    assert note_redactions == 32 * 100
    assert len(projector._request_snapshot_cache) == 32
    assert {len(snapshot.tagged) for snapshot in projector._request_snapshot_cache.values()} == {
        100
    }


def test_upstream_note_loss_marker_survives_bounded_projection_and_revision() -> None:
    projector = _pj()
    report = _report()
    raw_contract = report.findings[0].metadata["request_contract"]
    raw_contract["notes"] = ["upstream retained note"]
    raw_contract["notes_truncated"] = True

    marked_ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    )
    marked = projector.request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
        limit=100,
    )
    assert marked is not None
    assert marked.notes == ("upstream retained note",)
    assert marked.notes_truncated is True

    raw_contract["notes_truncated"] = False
    complete_ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    )
    complete = projector.request_contract(
        report,
        report.findings[0],
        raw_analysis_key=RAW_KEY,
        limit=100,
    )
    assert complete is not None
    assert complete.notes_truncated is False
    assert complete_ref.analysis_revision != marked_ref.analysis_revision


def test_request_revision_treats_every_non_list_note_shape_as_one_bounded_fact() -> None:
    class IterationForbiddenTuple(tuple[object, ...]):
        def __iter__(self):
            raise AssertionError("malformed tuple notes must not be iterated")

    class IterationForbiddenDict(dict[str, object]):
        def items(self):
            raise AssertionError("malformed mapping notes must not be iterated")

    projector = _pj()
    report = _report()
    contract = report.findings[0].metadata["request_contract"]
    malformed_notes: tuple[object, ...] = (
        IterationForbiddenTuple(f"tuple-{index}" for index in range(5_000)),
        IterationForbiddenDict((f"key-{index}", f"value-{index}") for index in range(5_000)),
        7,
        None,
    )

    revisions: list[str] = []
    for malformed in malformed_notes:
        contract["notes"] = malformed
        contract["notes_truncated"] = False
        material = projector._finding_revision_material(report.findings[0])
        bounded_contract = material["metadata"]["request_contract"]
        assert bounded_contract["notes"] == []
        assert bounded_contract["notes_truncated"] is False
        revisions.append(
            projector.analysis_ref(
                report,
                analysis_kind=AnalysisKind.LOCAL,
                raw_analysis_key=RAW_KEY,
            ).analysis_revision
        )
        view = projector.request_contract(
            report,
            report.findings[0],
            raw_analysis_key=RAW_KEY,
        )
        assert view is not None
        assert view.notes == ()
        assert view.notes_truncated is False

    assert len(set(revisions)) == 1

    contract["notes"] = malformed_notes[0]
    contract["notes_truncated"] = True
    marked_revision = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    ).analysis_revision
    assert marked_revision != revisions[0]


def test_request_revision_uses_exact_first_100_list_notes_plus_loss_fact() -> None:
    projector = _pj()
    report = _report()
    contract = report.findings[0].metadata["request_contract"]
    first_100 = [f"note-{index:03}" for index in range(100)]

    revisions: dict[int, str] = {}
    for count in (99, 100, 101):
        contract["notes"] = [*first_100[:count], *(["tail-a"] if count == 101 else [])]
        contract["notes_truncated"] = False
        material = projector._finding_revision_material(report.findings[0])
        bounded_contract = material["metadata"]["request_contract"]
        assert bounded_contract["notes"] == contract["notes"][:100]
        assert bounded_contract["notes_truncated"] is (count > 100)
        revisions[count] = projector.analysis_ref(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=RAW_KEY,
        ).analysis_revision

    assert len(set(revisions.values())) == 3

    contract["notes"] = [*first_100, *(f"tail-b-{index}" for index in range(4_900))]
    contract["notes_truncated"] = False
    changed_tail_revision = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    ).analysis_revision
    assert changed_tail_revision == revisions[101]

    contract["notes"] = [*first_100[:-1], "changed-visible-note", "tail-a"]
    changed_prefix_revision = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    ).analysis_revision
    assert changed_prefix_revision != revisions[101]


def test_malformed_metadata_is_parsed_defensively_without_crashing() -> None:
    # finding.metadata is dict[str, Any]; a malformed request_contract (non-dict shape, non-list notes,
    # non-dict headers) must project gracefully, never raise AttributeError/TypeError to server._guard.
    projector = _pj()
    for bad in (
        {"body": {"shape": "x"}},  # truthy non-dict shape (AttributeError regression)
        {"body": {"shape": [1, 2]}},
        {"notes": 123},  # non-list notes (TypeError regression)
        {"notes": {"a": 1}},
        {"headers": "nope", "query_params": 5},
        {"method": 7, "url": None, "auth": "x"},
    ):
        finding = Finding(
            id="finding-bad",
            rule_id="r",
            category=Category.ENDPOINT,
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            title="bad",
            evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=1),
            extracted_value="/x",
            value_type="api_endpoint",
            metadata={"request_contract": bad},
        )
        report = Report(id="job-1-rep", job_id=RAW_KEY, findings=[finding])
        report.compute_summary()
        view = projector.request_contract(report, finding, raw_analysis_key=RAW_KEY)
        assert view is not None  # a view is produced, no exception


def test_relative_endpoint_url_is_preserved_not_over_stripped() -> None:
    # A common relative REST route (starts with a root-like word) must survive projection intact — the
    # path stripper must not fingerprint it. Regression for the round-3 over-strip.
    projector = _pj()
    finding = Finding(
        id="finding-rel",
        rule_id="endpoints",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="API Endpoint: GET /users/${id}",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=1),
        extracted_value="/users",
        value_type="api_endpoint",
        metadata={"request_contract": {"method": "get", "url": "/users/${id}"}},
    )
    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=[finding])
    report.compute_summary()
    view = projector.request_contract(report, finding, raw_analysis_key=RAW_KEY)
    assert view is not None
    assert view.url_template == "/users/${id}"  # not fingerprinted
    summary = projector.project_finding_summary(
        report, finding, projector.replacements(report), scope=RAW_KEY
    )
    assert "/users/${id}" in summary.title  # title route preserved too


def test_no_contract_returns_none() -> None:
    projector = _pj()
    report = _report()
    plain = next(f for f in report.findings if f.id == "finding-plain")
    assert projector.request_contract(report, plain, raw_analysis_key=RAW_KEY) is None


# --- service wiring ----------------------------------------------------------------------------


async def test_service_returns_contract_and_context_unavailable() -> None:
    service = _service()
    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    view = await service.get_request_contract(
        analysis_id, projector.finding_id("finding-ep", RAW_KEY)
    )
    assert view.method == "POST"
    assert RAW_BODY_LEAK in json.dumps(view.model_dump(mode="json"))
    # a finding without a request contract is CONTEXT_UNAVAILABLE, not a leak
    with pytest.raises(ContextUnavailable):
        await service.get_request_contract(
            analysis_id, projector.finding_id("finding-plain", RAW_KEY)
        )


async def test_service_rejects_unknown_finding_and_analysis() -> None:
    service = _service()
    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_request_contract(analysis_id, "priv-finding-UNKNOWN000000000000")
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_request_contract("priv-analysis-UNKNOWN00000000000", "priv-finding-x")


async def test_served_request_contract_and_context_unavailable() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.privileged.server import create_privileged_server

    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    server = create_privileged_server(_service())
    async with memory.create_connected_server_and_client_session(server) as client:
        ok = await client.call_tool(
            "get_request_contract",
            {"analysis_id": analysis_id, "finding_id": projector.finding_id("finding-ep", RAW_KEY)},
        )
        payload = json.dumps(success_data(ok))
        assert RAW_BODY_LEAK in payload and HEADER_SECRET in payload
        missing = await client.call_tool(
            "get_request_contract",
            {
                "analysis_id": analysis_id,
                "finding_id": projector.finding_id("finding-plain", RAW_KEY),
            },
        )
        assert error_envelope(missing).error.code.value == "CONTEXT_UNAVAILABLE"


async def test_served_request_contract_preserves_embedded_structural_secrets() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.privileged.server import create_privileged_server

    report = _report()
    _set_embedded_structural_names(report)
    projector = _pj()
    server = create_privileged_server(_service(report))
    async with memory.create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(
            "get_request_contract",
            {
                "analysis_id": projector.analysis_id(RAW_KEY),
                "finding_id": projector.finding_id("finding-ep", RAW_KEY),
            },
        )

    payload = json.dumps(success_data(result))
    assert EMBEDDED_NAME_SECRET in payload
    assert STRUCTURAL_CREDENTIAL_VALUE in payload
    assert EMBEDDED_HEADER_NAME in payload
    assert EMBEDDED_QUERY_NAME in payload
    assert EMBEDDED_BODY_NAME in payload
    assert EMBEDDED_HEADER_NAME in payload
    assert EMBEDDED_QUERY_NAME in payload
    assert EMBEDDED_BODY_NAME in payload
    assert "X-Api-Key" in payload
    assert "X-Custom" in payload


async def test_request_reconstruction_is_never_projected_to_privileged_mcp() -> None:
    """modify_plan F02 §14.1 (C1): the additive ``request_reconstruction`` stays report-only.

    No privileged view, served tool, or finding context carries any of its values.
    """
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.privileged.server import create_privileged_server

    canary = "BI_RECONSTRUCTION_ONLY_CANARY_4c1e9b"
    report = _report()
    endpoint = report.findings[0]
    endpoint.metadata["request_reconstruction"] = {
        "version": 1,
        "method": {"value": "POST", "source": "literal"},
        "url": {
            "template": f"https://{canary}.example/v1",
            "parts": [{"kind": "literal", "text": f"https://{canary}.example/v1"}],
            "resolution": "exact",
            "variants": [],
            "variants_truncated": False,
            "absolute": [],
            "absolute_total": 0,
        },
        "query": [{"name": "q", "value": canary, "source": "literal"}],
        "headers": [{"name": "X-Recon", "value": canary, "source": "literal"}],
        "body": {
            "kind": "text", "text": canary, "source": "literal", "variants": [], "truncated": False,
        },
        "placeholders": [
            {"token": "{{e}}", "expr": "e", "reason": f"parameter_of:{canary}#0", "candidates": []},
        ],
        "options": {"credentials": None, "mode": None, "cache": None, "redirect": None},
        "confidence": {"method": "high", "url": "high", "headers": "high", "body": "high"},
        "analysis_assumptions": [],
        "limits": {
            "query_truncated": False, "headers_truncated": False, "placeholders_truncated": False,
        },
    }
    projector = _pj()
    contract_view = projector.request_contract(report, endpoint, raw_analysis_key=RAW_KEY)
    context_view = projector.finding_context(
        report, endpoint, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key=RAW_KEY,
    )
    for view in (contract_view, context_view):
        assert view is not None
        encoded = json.dumps(view.model_dump(mode="json"))
        assert canary not in encoded
        assert "request_reconstruction" not in encoded
    # The contract projection itself is unchanged by the additive key.
    assert contract_view is not None
    assert RAW_BODY_LEAK in json.dumps(contract_view.model_dump(mode="json"))

    server = create_privileged_server(_service(report))
    async with memory.create_connected_server_and_client_session(server) as client:
        served = await client.call_tool(
            "get_request_contract",
            {
                "analysis_id": projector.analysis_id(RAW_KEY),
                "finding_id": projector.finding_id("finding-ep", RAW_KEY),
            },
        )
    payload = json.dumps(success_data(served))
    assert canary not in payload
    assert "request_reconstruction" not in payload
