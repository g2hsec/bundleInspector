"""get_provenance projection + service wiring (sub-increment 2f-1).

The load-bearing guarantee (doc 09 sec. 9.2): provenance records carry collector/parser/sourcemap/
load-context evidence but NEVER an absolute filesystem path, even when the underlying asset's url /
initiator / load_context / sourcemap_url / parse errors are raw absolute paths.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.contract.envelopes import ReasonCode
from bundleInspector.mcp_server.contract.provenance import (
    ProvenanceKind,
    ProvenanceRecord,
    ProvenanceView,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
)
from bundleInspector.storage.models import (
    AssetProvenance,
    AssetSource,
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    LoadMethod,
    Report,
    Severity,
)
from tests.mcp_chaining.wire_helpers import success_data

KEY = b"k" * 32
RAW_KEY = "job-1"
PRINCIPAL = "alice"
ASSET_URL = "file:///C:/Dev_Folder/secret_project/app.js"
# Absolute-path fragments that must never appear anywhere in the projected output.
PATH_LEAKS = (
    "C:/Dev_Folder",
    "C:\\Dev_Folder",
    "file:///C:",
    "webpack://",
    "/secret_project/",
)
VALID_ASSET_REF = f"priv-asset-{'A' * 24}"
VALID_EVIDENCE_DIGEST = "b" * 64


def _asset() -> JSAsset:
    return JSAsset(
        id="asset-1",
        url=ASSET_URL,
        content_hash="c" * 64,
        normalized_hash="d" * 64,
        ast_hash="e" * 16,
        language_hint="javascript",
        source=AssetSource.LOCAL,
        has_sourcemap=True,
        sourcemap_url="webpack:///C:/Dev_Folder/secret_project/src/app.js",
        sourcemap_hash="f" * 16,
        initiator="C:\\Dev_Folder\\secret_project",
        load_context="local-scan:/C:/Dev_Folder/secret_project",
        load_method=LoadMethod.LOCAL_FILE,
        is_first_party=True,
        parse_success=True,
        parse_errors=["parse failed at /C:/Dev_Folder/secret_project/app.js:5:2"],
        status_code=200,
        provenance=[
            AssetProvenance(
                url=ASSET_URL,
                initiator="C:\\Dev_Folder\\secret_project",
                load_context="local-scan:/C:/Dev_Folder/secret_project",
                method=LoadMethod.LOCAL_FILE,
            )
        ],
    )


def _report() -> Report:
    finding = Finding(
        id="finding-ep", rule_id="ep", category=Category.ENDPOINT, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="endpoint",
        evidence=Evidence(file_url=ASSET_URL, file_hash="c" * 64, line=3), extracted_value="/api/x",
    )
    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=[finding], assets=[_asset()])
    report.compute_summary()
    return report


class _Loader:
    def __init__(self) -> None:
        self._report = _report()

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self._report if principal_id == PRINCIPAL and raw_key == RAW_KEY else None


def _service() -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id=PRINCIPAL, tier=GrantTier.PASSIVE, analysis_ids=(RAW_KEY,),
        permitted_tools=("get_provenance", "get_finding_context"),
        expiry_epoch_seconds=10**12, nonce="n", policy_revision="p",
    )
    return PassiveMCPService(
        grant=grant, projector=PrivilegedAnalysisProjector(KEY), loader=_Loader(),
        bindings=(PassiveAnalysisBinding(raw_key=RAW_KEY, analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1000,
    )


def _ids() -> tuple[str, str, str]:
    projector = PrivilegedAnalysisProjector(KEY)
    return (
        projector.analysis_id(RAW_KEY),
        projector.finding_id("finding-ep", RAW_KEY),
        projector.asset_id("asset-1", RAW_KEY),
    )


def _assert_no_path_leak(view) -> None:
    encoded = json.dumps(view.model_dump(mode="json"))
    for fragment in PATH_LEAKS:
        assert fragment not in encoded, f"absolute-path fragment leaked: {fragment}"


# --- direct contract ---------------------------------------------------------------------------


def _record_payload(kind: str) -> dict[str, Any]:
    attributes = {
        "collector": (
            {"name": "source", "value": "local"},
            {"name": "status_code", "value": "200"},
            {"name": "discovery_paths", "value": "1"},
            {"name": "first_party", "value": "true"},
        ),
        "parser": (
            {"name": "language", "value": "javascript"},
            {"name": "backend", "value": "esprima"},
            {"name": "parse_success", "value": "true"},
            {"name": "parse_errors", "value": "0"},
            {"name": "ast_present", "value": "true"},
            {"name": "normalized", "value": "true"},
        ),
        "sourcemap": (
            {"name": "declared", "value": "true"},
            {"name": "resolved", "value": "false"},
        ),
        "load_context": (
            {"name": "load_method", "value": "local_file"},
            {"name": "first_party", "value": "true"},
        ),
    }[kind]
    return {
        "kind": kind,
        "asset_ref": VALID_ASSET_REF,
        "state": "available",
        "reason_code": None,
        "evidence_digest": VALID_EVIDENCE_DIGEST,
        "evidence_ref": {
            "analysis_id": "analysis-1",
            "analysis_revision": "revision-1",
            "projection_revision": "projection-1",
            "scoped_evidence_digest": VALID_EVIDENCE_DIGEST,
            "asset_ref": VALID_ASSET_REF,
        },
        "attributes": attributes,
    }


@pytest.mark.parametrize(
    "kind",
    ["collector", "parser", "sourcemap", "load_context"],
)
def test_provenance_record_accepts_every_legitimate_kind(kind: str) -> None:
    record = ProvenanceRecord.model_validate(_record_payload(kind))
    assert record.kind.value == kind


def test_provenance_attributes_reject_missing_extra_duplicate_order_and_value() -> None:
    base = _record_payload("collector")
    attributes = list(base["attributes"])
    variants = (
        attributes[:-1],
        [*attributes, {"name": "private_path", "value": "/home/alice"}],
        [attributes[0], attributes[0], *attributes[2:]],
        list(reversed(attributes)),
        [
            {"name": "source", "value": r"C:\Users\alice\private"},
            *attributes[1:],
        ],
        [
            attributes[0],
            {"name": "status_code", "value": "0200"},
            *attributes[2:],
        ],
    )
    for variant in variants:
        with pytest.raises(ValidationError):
            ProvenanceRecord.model_validate({**base, "attributes": variant})


@pytest.mark.parametrize(
    "payload",
    [
        {
            **_record_payload("sourcemap"),
            "state": "not_collected",
            "reason_code": None,
        },
        {
            **_record_payload("sourcemap"),
            "state": "not_collected",
            "reason_code": "source_not_collected",
        },
        {
            **_record_payload("parser"),
            "state": "unavailable",
            "reason_code": r"C:\Users\alice\private",
        },
        {
            **_record_payload("collector"),
            "reason_code": "no_sourcemap",
        },
    ],
)
def test_provenance_state_reason_matrix_rejects_invalid_rows(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        ProvenanceRecord.model_validate(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("asset_ref", r"C:\Users\alice\private"),
        ("asset_ref", "priv-finding-" + "A" * 24),
        ("evidence_digest", "/home/alice/private"),
        ("evidence_digest", "A" * 64),
    ],
)
def test_provenance_record_rejects_nonopaque_identity_fields(
    field: str,
    value: str,
) -> None:
    payload = _record_payload("collector")
    payload[field] = value
    with pytest.raises(ValidationError):
        ProvenanceRecord.model_validate(payload)


def test_sourcemap_not_collected_requires_the_exact_reason() -> None:
    payload = {
        **_record_payload("sourcemap"),
        "state": "not_collected",
        "reason_code": ReasonCode.NO_SOURCEMAP,
        "attributes": (
            {"name": "declared", "value": "false"},
            {"name": "resolved", "value": "false"},
        ),
    }
    record = ProvenanceRecord.model_validate(payload)
    assert record.reason_code is ReasonCode.NO_SOURCEMAP


# --- projection --------------------------------------------------------------------------------


def test_provenance_records_are_the_four_kinds_and_leak_no_paths() -> None:
    projector = PrivilegedAnalysisProjector(KEY)
    report = _report()
    view = projector.provenance(
        report, assets=(report.assets[0],), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL,
    )
    kinds = {record.kind for record in view.records}
    assert kinds == {
        ProvenanceKind.COLLECTOR, ProvenanceKind.PARSER,
        ProvenanceKind.SOURCEMAP, ProvenanceKind.LOAD_CONTEXT,
    }
    assert all(record.asset_ref.startswith("priv-asset-") for record in view.records)
    _assert_no_path_leak(view)
    # safe facts are present
    collector = next(r for r in view.records if r.kind is ProvenanceKind.COLLECTOR)
    attrs = {a.name: a.value for a in collector.attributes}
    assert attrs["source"] == "local" and attrs["status_code"] == "200"


def test_unknown_parser_language_is_normalized_to_unknown() -> None:
    projector = PrivilegedAnalysisProjector(KEY)
    report = _report()
    report.assets[0] = report.assets[0].model_copy(
        update={"language_hint": "private-language-canary"}
    )
    view = projector.provenance(
        report,
        assets=(report.assets[0],),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
        principal_id=PRINCIPAL,
    )
    parser = next(record for record in view.records if record.kind is ProvenanceKind.PARSER)
    attributes = {attribute.name: attribute.value for attribute in parser.attributes}
    assert attributes["language"] == "unknown"
    assert "private-language-canary" not in view.model_dump_json()


def test_provenance_is_deterministic_and_paginates() -> None:
    projector = PrivilegedAnalysisProjector(KEY)
    report = _report()
    kwargs = {
        "assets": (report.assets[0],),
        "analysis_kind": AnalysisKind.LOCAL,
        "raw_analysis_key": RAW_KEY,
        "principal_id": PRINCIPAL,
    }
    full = projector.provenance(report, **kwargs)
    assert full.total == 4 and full.truncated is False
    page1 = projector.provenance(report, limit=2, **kwargs)
    assert page1.returned == 2 and page1.truncated is True and page1.next_cursor
    page2 = projector.provenance(report, limit=2, cursor=page1.next_cursor, **kwargs)
    assert page2.returned == 2 and page2.truncated is False
    assert [r.evidence_digest for r in (*page1.records, *page2.records)] == [
        r.evidence_digest for r in full.records
    ]


def test_provenance_view_rejects_duplicate_subject_refs() -> None:
    projector = PrivilegedAnalysisProjector(KEY)
    report = _report()
    view = projector.provenance(
        report,
        assets=(report.assets[0],),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
        principal_id=PRINCIPAL,
    )
    payload = view.model_dump(mode="json")
    payload["subject_refs"] = [view.subject_refs[0], view.subject_refs[0]]
    with pytest.raises(ValidationError):
        ProvenanceView.model_validate(payload)


def test_provenance_cursor_never_exposes_raw_asset_candidate_verifiers() -> None:
    projector = PrivilegedAnalysisProjector(KEY)
    report = _report()
    page = projector.provenance(
        report,
        assets=(report.assets[0],),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
        principal_id=PRINCIPAL,
        policy_revision="policy-v1",
        limit=1,
    )
    assert page.next_cursor is not None
    packed = base64.urlsafe_b64decode(
        page.next_cursor + "=" * (-len(page.next_cursor) % 4)
    )
    payload = json.loads(packed[:-32])
    encoded = json.dumps(payload, sort_keys=True)
    for candidate in ("asset-1", "asset-2", "policy-v1", "policy-v2"):
        assert candidate not in encoded
        assert hashlib.sha256(candidate.encode()).hexdigest()[:16] not in encoded
        assert hashlib.sha256(candidate.encode()).hexdigest()[:32] not in encoded
    assert "subjects_mac" in payload
    assert "subjects_digest" not in payload
    assert "policy_revision_mac" in payload


def test_provenance_rejects_a_bad_limit() -> None:
    from bundleInspector.mcp_server.privileged.projector import PrivilegedProjectionError

    projector = PrivilegedAnalysisProjector(KEY)
    report = _report()
    for bad in (0, 201, True):
        with pytest.raises(PrivilegedProjectionError):
            projector.provenance(
                report, assets=(report.assets[0],), analysis_kind=AnalysisKind.LOCAL,
                raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, limit=bad,
            )


# --- service wiring ----------------------------------------------------------------------------


async def test_get_provenance_resolves_finding_and_asset_subjects() -> None:
    service = _service()
    analysis_id, finding_id, asset_id = _ids()
    by_finding = await service.get_provenance(analysis_id, subject_ids=(finding_id,))
    by_asset = await service.get_provenance(analysis_id, subject_ids=(asset_id,))
    # both subjects resolve to the same single asset -> same records
    assert by_finding.total == 4 and by_asset.total == 4
    assert [r.asset_ref for r in by_finding.records] == [r.asset_ref for r in by_asset.records]
    _assert_no_path_leak(by_finding)


async def test_get_provenance_rejects_unknown_and_oversized_and_non_ascii_subjects() -> None:
    service = _service()
    analysis_id, _finding_id, _asset_id = _ids()
    for subjects in (
        (),
        tuple(f"priv-asset-{i}" for i in range(21)),
        ("priv-asset-UNKNOWN0000000000000",),
        ("priv-finding-é",),
        ("not-a-priv-id",),
    ):
        with pytest.raises(PassiveResourceUnavailable):
            await service.get_provenance(analysis_id, subject_ids=subjects)


async def test_get_provenance_denies_unauthorized_analysis() -> None:
    service = _service()
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_provenance(
            "priv-analysis-UNKNOWN000000000000000", subject_ids=("priv-asset-x",)
        )


async def test_served_get_provenance_maps_args_and_leaks_no_paths() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.privileged.server import create_privileged_server

    server = create_privileged_server(_service())
    analysis_id, finding_id, _asset_id = _ids()
    async with memory.create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(
            "get_provenance", {"analysis_id": analysis_id, "subject_ids": [finding_id]}
        )
        view = success_data(result)
        payload = json.dumps(view)
        assert view["total"] == 4
        for fragment in PATH_LEAKS:
            assert fragment not in payload
