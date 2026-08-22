"""WP-05B gated ownership/code-origin/triage migration.

This module is a consumer, not an ownership or triage authority.  It revalidates an already
conformant WP-05A six-channel dual-run, reads asset party and triage from its canonical record, and
uses the existing vendor classifier only for the orthogonal code-origin axis.  It never mutates a
finding/report, creates a projection, or writes report/storage/scheduler state.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import Annotated, Any, Final, Literal, TypeVar, cast

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bundleInspector.core.canonical_decision_adapter_dual_run import (
    MAX_CANONICAL_DECISION_CHANNELS,
    CanonicalDecisionAdapterDualRunResultV1,
    CanonicalDecisionDualRunStatus,
    build_canonical_decision_adapter_dual_run,
)
from bundleInspector.core.decision_state import (
    DecisionDisposition,
    DecisionMembership,
    DecisionTriage,
    ObservationValidity,
)
from bundleInspector.core.projection_contract import ProjectionOwnershipState
from bundleInspector.core.vendor import classify_vendor_file
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.storage.models import Finding, Report

OWNERSHIP_MIGRATION_CANARY_SCHEMA_REVISION: Final[
    Literal["ownership-migration-canary-v1"]
] = "ownership-migration-canary-v1"
MAX_OWNERSHIP_MIGRATION_FINDINGS: Final = 1024
OWNERSHIP_MIGRATION_CONFLICT_THRESHOLD: Literal[0] = 0
_MAX_CHANNEL_COMPARISONS: Final = (
    MAX_OWNERSHIP_MIGRATION_FINDINGS * MAX_CANONICAL_DECISION_CHANNELS
)
_REF_PATTERN = re.compile(r"^[a-z][a-z0-9._-]{2,127}$")

FORBIDDEN_OWNERSHIP_MIGRATION_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "raw_secret",
        "secret_value",
        "value_hash",
        "subject_sha256",
        "subject_digest",
        "group_token",
        "internal_group_token",
        "key_material",
        "projection_key",
        "identity_key",
        "source_content",
        "source_text",
    }
)


class OwnershipMigrationCanaryMode(str, Enum):
    OFF = "off"
    CANARY = "canary"
    ROLLBACK = "rollback"


class OwnershipMigrationCanaryStatus(str, Enum):
    LEGACY = "legacy"
    ACTIVE = "active"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class OwnershipMigrationCanaryReason(str, Enum):
    CANARY_OFF = "canary_off"
    ROLLBACK = "rollback"
    MALFORMED_REQUEST = "malformed_request"
    REPORT_BINDING_CONFLICT = "report_binding_conflict"
    CANONICAL_COVERAGE_UNAVAILABLE = "canonical_coverage_unavailable"
    CANONICAL_CONFORMANCE_CONFLICT = "canonical_conformance_conflict"
    CANONICAL_CONFORMANCE_UNAVAILABLE = "canonical_conformance_unavailable"
    DECISION_STATE_CONFLICT = "decision_state_conflict"
    VENDOR_AUTHORITY_CONFLICT = "vendor_authority_conflict"
    PRODUCER_UNAVAILABLE = "ownership_migration_producer_unavailable"
    CONFORMANT = "ownership_migration_conformant"


class OwnershipCodeOrigin(str, Enum):
    """Closed output vocabulary mapped directly from the existing vendor classifier."""

    APPLICATION = "application"
    VENDOR = "vendor"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class OwnershipMigrationCanaryRequestV1:
    """Ephemeral caller-selected cohort of already-built WP-05A results."""

    mode: OwnershipMigrationCanaryMode
    report_id: str
    report_revision: str
    owner_ref: str
    rollback_ref: str
    dual_run_results: tuple[CanonicalDecisionAdapterDualRunResultV1, ...] = field(
        repr=False
    )
    conflict_threshold: Literal[0] = OWNERSHIP_MIGRATION_CONFLICT_THRESHOLD
    scope: Literal["caller_selected_complete_report"] = "caller_selected_complete_report"

    def __post_init__(self) -> None:
        if not isinstance(self.mode, OwnershipMigrationCanaryMode):
            raise TypeError("ownership_migration_mode_must_be_closed")
        for name, value in (
            ("report_id", self.report_id),
            ("report_revision", self.report_revision),
            ("owner_ref", self.owner_ref),
            ("rollback_ref", self.rollback_ref),
        ):
            if type(value) is not str or not value or len(value) > 256:
                raise ValueError(f"{name}_invalid")
        if _REF_PATTERN.fullmatch(self.owner_ref) is None:
            raise ValueError("owner_ref_invalid")
        if _REF_PATTERN.fullmatch(self.rollback_ref) is None:
            raise ValueError("rollback_ref_invalid")
        if (
            type(self.dual_run_results) is not tuple
            or len(self.dual_run_results) > MAX_OWNERSHIP_MIGRATION_FINDINGS
            or any(
                type(result) is not CanonicalDecisionAdapterDualRunResultV1
                for result in self.dual_run_results
            )
        ):
            raise TypeError("ownership_migration_dual_run_results_invalid")
        if self.conflict_threshold != 0:
            raise ValueError("ownership_migration_conflict_threshold_must_be_zero")
        if self.scope != "caller_selected_complete_report":
            raise ValueError("ownership_migration_scope_unsupported")


@dataclass(frozen=True, slots=True)
class OwnershipMigrationFindingV1:
    """Internal raw-free row consumed by the existing dashboard view-model builder."""

    finding_id: str = field(repr=False)
    asset_party: ProjectionOwnershipState
    code_origin: OwnershipCodeOrigin
    disposition: DecisionDisposition
    triage_state: DecisionTriage

    def __post_init__(self) -> None:
        if type(self.finding_id) is not str or not self.finding_id:
            raise ValueError("ownership_migration_finding_id_invalid")
        if not isinstance(self.asset_party, ProjectionOwnershipState):
            raise TypeError("asset_party_must_be_canonical_ownership")
        if not isinstance(self.code_origin, OwnershipCodeOrigin):
            raise TypeError("code_origin_must_be_closed")
        if not isinstance(self.disposition, DecisionDisposition):
            raise TypeError("disposition_must_be_decision_state")
        if self.disposition not in {
            DecisionDisposition.CONFIRMED,
            DecisionDisposition.NEEDS_REVIEW,
        }:
            raise ValueError("canonical_finding_disposition_invalid")
        if self.triage_state not in {DecisionTriage.PRIMARY, DecisionTriage.DEMOTED}:
            raise ValueError("canonical_finding_triage_invalid")

    @property
    def review_state(self) -> Literal["confirmed_signal", "likely_noise", "needs_review"]:
        if self.disposition is DecisionDisposition.CONFIRMED:
            return "confirmed_signal"
        if self.triage_state is DecisionTriage.DEMOTED:
            return "likely_noise"
        return "needs_review"


_ASSET_PARTY_ORDER: Final = tuple(ProjectionOwnershipState)
_CODE_ORIGIN_ORDER: Final = tuple(OwnershipCodeOrigin)
_TRIAGE_ORDER: Final = (DecisionTriage.PRIMARY, DecisionTriage.DEMOTED)


@dataclass(frozen=True, slots=True)
class OwnershipMigrationRollupV1:
    canonical_finding_count: int
    by_asset_party: tuple[tuple[str, int], ...]
    by_code_origin: tuple[tuple[str, int], ...]
    by_triage_state: tuple[tuple[str, int], ...]
    ownership_triage_cross_tab: tuple[tuple[str, str, str, int], ...]

    def __post_init__(self) -> None:
        if (
            type(self.canonical_finding_count) is not int
            or self.canonical_finding_count < 1
            or self.canonical_finding_count > MAX_OWNERSHIP_MIGRATION_FINDINGS
        ):
            raise ValueError("canonical_finding_count_invalid")
        expected_party = tuple(state.value for state in _ASSET_PARTY_ORDER)
        expected_origin = tuple(state.value for state in _CODE_ORIGIN_ORDER)
        expected_triage = tuple(state.value for state in _TRIAGE_ORDER)
        if tuple(name for name, _count in self.by_asset_party) != expected_party:
            raise ValueError("asset_party_rollup_not_closed")
        if tuple(name for name, _count in self.by_code_origin) != expected_origin:
            raise ValueError("code_origin_rollup_not_closed")
        if tuple(name for name, _count in self.by_triage_state) != expected_triage:
            raise ValueError("triage_rollup_not_closed")
        expected_cross_tab = tuple(
            (party, origin, triage)
            for party in expected_party
            for origin in expected_origin
            for triage in expected_triage
        )
        if (
            tuple((party, origin, triage) for party, origin, triage, _count in self.ownership_triage_cross_tab)
            != expected_cross_tab
        ):
            raise ValueError("ownership_triage_cross_tab_not_closed")
        count_groups = (
            tuple(count for _name, count in self.by_asset_party),
            tuple(count for _name, count in self.by_code_origin),
            tuple(count for _name, count in self.by_triage_state),
            tuple(count for *_keys, count in self.ownership_triage_cross_tab),
        )
        if any(
            any(type(count) is not int or count < 0 for count in counts)
            or sum(counts) != self.canonical_finding_count
            for counts in count_groups
        ):
            raise ValueError("ownership_rollup_reconciliation_mismatch")

    @property
    def reconciliation_delta(self) -> Literal[0]:
        return 0


_ClosedOwnershipModelT = TypeVar("_ClosedOwnershipModelT", bound="_ClosedOwnershipModel")


class _ClosedOwnershipModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    def model_copy(
        self: _ClosedOwnershipModelT,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> _ClosedOwnershipModelT:
        payload = self.model_dump(mode="python", round_trip=True)
        if deep:
            payload = deepcopy(payload)
        if update:
            payload.update(update)
        return cast(_ClosedOwnershipModelT, type(self).model_validate(payload))


FindingCount = Annotated[
    int,
    Field(ge=0, le=MAX_OWNERSHIP_MIGRATION_FINDINGS, strict=True),
]
ChannelCount = Annotated[int, Field(ge=0, le=_MAX_CHANNEL_COMPARISONS, strict=True)]


class OwnershipMigrationCanaryTelemetryV1(_ClosedOwnershipModel):
    schema_revision: Literal["ownership-migration-canary-v1"] = (
        OWNERSHIP_MIGRATION_CANARY_SCHEMA_REVISION
    )
    mode: OwnershipMigrationCanaryMode
    status: OwnershipMigrationCanaryStatus
    reason: OwnershipMigrationCanaryReason
    owner_ref: str
    rollback_ref: str
    evaluated_finding_count: FindingCount
    derived_finding_count: FindingCount
    canonical_activation_count: FindingCount
    compared_channel_count: ChannelCount
    channel_semantic_tuple_delta: ChannelCount | None = None
    rollup_reconciliation_delta: FindingCount | None = None
    cross_tab_conformant_count: FindingCount
    privacy_allowlist_violation_count: Literal[0] = 0
    use_legacy: bool
    finding_membership_mutated: Literal[False] = False
    suppression_mutated: Literal[False] = False
    triage_recomputed: Literal[False] = False
    report_model_mutated: Literal[False] = False
    storage_wired: Literal[False] = False
    scheduler_wired: Literal[False] = False
    rollback_available: Literal[True] = True

    @model_validator(mode="after")
    def _closed_outcome(self) -> OwnershipMigrationCanaryTelemetryV1:
        if self.status is OwnershipMigrationCanaryStatus.ACTIVE:
            if (
                self.mode is not OwnershipMigrationCanaryMode.CANARY
                or self.reason is not OwnershipMigrationCanaryReason.CONFORMANT
                or self.use_legacy
                or self.derived_finding_count < 1
                or self.canonical_activation_count != self.derived_finding_count
                or self.evaluated_finding_count != self.derived_finding_count
                or self.compared_channel_count
                != self.derived_finding_count * MAX_CANONICAL_DECISION_CHANNELS
                or self.channel_semantic_tuple_delta != 0
                or self.rollup_reconciliation_delta != 0
                or self.cross_tab_conformant_count != self.derived_finding_count
            ):
                raise ValueError("active_ownership_migration_telemetry_inconsistent")
        elif self.status is OwnershipMigrationCanaryStatus.LEGACY:
            if (
                self.reason
                not in {
                    OwnershipMigrationCanaryReason.CANARY_OFF,
                    OwnershipMigrationCanaryReason.ROLLBACK,
                }
                or not self.use_legacy
                or any(
                    (
                        self.evaluated_finding_count,
                        self.derived_finding_count,
                        self.canonical_activation_count,
                        self.compared_channel_count,
                        self.cross_tab_conformant_count,
                    )
                )
                or self.channel_semantic_tuple_delta is not None
                or self.rollup_reconciliation_delta is not None
            ):
                raise ValueError("legacy_ownership_migration_telemetry_inconsistent")
        elif (
            not self.use_legacy
            or self.derived_finding_count != 0
            or self.canonical_activation_count != 0
            or self.cross_tab_conformant_count != 0
            or self.rollup_reconciliation_delta is not None
            or self.reason
            in {
                OwnershipMigrationCanaryReason.CANARY_OFF,
                OwnershipMigrationCanaryReason.ROLLBACK,
                OwnershipMigrationCanaryReason.CONFORMANT,
            }
        ):
            raise ValueError("failed_ownership_migration_telemetry_inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class OwnershipMigrationCanaryResultV1:
    telemetry: OwnershipMigrationCanaryTelemetryV1
    findings: tuple[OwnershipMigrationFindingV1, ...] = field(default=(), repr=False)
    rollup: OwnershipMigrationRollupV1 | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if type(self.telemetry) is not OwnershipMigrationCanaryTelemetryV1:
            raise TypeError("ownership_migration_telemetry_must_be_typed")
        object.__setattr__(
            self,
            "telemetry",
            OwnershipMigrationCanaryTelemetryV1.model_validate(self.telemetry),
        )
        if type(self.findings) is not tuple or any(
            type(item) is not OwnershipMigrationFindingV1 for item in self.findings
        ):
            raise TypeError("ownership_migration_findings_must_be_typed_tuple")
        if self.telemetry.status is OwnershipMigrationCanaryStatus.ACTIVE:
            if (
                len(self.findings) != self.telemetry.derived_finding_count
                or type(self.rollup) is not OwnershipMigrationRollupV1
            ):
                raise ValueError("active_ownership_migration_result_inconsistent")
        elif self.findings or self.rollup is not None:
            raise ValueError("failed_ownership_migration_must_have_zero_derived_output")


def _owner_refs(request: object) -> tuple[str, str]:
    if type(request) is OwnershipMigrationCanaryRequestV1:
        return request.owner_ref, request.rollback_ref
    return "unavailable", "unavailable"


def _legacy(
    request: object,
    reason: Literal[
        OwnershipMigrationCanaryReason.CANARY_OFF,
        OwnershipMigrationCanaryReason.ROLLBACK,
    ],
) -> OwnershipMigrationCanaryResultV1:
    owner_ref, rollback_ref = _owner_refs(request)
    mode = (
        request.mode
        if type(request) is OwnershipMigrationCanaryRequestV1
        else OwnershipMigrationCanaryMode.OFF
    )
    return OwnershipMigrationCanaryResultV1(
        telemetry=OwnershipMigrationCanaryTelemetryV1(
            mode=mode,
            status=OwnershipMigrationCanaryStatus.LEGACY,
            reason=reason,
            owner_ref=owner_ref,
            rollback_ref=rollback_ref,
            evaluated_finding_count=0,
            derived_finding_count=0,
            canonical_activation_count=0,
            compared_channel_count=0,
            cross_tab_conformant_count=0,
            use_legacy=True,
        )
    )


def _failed(
    request: object,
    *,
    status: Literal[
        OwnershipMigrationCanaryStatus.CONFLICT,
        OwnershipMigrationCanaryStatus.UNAVAILABLE,
    ],
    reason: OwnershipMigrationCanaryReason,
    evaluated: int = 0,
    compared_channels: int = 0,
    channel_delta: int | None = None,
) -> OwnershipMigrationCanaryResultV1:
    owner_ref, rollback_ref = _owner_refs(request)
    return OwnershipMigrationCanaryResultV1(
        telemetry=OwnershipMigrationCanaryTelemetryV1(
            mode=OwnershipMigrationCanaryMode.CANARY,
            status=status,
            reason=reason,
            owner_ref=owner_ref,
            rollback_ref=rollback_ref,
            evaluated_finding_count=evaluated,
            derived_finding_count=0,
            canonical_activation_count=0,
            compared_channel_count=compared_channels,
            channel_semantic_tuple_delta=channel_delta,
            cross_tab_conformant_count=0,
            use_legacy=True,
        )
    )


def _legacy_vendor_evidence(finding: Finding) -> tuple[str | None, bool]:
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    value = metadata.get("third_party_file")
    if value is None:
        return None, True
    if type(value) is str and value and value == value.strip():
        return value, True
    return None, False


def _code_origin(finding: Finding) -> tuple[OwnershipCodeOrigin | None, bool]:
    legacy_vendor, valid = _legacy_vendor_evidence(finding)
    if not valid:
        return None, False
    file_url = finding.evidence.file_url
    if type(file_url) is not str:
        return None, False
    if not file_url:
        return (
            (OwnershipCodeOrigin.UNKNOWN, True)
            if legacy_vendor is None
            else (None, False)
        )
    observed_vendor = classify_vendor_file(file_url)
    if observed_vendor is None:
        return (
            (OwnershipCodeOrigin.APPLICATION, True)
            if legacy_vendor is None
            else (None, False)
        )
    if legacy_vendor != observed_vendor:
        return None, False
    return OwnershipCodeOrigin.VENDOR, True


def _rollup(findings: tuple[OwnershipMigrationFindingV1, ...]) -> OwnershipMigrationRollupV1:
    party_counts = Counter(item.asset_party.value for item in findings)
    origin_counts = Counter(item.code_origin.value for item in findings)
    triage_counts = Counter(item.triage_state.value for item in findings)
    cross_counts = Counter(
        (item.asset_party.value, item.code_origin.value, item.triage_state.value)
        for item in findings
    )
    return OwnershipMigrationRollupV1(
        canonical_finding_count=len(findings),
        by_asset_party=tuple((state.value, party_counts[state.value]) for state in _ASSET_PARTY_ORDER),
        by_code_origin=tuple((state.value, origin_counts[state.value]) for state in _CODE_ORIGIN_ORDER),
        by_triage_state=tuple((state.value, triage_counts[state.value]) for state in _TRIAGE_ORDER),
        ownership_triage_cross_tab=tuple(
            (
                party.value,
                origin.value,
                triage.value,
                cross_counts[(party.value, origin.value, triage.value)],
            )
            for party in _ASSET_PARTY_ORDER
            for origin in _CODE_ORIGIN_ORDER
            for triage in _TRIAGE_ORDER
        ),
    )


def build_ownership_migration_canary(
    request: object,
    *,
    report: Report,
) -> OwnershipMigrationCanaryResultV1:
    """Activate one atomic report cohort or delegate completely to the legacy renderer."""

    if request is None:
        return _legacy(request, OwnershipMigrationCanaryReason.CANARY_OFF)
    if type(request) is not OwnershipMigrationCanaryRequestV1:
        return _failed(
            request,
            status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
            reason=OwnershipMigrationCanaryReason.MALFORMED_REQUEST,
        )
    if request.mode is OwnershipMigrationCanaryMode.OFF:
        return _legacy(request, OwnershipMigrationCanaryReason.CANARY_OFF)
    if request.mode is OwnershipMigrationCanaryMode.ROLLBACK:
        return _legacy(request, OwnershipMigrationCanaryReason.ROLLBACK)
    if type(report) is not Report or report.id != request.report_id:
        return _failed(
            request,
            status=OwnershipMigrationCanaryStatus.CONFLICT,
            reason=OwnershipMigrationCanaryReason.REPORT_BINDING_CONFLICT,
        )

    report_findings = tuple(report.findings)
    finding_ids = tuple(finding.id for finding in report_findings)
    if (
        not report_findings
        or len(report_findings) > MAX_OWNERSHIP_MIGRATION_FINDINGS
        or len(set(finding_ids)) != len(finding_ids)
        or len(request.dual_run_results) != len(report_findings)
    ):
        return _failed(
            request,
            status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
            reason=OwnershipMigrationCanaryReason.CANONICAL_COVERAGE_UNAVAILABLE,
        )

    records_by_finding: dict[str, Any] = {}
    compared_channels = 0
    try:
        for index, result in enumerate(request.dual_run_results, start=1):
            telemetry = result.telemetry
            if telemetry.status is CanonicalDecisionDualRunStatus.UNAVAILABLE:
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
                    reason=OwnershipMigrationCanaryReason.CANONICAL_CONFORMANCE_UNAVAILABLE,
                    evaluated=index,
                    compared_channels=compared_channels,
                    channel_delta=telemetry.reconciliation_delta,
                )
            if telemetry.status is not CanonicalDecisionDualRunStatus.CONFORMANT:
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.CONFLICT,
                    reason=OwnershipMigrationCanaryReason.CANONICAL_CONFORMANCE_CONFLICT,
                    evaluated=index,
                    compared_channels=compared_channels + telemetry.compared_channel_count,
                    channel_delta=telemetry.reconciliation_delta,
                )
            retained = result.request
            if retained is None:
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
                    reason=OwnershipMigrationCanaryReason.CANONICAL_CONFORMANCE_UNAVAILABLE,
                    evaluated=index,
                    compared_channels=compared_channels,
                )
            revalidated = build_canonical_decision_adapter_dual_run(retained)
            if (
                revalidated.telemetry.status is not CanonicalDecisionDualRunStatus.CONFORMANT
                or revalidated.telemetry != telemetry
                or revalidated.legacy_payload != result.legacy_payload
            ):
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.CONFLICT,
                    reason=OwnershipMigrationCanaryReason.CANONICAL_CONFORMANCE_CONFLICT,
                    evaluated=index,
                    compared_channels=compared_channels,
                    channel_delta=revalidated.telemetry.reconciliation_delta,
                )
            compared_channels += telemetry.compared_channel_count
            record = retained.canonical_record
            state = record.decision_state
            if (
                record.report_id != request.report_id
                or record.report_revision != request.report_revision
                or record.finding_id in records_by_finding
            ):
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.CONFLICT,
                    reason=OwnershipMigrationCanaryReason.REPORT_BINDING_CONFLICT,
                    evaluated=index,
                    compared_channels=compared_channels,
                    channel_delta=0,
                )
            if (
                state.observation_validity is not ObservationValidity.VALID
                or state.membership is not DecisionMembership.CANONICAL_FINDING
                or state.disposition
                not in {DecisionDisposition.CONFIRMED, DecisionDisposition.NEEDS_REVIEW}
                or state.triage_state not in {DecisionTriage.PRIMARY, DecisionTriage.DEMOTED}
            ):
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.CONFLICT,
                    reason=OwnershipMigrationCanaryReason.DECISION_STATE_CONFLICT,
                    evaluated=index,
                    compared_channels=compared_channels,
                    channel_delta=0,
                )
            records_by_finding[record.finding_id] = record
    except Exception:
        return _failed(
            request,
            status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
            reason=OwnershipMigrationCanaryReason.PRODUCER_UNAVAILABLE,
            compared_channels=compared_channels,
        )

    if set(records_by_finding) != set(finding_ids):
        return _failed(
            request,
            status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
            reason=OwnershipMigrationCanaryReason.CANONICAL_COVERAGE_UNAVAILABLE,
            evaluated=len(records_by_finding),
            compared_channels=compared_channels,
            channel_delta=0,
        )

    derived: list[OwnershipMigrationFindingV1] = []
    try:
        for finding in report_findings:
            record = records_by_finding[finding.id]
            code_origin, conformant = _code_origin(finding)
            if not conformant or code_origin is None:
                return _failed(
                    request,
                    status=OwnershipMigrationCanaryStatus.CONFLICT,
                    reason=OwnershipMigrationCanaryReason.VENDOR_AUTHORITY_CONFLICT,
                    evaluated=len(derived) + 1,
                    compared_channels=compared_channels,
                    channel_delta=0,
                )
            derived.append(
                OwnershipMigrationFindingV1(
                    finding_id=finding.id,
                    asset_party=record.ownership,
                    code_origin=code_origin,
                    disposition=record.decision_state.disposition,
                    triage_state=record.decision_state.triage_state,
                )
            )
        finding_rows = tuple(derived)
        rollup = _rollup(finding_rows)
    except Exception:
        return _failed(
            request,
            status=OwnershipMigrationCanaryStatus.UNAVAILABLE,
            reason=OwnershipMigrationCanaryReason.PRODUCER_UNAVAILABLE,
            evaluated=len(derived),
            compared_channels=compared_channels,
            channel_delta=0,
        )

    count = len(finding_rows)
    return OwnershipMigrationCanaryResultV1(
        telemetry=OwnershipMigrationCanaryTelemetryV1(
            mode=OwnershipMigrationCanaryMode.CANARY,
            status=OwnershipMigrationCanaryStatus.ACTIVE,
            reason=OwnershipMigrationCanaryReason.CONFORMANT,
            owner_ref=request.owner_ref,
            rollback_ref=request.rollback_ref,
            evaluated_finding_count=count,
            derived_finding_count=count,
            canonical_activation_count=count,
            compared_channel_count=compared_channels,
            channel_semantic_tuple_delta=0,
            rollup_reconciliation_delta=rollup.reconciliation_delta,
            cross_tab_conformant_count=count,
            use_legacy=False,
        ),
        findings=finding_rows,
        rollup=rollup,
    )


def ownership_migration_canary_telemetry_bytes(
    result: OwnershipMigrationCanaryResultV1,
) -> bytes:
    """Serialize aggregate telemetry only; retained WP-05A authorities never reach this wire."""

    if type(result) is not OwnershipMigrationCanaryResultV1:
        raise TypeError("ownership_migration_result_must_be_typed")
    return canonical_json_bytes(result.telemetry.model_dump(mode="json"))


__all__ = [
    "FORBIDDEN_OWNERSHIP_MIGRATION_FIELD_NAMES",
    "MAX_OWNERSHIP_MIGRATION_FINDINGS",
    "OWNERSHIP_MIGRATION_CANARY_SCHEMA_REVISION",
    "OWNERSHIP_MIGRATION_CONFLICT_THRESHOLD",
    "OwnershipCodeOrigin",
    "OwnershipMigrationCanaryMode",
    "OwnershipMigrationCanaryReason",
    "OwnershipMigrationCanaryRequestV1",
    "OwnershipMigrationCanaryResultV1",
    "OwnershipMigrationCanaryStatus",
    "OwnershipMigrationCanaryTelemetryV1",
    "OwnershipMigrationFindingV1",
    "OwnershipMigrationRollupV1",
    "build_ownership_migration_canary",
    "ownership_migration_canary_telemetry_bytes",
]
