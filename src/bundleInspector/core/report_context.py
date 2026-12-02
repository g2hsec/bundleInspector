"""Non-authorizing references that join dashboard and privileged MCP projections."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from bundleInspector.storage.models import (
    DashboardAnalysisJoinContext,
    DashboardFindingJoinContext,
    Finding,
    Report,
)

_TOKEN_BYTES = 16
_MAX_COLLISION_RETRIES = 128
_CONTEXT_PREFIX = "dashboard-context-"
_ANALYSIS_PREFIX = "dashboard-analysis-"
_FINDING_PREFIX = "dashboard-finding-"


@dataclass(frozen=True)
class DashboardJoinReferences:
    """Validated opaque references safe to bind into a protected projection revision."""

    analysis_ref: str
    finding_refs: tuple[str, ...]


def _is_opaque_ref(value: object, prefix: str) -> bool:
    if not isinstance(value, str) or len(value) != len(prefix) + (_TOKEN_BYTES * 2):
        return False
    suffix = value.removeprefix(prefix)
    return len(suffix) == (_TOKEN_BYTES * 2) and all(
        character in "0123456789abcdef" for character in suffix
    )


def _analysis_context(report: Report) -> DashboardAnalysisJoinContext | None:
    context = report.dashboard_join_context
    if (
        not isinstance(context, DashboardAnalysisJoinContext)
        or context.version != 1
        or context.report_id != report.id
        or context.job_id != report.job_id
        or not _is_opaque_ref(context.context_id, _CONTEXT_PREFIX)
        or not _is_opaque_ref(context.analysis_ref, _ANALYSIS_PREFIX)
    ):
        return None
    return context


def dashboard_analysis_ref(report: Report) -> str | None:
    """Return the persisted dashboard label, or ``None`` when the join is unavailable.

    This read-only helper never derives a reference from an internal ID and never provisions legacy
    state. Authorization remains entirely in the privileged startup grant.
    """
    context = _analysis_context(report)
    return context.analysis_ref if context is not None else None


def _finding_ref_for_context(
    finding: Finding,
    analysis_context: DashboardAnalysisJoinContext,
) -> str | None:
    finding_context = finding.dashboard_join_context
    if (
        not isinstance(finding_context, DashboardFindingJoinContext)
        or finding_context.version != 1
        or finding_context.analysis_context_id != analysis_context.context_id
        or finding_context.finding_id != finding.id
        or not _is_opaque_ref(finding_context.finding_ref, _FINDING_PREFIX)
    ):
        return None
    return finding_context.finding_ref


def dashboard_finding_ref(report: Report, finding: Finding) -> str | None:
    """Return one persisted finding label when it is valid for this report."""
    analysis_context = _analysis_context(report)
    if analysis_context is None or not any(
        candidate is finding for candidate in report.findings
    ):
        return None
    return _finding_ref_for_context(finding, analysis_context)


def dashboard_join_references(report: Report) -> DashboardJoinReferences | None:
    """Return the complete validated join snapshot without exposing trusted bindings."""
    analysis_context = _analysis_context(report)
    if analysis_context is None:
        return None
    finding_refs: list[str] = []
    for finding in report.findings:
        finding_ref = _finding_ref_for_context(finding, analysis_context)
        if finding_ref is None:
            return None
        finding_refs.append(finding_ref)
    if len(set(finding_refs)) != len(finding_refs):
        return None
    return DashboardJoinReferences(
        analysis_ref=analysis_context.analysis_ref,
        finding_refs=tuple(finding_refs),
    )


def _new_opaque_ref(
    prefix: str,
    forbidden: set[str],
    *,
    excluded_previous: str | None = None,
) -> str:
    if excluded_previous is not None:
        # Preserve the old set insertion failure before drawing a new token.
        hash(excluded_previous)
    for _ in range(_MAX_COLLISION_RETRIES):
        candidate = f"{prefix}{secrets.token_hex(_TOKEN_BYTES)}"
        if (
            _is_opaque_ref(candidate, prefix)
            and candidate not in forbidden
            and candidate != excluded_previous
        ):
            return candidate
    raise RuntimeError("unable to allocate a unique dashboard join reference")


def _provision_analysis_context(report: Report) -> tuple[DashboardAnalysisJoinContext, bool]:
    changed = False
    previous_analysis = report.dashboard_join_context
    analysis_context = _analysis_context(report)
    if analysis_context is None:
        forbidden_contexts: set[str] = set()
        forbidden_analyses: set[str] = set()
        if isinstance(previous_analysis, DashboardAnalysisJoinContext):
            forbidden_contexts.add(previous_analysis.context_id)
            forbidden_analyses.add(previous_analysis.analysis_ref)
        analysis_context = DashboardAnalysisJoinContext(
            context_id=_new_opaque_ref(_CONTEXT_PREFIX, forbidden_contexts),
            analysis_ref=_new_opaque_ref(_ANALYSIS_PREFIX, forbidden_analyses),
            report_id=report.id,
            job_id=report.job_id,
        )
        report.dashboard_join_context = analysis_context
        changed = True
    return analysis_context, changed


class DashboardJoinProvisioner:
    """Ordered join repair retaining only the analysis context and occupied opaque refs."""

    def __init__(self, report: Report) -> None:
        self.analysis_context, self.changed = _provision_analysis_context(report)
        self.occupied_finding_refs: set[str] = set()

    def provision(self, finding: Finding) -> bool:
        analysis_context = self.analysis_context
        occupied_finding_refs = self.occupied_finding_refs
        finding_context = finding.dashboard_join_context
        if (
            isinstance(finding_context, DashboardFindingJoinContext)
            and finding_context.version == 1
            and finding_context.analysis_context_id == analysis_context.context_id
            and finding_context.finding_id == finding.id
            and _is_opaque_ref(finding_context.finding_ref, _FINDING_PREFIX)
            and finding_context.finding_ref not in occupied_finding_refs
        ):
            occupied_finding_refs.add(finding_context.finding_ref)
            return False

        # Check the previous binding separately instead of copying every prior
        # finding reference for each new binding.
        finding_ref = _new_opaque_ref(
            _FINDING_PREFIX,
            occupied_finding_refs,
            excluded_previous=(
                finding_context.finding_ref
                if isinstance(finding_context, DashboardFindingJoinContext)
                else None
            ),
        )
        finding.dashboard_join_context = DashboardFindingJoinContext(
            analysis_context_id=analysis_context.context_id,
            finding_ref=finding_ref,
            finding_id=finding.id,
        )
        occupied_finding_refs.add(finding_ref)
        self.changed = True
        return True


def provision_dashboard_join_context(report: Report) -> bool:
    """Provision or repair persisted random join state at canonical finalization only.

    Existing valid references remain byte-for-byte stable. Stale identity bindings, a finding copied
    from another report, and duplicate finding references are rebound with fresh CSPRNG identities.
    """
    provisioner = DashboardJoinProvisioner(report)
    for finding in report.findings:
        provisioner.provision(finding)
    return provisioner.changed


_JOIN_PROVISION_HOOKS = {
    name: globals()[name]
    for name in (
        "_analysis_context", "_is_opaque_ref", "_new_opaque_ref",
        "_provision_analysis_context", "DashboardJoinProvisioner",
        "provision_dashboard_join_context",
    )
}
_JOIN_PROVISION_METHODS = (
    DashboardJoinProvisioner.__init__, DashboardJoinProvisioner.provision,
)


def supports_streamed_join_provisioning() -> bool:
    return (
        all(globals().get(name) is expected for name, expected in _JOIN_PROVISION_HOOKS.items())
        and (DashboardJoinProvisioner.__init__, DashboardJoinProvisioner.provision)
        == _JOIN_PROVISION_METHODS
    )
