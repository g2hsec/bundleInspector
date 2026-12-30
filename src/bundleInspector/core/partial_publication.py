"""Explicitly adapt authenticated nonterminal inputs without rerunning analysis.

The caller must require its explicit partial-publication option before using
this adapter. It grants no ownership, join, source-redaction, or publication
authority. Existing source bodies still require exact authenticated validation
at the publication boundary.
"""

from __future__ import annotations

import hashlib

from pydantic import ValidationError

from bundleInspector.storage.checkpoint_snapshot import AuthenticatedCheckpointSnapshot
from bundleInspector.storage.models import (
    CompletenessIssue,
    CompletenessStatus,
    Finding,
    JSAsset,
    Report,
    ServerInfoReport,
)
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable

PARTIAL_PUBLICATION_REVISION = "partial-checkpoint-publication-v1"
PARTIAL_PUBLICATION_ISSUE_CODE = "terminal_analysis_snapshot_unavailable"
_COMPATIBILITY_MESSAGE = (
    "The checkpoint lacks final report inputs; correlation and classification may be incomplete"
)
_ASSET_FIELDS = frozenset(JSAsset.model_fields) - {"content", "sourcemap_content"}
_REQUIRED_ASSET_FIELDS = frozenset({"id", "url", "content_hash", "size"})


class PartialPublicationUnavailable(ValueError):
    """Authenticated checkpoint data cannot safely describe the partial report."""


def _checkpoint_server_info(value: object) -> ServerInfoReport | None:
    """Judge the facts an interrupted scan had stored; nothing when there are none."""
    from bundleInspector.config import ServerInfoConfig
    from bundleInspector.core.server_info.report import build_server_info
    from bundleInspector.core.server_info.state import ServerInfoState

    try:
        state = ServerInfoState(ServerInfoConfig())
        state.restore(value)
        return build_server_info(state) if state.facts.hosts else None
    except Exception:
        return None


async def adapt_partial_checkpoint(
    snapshot: AuthenticatedCheckpointSnapshot,
) -> tuple[Report, tuple[SourceReference, ...]]:
    """Return fresh body-free inputs from one explicitly accepted partial checkpoint.

    Ordered local descriptors are authenticated by the checkpoint envelope.
    Remote legacy hash inventories cannot recover descriptors from the current
    plaintext metadata cache, so they fail closed. Correlations/classification
    are never regenerated. Checkpoint time is retained as the only known time;
    neither a completed analysis time nor elapsed analysis work is inferred.
    """
    if type(snapshot) is not AuthenticatedCheckpointSnapshot:
        raise TypeError("partial publication requires an authenticated checkpoint snapshot")
    snapshot.validate_contents()
    checkpoint = snapshot.checkpoint
    if checkpoint.terminal_analysis_snapshot is not None:
        raise PartialPublicationUnavailable("partial publication requires a nonterminal checkpoint")

    assets: list[JSAsset] = []
    references: list[SourceReference] = []
    descriptors = checkpoint.stage_state.get("local_asset_metadata")
    if "local_asset_metadata" not in checkpoint.stage_state:
        if checkpoint.asset_hashes:
            raise PartialPublicationUnavailable("authenticated partial asset descriptors unavailable")
        descriptors = []
    if type(descriptors) is not list:
        raise PartialPublicationUnavailable("authenticated partial asset descriptors invalid")
    try:
        for descriptor in descriptors:
            if (
                type(descriptor) is not dict
                or set(descriptor) - _ASSET_FIELDS
                or not _REQUIRED_ASSET_FIELDS.issubset(descriptor)
                or type(descriptor["id"]) is not str
                or type(descriptor["url"]) is not str
                or not descriptor["url"]
                or type(descriptor["content_hash"]) is not str
                or type(descriptor["size"]) is not int
            ):
                raise PartialPublicationUnavailable("authenticated partial asset descriptors invalid")
            # Older descriptor schemas may omit fetch_time. Use authenticated
            # checkpoint time rather than JSAsset's wall-clock default.
            values = {"fetch_time": checkpoint.created_at, **descriptor}
            asset = JSAsset.model_validate(values)
            reference = SourceReference(
                asset.id, asset.content_hash, asset.normalized_hash, asset.size,
            )
            assets.append(asset)
            references.append(reference)
    except (ValidationError, SourceUnavailable):
        raise PartialPublicationUnavailable("authenticated partial asset descriptors invalid") from None
    if {asset.content_hash for asset in assets} != set(checkpoint.asset_hashes):
        raise PartialPublicationUnavailable("partial asset descriptors do not match checkpoint")

    completeness = checkpoint.completeness.model_copy(deep=True)
    if completeness.status is CompletenessStatus.COMPLETE:
        completeness.status = CompletenessStatus.PARTIAL
    completeness.issues.append(CompletenessIssue(
        code=PARTIAL_PUBLICATION_ISSUE_CODE,
        stage="report",
        message=_COMPATIBILITY_MESSAGE,
        retryable=False,
        affected_count=1,
        details={"compatibility_revision": PARTIAL_PUBLICATION_REVISION},
    ))
    report_id = "partial-" + hashlib.sha256(
        b"bundleinspector.partial-report.v1\0" + snapshot.generation.token.encode("ascii")
    ).hexdigest()[:32]
    report = Report(
        id=report_id,
        job_id=checkpoint.job_id,
        created_at=checkpoint.created_at,
        completed_at=checkpoint.created_at,
        seed_urls=list(checkpoint.seed_urls),
        config={
            "partial_checkpoint_publication": {
                "revision": PARTIAL_PUBLICATION_REVISION,
                "checkpoint_generation": snapshot.generation.token,
                "checkpoint_stage": checkpoint.stage,
                "timestamp_basis": "checkpoint_created_at",
            },
            # This records adapter readiness, not a claim that finalization or
            # semantic stages ran. The revision is deliberately compatibility-only.
            "report_finalization": {
                "state": "presentation_only", "revision": PARTIAL_PUBLICATION_REVISION,
            },
        },
        assets=assets,
        findings=[
            Finding.model_validate(finding.model_dump(mode="json", exclude_computed_fields=True))
            for finding in checkpoint.findings
        ],
        warnings=[issue.message for issue in completeness.issues],
        completeness=completeness,
        server_info=_checkpoint_server_info(checkpoint.stage_state.get("server_info")),
    )
    report.compute_summary()
    return report, tuple(references)
