"""Strict authenticated startup configuration for privileged MCP runtimes.

The signing envelope authenticates bytes; this module validates the protected payload only after
authentication and converts it into immutable runtime inputs. It deliberately does not construct a
server or trust model-visible collaboration projections from configuration.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, ValidationError, ValidationInfo, field_validator, model_validator

from bundleInspector.core.report_context import dashboard_join_references
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.contract.collaboration import (
    ProducerMode,
    TargetDescriptor,
    TargetQueryComponent,
    TargetScheme,
)
from bundleInspector.mcp_server.privileged.config_security import (
    PrivilegedConfigError,
    load_config_key,
    load_signed_config,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.storage.identifiers import validate_portable_component
from bundleInspector.storage.job_repository import JobRepository

__all__ = [
    "COLLABORATION_TOOL_ALLOWLIST",
    "PASSIVE_TOOL_ALLOWLIST",
    "STARTUP_PAYLOAD_SCHEMA_VERSION",
    "CollaborationAnalysisConfig",
    "CollaborationStartupConfig",
    "LocalAssetSelector",
    "LocalTargetMappingConfig",
    "PassiveStartupConfig",
    "PrivilegedStartupConfig",
    "StartupAnalysisConfig",
    "StartupConfigError",
    "StartupRuntimeKeys",
    "StartupRuntimeSpec",
    "derive_startup_runtime_keys",
    "load_startup_runtime_spec",
    "materialize_startup_config_bindings",
    "validate_startup_payload_schema_version",
]

STARTUP_PAYLOAD_SCHEMA_VERSION: Literal["bundleinspector.privileged-startup/v2"] = (
    "bundleinspector.privileged-startup/v2"
)
_LEGACY_STARTUP_PAYLOAD_SCHEMA_VERSION = "bundleinspector.privileged-startup/v1"

PASSIVE_TOOL_ALLOWLIST = frozenset(
    {
        "list_authorized_analyses",
        "get_analysis_manifest",
        "query_findings",
        "get_finding_context",
        "get_completeness",
        "plan_source_disclosure",
        "get_source_slice",
        "cancel_source_disclosure_plan",
        "get_provenance",
        "get_correlation_neighborhood",
        "get_request_contract",
        "get_flow_path",
    }
)
COLLABORATION_TOOL_ALLOWLIST = frozenset(
    {
        "create_validation_handoff",
        "get_collaboration_manifest",
        "append_validation_evidence",
        "query_validation_evidence",
        "append_feedback_assessment",
        "get_feedback_overlay",
    }
)

_SAFE_TOKEN_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"
_SAFE_TOKEN = re.compile(_SAFE_TOKEN_PATTERN)
_SafeToken = Annotated[
    str,
    Field(strict=True, min_length=1, max_length=160, pattern=_SAFE_TOKEN_PATTERN),
]
_ContentHash = Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{64}$")]
_DashboardAnalysisRef = Annotated[
    str,
    Field(strict=True, pattern=r"^dashboard-analysis-[0-9a-f]{32}$"),
]
_MAX_ANALYSES = 1_000
_MAX_LOCAL_TARGET_MAPPINGS = 1_000
_MAX_CACHE_DIR_LENGTH = 4_096
_MAX_TARGET_URL_LENGTH = 4_096
_MAX_SAFE_EPOCH = (1 << 53) - 1

_PROJECTOR_KEY_DOMAIN = b"bundleinspector.privileged-runtime.projector.v1\0"
_SOURCE_ANCHOR_KEY_DOMAIN = b"bundleinspector.privileged-runtime.source-anchor.v1\0"
_DISCLOSURE_LEDGER_KEY_DOMAIN = b"bundleinspector.privileged-runtime.disclosure-ledger.v1\0"
_AUDIT_JOURNAL_KEY_DOMAIN = b"bundleinspector.privileged-runtime.audit-journal.v1\0"
_COLLABORATION_KEY_DOMAIN = b"bundleinspector.privileged-runtime.collaboration.v1\0"


class StartupConfigError(PrivilegedConfigError):
    """The authenticated startup payload is unsafe, inconsistent, or expired."""


def validate_startup_payload_schema_version(payload: Mapping[str, object]) -> None:
    """Reject unsupported startup schemas with fixed, non-reflective guidance."""
    schema_version = payload.get("schema_version")
    if schema_version == STARTUP_PAYLOAD_SCHEMA_VERSION:
        return
    if schema_version == _LEGACY_STARTUP_PAYLOAD_SCHEMA_VERSION:
        raise StartupConfigError(
            "startup payload schema v1 is unsupported; re-sign the profile using v2"
        )
    raise StartupConfigError("startup payload violates the closed runtime schema")


class StartupAnalysisConfig(ContractModel):
    """One protected passive analysis binding.

    ``report_id=None`` is an explicit nonselectable compatibility binding. An exact report ID
    becomes selectable only after signing derives both commitments from its authenticated snapshot.
    """

    raw_key: str = Field(strict=True, min_length=1, max_length=128)
    report_id: str | None = Field(default=None, strict=True, min_length=1, max_length=128)
    analysis_kind: AnalysisKind
    dashboard_analysis_ref: _DashboardAnalysisRef | None = None
    expected_analysis_revision: _ContentHash | None = None

    @field_validator("raw_key", "report_id")
    @classmethod
    def _portable_identifier(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return None
        return validate_portable_component(value, label=info.field_name or "identifier")

    @model_validator(mode="after")
    def _commitment_pair(self) -> StartupAnalysisConfig:
        has_dashboard_ref = self.dashboard_analysis_ref is not None
        has_revision = self.expected_analysis_revision is not None
        if has_dashboard_ref != has_revision:
            raise ValueError("analysis commitments must be supplied together")
        if self.report_id is None and has_dashboard_ref:
            raise ValueError("latest-report bindings cannot carry selector commitments")
        return self


class LocalAssetSelector(ContractModel):
    """Exactly one protected selector for an asset in a local report."""

    raw_asset_id: _SafeToken | None = Field(default=None, repr=False)
    content_hash: _ContentHash | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _exactly_one_selector(self) -> LocalAssetSelector:
        if (self.raw_asset_id is None) == (self.content_hash is None):
            raise ValueError("exactly one local asset selector is required")
        return self


class LocalTargetMappingConfig(ContractModel):
    """Authenticated local-to-live-target intent, never a trusted projection.

    Current report, asset, entity, source, transform, material commitment, and mapping revisions are
    intentionally absent. The collaboration service must derive and verify them from current state.
    """

    selector: LocalAssetSelector
    target_url: str = Field(
        strict=True,
        min_length=1,
        max_length=_MAX_TARGET_URL_LENGTH,
        repr=False,
    )
    canonical_target_ref: _SafeToken
    observation_mode: ProducerMode
    issued_at: StrictNonNegativeInt
    expires_at: StrictNonNegativeInt

    @field_validator("target_url")
    @classmethod
    def _canonical_http_target(cls, value: str) -> str:
        return _validate_target_url(value)

    @model_validator(mode="after")
    def _mapping_invariants(self) -> LocalTargetMappingConfig:
        if self.issued_at > _MAX_SAFE_EPOCH or self.expires_at > _MAX_SAFE_EPOCH:
            raise ValueError("local target mapping timestamps exceed the safe integer range")
        if self.expires_at <= self.issued_at:
            raise ValueError("local target mapping expiry must be after issue time")
        return self


class CollaborationAnalysisConfig(StartupAnalysisConfig):
    """Protected collaboration policy for one passive-authorized analysis."""

    scope_claim_ref: _SafeToken
    scope_claim_revision: _SafeToken
    allowed_producer_modes: tuple[ProducerMode, ...] = Field(
        default=(ProducerMode.PASSIVE_OBSERVATION,),
        min_length=1,
        max_length=2,
    )
    local_target_mappings: tuple[LocalTargetMappingConfig, ...] = Field(
        default=(),
        max_length=_MAX_LOCAL_TARGET_MAPPINGS,
    )

    @model_validator(mode="after")
    def _mapping_scope(self) -> CollaborationAnalysisConfig:
        expected_order = {
            ProducerMode.PASSIVE_OBSERVATION: 0,
            ProducerMode.A1_MANUAL: 1,
        }
        if (
            len(self.allowed_producer_modes) != len(set(self.allowed_producer_modes))
            or tuple(sorted(self.allowed_producer_modes, key=expected_order.__getitem__))
            != self.allowed_producer_modes
        ):
            raise ValueError("allowed producer modes must be unique and canonically ordered")
        if self.analysis_kind is AnalysisKind.REMOTE and self.local_target_mappings:
            raise ValueError("remote analyses cannot carry local target mappings")
        if any(
            mapping.observation_mode not in self.allowed_producer_modes
            for mapping in self.local_target_mappings
        ):
            raise ValueError("local target mapping mode is not allowed by its analysis")
        selectors = [
            (
                "raw_asset_id",
                mapping.selector.raw_asset_id,
            )
            if mapping.selector.raw_asset_id is not None
            else ("content_hash", mapping.selector.content_hash)
            for mapping in self.local_target_mappings
        ]
        if len(selectors) != len(set(selectors)):
            raise ValueError("local target mapping selectors must be unique")
        return self


class PassiveStartupConfig(ContractModel):
    """Passive grant and the exact protected analysis bindings it covers."""

    grant: PrivilegedGrant
    analyses: tuple[StartupAnalysisConfig, ...] = Field(
        min_length=1,
        max_length=_MAX_ANALYSES,
    )

    @model_validator(mode="after")
    def _grant_matches_bindings(self) -> PassiveStartupConfig:
        _validate_grant_and_bindings(
            grant=self.grant,
            analyses=self.analyses,
            expected_tier=GrantTier.PASSIVE,
            tool_allowlist=PASSIVE_TOOL_ALLOWLIST,
        )
        return self


class CollaborationStartupConfig(ContractModel):
    """Optional collaboration grant and its subset of passive analysis bindings."""

    grant: PrivilegedGrant
    analyses: tuple[CollaborationAnalysisConfig, ...] = Field(
        min_length=1,
        max_length=_MAX_ANALYSES,
    )

    @model_validator(mode="after")
    def _grant_matches_bindings(self) -> CollaborationStartupConfig:
        _validate_grant_and_bindings(
            grant=self.grant,
            analyses=self.analyses,
            expected_tier=GrantTier.COLLABORATION,
            tool_allowlist=COLLABORATION_TOOL_ALLOWLIST,
        )
        return self


class PrivilegedStartupConfig(ContractModel):
    """Closed payload authenticated by ``config_security.load_signed_config``."""

    schema_version: Literal["bundleinspector.privileged-startup/v2"]
    cache_dir: str = Field(
        strict=True,
        min_length=1,
        max_length=_MAX_CACHE_DIR_LENGTH,
        repr=False,
    )
    passive: PassiveStartupConfig
    collaboration: CollaborationStartupConfig | None = None

    @field_validator("cache_dir")
    @classmethod
    def _absolute_cache_dir(cls, value: str) -> str:
        if "\x00" in value or not Path(value).is_absolute():
            raise ValueError("cache_dir must be an absolute path")
        return value

    @model_validator(mode="after")
    def _cross_tier_consistency(self) -> PrivilegedStartupConfig:
        collaboration = self.collaboration
        if collaboration is None:
            return self
        if collaboration.grant.principal_id != self.passive.grant.principal_id:
            raise ValueError("passive and collaboration principals must match")
        if collaboration.grant.expiry_epoch_seconds > self.passive.grant.expiry_epoch_seconds:
            raise ValueError("collaboration grant cannot outlive its passive parent")

        passive_by_key = {analysis.raw_key: analysis for analysis in self.passive.analyses}
        for analysis in collaboration.analyses:
            passive = passive_by_key.get(analysis.raw_key)
            if passive is None or (
                passive.report_id != analysis.report_id
                or passive.analysis_kind is not analysis.analysis_kind
                or passive.dashboard_analysis_ref != analysis.dashboard_analysis_ref
                or passive.expected_analysis_revision
                != analysis.expected_analysis_revision
            ):
                raise ValueError(
                    "collaboration analysis binding must exactly match passive"
                )
            for mapping in analysis.local_target_mappings:
                if mapping.expires_at > collaboration.grant.expiry_epoch_seconds:
                    raise ValueError("local target mapping cannot outlive collaboration grant")
        return self


@dataclass(frozen=True, slots=True)
class StartupRuntimeKeys:
    """Fixed-purpose keys derived from, but distinct from, the startup-config master key."""

    projector_key: bytes = field(repr=False)
    source_anchor_key: bytes = field(repr=False)
    disclosure_ledger_key: bytes = field(repr=False)
    audit_journal_key: bytes = field(repr=False)
    collaboration_key: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class StartupRuntimeSpec:
    """Validated protected inputs ready for isolated runtime construction."""

    schema_version: str
    cache_dir: Path = field(repr=False)
    passive_grant: PrivilegedGrant = field(repr=False)
    passive_analyses: tuple[StartupAnalysisConfig, ...] = field(repr=False)
    collaboration_grant: PrivilegedGrant | None = field(repr=False)
    collaboration_analyses: tuple[CollaborationAnalysisConfig, ...] = field(repr=False)
    keys: StartupRuntimeKeys = field(repr=False)


def derive_startup_runtime_keys(
    master_config_key: bytes,
    *,
    principal_id: str,
    passive_policy_revision: str,
    collaboration_policy_revision: str | None,
) -> StartupRuntimeKeys:
    """Derive fixed runtime keys bound to their least required authorization context."""
    if not isinstance(master_config_key, bytes) or len(master_config_key) != 32:
        raise StartupConfigError("startup config master key must be exactly 32 bytes")
    try:
        _require_safe_token(principal_id, name="principal_id")
        _require_safe_token(passive_policy_revision, name="passive_policy_revision")
        if collaboration_policy_revision is not None:
            _require_safe_token(
                collaboration_policy_revision,
                name="collaboration_policy_revision",
            )
    except ValueError as exc:
        raise StartupConfigError(str(exc)) from exc

    def derive(domain: bytes, context: Mapping[str, object]) -> bytes:
        return hmac.new(
            master_config_key,
            domain + canonical_json_bytes(context),
            hashlib.sha256,
        ).digest()

    passive_context = {
        "principal_id": principal_id,
        "policy_revision": passive_policy_revision,
    }
    principal_context = {"principal_id": principal_id}
    collaboration_context = {
        "collaboration_configured": collaboration_policy_revision is not None,
        "collaboration_policy_revision": collaboration_policy_revision,
        "principal_id": principal_id,
    }

    return StartupRuntimeKeys(
        projector_key=derive(_PROJECTOR_KEY_DOMAIN, passive_context),
        source_anchor_key=derive(_SOURCE_ANCHOR_KEY_DOMAIN, passive_context),
        disclosure_ledger_key=derive(_DISCLOSURE_LEDGER_KEY_DOMAIN, principal_context),
        audit_journal_key=derive(_AUDIT_JOURNAL_KEY_DOMAIN, principal_context),
        collaboration_key=derive(_COLLABORATION_KEY_DOMAIN, collaboration_context),
    )


async def materialize_startup_config_bindings(
    profile: PrivilegedStartupConfig,
    *,
    master_config_key: bytes,
) -> PrivilegedStartupConfig:
    """Derive selector commitments from authenticated owner-authorized report snapshots."""
    collaboration = profile.collaboration
    keys = derive_startup_runtime_keys(
        master_config_key,
        principal_id=profile.passive.grant.principal_id,
        passive_policy_revision=profile.passive.grant.policy_revision,
        collaboration_policy_revision=(
            None if collaboration is None else collaboration.grant.policy_revision
        ),
    )
    repository = JobRepository(Path(profile.cache_dir))
    projector = PrivilegedAnalysisProjector(keys.projector_key)
    bound_passive: list[StartupAnalysisConfig] = []
    by_raw_key: dict[str, StartupAnalysisConfig] = {}
    dashboard_refs: set[str] = set()

    for analysis in profile.passive.analyses:
        if analysis.report_id is None:
            bound = analysis.model_copy(
                update={
                    "dashboard_analysis_ref": None,
                    "expected_analysis_revision": None,
                }
            )
        else:
            try:
                snapshot = await repository.get_report_snapshot(
                    analysis.raw_key,
                    profile.passive.grant.principal_id,
                    report_id=analysis.report_id,
                )
            except (LookupError, OSError, ValueError) as exc:
                raise StartupConfigError(
                    "startup analysis report is unavailable"
                ) from exc
            report = None if snapshot is None else snapshot[0]
            references = (
                dashboard_join_references(report) if report is not None else None
            )
            if (
                report is None
                or report.id != analysis.report_id
                or report.job_id != analysis.raw_key
                or not is_canonical_report(report)
                or references is None
            ):
                raise StartupConfigError(
                    "startup analysis report is not canonically publishable"
                )
            projected = projector.analysis_ref(
                report,
                analysis_kind=analysis.analysis_kind,
                raw_analysis_key=analysis.raw_key,
            )
            bound = analysis.model_copy(
                update={
                    "dashboard_analysis_ref": references.analysis_ref,
                    "expected_analysis_revision": projected.analysis_revision,
                }
            )
            if references.analysis_ref in dashboard_refs:
                raise StartupConfigError(
                    "startup dashboard analysis references must be unique"
                )
            dashboard_refs.add(references.analysis_ref)
        bound_passive.append(bound)
        by_raw_key[bound.raw_key] = bound

    passive = profile.passive.model_copy(
        update={"analyses": tuple(bound_passive)}
    )
    if collaboration is None:
        materialized_collaboration = None
    else:
        bound_collaboration: list[CollaborationAnalysisConfig] = []
        for analysis in collaboration.analyses:
            passive_analysis = by_raw_key[analysis.raw_key]
            bound_collaboration.append(
                analysis.model_copy(
                    update={
                        "dashboard_analysis_ref": (
                            passive_analysis.dashboard_analysis_ref
                        ),
                        "expected_analysis_revision": (
                            passive_analysis.expected_analysis_revision
                        ),
                    }
                )
            )
        materialized_collaboration = collaboration.model_copy(
            update={"analyses": tuple(bound_collaboration)}
        )
    return PrivilegedStartupConfig.model_validate(
        profile.model_copy(
            update={
                "passive": passive,
                "collaboration": materialized_collaboration,
            }
        ).model_dump(mode="json")
    )


def load_startup_runtime_spec(
    config_path: Path,
    *,
    key_path: Path,
    now_epoch_seconds: int | None = None,
) -> StartupRuntimeSpec:
    """Authenticate, strictly validate, and materialize one privileged startup profile."""
    now = int(time.time()) if now_epoch_seconds is None else now_epoch_seconds
    if (
        isinstance(now, bool)
        or not isinstance(now, int)
        or now < 0
        or now > _MAX_SAFE_EPOCH
    ):
        raise StartupConfigError("startup clock must be a non-negative exact safe integer")

    try:
        master_key_before = load_config_key(key_path)
        payload = load_signed_config(config_path, key_path=key_path)
        master_key_after = load_config_key(key_path)
    except PrivilegedConfigError as exc:
        raise StartupConfigError(str(exc)) from exc
    except ValueError as exc:
        raise StartupConfigError("startup config authentication failed") from exc
    except OSError as exc:
        raise StartupConfigError("startup config could not be read securely") from exc
    except RecursionError as exc:
        raise StartupConfigError("startup config exceeds structural limits") from exc
    if not hmac.compare_digest(master_key_before, master_key_after):
        raise StartupConfigError("startup config key changed during authenticated loading")

    validate_startup_payload_schema_version(payload)
    try:
        profile = PrivilegedStartupConfig.model_validate(payload)
    except ValidationError as exc:
        raise StartupConfigError("startup payload violates the closed runtime schema") from exc

    _validate_current_window(profile, now=now)
    collaboration = profile.collaboration
    return StartupRuntimeSpec(
        schema_version=profile.schema_version,
        cache_dir=Path(profile.cache_dir),
        passive_grant=profile.passive.grant,
        passive_analyses=profile.passive.analyses,
        collaboration_grant=None if collaboration is None else collaboration.grant,
        collaboration_analyses=() if collaboration is None else collaboration.analyses,
        keys=derive_startup_runtime_keys(
            master_key_before,
            principal_id=profile.passive.grant.principal_id,
            passive_policy_revision=profile.passive.grant.policy_revision,
            collaboration_policy_revision=(
                None if collaboration is None else collaboration.grant.policy_revision
            ),
        ),
    )


def _validate_grant_and_bindings(
    *,
    grant: PrivilegedGrant,
    analyses: tuple[StartupAnalysisConfig, ...],
    expected_tier: GrantTier,
    tool_allowlist: frozenset[str],
) -> None:
    if grant.tier is not expected_tier:
        raise ValueError("startup grant tier is invalid for this section")
    if grant.expiry_epoch_seconds > _MAX_SAFE_EPOCH:
        raise ValueError("startup grant expiry exceeds the safe integer range")
    for name, value in (
        ("principal_id", grant.principal_id),
        ("nonce", grant.nonce),
        ("policy_revision", grant.policy_revision),
    ):
        _require_safe_token(value, name=name)

    raw_keys = tuple(analysis.raw_key for analysis in analyses)
    if len(raw_keys) != len(set(raw_keys)):
        raise ValueError("analysis raw keys must be unique")
    if tuple(grant.analysis_ids) != raw_keys:
        raise ValueError("grant analysis_ids must exactly match configured raw keys")
    for raw_key in grant.analysis_ids:
        validate_portable_component(raw_key, label="grant analysis_id")

    tools = tuple(grant.permitted_tools)
    if not tools or len(tools) != len(set(tools)):
        raise ValueError("grant permitted_tools must be a non-empty unique allowlist")
    if any(tool not in tool_allowlist for tool in tools):
        raise ValueError("grant contains a tool outside its tier allowlist")


def _validate_current_window(profile: PrivilegedStartupConfig, *, now: int) -> None:
    if profile.passive.grant.is_expired(now):
        raise StartupConfigError("passive startup grant is expired")
    collaboration = profile.collaboration
    if collaboration is None:
        return
    if collaboration.grant.is_expired(now):
        raise StartupConfigError("collaboration startup grant is expired")
    for analysis in collaboration.analyses:
        for mapping in analysis.local_target_mappings:
            if mapping.issued_at > now:
                raise StartupConfigError("local target mapping is not yet valid")
            if now >= mapping.expires_at:
                raise StartupConfigError("local target mapping is expired")


def _require_safe_token(value: object, *, name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) > 160
        or _SAFE_TOKEN.fullmatch(value) is None
    ):
        raise ValueError(f"{name} is malformed")


def _validate_target_url(value: str) -> str:
    if (
        not value.isascii()
        or value != value.strip()
        or "\\" in value
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
    ):
        raise ValueError("target_url must be canonical printable ASCII")
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError("target_url is malformed") from exc
    if (
        parts.scheme not in {"http", "https"}
        or value.partition(":")[0] != parts.scheme
        or not parts.netloc
        or host is None
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
    ):
        raise ValueError("target_url must be an HTTP(S) URL without userinfo or fragment")
    if parts.netloc != parts.netloc.lower() or "%" in host:
        raise ValueError("target_url authority must be canonical lowercase ASCII")

    default_port = 443 if parts.scheme == "https" else 80
    effective_port = default_port if port is None else port
    authority_host = f"[{host}]" if ":" in host else host
    suffix = parts.netloc[len(authority_host) :]
    if suffix:
        if suffix != f":{effective_port}" or effective_port == default_port:
            raise ValueError("target_url port is non-canonical")
    elif parts.netloc != authority_host:
        raise ValueError("target_url authority is non-canonical")

    query = []
    if parts.query:
        for component in parts.query.split("&"):
            if not component:
                raise ValueError("target_url query is malformed")
            name = component.partition("=")[0]
            query.append(TargetQueryComponent(name=name))
    normalized_path = parts.path or "/"
    try:
        TargetDescriptor(
            scheme=TargetScheme(parts.scheme),
            ascii_host=host,
            effective_port=effective_port,
            normalized_path=normalized_path,
            query=tuple(query),
            target_revision="0" * 64,
        )
    except (ValidationError, ValueError) as exc:
        raise ValueError("target_url components are not canonical") from exc
    return urlunsplit((parts.scheme, parts.netloc, normalized_path, parts.query, ""))
