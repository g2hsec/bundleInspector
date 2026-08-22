"""Shadow-only semantic-authority inventory and SARG materialization contract.

PF-SEMANTIC deliberately does not add another JavaScript analysis pass.  This module accepts only
the raw-free ``SemanticOccurrenceEvidence`` shape already emitted by
``_SemanticEvidenceAnalyzer`` plus a caller-captured completion snapshot.  It never accepts source
text, an IR, an AST node, a binding, or an alias graph, and it is not imported by production
detectors or report paths while the preflight gates remain open.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Literal, Protocol

SEMANTIC_SARG_SCHEMA_REVISION = "semantic-sarg-v1"
SEMANTIC_ANALYZER_AUTHORITY_REVISION = "semantic-evidence-analyzer-v1"

_MAX_CONTRACT_CODE_LENGTH = 128
_MAX_SOURCE_REVISION_LENGTH = 256
_MAX_IJSON_INTEGER = (1 << 53) - 1
_CONTRACT_CODE_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,127}\Z")
_SOURCE_REVISION_PATTERN = re.compile(r"[!-~]{1,256}\Z")
_SUBJECT_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


class AnalyzerAnchorKind(str, Enum):
    """How an executable conformance test locates an analyzer authority anchor."""

    MODULE_SYMBOL = "module_symbol"
    ANALYZER_INIT_PARAMETER = "analyzer_init_parameter"
    ANALYZER_METHOD = "analyzer_method"
    ANALYZER_PROPERTY = "analyzer_property"
    ANALYZER_STATE = "analyzer_state"


class AnalyzerAuthorityFacet(str, Enum):
    """Closed inventory of authority that SARG must consume rather than recreate."""

    SOURCE_BINDING = "source_binding"
    NODE_IDENTITY = "node_identity"
    BINDING_AND_WRITE_INDEX = "binding_and_write_index"
    ALIAS_AND_TERMINAL_USE_PROOF = "alias_and_terminal_use_proof"
    RELATION_WORK_BUDGET = "relation_work_budget"
    INCOMPLETE_TELEMETRY = "incomplete_telemetry"
    ATOMIC_EXHAUSTION = "atomic_exhaustion"
    OCCURRENCE_EVIDENCE_EXPORT = "occurrence_evidence_export"
    LEGACY_SAFE_ROLE_ADAPTER = "legacy_safe_role_adapter"


class SargAuthorityConsumption(str, Enum):
    """The only ways the shadow contract may consume an analyzer facet."""

    AUTHORITY_GATE = "authority_gate"
    OPAQUE_UPSTREAM_PROOF = "opaque_upstream_proof"
    TELEMETRY_ONLY = "telemetry_only"
    TYPED_FACT_SOURCE = "typed_fact_source"
    LEGACY_COMPATIBILITY_ONLY = "legacy_compatibility_only"


@dataclass(frozen=True, slots=True)
class AnalyzerAnchor:
    """One named, executable anchor in ``semantic_evidence``."""

    kind: AnalyzerAnchorKind
    name: str


@dataclass(frozen=True, slots=True)
class AnalyzerAuthorityInventoryItem:
    """One non-reimplemented analyzer authority facet."""

    facet: AnalyzerAuthorityFacet
    consumption: SargAuthorityConsumption
    anchors: tuple[AnalyzerAnchor, ...]
    contract: str
    reexecution_forbidden: Literal[True] = True
    internal_graph_exported: Literal[False] = False


def _anchor(kind: AnalyzerAnchorKind, *names: str) -> tuple[AnalyzerAnchor, ...]:
    return tuple(AnalyzerAnchor(kind=kind, name=name) for name in names)


ANALYZER_AUTHORITY_INVENTORY: tuple[AnalyzerAuthorityInventoryItem, ...] = (
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.SOURCE_BINDING,
        consumption=SargAuthorityConsumption.AUTHORITY_GATE,
        anchors=(
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_INIT_PARAMETER,
                "ir",
                "source_content",
                "analysis_file_hash",
            ),
            *_anchor(AnalyzerAnchorKind.ANALYZER_METHOD, "_validate_authority"),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_STATE,
                "root",
                "coordinate_space",
                "coordinate_length",
                "_coordinate_to_source_index",
                "program_range",
                "nodes_by_source_range",
                "source_ranges",
            ),
            *_anchor(
                AnalyzerAnchorKind.MODULE_SYMBOL,
                "authoritative_ast_source_coordinate_space",
                "SemanticOccurrenceIdentity",
            ),
        ),
        contract=(
            "The caller must carry forward the analyzer's file-hash, coordinate-space, program-"
            "range, and source-range authority result; SARG cannot rebind source bytes."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.NODE_IDENTITY,
        consumption=SargAuthorityConsumption.AUTHORITY_GATE,
        anchors=(
            *_anchor(AnalyzerAnchorKind.ANALYZER_METHOD, "_index_ast"),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_STATE,
                "nodes",
                "nodes_by_id",
                "parents",
                "parent_edges",
                "nodes_by_coordinate_range",
                "literal_nodes_by_key",
                "calls_by_location",
                "literals_by_range",
            ),
            *_anchor(AnalyzerAnchorKind.MODULE_SYMBOL, "_AstParentEdge"),
        ),
        contract=(
            "Object identity, parent uniqueness, and exact coordinate/range identity remain owned "
            "by the analyzer; SARG receives only authenticated occurrence identity."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.BINDING_AND_WRITE_INDEX,
        consumption=SargAuthorityConsumption.OPAQUE_UPSTREAM_PROOF,
        anchors=(
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_METHOD,
                "_index_bindings_and_writes",
                "_index_occurrence_bindings",
                "_binding_at",
            ),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_STATE,
                "bindings",
                "bindings_by_declaration",
                "binding_by_reference",
                "references_by_binding",
                "writes_by_binding",
                "identifier_writes",
                "member_writes",
            ),
            *_anchor(
                AnalyzerAnchorKind.MODULE_SYMBOL,
                "_Binding",
                "_IdentifierWrite",
                "_MemberWrite",
            ),
        ),
        contract=(
            "Scope, declaration, reference, and mutation indexes are opaque prerequisites; no "
            "binding object or write edge crosses the SARG boundary in v1."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.ALIAS_AND_TERMINAL_USE_PROOF,
        consumption=SargAuthorityConsumption.OPAQUE_UPSTREAM_PROOF,
        anchors=(
            *_anchor(AnalyzerAnchorKind.ANALYZER_METHOD, "_prove_binding_uses"),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_STATE,
                "_carrier_proof_cache",
                "bound_invocations_by_argument",
            ),
            *_anchor(
                AnalyzerAnchorKind.MODULE_SYMBOL,
                "_ProofState",
                "_TRANSFORM_ONLY",
                "_RAW_USE",
                "_PROOF_UNKNOWN",
                "_CarrierSlot",
            ),
        ),
        contract=(
            "Alias reachability and all-terminal-use proof stay opaque.  SARG may preserve an "
            "accepted occurrence classification but may not rebuild or export the alias graph."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.RELATION_WORK_BUDGET,
        consumption=SargAuthorityConsumption.AUTHORITY_GATE,
        anchors=(
            *_anchor(AnalyzerAnchorKind.MODULE_SYMBOL, "MAX_SEMANTIC_RELATION_WORK"),
            *_anchor(AnalyzerAnchorKind.ANALYZER_METHOD, "_spend_relation_work"),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_PROPERTY,
                "relation_work",
                "work_exhausted",
            ),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_STATE,
                "_relation_work",
                "_work_exhausted",
            ),
        ),
        contract=(
            "SARG records the already-consumed work count and limit without spending a second "
            "relation-work budget or asserting independent completeness."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.INCOMPLETE_TELEMETRY,
        consumption=SargAuthorityConsumption.TELEMETRY_ONLY,
        anchors=(
            *_anchor(AnalyzerAnchorKind.ANALYZER_INIT_PARAMETER, "analysis_metadata"),
            *_anchor(AnalyzerAnchorKind.ANALYZER_METHOD, "_record_incomplete"),
            *_anchor(AnalyzerAnchorKind.ANALYZER_STATE, "_events"),
        ),
        contract=(
            "Only bounded reason codes are carried forward; partial raw data and source snippets "
            "are never copied into SARG."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.ATOMIC_EXHAUSTION,
        consumption=SargAuthorityConsumption.AUTHORITY_GATE,
        anchors=(
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_METHOD,
                "prepare",
                "analyze",
                "analyze_prepared",
            ),
            *_anchor(
                AnalyzerAnchorKind.ANALYZER_STATE,
                "_evidence",
                "_work_exhausted",
            ),
            *_anchor(
                AnalyzerAnchorKind.MODULE_SYMBOL,
                "semantic_secret_occurrence_decisions",
                "verified_flag_static_evidence",
            ),
        ),
        contract=(
            "Any rejected, partial, exhausted, or otherwise incomplete upstream outcome produces "
            "zero SARG facts; a valid prefix can never escape."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.OCCURRENCE_EVIDENCE_EXPORT,
        consumption=SargAuthorityConsumption.TYPED_FACT_SOURCE,
        anchors=(
            *_anchor(AnalyzerAnchorKind.ANALYZER_METHOD, "_add_evidence"),
            *_anchor(
                AnalyzerAnchorKind.MODULE_SYMBOL,
                "SemanticOccurrenceIdentity",
                "SemanticOccurrenceEvidence",
            ),
        ),
        contract=(
            "Only the closed semantic class and raw-free exact occurrence identity are mapped to "
            "facts.  Internal nodes, values, bindings, and edges remain unexported."
        ),
    ),
    AnalyzerAuthorityInventoryItem(
        facet=AnalyzerAuthorityFacet.LEGACY_SAFE_ROLE_ADAPTER,
        consumption=SargAuthorityConsumption.LEGACY_COMPATIBILITY_ONLY,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "SafeStringRole",
            "collect_safe_string_roles",
        ),
        contract=(
            "SafeStringRole remains a separately inventoried migration adapter and is not treated "
            "as SARG truth or used to manufacture graph edges."
        ),
    ),
)


class AnalyzerOutputSurface(str, Enum):
    """Closed inventory of analyzer-adjacent typed output surfaces relevant to PF-SEMANTIC."""

    OCCURRENCE_EVIDENCE = "occurrence_evidence"
    VERIFIED_FLAG_STATIC_EVIDENCE = "verified_flag_static_evidence"
    SECRET_OCCURRENCE_DECISIONS = "secret_occurrence_decisions"
    CONTEXT_FILTER_DECISIONS = "context_filter_decisions"
    TRUSTED_ROUTE_FINDING_AUTHORITY = "trusted_route_finding_authority"
    LEGACY_SAFE_STRING_ROLE = "legacy_safe_string_role"


class AnalyzerOutputDisposition(str, Enum):
    """Why an existing output is or is not an analyzer-to-SARG fact source."""

    MAPPED_TO_TYPED_FACT = "mapped_to_typed_fact"
    NOT_MAPPED_RAW_BEARING_QUERY = "not_mapped_raw_bearing_query"
    NOT_MAPPED_DOWNSTREAM_DECISION = "not_mapped_downstream_decision"
    NOT_MAPPED_EXTERNAL_AUTHORITY = "not_mapped_external_authority"
    LEGACY_COMPATIBILITY_ONLY = "legacy_compatibility_only"


@dataclass(frozen=True, slots=True)
class AnalyzerOutputInventoryItem:
    """Disposition for one analyzer-adjacent output surface."""

    surface: AnalyzerOutputSurface
    disposition: AnalyzerOutputDisposition
    anchors: tuple[AnalyzerAnchor, ...]
    contract: str


ANALYZER_OUTPUT_INVENTORY: tuple[AnalyzerOutputInventoryItem, ...] = (
    AnalyzerOutputInventoryItem(
        surface=AnalyzerOutputSurface.OCCURRENCE_EVIDENCE,
        disposition=AnalyzerOutputDisposition.MAPPED_TO_TYPED_FACT,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "SemanticOccurrenceIdentity",
            "SemanticOccurrenceEvidence",
        ),
        contract="The sole v1 analyzer-to-SARG fact source; it is closed and raw-free.",
    ),
    AnalyzerOutputInventoryItem(
        surface=AnalyzerOutputSurface.VERIFIED_FLAG_STATIC_EVIDENCE,
        disposition=AnalyzerOutputDisposition.NOT_MAPPED_RAW_BEARING_QUERY,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "VerifiedSDKFlagRead",
            "VerifiedFlagPropertyKey",
            "VerifiedFlagStaticEvidence",
            "verified_flag_static_evidence",
        ),
        contract=(
            "The query carries flag_value/property value and remains detector-local until a "
            "separate raw-free occurrence adapter is designed."
        ),
    ),
    AnalyzerOutputInventoryItem(
        surface=AnalyzerOutputSurface.SECRET_OCCURRENCE_DECISIONS,
        disposition=AnalyzerOutputDisposition.NOT_MAPPED_DOWNSTREAM_DECISION,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "SemanticSecretOccurrenceDecisions",
            "semantic_secret_occurrence_decisions",
        ),
        contract="Suppression/protection decisions consume facts; they are not graph facts.",
    ),
    AnalyzerOutputInventoryItem(
        surface=AnalyzerOutputSurface.CONTEXT_FILTER_DECISIONS,
        disposition=AnalyzerOutputDisposition.NOT_MAPPED_DOWNSTREAM_DECISION,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "SemanticContextFilterDecisions",
        ),
        contract="Aggregate context-filter decisions are downstream results, not SARG facts.",
    ),
    AnalyzerOutputInventoryItem(
        surface=AnalyzerOutputSurface.TRUSTED_ROUTE_FINDING_AUTHORITY,
        disposition=AnalyzerOutputDisposition.NOT_MAPPED_EXTERNAL_AUTHORITY,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "TrustedRouteFindingAuthority",
            "capture_trusted_route_finding_authority",
        ),
        contract="Route catalog authenticity is an external input authority, not an analyzer fact.",
    ),
    AnalyzerOutputInventoryItem(
        surface=AnalyzerOutputSurface.LEGACY_SAFE_STRING_ROLE,
        disposition=AnalyzerOutputDisposition.LEGACY_COMPATIBILITY_ONLY,
        anchors=_anchor(
            AnalyzerAnchorKind.MODULE_SYMBOL,
            "SafeStringRole",
            "collect_safe_string_roles",
        ),
        contract="The migration adapter remains comparable but cannot override SARG conservatism.",
    ),
)


class AnalyzerSemanticClass(str, Enum):
    """Exact closed values currently exported by ``SemanticOccurrenceEvidence``."""

    DECODED_ENDPOINT = "decoded_endpoint"
    CREDENTIAL_ENDPOINT = "credential_endpoint"
    FLAG_SDK_KEY = "flag_sdk_key"


class SargFactType(str, Enum):
    """Fact families exportable from current raw-free analyzer evidence."""

    PROVEN_NON_SECRET_ROLE = "proven_non_secret_role"


class SargProtocolRole(str, Enum):
    """Protocol roles preserved without reinterpreting analyzer classifications."""

    DECODED_ENDPOINT = "decoded_endpoint"
    CREDENTIAL_ENDPOINT = "credential_endpoint"
    FLAG_SDK_KEY = "flag_sdk_key"


class SargNodeKind(str, Enum):
    """Closed node vocabulary from the SARG design; only literal occurrence is exported in v1."""

    LITERAL_OCCURRENCE = "literal_occurrence"
    BINDING = "binding"
    CALL_ARGUMENT = "call_argument"
    RETURN_VALUE = "return_value"
    PROPERTY_ASSIGNMENT = "property_assignment"
    COMPARISON_OPERAND = "comparison_operand"
    SWITCH_DISCRIMINANT = "switch_discriminant"
    SWITCH_CASE = "switch_case"
    COLLECTION_ELEMENT = "collection_element"
    TERMINAL_CONSUMER = "terminal_consumer"


class SargEdgeKind(str, Enum):
    """Closed edge vocabulary reserved for future analyzer-owned typed exports."""

    ASSIGNED_TO = "assigned_to"
    PASSED_AS_ARGUMENT = "passed_as_argument"
    RETURNED_FROM = "returned_from"
    COMPARED_WITH = "compared_with"
    INDEXED_BY = "indexed_by"
    READ_AS_PROPERTY = "read_as_property"
    ESCAPES_TO_UNKNOWN = "escapes_to_unknown"
    TRANSFORMED_BY = "transformed_by"


class SargProofSource(str, Enum):
    """Opaque proof source retained on every v1 fact."""

    SEMANTIC_OCCURRENCE_EVIDENCE = "semantic_occurrence_evidence"


@dataclass(frozen=True, slots=True)
class AnalyzerToSargFactMapping:
    """One total mapping row from a closed analyzer semantic class."""

    analyzer_class: AnalyzerSemanticClass
    fact_type: SargFactType
    protocol_role: SargProtocolRole
    node_kind: SargNodeKind
    proof_source: SargProofSource
    emits_edge: Literal[False] = False


ANALYZER_TO_SARG_FACT_MAPPING: Mapping[AnalyzerSemanticClass, AnalyzerToSargFactMapping] = (
    MappingProxyType(
        {
            semantic_class: AnalyzerToSargFactMapping(
                analyzer_class=semantic_class,
                fact_type=SargFactType.PROVEN_NON_SECRET_ROLE,
                protocol_role=SargProtocolRole(semantic_class.value),
                node_kind=SargNodeKind.LITERAL_OCCURRENCE,
                proof_source=SargProofSource.SEMANTIC_OCCURRENCE_EVIDENCE,
            )
            for semantic_class in AnalyzerSemanticClass
        }
    )
)


class AnalyzerCompletionState(str, Enum):
    """Caller-captured result of the one authoritative analyzer run."""

    COMPLETE = "complete"
    SOURCE_AUTHORITY_REJECTED = "source_authority_rejected"
    PARTIAL_AUTHORITY = "partial_authority"
    RELATION_WORK_EXHAUSTED = "relation_work_exhausted"
    OTHER_INCOMPLETE = "other_incomplete"


class SargMaterializationStatus(str, Enum):
    """Whether the typed view is complete and therefore usable."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True, slots=True)
class AnalyzerAuthoritySnapshot:
    """Raw-free completion envelope captured from one existing analyzer run."""

    source_file_hash: str
    completion: AnalyzerCompletionState
    relation_work: int
    relation_work_limit: int
    incomplete_reasons: tuple[str, ...] = ()
    authority_revision: str = SEMANTIC_ANALYZER_AUTHORITY_REVISION

    def __post_init__(self) -> None:
        _validate_source_revision(self.source_file_hash)
        _validate_relation_budget(self.relation_work, self.relation_work_limit)
        if not isinstance(self.completion, AnalyzerCompletionState):
            raise TypeError("completion_must_be_analyzer_completion_state")
        if self.authority_revision != SEMANTIC_ANALYZER_AUTHORITY_REVISION:
            raise ValueError("unsupported_semantic_authority_revision")
        reasons = _normalize_reason_codes(self.incomplete_reasons)
        object.__setattr__(self, "incomplete_reasons", reasons)
        if self.completion is AnalyzerCompletionState.COMPLETE:
            if reasons:
                raise ValueError("complete_authority_cannot_have_incomplete_reasons")
        elif not reasons:
            raise ValueError("incomplete_authority_requires_reason")
        relation_cap_recorded = "semantic_relation_work_cap" in reasons
        if self.completion is AnalyzerCompletionState.RELATION_WORK_EXHAUSTED:
            if not relation_cap_recorded:
                raise ValueError("relation_exhaustion_requires_cap_reason")
        elif relation_cap_recorded:
            raise ValueError("relation_cap_reason_requires_exhausted_state")


@dataclass(frozen=True, slots=True)
class SargOccurrenceIdentity:
    """Exact raw-free occurrence identity copied from analyzer evidence."""

    file_hash: str
    source_start: int
    source_end: int
    subject_sha256: str

    def __post_init__(self) -> None:
        _validate_source_revision(self.file_hash)
        if type(self.source_start) is not int or type(self.source_end) is not int:
            raise TypeError("occurrence_offsets_must_be_integers")
        if self.source_start < 0 or self.source_end <= self.source_start:
            raise ValueError("occurrence_range_invalid")
        if (
            type(self.subject_sha256) is not str
            or _SUBJECT_SHA256_PATTERN.fullmatch(self.subject_sha256) is None
        ):
            raise ValueError("subject_sha256_invalid")


@dataclass(frozen=True, slots=True)
class SargFact:
    """One immutable, raw-free fact mapped from analyzer occurrence evidence."""

    analyzer_class: AnalyzerSemanticClass
    fact_type: SargFactType
    protocol_role: SargProtocolRole
    node_kind: SargNodeKind
    proof_source: SargProofSource
    identity: SargOccurrenceIdentity

    def __post_init__(self) -> None:
        if not isinstance(self.analyzer_class, AnalyzerSemanticClass):
            raise TypeError("analyzer_class_must_be_closed_enum")
        expected = ANALYZER_TO_SARG_FACT_MAPPING[self.analyzer_class]
        if (
            self.fact_type is not expected.fact_type
            or self.protocol_role is not expected.protocol_role
            or self.node_kind is not expected.node_kind
            or self.proof_source is not expected.proof_source
        ):
            raise ValueError("sarg_fact_mapping_mismatch")
        if not isinstance(self.identity, SargOccurrenceIdentity):
            raise TypeError("identity_must_be_sarg_occurrence_identity")


@dataclass(frozen=True, slots=True)
class SargMaterialization:
    """Atomic typed view of one analyzer outcome; v1 intentionally exports no internal edges."""

    source_file_hash: str
    upstream_completion: AnalyzerCompletionState
    status: SargMaterializationStatus
    relation_work: int
    relation_work_limit: int
    facts: tuple[SargFact, ...]
    incomplete_reasons: tuple[str, ...]
    edges: tuple[()] = ()
    schema_revision: str = SEMANTIC_SARG_SCHEMA_REVISION
    authority_revision: str = SEMANTIC_ANALYZER_AUTHORITY_REVISION

    def __post_init__(self) -> None:
        _validate_source_revision(self.source_file_hash)
        _validate_relation_budget(self.relation_work, self.relation_work_limit)
        if not isinstance(self.upstream_completion, AnalyzerCompletionState):
            raise TypeError("upstream_completion_must_be_analyzer_completion_state")
        if not isinstance(self.status, SargMaterializationStatus):
            raise TypeError("status_must_be_sarg_materialization_status")
        if self.schema_revision != SEMANTIC_SARG_SCHEMA_REVISION:
            raise ValueError("unsupported_semantic_sarg_revision")
        if self.authority_revision != SEMANTIC_ANALYZER_AUTHORITY_REVISION:
            raise ValueError("unsupported_semantic_authority_revision")
        if type(self.facts) is not tuple:
            raise TypeError("sarg_facts_must_be_tuple")
        if type(self.edges) is not tuple:
            raise TypeError("sarg_edges_must_be_tuple")
        if self.edges:
            raise ValueError("semantic_sarg_v1_cannot_export_internal_edges")
        reasons = _normalize_reason_codes(self.incomplete_reasons)
        object.__setattr__(self, "incomplete_reasons", reasons)
        if self.status is SargMaterializationStatus.COMPLETE:
            if self.upstream_completion is not AnalyzerCompletionState.COMPLETE:
                raise ValueError("complete_sarg_requires_complete_upstream")
            if reasons:
                raise ValueError("complete_sarg_cannot_have_incomplete_reasons")
        else:
            if self.facts:
                raise ValueError("incomplete_sarg_must_discard_all_facts")
            if not reasons:
                raise ValueError("incomplete_sarg_requires_reason")
        if any(type(fact) is not SargFact for fact in self.facts):
            raise TypeError("sarg_facts_must_be_typed")
        if any(fact.identity.file_hash != self.source_file_hash for fact in self.facts):
            raise ValueError("sarg_fact_source_revision_mismatch")
        canonical = tuple(sorted(self.facts, key=_fact_sort_key))
        if canonical != self.facts or len(set(self.facts)) != len(self.facts):
            raise ValueError("sarg_facts_must_be_unique_and_canonical")


class _AnalyzerIdentityLike(Protocol):
    file_hash: str
    source_start: int
    source_end: int
    subject_sha256: str


class _AnalyzerEvidenceLike(Protocol):
    semantic_class: str
    identity: _AnalyzerIdentityLike


class _MaterializationInputError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _validate_source_revision(value: object) -> None:
    if type(value) is not str or _SOURCE_REVISION_PATTERN.fullmatch(value) is None:
        raise ValueError("source_file_hash_invalid")


def _validate_relation_budget(work: object, limit: object) -> None:
    if type(work) is not int or type(limit) is not int:
        raise TypeError("relation_budget_values_must_be_integers")
    if work < 0 or limit < 0 or work > limit or limit > _MAX_IJSON_INTEGER:
        raise ValueError("relation_budget_state_invalid")


def _normalize_reason_codes(reasons: object) -> tuple[str, ...]:
    if type(reasons) is not tuple:
        raise TypeError("incomplete_reasons_must_be_tuple")
    normalized: set[str] = set()
    for reason in reasons:
        if (
            type(reason) is not str
            or len(reason) > _MAX_CONTRACT_CODE_LENGTH
            or _CONTRACT_CODE_PATTERN.fullmatch(reason) is None
        ):
            raise ValueError("incomplete_reason_code_invalid")
        normalized.add(reason)
    return tuple(sorted(normalized))


def _fact_sort_key(fact: SargFact) -> tuple[str, int, int, str, str]:
    identity = fact.identity
    return (
        identity.file_hash,
        identity.source_start,
        identity.source_end,
        identity.subject_sha256,
        fact.analyzer_class.value,
    )


def _incomplete_materialization(
    authority: AnalyzerAuthoritySnapshot,
    reasons: tuple[str, ...],
) -> SargMaterialization:
    return SargMaterialization(
        source_file_hash=authority.source_file_hash,
        upstream_completion=authority.completion,
        status=SargMaterializationStatus.INCOMPLETE,
        relation_work=authority.relation_work,
        relation_work_limit=authority.relation_work_limit,
        facts=(),
        incomplete_reasons=reasons,
    )


def _identity_from_evidence(
    evidence: _AnalyzerEvidenceLike,
    source_file_hash: str,
) -> SargOccurrenceIdentity:
    try:
        identity = evidence.identity
        materialized = SargOccurrenceIdentity(
            file_hash=identity.file_hash,
            source_start=identity.source_start,
            source_end=identity.source_end,
            subject_sha256=identity.subject_sha256,
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise _MaterializationInputError("sarg_occurrence_identity_invalid") from exc
    if materialized.file_hash != source_file_hash:
        raise _MaterializationInputError("sarg_source_revision_mismatch")
    return materialized


def _fact_from_evidence(
    evidence: _AnalyzerEvidenceLike,
    source_file_hash: str,
) -> SargFact:
    try:
        analyzer_class = AnalyzerSemanticClass(evidence.semantic_class)
    except (AttributeError, TypeError, ValueError) as exc:
        raise _MaterializationInputError("unsupported_analyzer_semantic_class") from exc
    identity = _identity_from_evidence(evidence, source_file_hash)
    mapping = ANALYZER_TO_SARG_FACT_MAPPING[analyzer_class]
    return SargFact(
        analyzer_class=analyzer_class,
        fact_type=mapping.fact_type,
        protocol_role=mapping.protocol_role,
        node_kind=mapping.node_kind,
        proof_source=mapping.proof_source,
        identity=identity,
    )


def materialize_analyzer_evidence(
    *,
    authority: AnalyzerAuthoritySnapshot,
    evidence: Collection[_AnalyzerEvidenceLike],
) -> SargMaterialization:
    """Map one complete analyzer result without source access or semantic re-analysis.

    The function is intentionally atomic.  It does not inspect ``evidence`` at all when upstream
    authority is incomplete.  For a nominally complete outcome, any malformed/unknown item,
    mixed source revision, or conflicting role invalidates the entire materialization and yields
    zero facts.
    """

    if not isinstance(authority, AnalyzerAuthoritySnapshot):
        raise TypeError("authority_must_be_analyzer_snapshot")
    if authority.completion is not AnalyzerCompletionState.COMPLETE:
        return _incomplete_materialization(authority, authority.incomplete_reasons)

    facts_by_key: dict[tuple[AnalyzerSemanticClass, SargOccurrenceIdentity], SargFact] = {}
    role_by_identity: dict[SargOccurrenceIdentity, AnalyzerSemanticClass] = {}
    try:
        for occurrence in evidence:
            fact = _fact_from_evidence(occurrence, authority.source_file_hash)
            previous_role = role_by_identity.get(fact.identity)
            if previous_role is not None and previous_role is not fact.analyzer_class:
                raise _MaterializationInputError("sarg_occurrence_role_conflict")
            role_by_identity[fact.identity] = fact.analyzer_class
            facts_by_key[(fact.analyzer_class, fact.identity)] = fact
    except _MaterializationInputError as exc:
        return _incomplete_materialization(authority, (exc.reason,))
    except Exception:
        return _incomplete_materialization(authority, ("sarg_evidence_iteration_failed",))

    facts = tuple(sorted(facts_by_key.values(), key=_fact_sort_key))
    return SargMaterialization(
        source_file_hash=authority.source_file_hash,
        upstream_completion=authority.completion,
        status=SargMaterializationStatus.COMPLETE,
        relation_work=authority.relation_work,
        relation_work_limit=authority.relation_work_limit,
        facts=facts,
        incomplete_reasons=(),
    )


__all__ = [
    "ANALYZER_AUTHORITY_INVENTORY",
    "ANALYZER_OUTPUT_INVENTORY",
    "ANALYZER_TO_SARG_FACT_MAPPING",
    "SEMANTIC_ANALYZER_AUTHORITY_REVISION",
    "SEMANTIC_SARG_SCHEMA_REVISION",
    "AnalyzerAnchor",
    "AnalyzerAnchorKind",
    "AnalyzerAuthorityFacet",
    "AnalyzerAuthorityInventoryItem",
    "AnalyzerAuthoritySnapshot",
    "AnalyzerCompletionState",
    "AnalyzerOutputDisposition",
    "AnalyzerOutputInventoryItem",
    "AnalyzerOutputSurface",
    "AnalyzerSemanticClass",
    "AnalyzerToSargFactMapping",
    "SargAuthorityConsumption",
    "SargEdgeKind",
    "SargFact",
    "SargFactType",
    "SargMaterialization",
    "SargMaterializationStatus",
    "SargNodeKind",
    "SargOccurrenceIdentity",
    "SargProofSource",
    "SargProtocolRole",
    "materialize_analyzer_evidence",
]
