from __future__ import annotations

import dis
import inspect
from dataclasses import FrozenInstanceError, asdict, dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast, get_args, get_type_hints

import pytest

from bundleInspector.core import semantic_sarg
from bundleInspector.core.semantic_sarg import (
    ANALYZER_AUTHORITY_INVENTORY,
    ANALYZER_OUTPUT_INVENTORY,
    ANALYZER_TO_SARG_FACT_MAPPING,
    SEMANTIC_ANALYZER_AUTHORITY_REVISION,
    SEMANTIC_SARG_SCHEMA_REVISION,
    AnalyzerAnchor,
    AnalyzerAnchorKind,
    AnalyzerAuthorityFacet,
    AnalyzerAuthoritySnapshot,
    AnalyzerCompletionState,
    AnalyzerOutputDisposition,
    AnalyzerOutputSurface,
    AnalyzerSemanticClass,
    SargEdgeKind,
    SargFact,
    SargFactType,
    SargMaterialization,
    SargMaterializationStatus,
    SargNodeKind,
    SargOccurrenceIdentity,
    SargProofSource,
    SargProtocolRole,
    materialize_analyzer_evidence,
)
from bundleInspector.rules import semantic_evidence

_FILE_HASH = "semantic-evidence-hash"
_OTHER_FILE_HASH = "other-semantic-evidence-hash"
_RELATION_LIMIT = semantic_evidence.MAX_SEMANTIC_RELATION_WORK


@dataclass(frozen=True, slots=True)
class _EvidenceLike:
    semantic_class: object
    identity: object


class _ExplodingEvidence:
    def __iter__(self) -> Any:
        raise AssertionError("incomplete authority must not inspect evidence")


class _PrefixThenFailure:
    def __init__(self, prefix: object) -> None:
        self.prefix = prefix

    def __iter__(self) -> Any:
        yield self.prefix
        raise RuntimeError("synthetic iterator failure")


def _authority(
    *,
    completion: AnalyzerCompletionState = AnalyzerCompletionState.COMPLETE,
    relation_work: int = 17,
    relation_work_limit: int = _RELATION_LIMIT,
    reasons: tuple[str, ...] = (),
    source_file_hash: str = _FILE_HASH,
) -> AnalyzerAuthoritySnapshot:
    return AnalyzerAuthoritySnapshot(
        source_file_hash=source_file_hash,
        completion=completion,
        relation_work=relation_work,
        relation_work_limit=relation_work_limit,
        incomplete_reasons=reasons,
    )


def _identity(
    start: int,
    *,
    file_hash: str = _FILE_HASH,
    digest_character: str = "a",
) -> semantic_evidence.SemanticOccurrenceIdentity:
    return semantic_evidence.SemanticOccurrenceIdentity(
        file_hash=file_hash,
        source_start=start,
        source_end=start + 4,
        subject_sha256=digest_character * 64,
    )


def _evidence(
    semantic_class: AnalyzerSemanticClass,
    start: int,
    *,
    file_hash: str = _FILE_HASH,
    digest_character: str = "a",
) -> semantic_evidence.SemanticOccurrenceEvidence:
    return semantic_evidence.SemanticOccurrenceEvidence(
        semantic_class=cast(Any, semantic_class.value),
        identity=_identity(
            start,
            file_hash=file_hash,
            digest_character=digest_character,
        ),
    )


def _sarg_identity(
    start: int,
    *,
    file_hash: str = _FILE_HASH,
    digest_character: str = "a",
) -> SargOccurrenceIdentity:
    return SargOccurrenceIdentity(
        file_hash=file_hash,
        source_start=start,
        source_end=start + 4,
        subject_sha256=digest_character * 64,
    )


def _sarg_fact(
    semantic_class: AnalyzerSemanticClass,
    start: int,
    *,
    file_hash: str = _FILE_HASH,
    digest_character: str = "a",
) -> SargFact:
    mapping = ANALYZER_TO_SARG_FACT_MAPPING[semantic_class]
    return SargFact(
        analyzer_class=semantic_class,
        fact_type=mapping.fact_type,
        protocol_role=mapping.protocol_role,
        node_kind=mapping.node_kind,
        proof_source=mapping.proof_source,
        identity=_sarg_identity(
            start,
            file_hash=file_hash,
            digest_character=digest_character,
        ),
    )


def _complete_materialization(*facts: SargFact) -> SargMaterialization:
    return SargMaterialization(
        source_file_hash=_FILE_HASH,
        upstream_completion=AnalyzerCompletionState.COMPLETE,
        status=SargMaterializationStatus.COMPLETE,
        relation_work=17,
        relation_work_limit=_RELATION_LIMIT,
        facts=tuple(facts),
        incomplete_reasons=(),
    )


def _analyzer_init_state_names() -> set[str]:
    return {
        str(instruction.argval)
        for instruction in dis.get_instructions(
            semantic_evidence._SemanticEvidenceAnalyzer.__init__
        )
        if instruction.opname == "STORE_ATTR"
    }


def _assert_anchor_resolves(anchor: AnalyzerAnchor, state_names: set[str]) -> None:
    analyzer_type = semantic_evidence._SemanticEvidenceAnalyzer
    if anchor.kind is AnalyzerAnchorKind.MODULE_SYMBOL:
        assert hasattr(semantic_evidence, anchor.name), anchor
    elif anchor.kind is AnalyzerAnchorKind.ANALYZER_INIT_PARAMETER:
        assert anchor.name in inspect.signature(analyzer_type).parameters, anchor
    elif anchor.kind is AnalyzerAnchorKind.ANALYZER_METHOD:
        assert callable(inspect.getattr_static(analyzer_type, anchor.name)), anchor
    elif anchor.kind is AnalyzerAnchorKind.ANALYZER_PROPERTY:
        assert isinstance(inspect.getattr_static(analyzer_type, anchor.name), property), anchor
    else:
        assert anchor.kind is AnalyzerAnchorKind.ANALYZER_STATE
        assert anchor.name in state_names, anchor


def test_authority_inventory_is_total_unique_and_resolves_against_live_analyzer() -> None:
    assert tuple(item.facet for item in ANALYZER_AUTHORITY_INVENTORY) == tuple(
        AnalyzerAuthorityFacet
    )
    assert len({item.facet for item in ANALYZER_AUTHORITY_INVENTORY}) == len(
        ANALYZER_AUTHORITY_INVENTORY
    )
    state_names = _analyzer_init_state_names()
    for item in ANALYZER_AUTHORITY_INVENTORY:
        assert item.anchors
        assert item.contract
        assert item.reexecution_forbidden is True
        assert item.internal_graph_exported is False
        for anchor in item.anchors:
            _assert_anchor_resolves(anchor, state_names)


def test_output_inventory_is_total_and_only_raw_free_occurrences_are_mapped() -> None:
    assert tuple(item.surface for item in ANALYZER_OUTPUT_INVENTORY) == tuple(AnalyzerOutputSurface)
    mapped = [
        item
        for item in ANALYZER_OUTPUT_INVENTORY
        if item.disposition is AnalyzerOutputDisposition.MAPPED_TO_TYPED_FACT
    ]
    assert [item.surface for item in mapped] == [AnalyzerOutputSurface.OCCURRENCE_EVIDENCE]
    state_names = _analyzer_init_state_names()
    for item in ANALYZER_OUTPUT_INVENTORY:
        assert item.anchors
        assert item.contract
        for anchor in item.anchors:
            _assert_anchor_resolves(anchor, state_names)


def test_fact_mapping_exactly_covers_live_analyzer_literal_contract() -> None:
    annotation = get_type_hints(
        semantic_evidence.SemanticOccurrenceEvidence,
        include_extras=True,
    )["semantic_class"]
    live_classes = set(get_args(annotation))

    assert live_classes == {semantic_class.value for semantic_class in AnalyzerSemanticClass}
    assert set(ANALYZER_TO_SARG_FACT_MAPPING) == set(AnalyzerSemanticClass)
    assert type(ANALYZER_TO_SARG_FACT_MAPPING) is type(MappingProxyType({}))
    for semantic_class, mapping in ANALYZER_TO_SARG_FACT_MAPPING.items():
        assert mapping.analyzer_class is semantic_class
        assert mapping.fact_type is SargFactType.PROVEN_NON_SECRET_ROLE
        assert mapping.protocol_role.value == semantic_class.value
        assert mapping.node_kind is SargNodeKind.LITERAL_OCCURRENCE
        assert mapping.proof_source is SargProofSource.SEMANTIC_OCCURRENCE_EVIDENCE
        assert mapping.emits_edge is False


def test_sarg_vocabulary_matches_design_but_v1_mapping_exports_no_internal_edge() -> None:
    assert {kind.value for kind in SargNodeKind} == {
        "literal_occurrence",
        "binding",
        "call_argument",
        "return_value",
        "property_assignment",
        "comparison_operand",
        "switch_discriminant",
        "switch_case",
        "collection_element",
        "terminal_consumer",
    }
    assert {kind.value for kind in SargEdgeKind} == {
        "assigned_to",
        "passed_as_argument",
        "returned_from",
        "compared_with",
        "indexed_by",
        "read_as_property",
        "escapes_to_unknown",
        "transformed_by",
    }
    assert all(not mapping.emits_edge for mapping in ANALYZER_TO_SARG_FACT_MAPPING.values())


def test_production_seam_has_no_second_parser_ir_or_alias_engine_or_report_consumer() -> None:
    assert set(inspect.signature(materialize_analyzer_evidence).parameters) == {
        "authority",
        "evidence",
    }
    forbidden_runtime_names = {
        "IntermediateRepresentation",
        "_SemanticEvidenceAnalyzer",
        "_binding_at",
        "_prove_binding_uses",
        "ast",
        "build_ir",
        "parse_js",
        "raw_ast",
        "source_content",
        "tree_sitter",
    }
    local_functions = [
        value
        for value in vars(semantic_sarg).values()
        if inspect.isfunction(value) and value.__module__ == semantic_sarg.__name__
    ]
    referenced_runtime_names = {
        name for function in local_functions for name in function.__code__.co_names
    }
    assert referenced_runtime_names.isdisjoint(forbidden_runtime_names)

    contract_path = Path(cast(str, semantic_sarg.__file__)).resolve()
    package_root = contract_path.parents[1]
    consumers = []
    for path in package_root.rglob("*.py"):
        if path == contract_path:
            continue
        if "semantic_sarg" in path.read_text(encoding="utf-8"):
            consumers.append(path.relative_to(package_root).as_posix())
    # The rules seam is the sole authority producer. The asset worker and orchestrator may carry
    # its ephemeral raw-free result; report finalization, storage, detectors, reporters, and
    # projectors must remain absent. FIX-R4T2 (R4-04): `core/virtual_source_work.py` is the asset
    # worker's per-original-source item; it carries that result to its script's item, unchanged.
    assert sorted(consumers) == [
        "core/asset_analysis.py",
        "core/asset_analyzer.py",
        "core/flag_proof_shadow.py",
        "core/orchestrator.py",
        "core/projection_contract.py",
        "core/resume_checkpoint.py",
        "core/secret_identity.py",
        "core/secret_proof_shadow.py",
        "core/secret_shadow_dual_write.py",
        "core/secret_suppression_canary.py",
        "core/virtual_source_work.py",
        "rules/base.py",
        "rules/semantic_evidence.py",
    ]


def test_all_live_semantic_classes_materialize_as_raw_free_canonical_facts() -> None:
    occurrences = [
        _evidence(AnalyzerSemanticClass.FLAG_SDK_KEY, 30, digest_character="c"),
        _evidence(AnalyzerSemanticClass.DECODED_ENDPOINT, 10, digest_character="a"),
        _evidence(AnalyzerSemanticClass.CREDENTIAL_ENDPOINT, 20, digest_character="b"),
        _evidence(AnalyzerSemanticClass.DECODED_ENDPOINT, 10, digest_character="a"),
    ]

    materialized = materialize_analyzer_evidence(
        authority=_authority(),
        evidence=occurrences,
    )

    assert materialized.schema_revision == SEMANTIC_SARG_SCHEMA_REVISION
    assert materialized.authority_revision == SEMANTIC_ANALYZER_AUTHORITY_REVISION
    assert materialized.status is SargMaterializationStatus.COMPLETE
    assert materialized.upstream_completion is AnalyzerCompletionState.COMPLETE
    assert materialized.relation_work == 17
    assert materialized.relation_work_limit == _RELATION_LIMIT
    assert materialized.incomplete_reasons == ()
    assert materialized.edges == ()
    assert [fact.identity.source_start for fact in materialized.facts] == [10, 20, 30]
    assert [fact.analyzer_class for fact in materialized.facts] == [
        AnalyzerSemanticClass.DECODED_ENDPOINT,
        AnalyzerSemanticClass.CREDENTIAL_ENDPOINT,
        AnalyzerSemanticClass.FLAG_SDK_KEY,
    ]
    assert all(
        fact.identity.file_hash == _FILE_HASH
        and fact.fact_type is SargFactType.PROVEN_NON_SECRET_ROLE
        and fact.node_kind is SargNodeKind.LITERAL_OCCURRENCE
        for fact in materialized.facts
    )


def test_empty_complete_analyzer_result_is_complete_empty_sarg() -> None:
    materialized = materialize_analyzer_evidence(authority=_authority(), evidence=())

    assert materialized.status is SargMaterializationStatus.COMPLETE
    assert materialized.facts == ()
    assert materialized.edges == ()


@pytest.mark.parametrize(
    ("completion", "reasons"),
    (
        (AnalyzerCompletionState.SOURCE_AUTHORITY_REJECTED, ("file_hash_mismatch",)),
        (AnalyzerCompletionState.PARTIAL_AUTHORITY, ("partial_ast_authority",)),
        (
            AnalyzerCompletionState.RELATION_WORK_EXHAUSTED,
            ("semantic_relation_work_cap",),
        ),
        (AnalyzerCompletionState.OTHER_INCOMPLETE, ("resolve_depth_cap",)),
    ),
)
def test_every_incomplete_upstream_state_is_atomic_and_does_not_touch_evidence(
    completion: AnalyzerCompletionState,
    reasons: tuple[str, ...],
) -> None:
    materialized = materialize_analyzer_evidence(
        authority=_authority(completion=completion, reasons=reasons),
        evidence=cast(Any, _ExplodingEvidence()),
    )

    assert materialized.status is SargMaterializationStatus.INCOMPLETE
    assert materialized.upstream_completion is completion
    assert materialized.facts == ()
    assert materialized.edges == ()
    assert materialized.incomplete_reasons == reasons


@pytest.mark.parametrize(
    ("bad_evidence", "reason"),
    (
        (
            _EvidenceLike(semantic_class="future_semantic_class", identity=_identity(1)),
            "unsupported_analyzer_semantic_class",
        ),
        (
            _EvidenceLike(
                semantic_class=AnalyzerSemanticClass.DECODED_ENDPOINT.value,
                identity=object(),
            ),
            "sarg_occurrence_identity_invalid",
        ),
        (
            _evidence(
                AnalyzerSemanticClass.DECODED_ENDPOINT,
                1,
                file_hash=_OTHER_FILE_HASH,
            ),
            "sarg_source_revision_mismatch",
        ),
    ),
)
def test_one_invalid_item_discards_a_preceding_valid_prefix(
    bad_evidence: object,
    reason: str,
) -> None:
    prefix = _evidence(AnalyzerSemanticClass.FLAG_SDK_KEY, 10)

    materialized = materialize_analyzer_evidence(
        authority=_authority(),
        evidence=cast(Any, [prefix, bad_evidence]),
    )

    assert materialized.status is SargMaterializationStatus.INCOMPLETE
    assert materialized.facts == ()
    assert materialized.incomplete_reasons == (reason,)


def test_conflicting_roles_for_one_occurrence_discard_all_facts() -> None:
    identity = _identity(7)
    evidence = [
        semantic_evidence.SemanticOccurrenceEvidence(
            semantic_class="decoded_endpoint",
            identity=identity,
        ),
        semantic_evidence.SemanticOccurrenceEvidence(
            semantic_class="credential_endpoint",
            identity=identity,
        ),
    ]

    materialized = materialize_analyzer_evidence(
        authority=_authority(),
        evidence=evidence,
    )

    assert materialized.status is SargMaterializationStatus.INCOMPLETE
    assert materialized.facts == ()
    assert materialized.incomplete_reasons == ("sarg_occurrence_role_conflict",)


def test_iterator_failure_after_valid_prefix_is_atomic() -> None:
    prefix = _evidence(AnalyzerSemanticClass.DECODED_ENDPOINT, 1)

    materialized = materialize_analyzer_evidence(
        authority=_authority(),
        evidence=cast(Any, _PrefixThenFailure(prefix)),
    )

    assert materialized.status is SargMaterializationStatus.INCOMPLETE
    assert materialized.facts == ()
    assert materialized.incomplete_reasons == ("sarg_evidence_iteration_failed",)


def test_materializer_requires_typed_authority_snapshot() -> None:
    with pytest.raises(TypeError, match="authority_must_be_analyzer_snapshot"):
        materialize_analyzer_evidence(authority=cast(Any, object()), evidence=())


@pytest.mark.parametrize(
    ("updates", "error"),
    (
        ({"source_file_hash": ""}, "source_file_hash_invalid"),
        ({"source_file_hash": "hash with spaces"}, "source_file_hash_invalid"),
        ({"completion": "complete"}, "completion_must_be_analyzer_completion_state"),
        (
            {"authority_revision": "future-authority"},
            "unsupported_semantic_authority_revision",
        ),
        ({"relation_work": True}, "relation_budget_values_must_be_integers"),
        ({"relation_work_limit": 1.0}, "relation_budget_values_must_be_integers"),
        ({"relation_work": -1}, "relation_budget_state_invalid"),
        (
            {"relation_work": 18, "relation_work_limit": 17},
            "relation_budget_state_invalid",
        ),
        (
            {"relation_work_limit": (1 << 53)},
            "relation_budget_state_invalid",
        ),
        (
            {"incomplete_reasons": ("unexpected_reason",)},
            "complete_authority_cannot_have_incomplete_reasons",
        ),
        (
            {
                "completion": AnalyzerCompletionState.OTHER_INCOMPLETE,
                "incomplete_reasons": (),
            },
            "incomplete_authority_requires_reason",
        ),
        (
            {
                "completion": AnalyzerCompletionState.RELATION_WORK_EXHAUSTED,
                "incomplete_reasons": ("other_cap",),
            },
            "relation_exhaustion_requires_cap_reason",
        ),
        (
            {
                "completion": AnalyzerCompletionState.OTHER_INCOMPLETE,
                "incomplete_reasons": ("semantic_relation_work_cap",),
            },
            "relation_cap_reason_requires_exhausted_state",
        ),
        ({"incomplete_reasons": cast(Any, [])}, "incomplete_reasons_must_be_tuple"),
        ({"incomplete_reasons": ("raw reason",)}, "incomplete_reason_code_invalid"),
        ({"incomplete_reasons": ("a" * 129,)}, "incomplete_reason_code_invalid"),
    ),
)
def test_authority_snapshot_rejects_inconsistent_or_raw_bearing_state(
    updates: dict[str, object],
    error: str,
) -> None:
    payload: dict[str, object] = {
        "source_file_hash": _FILE_HASH,
        "completion": AnalyzerCompletionState.COMPLETE,
        "relation_work": 17,
        "relation_work_limit": _RELATION_LIMIT,
        "incomplete_reasons": (),
    }
    payload.update(updates)

    with pytest.raises((TypeError, ValueError), match=error):
        AnalyzerAuthoritySnapshot(**cast(Any, payload))


def test_incomplete_reason_codes_are_deduplicated_and_canonical() -> None:
    snapshot = _authority(
        completion=AnalyzerCompletionState.OTHER_INCOMPLETE,
        reasons=("z_reason", "a_reason", "z_reason"),
    )

    assert snapshot.incomplete_reasons == ("a_reason", "z_reason")


@pytest.mark.parametrize(
    ("updates", "error"),
    (
        ({"file_hash": ""}, "source_file_hash_invalid"),
        ({"source_start": True}, "occurrence_offsets_must_be_integers"),
        ({"source_end": 1.0}, "occurrence_offsets_must_be_integers"),
        ({"source_start": -1}, "occurrence_range_invalid"),
        ({"source_start": 4, "source_end": 4}, "occurrence_range_invalid"),
        ({"subject_sha256": "A" * 64}, "subject_sha256_invalid"),
        ({"subject_sha256": "a" * 63}, "subject_sha256_invalid"),
    ),
)
def test_occurrence_identity_is_strict_raw_free_and_range_bound(
    updates: dict[str, object],
    error: str,
) -> None:
    payload: dict[str, object] = {
        "file_hash": _FILE_HASH,
        "source_start": 1,
        "source_end": 5,
        "subject_sha256": "a" * 64,
    }
    payload.update(updates)

    with pytest.raises((TypeError, ValueError), match=error):
        SargOccurrenceIdentity(**cast(Any, payload))


def test_fact_constructor_cannot_bypass_closed_mapping() -> None:
    valid = _sarg_fact(AnalyzerSemanticClass.DECODED_ENDPOINT, 1)

    with pytest.raises(TypeError, match="analyzer_class_must_be_closed_enum"):
        replace(valid, analyzer_class=cast(Any, "decoded_endpoint"))
    with pytest.raises(ValueError, match="sarg_fact_mapping_mismatch"):
        replace(valid, protocol_role=SargProtocolRole.FLAG_SDK_KEY)
    with pytest.raises(TypeError, match="identity_must_be_sarg_occurrence_identity"):
        replace(valid, identity=cast(Any, object()))


@pytest.mark.parametrize(
    ("updates", "error"),
    (
        (
            {"upstream_completion": "complete"},
            "upstream_completion_must_be_analyzer_completion_state",
        ),
        ({"status": "complete"}, "status_must_be_sarg_materialization_status"),
        ({"schema_revision": "future-sarg"}, "unsupported_semantic_sarg_revision"),
        (
            {"authority_revision": "future-authority"},
            "unsupported_semantic_authority_revision",
        ),
        ({"facts": cast(Any, [])}, "sarg_facts_must_be_tuple"),
        ({"edges": cast(Any, [])}, "sarg_edges_must_be_tuple"),
        ({"edges": cast(Any, ("invented-edge",))}, "cannot_export_internal_edges"),
        (
            {
                "upstream_completion": AnalyzerCompletionState.OTHER_INCOMPLETE,
            },
            "complete_sarg_requires_complete_upstream",
        ),
        (
            {"incomplete_reasons": ("unexpected_reason",)},
            "complete_sarg_cannot_have_incomplete_reasons",
        ),
        (
            {
                "status": SargMaterializationStatus.INCOMPLETE,
                "incomplete_reasons": ("mapping_failed",),
            },
            "incomplete_sarg_must_discard_all_facts",
        ),
        (
            {
                "status": SargMaterializationStatus.INCOMPLETE,
                "facts": (),
            },
            "incomplete_sarg_requires_reason",
        ),
        ({"facts": cast(Any, (object(),))}, "sarg_facts_must_be_typed"),
        (
            {
                "facts": (
                    _sarg_fact(
                        AnalyzerSemanticClass.DECODED_ENDPOINT,
                        1,
                        file_hash=_OTHER_FILE_HASH,
                    ),
                )
            },
            "sarg_fact_source_revision_mismatch",
        ),
        (
            {
                "facts": (
                    _sarg_fact(AnalyzerSemanticClass.FLAG_SDK_KEY, 20, digest_character="b"),
                    _sarg_fact(AnalyzerSemanticClass.DECODED_ENDPOINT, 10),
                )
            },
            "sarg_facts_must_be_unique_and_canonical",
        ),
        (
            {
                "facts": (
                    _sarg_fact(AnalyzerSemanticClass.DECODED_ENDPOINT, 10),
                    _sarg_fact(AnalyzerSemanticClass.DECODED_ENDPOINT, 10),
                )
            },
            "sarg_facts_must_be_unique_and_canonical",
        ),
    ),
)
def test_materialization_constructor_enforces_atomic_closed_contract(
    updates: dict[str, object],
    error: str,
) -> None:
    fact = _sarg_fact(AnalyzerSemanticClass.DECODED_ENDPOINT, 1)
    payload: dict[str, object] = {
        "source_file_hash": _FILE_HASH,
        "upstream_completion": AnalyzerCompletionState.COMPLETE,
        "status": SargMaterializationStatus.COMPLETE,
        "relation_work": 17,
        "relation_work_limit": _RELATION_LIMIT,
        "facts": (fact,),
        "incomplete_reasons": (),
    }
    payload.update(updates)

    with pytest.raises((TypeError, ValueError), match=error):
        SargMaterialization(**cast(Any, payload))


def test_materialization_and_nested_facts_are_frozen_and_raw_free() -> None:
    raw_secret = "do-not-export-this-secret-value"
    materialized = materialize_analyzer_evidence(
        authority=_authority(),
        evidence=(_evidence(AnalyzerSemanticClass.DECODED_ENDPOINT, 1),),
    )

    with pytest.raises(FrozenInstanceError):
        materialized.status = SargMaterializationStatus.INCOMPLETE  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        materialized.facts[0].identity.source_start = 0  # type: ignore[misc]

    assert set(SargOccurrenceIdentity.__dataclass_fields__) == {
        "file_hash",
        "source_start",
        "source_end",
        "subject_sha256",
    }
    assert set(SargFact.__dataclass_fields__) == {
        "analyzer_class",
        "fact_type",
        "protocol_role",
        "node_kind",
        "proof_source",
        "identity",
    }
    assert raw_secret not in repr(asdict(materialized))


def test_manual_complete_materialization_accepts_only_canonical_fact_order() -> None:
    first = _sarg_fact(AnalyzerSemanticClass.DECODED_ENDPOINT, 1)
    second = _sarg_fact(
        AnalyzerSemanticClass.FLAG_SDK_KEY,
        5,
        digest_character="b",
    )

    materialized = _complete_materialization(first, second)

    assert materialized.facts == (first, second)
    assert materialized.edges == ()
