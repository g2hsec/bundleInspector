"""Closed, source-neutral static facts in the authenticated parse-cache envelope.

No validity verdict, authority projection, context, Finding or grant is a fact.
Current source identities are rebound only after the caller's native authority
checks. The envelope belongs to a distinct backend and is never a parser result.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection
from dataclasses import dataclass, fields, replace
from typing import TYPE_CHECKING, Literal, TypeVar, cast

from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage.models import DecodedSourceSpan
from bundleInspector.storage.parse_cache import ParseCacheIdentity

if TYPE_CHECKING:
    from bundleInspector.rules.detectors.public_config import (
        StaticAtobCandidate,
        StaticStringCandidate,
        _NoNormalCompletionBarrier,
    )

STATIC_CACHE_BACKEND = "bundleinspector-static-facts-v1"
STATIC_FACTS_SCHEMA = 1
_MAX_FACT_ITEMS = 100_000
_CandidateT = TypeVar("_CandidateT", "StaticStringCandidate", "StaticAtobCandidate")


@dataclass(frozen=True, slots=True)
class StaticAnalysisFacts:
    candidates: tuple[StaticStringCandidate, ...]
    atob_candidates: tuple[StaticAtobCandidate, ...]
    blocked_atob_expression_ranges: tuple[tuple[int, int], ...]
    no_normal_completion_expression_ranges: tuple[tuple[int, int], ...]
    no_normal_completion_barriers: tuple[_NoNormalCompletionBarrier, ...]
    caller_neutral_eval_expression_ranges: tuple[tuple[int, int], ...]
    eval_source_literal_keys: frozenset[tuple[int, int, str]]
    source_offsets_are_utf16: bool


_FACT_FIELDS = frozenset(field.name for field in fields(StaticAnalysisFacts))
_COMMON_CANDIDATE_FIELDS = frozenset({
    "line", "column", "source_start", "source_end", "composed", "literal_keys",
    "decoded_source_spans", "bind_source_hash",
})
_STRING_CANDIDATE_FIELDS = _COMMON_CANDIDATE_FIELDS | {
    "value", "ast_node_type", "property_name", "direct_literal_keys",
}
_ATOB_CANDIDATE_FIELDS = _COMMON_CANDIDATE_FIELDS | {
    "decoded_value", "encoded_value", "expression_range", "result_expression_ranges",
}
_RANGE_FIELDS = frozenset({
    "blocked_atob_expression_ranges", "no_normal_completion_expression_ranges",
    "caller_neutral_eval_expression_ranges",
})


def static_cache_identity(
    parsed: ParseCacheIdentity, *, ast_digest: str, revision: str, budgets: dict[str, int],
) -> ParseCacheIdentity:
    engine = hashlib.sha256(json.dumps(
        {"parse": parsed.engine_fingerprint, "static": revision, "schema": STATIC_FACTS_SCHEMA},
        sort_keys=True, separators=(",", ":"),
    ).encode("ascii")).hexdigest()
    return replace(
        parsed, parser_backend=STATIC_CACHE_BACKEND,
        parser_options={
            "parse_identity": parsed.digest, "ast_graph": ast_digest,
            "static_schema": STATIC_FACTS_SCHEMA,
        },
        engine_fingerprint=engine, budgets=budgets,
    )


def _sequence(value: object) -> tuple[object, ...]:
    if type(value) is not tuple or len(value) > _MAX_FACT_ITEMS:
        raise ValueError("invalid static fact sequence")
    return value


def _integer(value: object) -> int:
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError("invalid static fact integer")
    return value


def _text(value: object) -> str:
    if type(value) is not str or len(value) > 1024 * 1024:
        raise ValueError("invalid static fact text")
    return value


def _range(value: object) -> tuple[int, int]:
    if type(value) is not tuple or len(value) != 2:
        raise ValueError("invalid static fact range")
    start, end = map(_integer, value)
    if start > end:
        raise ValueError("invalid static fact range order")
    return start, end


def _literal_keys(value: object) -> frozenset[tuple[int, int, str]]:
    keys = []
    for key in _sequence(value):
        if type(key) is not tuple or len(key) != 3:
            raise ValueError("invalid static literal key")
        keys.append((_integer(key[0]), _integer(key[1]), _text(key[2])))
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate static literal key")
    return frozenset(keys)


def _record(
    candidate: object, model: type[_CandidateT], file_hash: str, keys: Collection[str],
) -> dict[str, object]:
    expected = (set(keys) - {"bind_source_hash"}) | {"source_file_hash"}
    if type(candidate) is not model or set(vars(candidate)) != expected:
        raise ValueError("unsupported static candidate")
    record = {name: getattr(candidate, name) for name in expected if name != "source_file_hash"}
    native_candidate = cast(_CandidateT, candidate)
    bound = native_candidate.source_file_hash is not None
    if bound != (native_candidate.decoded_source_spans is not None) or (
        bound and native_candidate.source_file_hash != file_hash
    ):
        raise ValueError("static candidate has a different source identity")
    record["bind_source_hash"] = bound
    for name in ("literal_keys", "direct_literal_keys"):
        if name in record:
            if type(record[name]) is not frozenset:
                raise ValueError("unsupported static literal keys")
            record[name] = tuple(sorted(record[name]))
    spans = record["decoded_source_spans"]
    if spans is not None:
        records = []
        for span in _sequence(spans):
            if type(span) is not DecodedSourceSpan or set(vars(span)) != set(DecodedSourceSpan.model_fields):
                raise ValueError("unsupported static decoded span")
            records.append(span.model_dump())
        record["decoded_source_spans"] = tuple(records)
    return record


def _candidate(
    value: object, model: type[_CandidateT], file_hash: str, keys: Collection[str],
) -> _CandidateT:
    if type(value) is not dict or set(value) != keys:
        raise ValueError("invalid static candidate fields")
    record = dict(value)
    for name in ("line", "column", "source_start", "source_end"):
        _integer(record[name])
    if record["source_start"] > record["source_end"] or type(record["composed"]) is not bool:
        raise ValueError("invalid static candidate range or kind")
    for name in ("value", "decoded_value", "encoded_value", "ast_node_type", "property_name"):
        if name in record and not (name == "property_name" and record[name] is None):
            _text(record[name])
    for name in ("literal_keys", "direct_literal_keys"):
        if name in record:
            record[name] = _literal_keys(record[name])
    if "expression_range" in record:
        record["expression_range"] = _range(record["expression_range"])
        record["result_expression_ranges"] = tuple(
            _range(item) for item in _sequence(record["result_expression_ranges"])
        )
    spans = record["decoded_source_spans"]
    if spans is not None:
        restored = []
        for span in _sequence(spans):
            if type(span) is not dict or set(span) != set(DecodedSourceSpan.model_fields):
                raise ValueError("invalid static decoded span")
            restored.append(DecodedSourceSpan.model_validate(span, strict=True))
        record["decoded_source_spans"] = tuple(restored)
    bound = record.pop("bind_source_hash")
    if type(bound) is not bool or bound != (spans is not None):
        raise ValueError("invalid static candidate source binding")
    record["source_file_hash"] = file_hash if bound else None
    return model(**record)


def encode_static_facts(facts: StaticAnalysisFacts, *, ast_digest: str, file_hash: str) -> ParseResult:
    from bundleInspector.rules.detectors.public_config import (
        StaticAtobCandidate,
        StaticStringCandidate,
        _NoNormalCompletionBarrier,
    )

    if type(facts) is not StaticAnalysisFacts:
        raise ValueError("unsupported static facts")
    records = {
        "candidates": tuple(_record(value, StaticStringCandidate, file_hash, _STRING_CANDIDATE_FIELDS)
                            for value in _sequence(facts.candidates)),
        "atob_candidates": tuple(_record(value, StaticAtobCandidate, file_hash, _ATOB_CANDIDATE_FIELDS)
                                 for value in _sequence(facts.atob_candidates)),
        **{name: getattr(facts, name) for name in _RANGE_FIELDS},
        "source_offsets_are_utf16": facts.source_offsets_are_utf16,
    }
    barriers = []
    for barrier in _sequence(facts.no_normal_completion_barriers):
        if type(barrier) is not _NoNormalCompletionBarrier:
            raise ValueError("unsupported static completion barrier")
        barriers.append((barrier.expression_range, barrier.phase, barrier.barrier_range, barrier.argument_index))
    records["no_normal_completion_barriers"] = tuple(barriers)
    if type(facts.eval_source_literal_keys) is not frozenset:
        raise ValueError("unsupported static eval literal keys")
    records["eval_source_literal_keys"] = tuple(sorted(facts.eval_source_literal_keys))
    payload = ParseResult(
        success=True, ast={"schema": STATIC_FACTS_SCHEMA, "ast_graph": ast_digest, "facts": records},
        errors=[], partial=False, parser_used=STATIC_CACHE_BACKEND,
    )
    # Validate the same closed schema on both sides without serializing native
    # dataclass objects, mutable authority state or arbitrary object hooks.
    decode_static_facts(payload, ast_digest=ast_digest, file_hash=file_hash)
    return payload


def decode_static_facts(payload: ParseResult, *, ast_digest: str, file_hash: str) -> StaticAnalysisFacts:
    from bundleInspector.rules.detectors.public_config import (
        StaticAtobCandidate,
        StaticStringCandidate,
        _NoNormalCompletionBarrier,
    )

    if (
        type(payload) is not ParseResult or payload.success is not True
        or payload.partial is not False or payload.errors != []
        or payload.parser_used != STATIC_CACHE_BACKEND or payload.completeness != "complete"
        or payload.capability_gaps != () or payload.truncation_reasons != ()
        or type(payload.ast) is not dict or set(payload.ast) != {"schema", "ast_graph", "facts"}
        or type(payload.ast["schema"]) is not int or payload.ast["schema"] != STATIC_FACTS_SCHEMA
        or payload.ast["ast_graph"] != ast_digest
    ):
        raise ValueError("invalid static facts envelope")
    facts = payload.ast["facts"]
    if type(facts) is not dict or set(facts) != _FACT_FIELDS:
        raise ValueError("invalid static facts fields")
    if type(facts["source_offsets_are_utf16"]) is not bool:
        raise ValueError("invalid static fact coordinate kind")
    barriers = []
    for value in _sequence(facts["no_normal_completion_barriers"]):
        if type(value) is not tuple or len(value) != 4:
            raise ValueError("invalid static completion barrier")
        expression, phase, barrier, argument = value
        if type(phase) is not str or phase not in {"callee", "argument", "post_arguments"}:
            raise ValueError("invalid static completion phase")
        if argument is not None:
            argument = _integer(argument)
            if phase != "argument":
                raise ValueError("invalid static completion argument")
        barriers.append(_NoNormalCompletionBarrier(
            _range(expression), cast(Literal["callee", "argument", "post_arguments"], phase),
            _range(barrier) if barrier is not None else None, argument,
        ))
    return StaticAnalysisFacts(
        candidates=tuple(_candidate(value, StaticStringCandidate, file_hash, _STRING_CANDIDATE_FIELDS)
                         for value in _sequence(facts["candidates"])),
        atob_candidates=tuple(_candidate(value, StaticAtobCandidate, file_hash, _ATOB_CANDIDATE_FIELDS)
                              for value in _sequence(facts["atob_candidates"])),
        **{name: tuple(_range(item) for item in _sequence(facts[name])) for name in _RANGE_FIELDS},
        no_normal_completion_barriers=tuple(barriers),
        eval_source_literal_keys=_literal_keys(facts["eval_source_literal_keys"]),
        source_offsets_are_utf16=facts["source_offsets_are_utf16"],
    )
