"""Source-neutral IR facts in the existing authenticated ordered-graph cache.

The ParseResult envelope is only a closed storage carrier for this distinct
backend/key. It is never returned to a parser. Argument references are ordinals
in the current exact AST graph, not copied AST fragments or persistent node IDs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection
from dataclasses import dataclass, replace
from typing import Any, TypeVar, cast

from pydantic import BaseModel

from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage.models import (
    ExportDecl,
    FunctionCall,
    FunctionDef,
    GuardCondition,
    Identifier,
    ImportDecl,
    IntermediateRepresentation,
    StringLiteral,
)
from bundleInspector.storage.parse_cache import (
    ParseCacheIdentity,
    ProtectedParseCache,
    _bounded_json,
    _encode_graph,
    _graph_order,
    _scalar,
)

IR_CACHE_BACKEND = "bundleinspector-ir-facts-v1"
# 2: static property names are a separate `property_names` table, no longer `identifiers` items.
IR_FACTS_SCHEMA = 2
_ModelT = TypeVar("_ModelT", bound=BaseModel)
_MODEL_LISTS: dict[str, type[BaseModel]] = {
    "function_defs": FunctionDef,
    "imports": ImportDecl,
    "exports": ExportDecl,
    "guard_conditions": GuardCondition,
}
_MAPPING_FACTS = frozenset({"identifiers", "property_names", "call_graph"})
_FACT_FIELDS = frozenset({"string_literals", "function_calls", *_MAPPING_FACTS, *_MODEL_LISTS})


def _property_name_counts(value: object) -> dict[str, int]:
    """An exact copy of a name -> positive occurrence count table, or ValueError."""
    if type(value) is not dict or any(
        type(name) is not str or not name or type(count) is not int or count <= 0
        for name, count in value.items()
    ):
        raise ValueError("invalid IR property name table")
    return dict(value)


@dataclass(frozen=True)
class CurrentASTGraph:
    digest: str
    references: tuple[object, ...]
    indices: dict[int, int]


def current_ast_graph(parsed: ParseResult, cache: ProtectedParseCache) -> CurrentASTGraph:
    """Bound identity/order/alias checks with the existing cache graph limits."""
    references: list = []
    nodes = _encode_graph(
        parsed, max_nodes=cache.max_nodes, max_bytes=cache.max_entry_bytes,
        references=references,
    )
    _graph_order(nodes, max_nodes=cache.max_nodes, max_depth=cache.max_depth)
    digest = hashlib.sha256(_bounded_json(nodes, cache.max_entry_bytes)).hexdigest()
    # Only AST descendants can be used as arguments. The envelope's diagnostics
    # and other metadata containers are not valid AST references.
    ast_index = next(index for index, value in enumerate(references) if value is parsed.ast)
    pending = [ast_index]
    reachable: set[int] = set()
    while pending:
        index = pending.pop()
        if index in reachable:
            continue
        reachable.add(index)
        kind, entries = nodes[index]
        tokens = (entry[1] for entry in entries) if kind == "dict" else iter(entries)
        pending.extend(token[1] for token in tokens if type(token) is list)
    return CurrentASTGraph(
        digest, tuple(references), {id(references[index]): index for index in reachable},
    )


def ir_cache_identity(
    parsed: ParseCacheIdentity,
    graph: CurrentASTGraph,
    *,
    revision: str,
    options: dict[str, bool],
    budgets: dict[str, int],
) -> ParseCacheIdentity:
    """Keep every parse identity dimension, plus the exact IR-producing inputs."""
    engine = hashlib.sha256(json.dumps(
        {"parse": parsed.engine_fingerprint, "ir": revision, "schema": IR_FACTS_SCHEMA},
        sort_keys=True, separators=(",", ":"),
    ).encode("ascii")).hexdigest()
    return replace(
        parsed,
        parser_backend=IR_CACHE_BACKEND,
        parser_options={
            "parse_identity": parsed.digest,
            "ast_graph": graph.digest,
            "ir_schema": IR_FACTS_SCHEMA,
            **options,
        },
        engine_fingerprint=engine,
        budgets=budgets,
    )


def _record(
    value: object, model: type[BaseModel], *, exclude: Collection[str] = frozenset(),
) -> dict[str, Any]:
    if type(value) is not model or set(vars(value)) != set(model.model_fields):
        raise ValueError("unsupported IR fact model")
    return cast(BaseModel, value).model_dump(exclude=set(exclude))


def _restore_record(
    value: object, model: type[_ModelT], *, extra: Collection[str] = frozenset(),
    exclude: Collection[str] = frozenset(),
) -> _ModelT:
    if type(value) is not dict or set(value) != (set(model.model_fields) - set(exclude)) | set(extra):
        raise ValueError("invalid IR fact record")
    return model.model_validate(value, strict=True)


def _argument_token(value: object, graph: CurrentASTGraph) -> tuple[str, object]:
    if _scalar(value):
        return ("scalar", value)
    index = graph.indices.get(id(value))
    if index is None or graph.references[index] is not value:
        raise ValueError("IR argument is not owned by the parsed AST")
    return ("ast", index)


def _argument_value(token: object, graph: CurrentASTGraph) -> object:
    if type(token) is not tuple or len(token) != 2:
        raise ValueError("invalid IR argument token")
    kind, value = token
    if kind == "scalar" and _scalar(value):
        return value
    if kind == "ast" and type(value) is int and 0 <= value < len(graph.references):
        candidate = graph.references[value]
        if graph.indices.get(id(candidate)) == value:
            return candidate
    raise ValueError("invalid IR AST reference")


def encode_ir_facts(ir: IntermediateRepresentation, graph: CurrentASTGraph) -> ParseResult:
    """Capture native pre-rule facts, excluding source identities and all authority."""
    if (
        type(ir) is not IntermediateRepresentation
        or set(vars(ir)) != set(IntermediateRepresentation.model_fields)
        or ir.partial is not False or ir.errors != []
    ):
        raise ValueError("only complete native IR facts may be cached")
    facts: dict[str, object] = {}
    literals = []
    for literal in ir.string_literals:
        record = _record(literal, StringLiteral, exclude={"source_file_hash"})
        bound = literal.source_file_hash is not None
        if (
            bound != (literal.decoded_source_provenance_version is not None)
            or (bound and literal.source_file_hash != ir.file_hash)
        ):
            raise ValueError("IR literal has a different source identity")
        record["bind_source_hash"] = bound
        literals.append(record)
    facts["string_literals"] = literals
    calls = []
    for call in ir.function_calls:
        record = _record(call, FunctionCall, exclude={"arguments"})
        record["arguments"] = [_argument_token(value, graph) for value in call.arguments]
        calls.append(record)
    facts["function_calls"] = calls
    for name, model in _MODEL_LISTS.items():
        facts[name] = [_record(value, model) for value in getattr(ir, name)]
    facts["identifiers"] = {
        name: [_record(value, Identifier) for value in values]
        for name, values in ir.identifiers.items()
    }
    facts["property_names"] = _property_name_counts(ir.property_names)
    facts["call_graph"] = {name: list(targets) for name, targets in ir.call_graph.items()}
    return ParseResult(
        success=True,
        ast={"schema": IR_FACTS_SCHEMA, "ast_graph": graph.digest, "facts": facts},
        errors=[], partial=False, parser_used=IR_CACHE_BACKEND,
    )


def decode_ir_facts(
    payload: ParseResult,
    graph: CurrentASTGraph,
    ast: dict,
    file_url: str,
    file_hash: str,
) -> IntermediateRepresentation:
    """Create fresh mutable IR and rebind raw coordinates to this source identity."""
    if (
        type(payload) is not ParseResult or payload.success is not True
        or payload.partial is not False or payload.errors != []
        or payload.parser_used != IR_CACHE_BACKEND or payload.completeness != "complete"
        or payload.capability_gaps != () or payload.truncation_reasons != ()
        or type(payload.ast) is not dict
        or set(payload.ast) != {"schema", "ast_graph", "facts"}
        or type(payload.ast["schema"]) is not int or payload.ast["schema"] != IR_FACTS_SCHEMA
        or payload.ast["ast_graph"] != graph.digest
    ):
        raise ValueError("invalid IR facts envelope")
    facts = payload.ast["facts"]
    if type(facts) is not dict or set(facts) != _FACT_FIELDS:
        raise ValueError("invalid IR facts schema")
    for name in _FACT_FIELDS - _MAPPING_FACTS:
        if type(facts[name]) is not list:
            raise ValueError("invalid IR fact sequence")
    rebound: dict[str, Any] = {}
    literals = []
    literal_keys = (set(StringLiteral.model_fields) - {"source_file_hash"}) | {"bind_source_hash"}
    for value in facts["string_literals"]:
        if type(value) is not dict or set(value) != literal_keys:
            raise ValueError("invalid IR literal record")
        bound = value["bind_source_hash"]
        if type(bound) is not bool or bound != (value["decoded_source_provenance_version"] is not None):
            raise ValueError("invalid IR literal source binding")
        record = {name: item for name, item in value.items() if name != "bind_source_hash"}
        record["source_file_hash"] = file_hash if bound else None
        literals.append(_restore_record(record, StringLiteral))
    rebound["string_literals"] = literals
    calls = []
    for value in facts["function_calls"]:
        if type(value) is not dict or set(value) != set(FunctionCall.model_fields):
            raise ValueError("invalid IR call record")
        if type(value["arguments"]) is not list:
            raise ValueError("invalid IR arguments")
        record = dict(value)
        record["arguments"] = [_argument_value(token, graph) for token in value["arguments"]]
        calls.append(_restore_record(record, FunctionCall))
    rebound["function_calls"] = calls
    for name, model in _MODEL_LISTS.items():
        rebound[name] = [_restore_record(value, model) for value in facts[name]]
    for name in ("identifiers", "call_graph"):
        if type(facts[name]) is not dict or any(type(key) is not str for key in facts[name]):
            raise ValueError("invalid IR fact mapping")
        if any(type(value) is not list for value in facts[name].values()):
            raise ValueError("invalid IR mapping sequence")
    rebound["identifiers"] = {
        name: [_restore_record(value, Identifier) for value in values]
        for name, values in facts["identifiers"].items()
    }
    rebound["property_names"] = _property_name_counts(facts["property_names"])
    if any(type(target) is not str for targets in facts["call_graph"].values() for target in targets):
        raise ValueError("invalid IR call graph")
    rebound["call_graph"] = {name: list(targets) for name, targets in facts["call_graph"].items()}
    return IntermediateRepresentation(
        file_url=file_url, file_hash=file_hash, raw_ast=ast, **rebound,
    )
