"""Optional pre-rule IR reuse; source context and all rules still run afresh."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
from contextlib import ExitStack
from functools import lru_cache
from pathlib import Path
from types import MethodType
from typing import cast

from bundleInspector.core.parse_cache_runtime import _module_digest
from bundleInspector.core.performance_metrics import record_counter_observation
from bundleInspector.parser import ir_builder, js_string_codec
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage import models
from bundleInspector.storage.ir_cache import (
    current_ast_graph,
    decode_ir_facts,
    encode_ir_facts,
    ir_cache_identity,
)
from bundleInspector.storage.parse_cache import ParseCacheIdentity, ProtectedParseCache

_OPTIONS = ("_extract_strings", "_extract_calls", "_extract_imports", "_build_call_graph")
_BUILDER_NAMES = frozenset(vars(IRBuilder))
_BUILDER_DEFINITION = tuple(
    (name, value) for name, value in vars(IRBuilder).items()
    if not name.startswith("MAX_")
)
_BUILDER_IMPORTS = tuple(
    (name, value) for name, value in vars(ir_builder).items() if callable(value)
)
_MODEL_TYPES = (
    models.IntermediateRepresentation, models.StringLiteral, models.DecodedSourceSpan,
    models.FunctionCall, models.FunctionDef, models.ImportDecl, models.ExportDecl,
    models.Identifier, models.GuardCondition,
)
_MODEL_BINDINGS = tuple(
    (model, model.__pydantic_validator__, model.__pydantic_serializer__,
     model.model_dump, cast(MethodType, model.model_validate).__func__)
    for model in _MODEL_TYPES
)


@lru_cache(maxsize=1)
def _implementation_revision() -> str:
    return hashlib.sha256(json.dumps({
        "ir_builder": _module_digest(Path(ir_builder.__file__)),
        "models": _module_digest(Path(models.__file__)),
        "codec": _module_digest(Path(js_string_codec.__file__)),
        "runtime": _module_digest(Path(__file__)),
        "facts": _module_digest(Path(encode_ir_facts.__code__.co_filename)),
        "pydantic": importlib.metadata.version("pydantic"),
        "pydantic-core": importlib.metadata.version("pydantic-core"),
    }, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _known_builder(builder: IRBuilder) -> bool:
    return (
        type(builder) is IRBuilder
        and set(vars(builder)) <= {
            *_OPTIONS, "_current_ir", "_current_scope", "_source_coordinate_space",
            "_truncation_notes", "_visit_depth",
        }
        and all(type(vars(builder).get(name)) is bool for name in _OPTIONS)
        and vars(builder).get("_visit_depth", 0) == 0
        and frozenset(vars(IRBuilder)) == _BUILDER_NAMES
        and all(
            type(value) is int for name, value in vars(IRBuilder).items()
            if name.startswith("MAX_")
        )
        and all(vars(IRBuilder).get(name) is value for name, value in _BUILDER_DEFINITION)
        and all(getattr(ir_builder, name, None) is value for name, value in _BUILDER_IMPORTS)
        and all(
            model.__pydantic_validator__ is validator
            and model.__pydantic_serializer__ is serializer
            and model.model_dump is dump
            and getattr(model.model_validate, "__func__", None) is validate
            for model, validator, serializer, dump, validate in _MODEL_BINDINGS
        )
    )


def _observe(**changes: int) -> None:
    values = dict.fromkeys(("hits", "misses", "bypasses", "reuses", "evictions"), 0)
    values.update(changes)
    record_counter_observation("protected_ir_cache.cache", **values)


def build_cached_ir(
    builder: IRBuilder,
    parsed: ParseResult,
    file_url: str,
    file_hash: str,
    *,
    cache_access: tuple[ProtectedParseCache, ParseCacheIdentity] | None = None,
) -> models.IntermediateRepresentation:
    """Substitute complete native extraction while preserving builder state.

    The caller gets a fresh IR whose AST argument nodes belong to this parsed
    graph. No AST, context, authority, findings or reader is retained by runtime.
    """
    if parsed.ast is None:
        raise ValueError("IR construction requires a parsed AST")
    if (
        cache_access is None or not _known_builder(builder)
        or type(parsed) is not ParseResult or parsed.success is not True
        or type(parsed.ast) is not dict or parsed.partial is not False
        or parsed.completeness != "complete" or parsed.errors
        or parsed.capability_gaps or parsed.truncation_reasons
    ):
        return builder.build(parsed.ast, file_url, file_hash)
    with ExitStack() as leases:
        graph = identity = cache = None
        coordinates = None
        try:
            if (
                type(cache_access) is not tuple or len(cache_access) != 2
                or type(cache_access[0]) is not ProtectedParseCache
                or type(cache_access[1]) is not ParseCacheIdentity
            ):
                raise ValueError("invalid IR cache access")
            cache, parse_identity = cache_access
            graph = current_ast_graph(parsed, cache)
            identity = ir_cache_identity(
                parse_identity, graph, revision=_implementation_revision(),
                options={f"ir.{name}": vars(builder)[name] for name in _OPTIONS},
                budgets={
                    f"ir.{name}": value for name, value in vars(IRBuilder).items()
                    if name.startswith("MAX_")
                },
            )
            coordinates = ir_builder.authoritative_ast_source_coordinate_space(parsed.ast) or "estree_range"
            payload = cache.get(identity)
            if payload is None:
                payload = leases.enter_context(cache.build_lease(identity))
            if payload is not None:
                restored = decode_ir_facts(payload, graph, parsed.ast, file_url, file_hash)
                # A successful, untruncated native build has exactly these final
                # working values. Cache data cannot supply arbitrary builder state.
                builder._current_ir = restored
                builder._current_scope = "global"
                builder._source_coordinate_space = coordinates
                builder._truncation_notes = set()
                builder._visit_depth = 0
                _observe(reuses=1)
                return restored
        except MemoryError:
            raise
        except Exception:
            _observe(bypasses=1)
            graph = identity = cache = None

        ir = builder.build(parsed.ast, file_url, file_hash)
        if graph is not None and identity is not None and cache is not None:
            try:
                if (
                    builder._current_ir is not ir or builder._current_scope != "global"
                    or builder._source_coordinate_space != coordinates
                    or builder._truncation_notes != set() or builder._visit_depth != 0
                ):
                    raise ValueError("non-native IR builder completion state")
                cache.put(identity, encode_ir_facts(ir, graph))
            except MemoryError:
                raise
            except Exception:
                _observe(bypasses=1)
        return ir
