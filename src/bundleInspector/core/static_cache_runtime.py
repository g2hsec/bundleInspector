"""Optional static producer reuse after current source authority validation."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import FunctionType

from bundleInspector.core.parse_cache_runtime import _module_digest, static_cache_access
from bundleInspector.core.performance_metrics import record_counter_observation
from bundleInspector.parser import (
    eval_scope,
    ir_builder,
    js_parser,
    js_string_codec,
    language,
    static_intrinsics,
)
from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage import models, static_facts_cache
from bundleInspector.storage.ir_cache import current_ast_graph
from bundleInspector.storage.parse_cache import ParseCacheIdentity, ProtectedParseCache
from bundleInspector.storage.static_facts_cache import (
    StaticAnalysisFacts,
    decode_static_facts,
    encode_static_facts,
    static_cache_identity,
)

_CONTRACTS: tuple = ()
_FUNCTION_STATES: tuple = ()


def _budget_name(name: str) -> bool:
    return (
        name.startswith(("MAX_", "_MAX_")) or "TIMEOUT" in name
        or name.endswith(("_LIMIT", "_CAP", "_BUDGET"))
    )


def register_static_fact_producer(namespace: dict) -> None:
    """Capture the loaded native implementation once its module is complete."""
    global _CONTRACTS, _FUNCTION_STATES
    if _CONTRACTS:
        return
    namespaces = (namespace, *(vars(module) for module in (
        eval_scope, ir_builder, js_parser, js_string_codec, language, static_intrinsics, models,
        static_facts_cache,
    )))
    contracts = []
    for current in namespaces:
        bindings = tuple(
            (name, value) for name, value in current.items()
            if not _budget_name(name) and (callable(value) or name.isupper())
        )
        classes = tuple(
            (value, frozenset(vars(value)), tuple(
                (name, item) for name, item in vars(value).items() if not _budget_name(name)
            ))
            for value in current.values()
            if isinstance(value, type) and value.__module__ == current["__name__"]
        )
        contracts.append((current, bindings, classes))
    _CONTRACTS = tuple(contracts)
    functions = set()
    for namespace, bindings, classes in _CONTRACTS:
        candidates = [value for _name, value in bindings]
        candidates.extend(value for _model, _names, definition in classes for _name, value in definition)
        for value in candidates:
            if type(value) in (staticmethod, classmethod):
                value = value.__func__
            if type(value) is FunctionType and value.__module__ == namespace["__name__"]:
                functions.add(value)
    _FUNCTION_STATES = tuple(
        (function, function.__code__, function.__defaults__,
         None if function.__kwdefaults__ is None else tuple(function.__kwdefaults__.items()))
        for function in functions
    )


def _class_shape_unchanged(model: type, names: frozenset[str]) -> bool:
    current = vars(model)
    if frozenset(current) == names:
        return True
    # copy.copy/deepcopy lazily memoize an empty slot list on ordinary classes.
    # That bookkeeping does not change producer behavior. Accept only this
    # exact addition, with no slots anywhere in the class hierarchy.
    return (
        "__slotnames__" not in names
        and frozenset(current) == names | {"__slotnames__"}
        and type(current["__slotnames__"]) is list
        and not current["__slotnames__"]
        and all("__slots__" not in vars(base) for base in model.__mro__)
    )


def _known_producer() -> bool:
    return bool(_CONTRACTS) and all(
        all(namespace.get(name) is value for name, value in bindings)
        and all(
            _class_shape_unchanged(model, names)
            and all(vars(model).get(name) is value for name, value in definition)
            for model, names, definition in classes
        )
        for namespace, bindings, classes in _CONTRACTS
    ) and all(
        function.__code__ is code and function.__defaults__ is defaults
        and (
            function.__kwdefaults__ is None if keywords is None else
            type(function.__kwdefaults__) is dict and len(function.__kwdefaults__) == len(keywords)
            and all(function.__kwdefaults__.get(name) is value for name, value in keywords)
        )
        for function, code, defaults, keywords in _FUNCTION_STATES
    )


def _budgets() -> dict[str, int]:
    budgets = {}
    for namespace, _bindings, classes in _CONTRACTS:
        owners = ((namespace["__name__"], namespace), *(
            (f"{model.__module__}.{model.__name__}", vars(model)) for model, _, _ in classes
        ))
        for prefix, values in owners:
            for name, value in values.items():
                if not _budget_name(name):
                    continue
                if type(value) is not int or not 0 <= value <= 2**63 - 1:
                    raise ValueError("unsupported static producer budget")
                budgets[f"{prefix}.{name}"] = value
    return budgets


@lru_cache(maxsize=1)
def _implementation_revision() -> str:
    return hashlib.sha256(json.dumps({
        **{namespace["__name__"]: _module_digest(Path(namespace["__file__"]))
           for namespace, _bindings, _classes in _CONTRACTS},
        "runtime": _module_digest(Path(__file__)),
        "facts": _module_digest(Path(static_facts_cache.__file__)),
        "pydantic": importlib.metadata.version("pydantic"),
        "pydantic-core": importlib.metadata.version("pydantic-core"),
    }, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _observe(**changes: int) -> None:
    values = dict.fromkeys(("hits", "misses", "bypasses", "reuses", "evictions"), 0)
    values.update(changes)
    record_counter_observation("protected_static_cache.cache", **values)


def _graph_digest(ir: models.IntermediateRepresentation, cache: ProtectedParseCache) -> str:
    # The closed carrier makes exact dictionary order and shared-container
    # identity part of the key; no AST or graph references leave this call.
    return current_ast_graph(ParseResult(
        success=True, ast=ir.raw_ast, errors=[], partial=False,
        parser_used="static-facts-input",
    ), cache).digest


@dataclass
class _StaticFactsAccess:
    cache: ProtectedParseCache
    identity: ParseCacheIdentity
    ast_digest: str
    file_hash: str
    ir: models.IntermediateRepresentation
    context: AnalysisContext
    source: str
    file_url: str
    language_hint: str | None
    facts: StaticAnalysisFacts | None = None

    def inputs_unchanged(self) -> bool:
        access = static_cache_access(self.source, self.language_hint)
        return (
            _known_producer() and access is not None and access[0] is self.cache
            and self.context.source_content == self.source
            and self.context.file_url == self.file_url
            and self.context.file_hash == self.file_hash == self.ir.file_hash
            and self.ir.partial is False and self.ir.errors == []
            and static_cache_identity(
                access[1], ast_digest=_graph_digest(self.ir, self.cache),
                revision=_implementation_revision(), budgets=_budgets(),
            ) == self.identity
        )

    def publish(self, facts: StaticAnalysisFacts) -> None:
        try:
            if not self.inputs_unchanged():
                raise ValueError("static producer inputs changed")
            self.cache.put(self.identity, encode_static_facts(
                facts, ast_digest=self.ast_digest, file_hash=self.file_hash,
            ))
        except MemoryError:
            raise
        except Exception:
            _observe(bypasses=1)


@contextmanager
def static_facts_session(
    ir: models.IntermediateRepresentation, context: AnalysisContext | None, hints: tuple[str | None, ...],
) -> Iterator[_StaticFactsAccess | None]:
    """Offer source-neutral facts after the caller's current native authority gate.

    This carries no authority. The caller constructs PublicStaticAnalysis and
    reruns public matching, all rules, source mapping and grants in this task.
    Native producer failures are outside the optional-cache exception boundary.
    """
    with ExitStack() as leases:
        session = None
        try:
            if (
                type(context) is AnalysisContext and type(ir) is models.IntermediateRepresentation
                and type(context.source_content) is str and type(ir.raw_ast) is dict
                and context.file_hash == ir.file_hash and ir.partial is False and ir.errors == []
            ):
                language_hint = hints[0] if hints else None
                access = static_cache_access(context.source_content, language_hint)
                if access is not None and _known_producer():
                    if (
                        type(access) is not tuple or len(access) != 2
                        or type(access[0]) is not ProtectedParseCache
                        or type(access[1]) is not ParseCacheIdentity
                    ):
                        raise ValueError("invalid static cache access")
                    cache, parsed_identity = access
                    ast_digest = _graph_digest(ir, cache)
                    identity = static_cache_identity(
                        parsed_identity, ast_digest=ast_digest,
                        revision=_implementation_revision(), budgets=_budgets(),
                    )
                    session = _StaticFactsAccess(
                        cache, identity, ast_digest, ir.file_hash, ir, context,
                        context.source_content, context.file_url, language_hint,
                    )
                    payload = cache.get(identity)
                    if payload is None:
                        payload = leases.enter_context(cache.build_lease(identity))
                    if payload is not None:
                        if not session.inputs_unchanged():
                            raise ValueError("static producer inputs changed while waiting")
                        session.facts = decode_static_facts(
                            payload, ast_digest=ast_digest, file_hash=ir.file_hash,
                        )
                        _observe(reuses=1)
        except MemoryError:
            raise
        except Exception:
            _observe(bypasses=1)
            session = None
        yield session
