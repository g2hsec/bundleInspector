"""
enh5: Framework client route-map extraction.

Reconstructs the SPA's full client route table from router configuration (React Router,
Vue Router, Angular, compiled JSX) -- including pages that are never linked in visible nav
(admin/internal/feature-flagged), with parent/child path joining and per-route lazy-chunk
association. Additive: emits `client_route` ENDPOINT findings; never suppresses anything.
"""

from __future__ import annotations

import math
import re
from bisect import bisect_right
from collections.abc import Iterator
from copy import deepcopy
from typing import Any, NamedTuple, cast

from bundleInspector.core.url_utils import safe_urlsplit
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.public_config import (
    _authenticated_source_reparse_projection,
    public_static_analysis,
    source_bound_ir_view,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)

_MAX_ROUTE_AST_NODES = 500_000
_MAX_ROUTE_STATIC_WORK = 200_000
_MAX_ROUTE_STATIC_DEPTH = 64
_MAX_ROUTE_CATALOG_ITEMS = 50_000
_MAX_ROUTE_FINDINGS = 20_000
_MAX_ROUTE_VALUE_LENGTH = 2_048
_DYNAMIC_DESCRIPTOR = object()
_ABRUPT_DESCRIPTOR = object()
_INTEGRITY_OPERATIONS = {"freeze", "preventExtensions", "seal"}
_OBJECT_METHOD_ALIASES = _INTEGRITY_OPERATIONS | {
    "assign",
    "entries",
    "fromEntries",
    "values",
}
_NATIVE_BINDING_MUTATION = "<binding>"
_ROUTE_NATIVE_ROOTS = {"Array", "Function", "Map", "Object", "Proxy", "Reflect", "Set"}

# Next.js client manifests. `_buildManifest.js` assigns `self.__BUILD_MANIFEST` either an object
# literal or a minified IIFE `function(s,a,...){return{...}}("chunk", ...)`; `_ssgManifest.js`
# assigns `self.__SSG_MANIFEST = new Set([...pages])`. Page KEYS are the routes; the chunk file
# names they map to carry a build content hash and are never a route.
_NEXT_MANIFEST_OWNERS = frozenset({"self", "window", "globalThis"})
_NEXT_BUILD_MANIFEST = "__BUILD_MANIFEST"
_NEXT_SSG_MANIFEST = "__SSG_MANIFEST"
_NEXT_REWRITE_PHASES = ("beforeFiles", "afterFiles", "fallback")
# Framework page-module identifiers that Next.js never serves as URLs.
NEXT_INTERNAL_PAGES = frozenset({"/_app", "/_document", "/_error", "/_not-found"})
_NEXT_OPTIONAL_CATCH_ALL_SEGMENT = re.compile(r"\[\[\.\.\.[^\[\]/]{1,256}\]\]")
_NEXT_CATCH_ALL_SEGMENT = re.compile(r"\[\.\.\.[^\[\]/]{1,256}\]")
_NEXT_DYNAMIC_SEGMENT = re.compile(r"\[([^\[\]/.][^\[\]/]{0,255})\]")
_NEXT_CONTENT_HASH_SUFFIX = re.compile(r"-([0-9a-f]{6,64})\Z")
# A build content hash is random hex; a digit-free hex run shorter than this is a word
# (`last-decade`, `add-facade`) in an unhashed (dev) build, never a hash to strip.
_NEXT_DIGIT_FREE_HASH_MIN_LENGTH = 8
_NEXT_ROUTE_GROUP_SEGMENT = re.compile(r"\([^().][^()]{0,255}\)")
_NEXT_BUILD_PAGE_CHUNK_MARKERS = (
    ("static/chunks/pages/", "pages"),
    ("static/chunks/app/", "app"),
)
_NOT_NEXT_BUILD_OUTPUT = object()


def next_page_route_pattern(page: str) -> str:
    """Project a Next.js page path onto route syntax.

    `[id]` -> `:id`; `[...slug]` and `[[...slug]]` (catch-all / optional catch-all) -> `*`.
    Only whole path segments are dynamic in Next.js, so partial-segment brackets stay verbatim.
    """
    projected: list[str] = []
    for segment in page.split("/"):
        if _NEXT_OPTIONAL_CATCH_ALL_SEGMENT.fullmatch(segment) or _NEXT_CATCH_ALL_SEGMENT.fullmatch(
            segment
        ):
            projected.append("*")
            continue
        dynamic = _NEXT_DYNAMIC_SEGMENT.fullmatch(segment)
        projected.append(f":{dynamic.group(1)}" if dynamic else segment)
    return "/".join(projected)


def _next_build_output_page_route(value: str) -> object:
    """Return the route of a Next.js build-output page chunk path.

    Returns `_NOT_NEXT_BUILD_OUTPUT` when `value` is not a `static/chunks/{pages,app}/` chunk,
    `None` for a build chunk that is not a routable page (internal page, app-router layout or
    private folder, intercepting segment), else the hash-free route (`.../admin/users-4d5e6f.js`
    -> `/admin/users`). The content hash is build noise and never part of a route; a short
    digit-free hex-letter suffix is a word of an unhashed page (`blog/last-decade.js`) and is kept.
    """
    rest: str | None = None
    router = ""
    for marker, marker_router in _NEXT_BUILD_PAGE_CHUNK_MARKERS:
        index = value.find(marker)
        if index >= 0 and (index == 0 or value[index - 1] == "/"):
            rest = value[index + len(marker):]
            router = marker_router
            break
    if rest is None or not rest.endswith(".js") or len(rest) > _MAX_ROUTE_VALUE_LENGTH:
        # Build output is always an emitted `.js` chunk; anything else keeps the source-path rule.
        return _NOT_NEXT_BUILD_OUTPUT
    stem = rest[:-3]
    content_hash = _NEXT_CONTENT_HASH_SUFFIX.search(stem)
    if content_hash is not None and (
        any(character.isdigit() for character in content_hash.group(1))
        or len(content_hash.group(1)) >= _NEXT_DIGIT_FREE_HASH_MIN_LENGTH
    ):
        stem = stem[: content_hash.start()]
    segments = [segment for segment in stem.split("/") if segment]
    if not segments:
        return None
    if router == "pages":
        if segments[-1] == "index":
            segments.pop()
        route = "/" + "/".join(segments)
    else:
        if segments[-1] != "page":
            return None
        kept: list[str] = []
        for segment in segments[:-1]:
            if segment.startswith(("_", "(.")):
                return None
            if segment.startswith("@") or _NEXT_ROUTE_GROUP_SEGMENT.fullmatch(segment):
                continue
            kept.append(segment)
        route = "/" + "/".join(kept)
    route = next_page_route_pattern(route)
    return None if route in NEXT_INTERNAL_PAGES else route


class _InvalidStaticComposition:
    __slots__ = ()


_INVALID_STATIC_COMPOSITION = _InvalidStaticComposition()


class _StaticUndefinedNode(dict[str, Any]):
    __slots__ = ()

    def __init__(self) -> None:
        super().__init__(type="RouteStaticUndefined")


_JS_UNDEFINED = _StaticUndefinedNode()


class _RouteLocalEvidence:
    __slots__ = (
        "accessor_effect_keys",
        "events",
        "facts",
        "owns_accessor_effects",
        "suppresses_accessor_effects",
    )

    def __init__(
        self,
        *,
        owns_accessor_effects: bool = False,
        suppresses_accessor_effects: bool = False,
    ) -> None:
        self.accessor_effect_keys: list[tuple[object, ...]] = []
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.facts: list[tuple[str, str, int]] = []
        self.owns_accessor_effects = owns_accessor_effects
        self.suppresses_accessor_effects = suppresses_accessor_effects


class _RouteCompositionOutcome:
    __slots__ = ("facts", "provenance", "status", "value")

    def __init__(
        self,
        status: str,
        value: dict[str, Any] | None = None,
        *,
        facts: tuple[tuple[str, str, int], ...] = (),
        provenance: tuple[tuple[str, int, int], ...] = (),
    ) -> None:
        self.facts = facts
        self.provenance = provenance
        self.status = status
        self.value = value


class _CatalogBindingIndex(dict[tuple[int, str], Any]):
    __slots__ = ("_keys_by_prefix", "_targets_by_prefix")

    def __init__(self) -> None:
        super().__init__()
        self._keys_by_prefix: dict[
            tuple[int, str],
            set[tuple[int, str]],
        ] = {}
        self._targets_by_prefix: dict[
            tuple[int, str],
            set[tuple[int, str]],
        ] = {}

    @staticmethod
    def _binding_prefixes(
        binding: tuple[int, str],
    ) -> Iterator[tuple[int, str]]:
        parts = binding[1].split("\0")
        for size in range(1, len(parts) + 1):
            yield binding[0], "\0".join(parts[:size])

    @staticmethod
    def _binding_value(value: Any) -> tuple[int, str] | None:
        if (
            isinstance(value, tuple)
            and len(value) == 2
            and isinstance(value[0], int)
            and isinstance(value[1], str)
        ):
            return value
        return None

    @staticmethod
    def _remove_indexed_binding(
        index: dict[tuple[int, str], set[tuple[int, str]]],
        indexed_binding: tuple[int, str],
        key: tuple[int, str],
    ) -> None:
        for prefix in _CatalogBindingIndex._binding_prefixes(indexed_binding):
            bucket = index.get(prefix)
            if bucket is None:
                continue
            bucket.discard(key)
            if not bucket:
                index.pop(prefix, None)

    @staticmethod
    def _add_indexed_binding(
        index: dict[tuple[int, str], set[tuple[int, str]]],
        indexed_binding: tuple[int, str],
        key: tuple[int, str],
    ) -> None:
        for prefix in _CatalogBindingIndex._binding_prefixes(indexed_binding):
            index.setdefault(prefix, set()).add(key)

    def __setitem__(self, key: tuple[int, str], value: Any) -> None:
        if key in self:
            old_target = self._binding_value(super().__getitem__(key))
            if old_target is not None:
                self._remove_indexed_binding(
                    self._targets_by_prefix,
                    old_target,
                    key,
                )
        else:
            self._add_indexed_binding(self._keys_by_prefix, key, key)
        super().__setitem__(key, value)
        target = self._binding_value(value)
        if target is not None:
            self._add_indexed_binding(self._targets_by_prefix, target, key)

    def __delitem__(self, key: tuple[int, str]) -> None:
        value = super().__getitem__(key)
        self._remove_indexed_binding(self._keys_by_prefix, key, key)
        target = self._binding_value(value)
        if target is not None:
            self._remove_indexed_binding(
                self._targets_by_prefix,
                target,
                key,
            )
        super().__delitem__(key)

    def pop(self, key: tuple[int, str], default: Any = None) -> Any:
        if key not in self:
            return default
        value = super().__getitem__(key)
        self.__delitem__(key)
        return value

    def clear(self) -> None:
        super().clear()
        self._keys_by_prefix.clear()
        self._targets_by_prefix.clear()

    def bindings_with_prefix(
        self,
        prefix: tuple[int, str],
    ) -> tuple[tuple[int, str], ...]:
        return tuple(sorted(self._keys_by_prefix.get(prefix, ())))

    def items_targeting_prefix(
        self,
        prefix: tuple[int, str],
    ) -> tuple[tuple[tuple[int, str], tuple[int, str]], ...]:
        items: list[tuple[tuple[int, str], tuple[int, str]]] = []
        for key in sorted(self._targets_by_prefix.get(prefix, ())):
            target = self._binding_value(self.get(key))
            if target is not None:
                items.append((key, target))
        return tuple(items)


class _RoutePropertyDescriptor:
    __slots__ = (
        "configurable",
        "enumerable",
        "dependency_facts",
        "getter",
        "getter_present",
        "kind",
        "setter",
        "setter_present",
        "provenance",
        "value",
        "value_present",
        "writable",
    )

    def __init__(
        self,
        *,
        kind: str,
        value: dict[str, Any] | None = None,
        value_present: bool = False,
        getter: dict[str, Any] | None = None,
        getter_present: bool = False,
        setter: dict[str, Any] | None = None,
        setter_present: bool = False,
        writable: bool | None = None,
        enumerable: bool | None = None,
        configurable: bool | None = None,
        dependency_facts: tuple[tuple[str, str, int], ...] = (),
        provenance: tuple[tuple[str, int, int], ...] = (),
    ) -> None:
        self.configurable = configurable
        self.dependency_facts = dependency_facts
        self.enumerable = enumerable
        self.getter = getter
        self.getter_present = getter_present
        self.kind = kind
        self.provenance = provenance
        self.setter = setter
        self.setter_present = setter_present
        self.value = value
        self.value_present = value_present
        self.writable = writable


class _RouteScope:
    __slots__ = ("id", "parent", "names")

    def __init__(self, scope_id: int, parent: _RouteScope | None) -> None:
        self.id = scope_id
        self.parent = parent
        self.names: set[str] = set()

    def resolve(self, name: str) -> int | None:
        scope: _RouteScope | None = self
        while scope is not None:
            if name in scope.names:
                return scope.id
            scope = scope.parent
        return None


class _RouteCatalogState:
    __slots__ = (
        "atomic_inventory",
        "atomic_inventory_valid",
        "binding",
        "confidence",
        "declaration_name",
        "execution_owner",
        "framework",
        "integrity",
        "kind",
        "member_configurable",
        "member_enumerable",
        "member_getters",
        "member_kinds",
        "member_setters",
        "member_writable",
        "members",
        "semantic_admitted",
        "semantic_object",
        "sequence_like",
        "sequence_members",
        "static_configurable",
        "static_enumerable",
        "static_present",
        "static_writable",
        "whole_state",
    )

    def __init__(
        self,
        binding: tuple[int, str],
        declaration_name: str,
        execution_owner: int,
        *,
        framework: str = "static-catalog",
        kind: str = "route_catalog",
        confidence: Confidence = Confidence.MEDIUM,
    ) -> None:
        self.atomic_inventory = False
        self.atomic_inventory_valid = True
        self.binding = binding
        self.confidence = confidence
        self.declaration_name = declaration_name
        self.execution_owner = execution_owner
        self.framework = framework
        self.integrity = "mutable"
        self.kind = kind
        self.member_configurable: dict[str, bool] = {}
        self.member_enumerable: dict[str, bool] = {}
        self.member_getters: dict[str, dict[str, Any] | None] = {}
        self.member_kinds: dict[str, str] = {}
        self.member_setters: dict[str, dict[str, Any] | None] = {}
        self.member_writable: dict[str, bool] = {}
        self.members: dict[str, dict[str, Any]] = {}
        self.semantic_admitted = False
        self.semantic_object = False
        self.sequence_like = False
        self.sequence_members: list[str] = []
        self.static_configurable = True
        self.static_enumerable = True
        self.static_present = False
        self.static_writable = True
        self.whole_state = "uninitialized"


class _RouteCatalogStateProjection(NamedTuple):
    tracked_members: tuple[str, ...]
    member_configurable: tuple[tuple[str, bool], ...]
    member_enumerable: tuple[tuple[str, bool], ...]
    member_getters: tuple[tuple[str, dict[str, Any] | None], ...]
    member_kinds: tuple[tuple[str, str], ...]
    member_setters: tuple[tuple[str, dict[str, Any] | None], ...]
    member_writable: tuple[tuple[str, bool], ...]
    members: tuple[tuple[str, dict[str, Any]], ...]
    whole_state: str


class _AuthenticatedDirectInventory(NamedTuple):
    valid: bool
    terminal: bool
    entries_by_declarator: dict[
        int,
        tuple[tuple[str, dict[str, Any], str], ...],
    ]


class _RouteAccessorEffectTarget(NamedTuple):
    target_kind: str
    binding: tuple[int, str] | None
    state: _RouteCatalogState
    before: _RouteCatalogStateProjection


class _RouteAccessorStateEffect(NamedTuple):
    target_kind: str
    binding: tuple[int, str] | None
    before: _RouteCatalogStateProjection
    after: _RouteCatalogStateProjection
    original_target: _RouteCatalogState
    applied_targets: tuple[_RouteCatalogState, ...]


class _RouteAccessorExecution(NamedTuple):
    result: tuple[str, dict[str, Any] | None]
    effects: tuple[_RouteAccessorStateEffect, ...]
    accessor_effect_keys: tuple[tuple[object, ...], ...] = ()


class _RouteDefinePropertiesExecution(NamedTuple):
    result: tuple[str, list[tuple[str, _RoutePropertyDescriptor]]]
    accessor_effect_keys: tuple[tuple[object, ...], ...]


class _RouteValueVersion:
    __slots__ = (
        "exact",
        "kind",
        "order",
        "runtime_owner",
        "runtime_source_order",
        "source",
        "value",
    )

    def __init__(
        self,
        order: int,
        value: dict[str, Any] | None,
        *,
        exact: bool,
        source: dict[str, Any],
        kind: str,
        runtime_owner: int | None = None,
        runtime_source_order: int = 0,
    ) -> None:
        self.exact = exact
        self.kind = kind
        self.order = order
        self.runtime_owner = runtime_owner
        self.runtime_source_order = runtime_source_order
        self.source = source
        self.value = value


class _RouteCapturedReference:
    __slots__ = (
        "base_order",
        "binding",
        "node",
        "read_limit",
        "value",
    )

    def __init__(
        self,
        node: dict[str, Any],
        value: dict[str, Any],
        *,
        binding: tuple[int, str] | None,
        base_order: int,
        read_limit: int,
    ) -> None:
        self.base_order = base_order
        self.binding = binding
        self.node = node
        self.read_limit = read_limit
        self.value = value


class _RouteProxyReference:
    __slots__ = ("handler", "node", "target")

    def __init__(
        self,
        node: dict[str, Any],
        target: _RouteCapturedReference,
        handler: _RouteCapturedReference,
    ) -> None:
        self.handler = handler
        self.node = node
        self.target = target


class _RouteCatalogBudgetTransaction:
    __slots__ = (
        "binding_version_lengths",
        "cache_snapshots",
        "call_ids",
        "candidate_transactions",
        "candidate_work",
        "context_incomplete_present",
        "context_incomplete_value",
        "context_metadata",
        "context_owner",
        "caller_roots",
        "detector_roots",
        "descriptor_field_work_charged",
        "dependency_fact_length",
        "dependency_replay",
        "interpreted_callable_owners",
        "member_version_epoch",
        "member_version_flat",
        "member_version_flat_orders",
        "member_version_index_epoch",
        "member_version_index_source_id",
        "member_version_lengths",
        "member_version_names",
        "member_version_source_ids",
        "mutable_snapshots",
        "pending_atomic_work_state",
        "published_accessor_executions",
        "proxy_target_mutations",
        "reported_incomplete",
        "restage_without_work",
        "restage_work",
        "state_binding",
        "static_work",
        "scalar_snapshots",
        "budget_failed_states",
        "active_catalog_work_state",
    )

    def __init__(
        self,
        detector: RouteDetector,
        state_binding: tuple[int, str],
    ) -> None:
        self.call_ids: set[int] = set()
        self.state_binding = state_binding
        self.static_work = detector._static_work
        self.dependency_fact_length = len(detector._catalog_dependency_facts)
        self.reported_incomplete = set(detector._reported_incomplete)
        context = detector._context
        self.context_incomplete_present = bool(
            context is not None and "analysis_incomplete" in context.metadata
        )
        self.context_incomplete_value = (
            deepcopy(context.metadata.get("analysis_incomplete")) if context is not None else None
        )
        self.candidate_work = dict(detector._catalog_candidate_work)
        self.candidate_transactions = dict(detector._catalog_candidate_transactions)
        self.budget_failed_states = set(detector._catalog_budget_failed_states)
        self.pending_atomic_work_state = detector._catalog_pending_atomic_work_state
        self.active_catalog_work_state = detector._active_catalog_work_state
        self.dependency_replay = detector._catalog_dependency_replay
        self.restage_without_work = detector._catalog_restage_without_work
        self.restage_work = detector._catalog_restage_work
        self.binding_version_lengths = {
            binding: len(versions) for binding, versions in detector._binding_versions.items()
        }
        self.member_version_lengths = {
            binding_member: len(versions)
            for binding_member, versions in detector._member_versions.items()
        }
        self.member_version_source_ids = {
            binding: set(source_ids)
            for binding, source_ids in detector._member_version_source_ids.items()
        }
        self.member_version_names = {
            binding: dict(names) for binding, names in detector._member_version_names.items()
        }
        self.member_version_index_source_id = detector._member_version_index_source_id
        self.member_version_epoch = detector._member_version_epoch
        self.member_version_index_epoch = detector._member_version_index_epoch
        self.member_version_flat = {
            binding: list(versions) for binding, versions in detector._member_version_flat.items()
        }
        self.member_version_flat_orders = {
            binding: list(orders)
            for binding, orders in detector._member_version_flat_orders.items()
        }
        self.cache_snapshots: tuple[
            tuple[dict[Any, Any], dict[Any, Any]],
            ...,
        ] = tuple(
            (cache, dict(cache))
            for cache in (
                detector._catalog_visible_member_versions_cache,
                detector._catalog_proxy_handler_properties_cache,
                detector._catalog_accessor_execution_cache,
                detector._catalog_accessor_dependency_facts_cache,
                detector._catalog_assign_source_entries_cache,
                detector._catalog_assign_dependency_facts_cache,
                detector._catalog_object_setter_cache,
                detector._catalog_define_properties_cache,
                detector._catalog_define_properties_dependency_facts_cache,
            )
        )
        self.descriptor_field_work_charged = set(
            detector._catalog_descriptor_field_work_charged,
        )
        self.published_accessor_executions = set(
            detector._catalog_published_accessor_executions,
        )
        self.proxy_target_mutations = {
            target_id: list(mutations)
            for target_id, mutations in detector._catalog_proxy_target_mutations.items()
        }
        self.interpreted_callable_owners = set(
            detector._catalog_interpreted_callable_owners,
        )
        self.caller_roots: (
            tuple[
                dict[tuple[int, str], _RouteCatalogState],
                dict[tuple[int, str], tuple[int, str]],
                list[_RouteCatalogState],
            ]
            | None
        ) = None
        self.context_owner = context
        self.context_metadata = context.metadata if context is not None else None
        root_names = (
            "_reported_incomplete",
            "_catalog_dependency_facts",
            "_catalog_candidate_work",
            "_catalog_candidate_transactions",
            "_catalog_budget_failed_states",
            "_binding_versions",
            "_member_versions",
            "_member_version_source_ids",
            "_member_version_names",
            "_member_version_flat",
            "_member_version_flat_orders",
            "_catalog_visible_member_versions_cache",
            "_catalog_proxy_handler_properties_cache",
            "_catalog_accessor_execution_cache",
            "_catalog_accessor_dependency_facts_cache",
            "_catalog_assign_source_entries_cache",
            "_catalog_assign_dependency_facts_cache",
            "_catalog_object_setter_cache",
            "_catalog_define_properties_cache",
            "_catalog_define_properties_dependency_facts_cache",
            "_catalog_descriptor_field_work_charged",
            "_catalog_published_accessor_executions",
            "_catalog_proxy_target_mutations",
            "_catalog_interpreted_callable_owners",
            "_catalog_local_evidence_stack",
            "_catalog_root_aliases",
            "_catalog_path_aliases",
            "_catalog_object_path_aliases",
            "_catalog_abrupt_callable_owners",
            "_catalog_abrupt_marked_nodes",
            "_catalog_active_catch_handlers",
            "_catalog_catch_handler_by_node",
            "_catalog_unreachable_nodes",
        )
        self.detector_roots = {name: getattr(detector, name) for name in root_names}
        scalar_names = (
            "_static_work",
            "_catalog_budget_observed_work",
            "_catalog_pending_atomic_work_state",
            "_active_catalog_work_state",
            "_catalog_dependency_replay",
            "_catalog_restage_without_work",
            "_catalog_restage_work",
            "_member_version_index_source_id",
            "_member_version_epoch",
            "_member_version_index_epoch",
            "_catalog_unreachable_epoch",
        )
        self.scalar_snapshots = {name: getattr(detector, name) for name in scalar_names}
        self.mutable_snapshots: dict[int, tuple[Any, str, Any]] = {}
        for root in self.detector_roots.values():
            self._capture_mutable_value(root)
        if self.context_metadata is not None:
            self._capture_mutable_value(self.context_metadata)

    def _capture_mutable_value(self, value: Any) -> None:
        if isinstance(value, _RouteCatalogBudgetTransaction):
            return
        if isinstance(value, tuple):
            for item in value:
                self._capture_mutable_value(item)
            return
        if isinstance(value, frozenset):
            for item in value:
                self._capture_mutable_value(item)
            return
        value_id = id(value)
        if value_id in self.mutable_snapshots:
            return
        if isinstance(value, dict):
            if isinstance(value.get("type"), str):
                return
            items = tuple(value.items())
            self.mutable_snapshots[value_id] = (value, "dict", items)
            for key, item in items:
                self._capture_mutable_value(key)
                self._capture_mutable_value(item)
            return
        if isinstance(value, list):
            items = tuple(value)
            self.mutable_snapshots[value_id] = (value, "list", items)
            for item in items:
                self._capture_mutable_value(item)
            return
        if isinstance(value, set):
            set_items = frozenset(value)
            self.mutable_snapshots[value_id] = (value, "set", set_items)
            for item in set_items:
                self._capture_mutable_value(item)
            return
        slot_types = (
            _RouteCapturedReference,
            _RouteCatalogState,
            _RouteCompositionOutcome,
            _RouteLocalEvidence,
            _RoutePropertyDescriptor,
            _RouteProxyReference,
            _RouteValueVersion,
        )
        if not isinstance(value, slot_types):
            return
        slots = tuple((slot, getattr(value, slot)) for slot in value.__slots__)
        self.mutable_snapshots[value_id] = (value, "slots", slots)
        for _slot, item in slots:
            self._capture_mutable_value(item)

    def capture_call_graph(
        self,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        state_order: list[_RouteCatalogState],
    ) -> None:
        if self.caller_roots is not None:
            return
        self.caller_roots = (states, aliases, state_order)
        for root in self.caller_roots:
            self._capture_mutable_value(root)

    def _restore_mutable_graph(self, detector: RouteDetector) -> None:
        for name, root in self.detector_roots.items():
            setattr(detector, name, root)
        if self.context_owner is not None and self.context_metadata is not None:
            self.context_owner.metadata = self.context_metadata
        for value, kind, snapshot in self.mutable_snapshots.values():
            if kind != "slots":
                continue
            for slot, item in snapshot:
                setattr(value, slot, item)
        for value, kind, snapshot in self.mutable_snapshots.values():
            if kind == "dict":
                value.clear()
                if isinstance(value, _CatalogBindingIndex):
                    for key, item in snapshot:
                        value[key] = item
                else:
                    value.update(snapshot)
            elif kind == "list":
                value[:] = snapshot
            elif kind == "set":
                value.clear()
                value.update(snapshot)
        for name, value in self.scalar_snapshots.items():
            setattr(detector, name, value)

    def restore(self, detector: RouteDetector) -> None:
        detector._static_work = self.static_work
        del detector._catalog_dependency_facts[self.dependency_fact_length :]
        detector._reported_incomplete.clear()
        detector._reported_incomplete.update(self.reported_incomplete)
        context = detector._context
        if context is not None:
            if self.context_incomplete_present:
                context.metadata["analysis_incomplete"] = deepcopy(
                    self.context_incomplete_value,
                )
            else:
                context.metadata.pop("analysis_incomplete", None)
        detector._catalog_candidate_work.clear()
        detector._catalog_candidate_work.update(self.candidate_work)
        detector._catalog_candidate_transactions.clear()
        detector._catalog_candidate_transactions.update(self.candidate_transactions)
        detector._catalog_budget_failed_states.clear()
        detector._catalog_budget_failed_states.update(self.budget_failed_states)
        detector._catalog_pending_atomic_work_state = self.pending_atomic_work_state
        detector._active_catalog_work_state = self.active_catalog_work_state
        detector._catalog_dependency_replay = self.dependency_replay
        detector._catalog_restage_without_work = self.restage_without_work
        detector._catalog_restage_work = self.restage_work
        for binding in tuple(detector._binding_versions):
            previous_length = self.binding_version_lengths.get(binding)
            if previous_length is None:
                detector._binding_versions.pop(binding, None)
            else:
                del detector._binding_versions[binding][previous_length:]
        for binding_member in tuple(detector._member_versions):
            previous_length = self.member_version_lengths.get(binding_member)
            if previous_length is None:
                detector._member_versions.pop(binding_member, None)
            else:
                del detector._member_versions[binding_member][previous_length:]
        detector._member_version_source_ids = self.member_version_source_ids
        detector._member_version_names = self.member_version_names
        detector._member_version_index_source_id = self.member_version_index_source_id
        detector._member_version_epoch = self.member_version_epoch
        detector._member_version_index_epoch = self.member_version_index_epoch
        detector._member_version_flat = self.member_version_flat
        detector._member_version_flat_orders = self.member_version_flat_orders
        for cache, previous in self.cache_snapshots:
            cache.clear()
            cache.update(previous)
        detector._catalog_descriptor_field_work_charged.clear()
        detector._catalog_descriptor_field_work_charged.update(
            self.descriptor_field_work_charged,
        )
        detector._catalog_published_accessor_executions.clear()
        detector._catalog_published_accessor_executions.update(
            self.published_accessor_executions,
        )
        detector._catalog_proxy_target_mutations = self.proxy_target_mutations
        detector._catalog_interpreted_callable_owners.clear()
        detector._catalog_interpreted_callable_owners.update(
            self.interpreted_callable_owners,
        )
        self._restore_mutable_graph(detector)


class RouteDetector(BaseRule):
    id = "route-detector"
    name = "Client Route Detector"
    description = "Reconstructs the client route map (React/Vue/Angular routers, compiled JSX)"
    category = Category.ENDPOINT
    severity = Severity.INFO

    ROUTER_FACTORIES = {
        "createbrowserrouter",
        "createhashrouter",
        "creatememoryrouter",
        "createroutesfromelements",
        "useroutes",
        "createrouter",
    }
    VUE_CTORS = {"vuerouter", "router"}
    NG_MEMBERS = {"forroot", "forchild"}
    JSX_CALLEES = {"createelement", "jsx", "jsxs", "jsxdev", "_jsx", "_jsxs", "_jsxdev"}
    STRONG_KEYS = {
        "element",
        "component",
        "children",
        "loadchildren",
        "loadcomponent",
        "lazy",
        "redirectto",
        "errorelement",
        "handle",
        "index",
        "casesensitive",
        "outlet",
        "templateurl",
    }
    SENSITIVE = {
        "admin",
        "internal",
        "debug",
        "dashboard",
        "settings",
        "config",
        "manage",
        "panel",
        "superuser",
        "staff",
        "private",
        "sudo",
        "secret",
        "hidden",
        "billing",
        "account",
    }
    _SENSITIVE_COMPOUNDS = {
        "adminpanel",
        "administrator",
        "debugmode",
        "internalonly",
        "settingspage",
        "superadmin",
        "sysadmin",
    }
    _ROUTE_BINDING = re.compile(
        r"^(?:r|routes?(?:\d+)?|route(?:config|map|table|list|defs?)?(?:\d+)?)$",
        re.IGNORECASE,
    )
    _ROUTE_CATALOG_NAME = re.compile(
        r"(?:^|_)(?:app_|base_)?route(?:s|_paths?|_map|_table|_list|_defs?)?(?:_|$)"
        r"|route(?:s|paths?|map|table|list|defs?)$",
        re.IGNORECASE,
    )
    _SEMANTIC_ROUTE_ENUM_NAME = re.compile(
        r"^(?:(?:app|base|client|site|web)[_-]?)?"
        r"(?:pages?|paths?|navigation(?:[_-]?(?:routes?|paths?|map|table))?"
        r"|nav(?:[_-]?(?:routes?|paths?|map|table))?|screens?|views?)$",
        re.IGNORECASE,
    )
    _NON_CLIENT_ROUTE_CATALOG_NAME = re.compile(
        r"^(?:api|server|graphql|assets?).*route",
        re.IGNORECASE,
    )
    _MINIFIED_COMPILER_BINDING = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]?$")
    STATIC_ASSET_EXTENSIONS = {
        ".js",
        ".mjs",
        ".cjs",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".map",
    }
    _SVG_CMD = re.compile(r"^[MmLlHhVvCcSsQqTtAaZz][\d\s.,\-]")
    _ROUTE_CHARS = re.compile(r"^/?[\w\-.:*/\[\]~()%@${}]+$")
    _ROUTE_QUERY_FRAGMENT_CHARS = re.compile(r"^[\w\-.:*/\[\]~()%@${}?=&+,;!']*$")

    def __init__(self) -> None:
        self._initialize_file_state()

    # Instance state that describes one file only. One detector serves every file of its engine,
    # of a worker process or of a validation run; `_forget_previous_file` removes all of it and
    # `_initialize_file_state` rebinds fresh containers when the next `match` begins (R4 S-1).
    _PER_FILE_STATE: tuple[str, ...] = (
        "_named_nodes", "_route_component_names", "_context", "_static_work", "_catalog_items",
        "_catalog_findings", "_catalog_paths_seen", "_next_manifest_routes", "_compiled_enum_cache",
        "_reported_incomplete", "_active_collections", "_scopes", "_function_scope_ids", "_node_scope",
        "_parent_node", "_binding_nodes", "_ambiguous_bindings", "_enum_members_by_binding",
        "_node_order", "_final_snapshot_order", "_binding_execution_owners", "_binding_versions",
        "_member_versions", "_member_version_source_ids", "_member_version_names",
        "_member_version_index_source_id", "_member_version_epoch", "_member_version_index_epoch",
        "_member_version_flat", "_member_version_flat_orders", "_execution_owner_nodes",
        "_function_invocation_orders", "_function_dynamic_invocations", "_cross_owner_binding_versions",
        "_cross_owner_member_versions", "_catalog_descriptor_calls_by_binding", "_active_runtime_owner",
        "_active_runtime_before_order", "_catalog_native_aliases", "_catalog_native_alias_candidates",
        "_catalog_integrity_alias_candidates", "_catalog_native_method_aliases",
        "_catalog_native_mutations", "_catalog_native_restores", "_catalog_native_descriptor_aliases",
        "_catalog_native_target_aliases", "_catalog_container_effects",
        "_catalog_proxy_target_mutations", "_catalog_root_aliases", "_catalog_path_aliases",
        "_catalog_object_path_aliases", "_catalog_abrupt_callable_owners",
        "_catalog_abrupt_marked_nodes", "_catalog_active_catch_handlers",
        "_catalog_catch_handler_by_node", "_catalog_interpreted_callable_owners",
        "_catalog_static_method_callables", "_catalog_unreachable_nodes", "_catalog_unreachable_epoch",
        "_catalog_visible_member_versions_cache", "_catalog_charge_visible_member_versions",
        "_catalog_proxy_handler_properties_cache", "_catalog_accessor_execution_cache",
        "_catalog_accessor_dependency_facts_cache", "_catalog_published_accessor_executions",
        "_catalog_assign_source_entries_cache", "_catalog_assign_dependency_facts_cache",
        "_catalog_object_setter_cache", "_catalog_define_properties_cache",
        "_catalog_define_properties_dependency_facts_cache", "_catalog_dependency_facts",
        "_catalog_local_evidence_stack", "_catalog_descriptor_field_work_charged",
        "_active_catalog_work_state", "_catalog_pending_atomic_work_state",
        "_catalog_budget_failed_states", "_catalog_budget_observed_work", "_catalog_candidate_work",
        "_catalog_candidate_transactions", "_catalog_budget_rollback_epoch",
        "_catalog_rolled_back_bulk_calls", "_catalog_rolled_back_state_bindings",
        "_catalog_dependency_replay", "_catalog_restage_without_work", "_catalog_restage_work",
    )

    def _initialize_file_state(self) -> None:
        """Bind the fresh per-file state (every name of ``_PER_FILE_STATE``)."""
        self._named_nodes: dict[str, dict] = {}
        self._route_component_names: set[str] = {"route"}
        self._context: AnalysisContext | None = None
        self._static_work = 0
        self._catalog_items = 0
        self._catalog_findings = 0
        self._catalog_paths_seen: set[str] = set()
        self._next_manifest_routes: set[str] = set()
        self._compiled_enum_cache: dict[
            int,
            tuple[str, list[tuple[str, dict[str, Any], str]]],
        ] = {}
        self._reported_incomplete: set[str] = set()
        self._active_collections: set[int] = set()
        self._scopes: list[_RouteScope] = []
        self._function_scope_ids: set[int] = {0}
        self._node_scope: dict[int, int] = {}
        self._parent_node: dict[int, dict[str, Any]] = {}
        self._binding_nodes: dict[tuple[int, str], dict] = {}
        self._ambiguous_bindings: set[tuple[int, str]] = set()
        self._enum_members_by_binding: dict[tuple[int, str], dict[str, dict]] = {}
        self._node_order: dict[int, int] = {}
        self._final_snapshot_order = 0
        self._binding_execution_owners: dict[tuple[int, str], int] = {}
        self._binding_versions: dict[
            tuple[int, str],
            list[_RouteValueVersion],
        ] = {}
        self._member_versions: dict[
            tuple[tuple[int, str], str],
            list[_RouteValueVersion],
        ] = {}
        self._member_version_source_ids: dict[
            tuple[int, str],
            set[int],
        ] = {}
        self._member_version_names: dict[
            tuple[int, str],
            dict[str, None],
        ] = {}
        self._member_version_index_source_id = id(self._member_versions)
        self._member_version_epoch = 0
        self._member_version_index_epoch = -1
        self._member_version_flat: dict[
            tuple[int, str],
            list[tuple[str, _RouteValueVersion]],
        ] = {}
        self._member_version_flat_orders: dict[
            tuple[int, str],
            list[int],
        ] = {}
        self._execution_owner_nodes: dict[int, dict[str, Any]] = {}
        self._function_invocation_orders: dict[int, list[int]] = {}
        self._function_dynamic_invocations: set[int] = set()
        self._cross_owner_binding_versions: dict[
            int,
            list[tuple[tuple[int, str], _RouteValueVersion]],
        ] = {}
        self._cross_owner_member_versions: dict[
            int,
            list[tuple[tuple[int, str], str, _RouteValueVersion]],
        ] = {}
        self._catalog_descriptor_calls_by_binding: dict[
            tuple[int, str],
            list[tuple[int, dict[str, Any]]],
        ] = {}
        self._active_runtime_owner: int | None = None
        self._active_runtime_before_order = 0
        self._catalog_native_aliases: dict[
            tuple[int, str],
            tuple[str, int],
        ] = {}
        self._catalog_native_alias_candidates: dict[tuple[int, str], str] = {}
        self._catalog_integrity_alias_candidates: dict[tuple[int, str], str] = {}
        self._catalog_native_method_aliases: dict[
            tuple[int, str],
            tuple[str, str, tuple[int, int]],
        ] = {}
        self._catalog_native_mutations: dict[
            tuple[str, str],
            list[tuple[int, int]],
        ] = {}
        self._catalog_native_restores: dict[
            tuple[str, str],
            list[tuple[int, int]],
        ] = {}
        self._catalog_native_descriptor_aliases: dict[
            tuple[int, str],
            tuple[str, str, tuple[int, int]],
        ] = {}
        self._catalog_native_target_aliases: dict[
            tuple[int, str],
            tuple[str, int],
        ] = {}
        self._catalog_container_effects: dict[
            tuple[int, str],
            list[tuple[tuple[int, int], dict[str, Any]]],
        ] = {}
        self._catalog_proxy_target_mutations: dict[
            int,
            list[
                tuple[
                    int,
                    int,
                    str,
                    str,
                    dict[str, Any] | None,
                ]
            ],
        ] = {}
        self._catalog_root_aliases = _CatalogBindingIndex()
        self._catalog_path_aliases = _CatalogBindingIndex()
        self._catalog_object_path_aliases = _CatalogBindingIndex()
        self._catalog_abrupt_callable_owners: set[int] = set()
        self._catalog_abrupt_marked_nodes: set[int] = set()
        self._catalog_active_catch_handlers: set[int] = set()
        self._catalog_catch_handler_by_node: dict[int, int] = {}
        self._catalog_interpreted_callable_owners: set[int] = set()
        self._catalog_static_method_callables: dict[
            tuple[int, str, str],
            dict[str, Any],
        ] = {}
        self._catalog_unreachable_nodes: set[int] = set()
        self._catalog_unreachable_epoch = 0
        self._catalog_visible_member_versions_cache: dict[
            tuple[object, ...],
            tuple[tuple[str, _RouteValueVersion], ...],
        ] = {}
        self._catalog_charge_visible_member_versions = False
        self._catalog_proxy_handler_properties_cache: dict[
            tuple[object, ...],
            tuple[dict[str, tuple[str, dict[str, Any]]], bool] | None,
        ] = {}
        self._catalog_accessor_execution_cache: dict[
            tuple[object, ...],
            _RouteAccessorExecution | tuple[str, dict[str, Any] | None],
        ] = {}
        self._catalog_accessor_dependency_facts_cache: dict[
            tuple[object, ...],
            tuple[tuple[str, str, int], ...],
        ] = {}
        self._catalog_published_accessor_executions: set[tuple[object, ...]] = set()
        self._catalog_assign_source_entries_cache: dict[
            tuple[int, int],
            list[tuple[str, str, dict[str, Any]]] | None,
        ] = {}
        self._catalog_assign_dependency_facts_cache: dict[
            tuple[int, int],
            tuple[tuple[str, str, int], ...],
        ] = {}
        self._catalog_object_setter_cache: dict[
            tuple[int, int],
            dict[str, dict[str, Any]] | None,
        ] = {}
        self._catalog_define_properties_cache: dict[
            tuple[int, int],
            _RouteDefinePropertiesExecution
            | tuple[str, list[tuple[str, _RoutePropertyDescriptor]]],
        ] = {}
        self._catalog_define_properties_dependency_facts_cache: dict[
            tuple[int, int],
            tuple[tuple[str, str, int], ...],
        ] = {}
        self._catalog_dependency_facts: list[tuple[str, str, int]] = []
        self._catalog_local_evidence_stack: list[_RouteLocalEvidence] = []
        self._catalog_descriptor_field_work_charged: set[int] = set()
        self._active_catalog_work_state: _RouteCatalogState | None = None
        self._catalog_pending_atomic_work_state: _RouteCatalogState | None = None
        self._catalog_budget_failed_states: set[int] = set()
        self._catalog_budget_observed_work = 0
        self._catalog_candidate_work: dict[int, int] = {}
        self._catalog_candidate_transactions: dict[
            int,
            _RouteCatalogBudgetTransaction,
        ] = {}
        self._catalog_budget_rollback_epoch = 0
        self._catalog_rolled_back_bulk_calls: set[int] = set()
        self._catalog_rolled_back_state_bindings: set[tuple[int, str]] = set()
        self._catalog_dependency_replay = False
        self._catalog_restage_without_work = False
        self._catalog_restage_work = 0

    def _forget_previous_file(self) -> None:
        """Start a `match` from a fresh detector's state (R4 S-1).

        A partial, empty or regex-fallback file returns before the route graph is rebuilt, which
        kept the previous file's AST graph (`_node_order`, `_parent_node`, `_named_nodes`,
        `_binding_nodes`, ...) alive through it. Only the names are removed and then rebound to new
        containers: the previous containers are never mutated, because results of the earlier file
        may still hold them, and the state of a file stays readable after its `match` until the
        next `match` begins.
        """
        state = object.__getattribute__(self, "__dict__")
        for name in RouteDetector._PER_FILE_STATE:
            if name in state:
                object.__delattr__(self, name)
        RouteDetector._initialize_file_state(self)

    def _begin_catalog_local_evidence(
        self,
        *,
        owns_accessor_effects: bool = False,
        suppresses_accessor_effects: bool = False,
    ) -> _RouteLocalEvidence:
        evidence = _RouteLocalEvidence(
            owns_accessor_effects=owns_accessor_effects,
            suppresses_accessor_effects=suppresses_accessor_effects,
        )
        self._catalog_local_evidence_stack.append(evidence)
        return evidence

    def _catalog_accessor_effect_key_is_context_free(
        self,
        key: tuple[object, ...],
    ) -> bool:
        cached = self._catalog_accessor_execution_cache.get(key)
        if not isinstance(cached, _RouteAccessorExecution):
            return cached is not None
        return all(effect.target_kind == "state" for effect in cached.effects)

    def _record_catalog_accessor_effect_keys(
        self,
        keys: tuple[tuple[object, ...], ...],
    ) -> None:
        if not self._catalog_local_evidence_stack:
            return
        for key in keys:
            context_free = self._catalog_accessor_effect_key_is_context_free(key)
            target: _RouteLocalEvidence | None = (
                self._catalog_local_evidence_stack[-1] if context_free else None
            )
            for evidence in reversed(self._catalog_local_evidence_stack):
                if evidence.suppresses_accessor_effects:
                    target = None
                    break
                if evidence.owns_accessor_effects:
                    target = evidence if context_free else None
                    break
            if target is not None:
                target.accessor_effect_keys.append(key)

    def _finish_catalog_local_evidence(
        self,
        evidence: _RouteLocalEvidence,
        *,
        selected: bool,
        propagate_accessor_effects: bool = True,
    ) -> None:
        if (
            not self._catalog_local_evidence_stack
            or self._catalog_local_evidence_stack[-1] is not evidence
        ):
            raise RuntimeError("route local evidence scopes must close in LIFO order")
        self._catalog_local_evidence_stack.pop()
        if not selected:
            return
        if self._catalog_local_evidence_stack:
            parent = self._catalog_local_evidence_stack[-1]
            if propagate_accessor_effects:
                parent.accessor_effect_keys.extend(evidence.accessor_effect_keys)
            for fact in evidence.facts:
                if fact not in parent.facts:
                    parent.facts.append(fact)
            parent_reasons = {reason for reason, _details in parent.events}
            for reason, details in evidence.events:
                if reason not in parent_reasons:
                    parent.events.append((reason, details))
                    parent_reasons.add(reason)
            return
        for fact in evidence.facts:
            self._catalog_dependency_facts.append(fact)
        for reason, details in evidence.events:
            self._publish_incomplete(reason, details)

    def _publish_incomplete(self, reason: str, details: dict[str, Any]) -> None:
        if reason in self._reported_incomplete or self._context is None:
            return
        self._reported_incomplete.add(reason)
        event = {
            "component": "route_detector",
            "reason": reason,
            "partial_results": True,
            **details,
        }
        events = self._context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(events, list) and event not in events:
            events.append(event)

    def _note_incomplete(self, reason: str, **details: Any) -> None:
        if self._catalog_local_evidence_stack:
            if reason in self._reported_incomplete or any(
                reason == staged_reason
                for evidence in self._catalog_local_evidence_stack
                for staged_reason, _staged_details in evidence.events
            ):
                return
            self._catalog_local_evidence_stack[-1].events.append((reason, dict(details)))
            return
        self._publish_incomplete(reason, dict(details))

    def _spend_static_work(self) -> bool:
        if self._catalog_restage_without_work:
            self._catalog_restage_work += 1
            return True
        if self._static_work > _MAX_ROUTE_STATIC_WORK:
            return False
        self._static_work += 1
        if self._static_work <= _MAX_ROUTE_STATIC_WORK:
            return True
        self._catalog_budget_observed_work = max(
            self._catalog_budget_observed_work,
            self._static_work,
        )
        failed_state = self._catalog_pending_atomic_work_state or self._active_catalog_work_state
        if failed_state is not None:
            failed_state.atomic_inventory = True
            failed_state.atomic_inventory_valid = False
            self._catalog_budget_failed_states.add(
                id(failed_state),
            )
        self._note_incomplete(
            "route_static_resolution_budget_exhausted",
            work=self._static_work,
            max_work=_MAX_ROUTE_STATIC_WORK,
        )
        return False

    @classmethod
    def _is_non_client_route_catalog_name(cls, name: str) -> bool:
        normalized = re.sub(r"[^A-Za-z0-9]+", "", name)
        return bool(name and cls._NON_CLIENT_ROUTE_CATALOG_NAME.match(normalized))

    @classmethod
    def _is_route_catalog_name(cls, name: str) -> bool:
        return bool(
            name
            and not cls._is_non_client_route_catalog_name(name)
            and cls._ROUTE_CATALOG_NAME.search(name)
        )

    def _is_semantic_route_enum_name(self, name: str) -> bool:
        return bool(name and self._SEMANTIC_ROUTE_ENUM_NAME.fullmatch(name))

    def _is_semantic_route_enum(
        self,
        node: dict[str, Any],
        name: str,
    ) -> bool:
        if self._is_route_catalog_name(name):
            return True
        if not self._is_semantic_route_enum_name(name):
            return False
        members = [member for member in node.get("members", []) or [] if isinstance(member, dict)]
        if len(members) < 2:
            return False
        for member in members:
            initializer = member.get("initializer")
            value = self._resolve_static_string(initializer)
            if (
                not isinstance(initializer, dict)
                or value is None
                or not (value.startswith(("/", "#/")) or value == "*")
                or not self._catalog_path_looks_route(value)
            ):
                return False
        return True

    def _route_pattern_names(self, node: Any) -> Iterator[str]:
        if not isinstance(node, dict):
            return
        node_type = node.get("type")
        if node_type == "Identifier":
            name = node.get("name")
            if isinstance(name, str):
                yield name
            return
        if node_type in {"AssignmentPattern", "RestElement"}:
            child = node.get("left") if node_type == "AssignmentPattern" else node.get("argument")
            yield from self._route_pattern_names(child)
            return
        if node_type == "ObjectPattern":
            for prop in node.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                child = (
                    prop.get("argument") if prop.get("type") == "RestElement" else prop.get("value")
                )
                yield from self._route_pattern_names(child)
            return
        if node_type == "ArrayPattern":
            for element in node.get("elements", []) or []:
                yield from self._route_pattern_names(element)

    def _nearest_route_function_scope(self, scope: _RouteScope) -> _RouteScope:
        current = scope
        while current.parent is not None and current.id not in self._function_scope_ids:
            current = current.parent
        return current

    def _add_binding_node(
        self,
        binding: tuple[int, str],
        node: dict[str, Any],
    ) -> None:
        if binding in self._binding_nodes:
            self._ambiguous_bindings.add(binding)
        else:
            self._binding_nodes[binding] = node

    def _build_route_scopes(self, ast: dict[str, Any]) -> list[dict[str, Any]]:
        self._scopes = [_RouteScope(0, None)]
        self._function_scope_ids = {0}
        self._node_scope = {}
        self._parent_node = {}
        self._binding_nodes = {}
        self._ambiguous_bindings = set()
        self._enum_members_by_binding = {}
        self._node_order = {}
        self._final_snapshot_order = 0
        self._binding_execution_owners = {}
        self._binding_versions = {}
        self._member_versions = {}
        self._member_version_source_ids = {}
        self._member_version_names = {}
        self._member_version_index_source_id = id(self._member_versions)
        self._member_version_epoch = 0
        self._member_version_index_epoch = -1
        self._member_version_flat = {}
        self._member_version_flat_orders = {}
        self._execution_owner_nodes = {}
        self._function_invocation_orders = {}
        self._function_dynamic_invocations = set()
        self._cross_owner_binding_versions = {}
        self._cross_owner_member_versions = {}
        self._catalog_descriptor_calls_by_binding = {}
        self._active_runtime_owner = None
        self._active_runtime_before_order = 0
        self._catalog_native_aliases = {}
        self._catalog_native_alias_candidates = {}
        self._catalog_integrity_alias_candidates = {}
        self._catalog_native_method_aliases = {}
        self._catalog_native_restores = {}
        self._catalog_native_descriptor_aliases = {}
        self._catalog_native_target_aliases = {}
        self._catalog_native_mutations = {}
        self._catalog_native_restores = {}
        self._catalog_native_descriptor_aliases = {}
        self._catalog_native_target_aliases = {}
        self._catalog_container_effects = {}
        self._catalog_proxy_target_mutations = {}
        self._catalog_root_aliases = _CatalogBindingIndex()
        self._catalog_path_aliases = _CatalogBindingIndex()
        self._catalog_object_path_aliases = _CatalogBindingIndex()
        self._catalog_abrupt_callable_owners = set()
        self._catalog_abrupt_marked_nodes = set()
        self._catalog_active_catch_handlers = set()
        self._catalog_catch_handler_by_node = {}
        self._catalog_interpreted_callable_owners = set()
        self._catalog_static_method_callables = {}
        self._catalog_unreachable_nodes = set()
        self._catalog_unreachable_epoch = 0
        self._catalog_visible_member_versions_cache = {}
        self._catalog_charge_visible_member_versions = False
        self._catalog_proxy_handler_properties_cache = {}
        self._catalog_accessor_execution_cache = {}
        self._catalog_accessor_dependency_facts_cache = {}
        self._catalog_published_accessor_executions = set()
        self._catalog_assign_source_entries_cache = {}
        self._catalog_assign_dependency_facts_cache = {}
        self._catalog_object_setter_cache = {}
        self._catalog_define_properties_cache = {}
        self._catalog_define_properties_dependency_facts_cache = {}
        self._catalog_dependency_facts = []
        self._catalog_local_evidence_stack = []
        self._catalog_descriptor_field_work_charged = set()
        self._active_catalog_work_state = None
        self._catalog_pending_atomic_work_state = None
        self._catalog_budget_failed_states = set()
        self._catalog_budget_observed_work = 0
        self._catalog_candidate_work = {}
        self._catalog_candidate_transactions = {}
        self._catalog_budget_rollback_epoch = 0
        self._catalog_rolled_back_bulk_calls = set()
        self._catalog_rolled_back_state_bindings = set()
        self._catalog_dependency_replay = False
        self._catalog_restage_without_work = False
        self._catalog_restage_work = 0
        nodes: list[dict[str, Any]] = []
        stack: list[tuple[dict[str, Any], _RouteScope]] = [(ast, self._scopes[0])]
        while stack:
            node, scope = stack.pop()
            if len(nodes) >= _MAX_ROUTE_AST_NODES:
                self._note_incomplete(
                    "route_ast_node_budget_exhausted",
                    processed=len(nodes),
                    limit=_MAX_ROUTE_AST_NODES,
                )
                break
            nodes.append(node)
            self._node_order[id(node)] = len(nodes)
            node_type = node.get("type")
            if node_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
                "Program",
                "StaticBlock",
            }:
                self._execution_owner_nodes[id(node)] = node
            child_scope = scope

            if node_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
            }:
                ident = node.get("id") or {}
                function_name = (
                    ident.get("name")
                    if isinstance(ident, dict) and isinstance(ident.get("name"), str)
                    else ""
                )
                if node_type == "FunctionDeclaration" and function_name:
                    scope.names.add(function_name)
                    self._add_binding_node((scope.id, function_name), node)
                child_scope = _RouteScope(len(self._scopes), scope)
                self._scopes.append(child_scope)
                self._function_scope_ids.add(child_scope.id)
                if node_type == "FunctionExpression" and function_name:
                    child_scope.names.add(function_name)
                    self._add_binding_node((child_scope.id, function_name), node)
                for parameter in node.get("params", []) or []:
                    child_scope.names.update(self._route_pattern_names(parameter))
            elif node_type in {
                "BlockStatement",
                "CatchClause",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "StaticBlock",
                "SwitchStatement",
            }:
                child_scope = _RouteScope(len(self._scopes), scope)
                self._scopes.append(child_scope)
                if node_type == "StaticBlock":
                    self._function_scope_ids.add(child_scope.id)
                if node_type == "CatchClause":
                    child_scope.names.update(self._route_pattern_names(node.get("param")))

            self._node_scope[id(node)] = child_scope.id

            if node_type == "VariableDeclaration":
                target = (
                    self._nearest_route_function_scope(child_scope)
                    if node.get("kind") == "var"
                    else child_scope
                )
                for declarator in node.get("declarations", []) or []:
                    if not isinstance(declarator, dict):
                        continue
                    names = tuple(self._route_pattern_names(declarator.get("id")))
                    target.names.update(names)
                    initializer = declarator.get("init")
                    for name in names:
                        binding = (target.id, name)
                        if isinstance(initializer, dict):
                            self._add_binding_node(binding, initializer)
            elif node_type == "ImportDeclaration":
                for specifier in node.get("specifiers", []) or []:
                    local = specifier.get("local") if isinstance(specifier, dict) else None
                    for name in self._route_pattern_names(local):
                        child_scope.names.add(name)
            elif node_type == "TSEnumDeclaration":
                ident = node.get("id") or {}
                enum_name = (
                    ident.get("name")
                    if isinstance(ident, dict) and isinstance(ident.get("name"), str)
                    else ""
                )
                if enum_name:
                    child_scope.names.add(enum_name)
                    binding = (child_scope.id, enum_name)
                    self._add_binding_node(binding, node)
                    members: dict[str, dict] = {}
                    for member in node.get("members", []) or []:
                        if not isinstance(member, dict):
                            continue
                        member_name = self._extract_property_name(member.get("id"))
                        initializer = member.get("initializer")
                        if member_name and isinstance(initializer, dict):
                            members[member_name] = initializer
                    self._enum_members_by_binding[binding] = members
            elif node_type == "ClassDeclaration":
                ident = node.get("id") or {}
                class_name = (
                    ident.get("name")
                    if isinstance(ident, dict) and isinstance(ident.get("name"), str)
                    else ""
                )
                if class_name:
                    child_scope.names.add(class_name)

            children: list[dict[str, Any]] = []
            for key, value in node.items():
                if key in {"loc", "range"}:
                    continue
                if isinstance(value, dict):
                    children.append(value)
                elif isinstance(value, list):
                    children.extend(item for item in value if isinstance(item, dict))
            for child in children:
                self._parent_node[id(child)] = node
            stack.extend((child, child_scope) for child in reversed(children))

        self._final_snapshot_order = len(nodes) + 1
        self._build_route_value_versions(nodes)
        self._index_route_function_invocations(nodes)
        return nodes

    def _raw_static_member_name(self, member: Any) -> str:
        if not isinstance(member, dict) or member.get("type") != "MemberExpression":
            return ""
        prop = member.get("property")
        if not member.get("computed"):
            return self._extract_property_name(prop)
        if not isinstance(prop, dict) or prop.get("type") != "Literal":
            return ""
        value = prop.get("value")
        if isinstance(value, str):
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
        return ""

    @staticmethod
    def _string_addition_node(
        left: dict[str, Any],
        right: dict[str, Any],
        source: dict[str, Any],
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "type": "BinaryExpression",
            "operator": "+",
            "left": left,
            "right": right,
        }
        if isinstance(source.get("loc"), dict):
            result["loc"] = source["loc"]
        if isinstance(source.get("range"), list):
            result["range"] = source["range"]
        return result

    def _append_binding_version(
        self,
        binding: tuple[int, str],
        version: _RouteValueVersion,
    ) -> None:
        self._binding_versions.setdefault(binding, []).append(version)

    def _append_member_version(
        self,
        binding: tuple[int, str],
        member: str,
        version: _RouteValueVersion,
    ) -> None:
        self._member_versions.setdefault((binding, member), []).append(version)
        self._member_version_source_ids.setdefault(binding, set()).add(
            id(version.source),
        )
        self._member_version_names.setdefault(binding, {})[member] = None
        self._member_version_epoch += 1
        self._catalog_visible_member_versions_cache.clear()
        self._catalog_proxy_handler_properties_cache.clear()

    def _ensure_member_version_indexes(self) -> None:
        mapping_id = id(self._member_versions)
        if (
            mapping_id == self._member_version_index_source_id
            and self._member_version_index_epoch == self._member_version_epoch
        ):
            return
        source_ids: dict[tuple[int, str], set[int]] = {}
        member_names: dict[tuple[int, str], dict[str, None]] = {}
        for (binding, member), versions in self._member_versions.items():
            member_names.setdefault(binding, {})[member] = None
            sources = source_ids.setdefault(binding, set())
            sources.update(id(version.source) for version in versions)
        self._member_version_source_ids = source_ids
        self._member_version_names = member_names
        self._member_version_index_source_id = mapping_id
        flat: dict[
            tuple[int, str],
            list[tuple[str, _RouteValueVersion]],
        ] = {}
        for (binding, member), versions in self._member_versions.items():
            flat.setdefault(binding, []).extend((member, version) for version in versions)
        for binding_versions in flat.values():
            binding_versions.sort(
                key=lambda item: (
                    item[1].order,
                    self._node_order.get(id(item[1].source), 0),
                    item[0],
                )
            )
        self._member_version_flat = flat
        self._member_version_flat_orders = {
            binding: [version.order for _member, version in versions]
            for binding, versions in flat.items()
        }
        self._member_version_index_epoch = self._member_version_epoch

    def _record_binding_write(
        self,
        binding: tuple[int, str],
        binding_owner: int,
        writer_owner: int,
        version: _RouteValueVersion,
    ) -> None:
        if writer_owner == binding_owner:
            self._append_binding_version(binding, version)
            return
        if self._cross_owner_write_is_unreachable(version.source, writer_owner):
            return
        self._cross_owner_binding_versions.setdefault(writer_owner, []).append((binding, version))

    def _record_member_write(
        self,
        binding: tuple[int, str],
        member: str,
        binding_owner: int,
        writer_owner: int,
        version: _RouteValueVersion,
    ) -> None:
        if writer_owner == binding_owner:
            self._append_member_version(binding, member, version)
            return
        if self._cross_owner_write_is_unreachable(version.source, writer_owner):
            return
        self._cross_owner_member_versions.setdefault(writer_owner, []).append(
            (binding, member, version)
        )

    def _cross_owner_write_is_unreachable(
        self,
        source: dict[str, Any],
        writer_owner: int,
    ) -> bool:
        owner = self._execution_owner_nodes.get(writer_owner)
        body = owner.get("body") if isinstance(owner, dict) else None
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return False
        current = source
        parent = self._parent_node.get(id(current))
        while isinstance(parent, dict) and parent is not body:
            current = parent
            parent = self._parent_node.get(id(current))
        if parent is not body:
            return False
        for statement in body.get("body", []) or []:
            if statement is current:
                return False
            if isinstance(statement, dict) and statement.get("type") == "ReturnStatement":
                return True
        return False

    def _build_route_value_versions(
        self,
        nodes: list[dict[str, Any]],
    ) -> None:
        for node in nodes:
            node_type = node.get("type")
            order = self._node_order.get(id(node), 0)
            if node_type == "CallExpression":
                callee = node.get("callee") or {}
                arguments = node.get("arguments") or []
                owner = callee.get("object") if callee.get("type") == "MemberExpression" else None
                operation = self._raw_static_member_name(callee)
                target = arguments[0] if arguments else None
                if (
                    isinstance(owner, dict)
                    and owner.get("type") == "Identifier"
                    and owner.get("name") in {"Object", "Reflect"}
                    and operation in {"defineProperties", "defineProperty"}
                    and isinstance(target, dict)
                    and target.get("type") == "Identifier"
                    and isinstance(target.get("name"), str)
                ):
                    binding = self._route_binding(target["name"], target)
                    self._catalog_descriptor_calls_by_binding.setdefault(
                        binding,
                        [],
                    ).append((order, node))
            if node_type == "VariableDeclarator":
                ident = node.get("id") or {}
                name = ident.get("name") if ident.get("type") == "Identifier" else None
                if not isinstance(name, str):
                    continue
                binding = self._route_binding(name, ident)
                self._binding_execution_owners.setdefault(
                    binding,
                    self._catalog_execution_owner(node),
                )
                initializer = node.get("init")
                self._append_binding_version(
                    binding,
                    _RouteValueVersion(
                        order,
                        initializer if isinstance(initializer, dict) else None,
                        exact=True,
                        source=node,
                        kind="declaration_initializer",
                    ),
                )
                continue
            if node_type == "FunctionDeclaration":
                ident = node.get("id") or {}
                name = ident.get("name") if isinstance(ident, dict) else None
                if not isinstance(name, str):
                    continue
                binding = self._route_binding(name, ident)
                outer = self._parent_node.get(id(node))
                declaration_owner = (
                    self._catalog_execution_owner(outer) if isinstance(outer, dict) else 0
                )
                self._binding_execution_owners.setdefault(binding, declaration_owner)
                self._append_binding_version(
                    binding,
                    _RouteValueVersion(
                        -1,
                        node,
                        exact=True,
                        source=node,
                        kind="function_declaration",
                    ),
                )
                continue
            if node_type == "TSEnumDeclaration":
                ident = node.get("id") or {}
                name = ident.get("name") if isinstance(ident, dict) else None
                if not isinstance(name, str):
                    continue
                binding = self._route_binding(name, ident)
                self._binding_execution_owners.setdefault(
                    binding,
                    self._catalog_execution_owner(node),
                )
                self._append_binding_version(
                    binding,
                    _RouteValueVersion(
                        order,
                        node,
                        exact=True,
                        source=node,
                        kind="enum_declaration",
                    ),
                )
                continue

            if node_type == "AssignmentExpression":
                left = node.get("left") or {}
                operator = str(node.get("operator") or "")
                if left.get("type") == "Identifier":
                    name = left.get("name")
                    if not isinstance(name, str):
                        continue
                    binding = self._route_binding(name, left)
                    binding_owner = self._binding_execution_owners.get(binding)
                    if binding_owner is None:
                        continue
                    writer_owner = self._catalog_execution_owner(node)
                    direct = self._route_write_is_direct(node, writer_owner)
                    right = node.get("right")
                    value: dict[str, Any] | None = None
                    if direct and isinstance(right, dict):
                        if operator == "=":
                            value = right
                        elif operator == "+=":
                            value = self._string_addition_node(left, right, node)
                    self._record_binding_write(
                        binding,
                        binding_owner,
                        writer_owner,
                        _RouteValueVersion(
                            order,
                            value,
                            exact=direct and operator in {"=", "+="},
                            source=node,
                            kind=(
                                "scalar_assignment"
                                if direct and operator == "="
                                else "scalar_compound_assignment"
                                if direct and operator == "+="
                                else "conditional_scalar_assignment"
                            ),
                        ),
                    )
                    continue
                if left.get("type") != "MemberExpression":
                    continue
                owner = left.get("object") or {}
                owner_name = owner.get("name") if owner.get("type") == "Identifier" else None
                if not isinstance(owner_name, str):
                    continue
                binding = self._route_binding(owner_name, owner)
                binding_owner = self._binding_execution_owners.get(binding)
                if binding_owner is None:
                    continue
                writer_owner = self._catalog_execution_owner(node)
                member = self._raw_static_member_name(left)
                direct = self._route_write_is_direct(node, writer_owner)
                right = node.get("right")
                value = None
                if member and direct and isinstance(right, dict):
                    if operator == "=":
                        value = right
                    elif operator == "+=":
                        value = self._string_addition_node(left, right, node)
                self._record_member_write(
                    binding,
                    member or "*",
                    binding_owner,
                    writer_owner,
                    _RouteValueVersion(
                        order,
                        value,
                        exact=bool(member) and direct and operator in {"=", "+="},
                        source=node,
                        kind=(
                            "member_assignment"
                            if member and direct and operator == "="
                            else "member_compound_assignment"
                            if member and direct and operator == "+="
                            else "conditional_member_assignment"
                        ),
                    ),
                )
                continue

            if node_type == "UpdateExpression":
                target = node.get("argument") or {}
                if target.get("type") == "Identifier":
                    name = target.get("name")
                    if not isinstance(name, str):
                        continue
                    binding = self._route_binding(name, target)
                    binding_owner = self._binding_execution_owners.get(binding)
                    if binding_owner is None:
                        continue
                    writer_owner = self._catalog_execution_owner(node)
                    self._record_binding_write(
                        binding,
                        binding_owner,
                        writer_owner,
                        _RouteValueVersion(
                            order,
                            None,
                            exact=False,
                            source=node,
                            kind="scalar_update",
                        ),
                    )
                    continue
                owner = target.get("object") or {}
                owner_name = (
                    owner.get("name")
                    if target.get("type") == "MemberExpression"
                    and owner.get("type") == "Identifier"
                    else None
                )
                if not isinstance(owner_name, str):
                    continue
                binding = self._route_binding(owner_name, owner)
                binding_owner = self._binding_execution_owners.get(binding)
                if binding_owner is None:
                    continue
                writer_owner = self._catalog_execution_owner(node)
                member = self._raw_static_member_name(target)
                self._record_member_write(
                    binding,
                    member or "*",
                    binding_owner,
                    writer_owner,
                    _RouteValueVersion(
                        order,
                        None,
                        exact=False,
                        source=node,
                        kind="member_update",
                    ),
                )
                continue

            if node_type == "UnaryExpression" and node.get("operator") == "delete":
                target = node.get("argument") or {}
                owner = target.get("object") or {}
                owner_name = (
                    owner.get("name")
                    if target.get("type") == "MemberExpression"
                    and owner.get("type") == "Identifier"
                    else None
                )
                if not isinstance(owner_name, str):
                    continue
                binding = self._route_binding(owner_name, owner)
                binding_owner = self._binding_execution_owners.get(binding)
                if binding_owner is None:
                    continue
                writer_owner = self._catalog_execution_owner(node)
                member = self._raw_static_member_name(target)
                direct = self._route_write_is_direct(node, writer_owner)
                self._record_member_write(
                    binding,
                    member or "*",
                    binding_owner,
                    writer_owner,
                    _RouteValueVersion(
                        order,
                        None,
                        exact=bool(member) and direct,
                        source=node,
                        kind=(
                            "member_delete" if member and direct else "conditional_member_delete"
                        ),
                    ),
                )

    def _route_callable_identity(
        self,
        node: Any,
        evaluation_order: int,
        resolving: set[tuple[int, str]] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        resolving = set() if resolving is None else set(resolving)
        node_type = node.get("type")
        if node_type in {
            "TSAsExpression",
            "TSSatisfiesExpression",
            "TSNonNullExpression",
            "ParenthesizedExpression",
        }:
            return self._route_callable_identity(
                node.get("expression"),
                evaluation_order,
                resolving,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions") or []
            return (
                self._route_callable_identity(
                    expressions[-1],
                    evaluation_order,
                    resolving,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if expressions
                else None
            )
        if node_type == "Identifier":
            name = node.get("name")
            if not isinstance(name, str):
                return None
            binding = self._route_binding(name, node)
            if binding in resolving:
                return None
            bound_at = self._binding_value_at(
                binding,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if bound_at is None:
                return None
            bound, value_order = bound_at
            resolving.add(binding)
            return self._route_callable_identity(
                bound,
                value_order,
                resolving,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node_type not in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return None
        if node.get("async") is True or node.get("generator") is True or (node.get("params") or []):
            return None
        return node

    def _catalog_invoked_callable_identity(
        self,
        node: Any,
        evaluation_order: int,
    ) -> dict[str, Any] | None:
        callable_node = self._route_callable_identity(
            node,
            evaluation_order,
        )
        if callable_node is not None:
            return callable_node
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return None
        owner = node.get("object")
        member = self._static_member_name(node)
        if not isinstance(owner, dict) or owner.get("type") != "Identifier" or not member:
            return None
        name = owner.get("name")
        if not isinstance(name, str):
            return None
        binding = self._route_binding(name, owner)
        return self._catalog_static_method_callables.get(
            (binding[0], name, member),
        )

    def _append_invoked_cross_owner_writes(
        self,
        function_owner: int,
        call_order: int,
    ) -> None:
        writes: list[
            tuple[
                int,
                str,
                tuple[int, str],
                str,
                _RouteValueVersion,
            ]
        ] = []
        writes.extend(
            (version.order, "binding", binding, "", version)
            for binding, version in self._cross_owner_binding_versions.get(
                function_owner,
                [],
            )
        )
        writes.extend(
            (version.order, "member", binding, member, version)
            for binding, member, version in self._cross_owner_member_versions.get(
                function_owner,
                [],
            )
        )
        previous_owner = self._active_runtime_owner
        previous_before = self._active_runtime_before_order
        self._active_runtime_owner = function_owner
        try:
            for source_order, kind, binding, member, version in sorted(
                writes,
                key=lambda item: item[0],
            ):
                self._active_runtime_before_order = source_order
                value = version.value
                exact = version.exact
                if exact and isinstance(value, dict):
                    static_value = self._resolve_static_string(
                        value,
                        evaluation_order=call_order,
                    )
                    if static_value is not None:
                        value = self._literal_node(static_value, version.source)
                    elif value.get("type") not in {
                        "ArrayExpression",
                        "ArrowFunctionExpression",
                        "ClassExpression",
                        "FunctionExpression",
                        "ObjectExpression",
                    }:
                        exact = False
                        value = None
                invoked = _RouteValueVersion(
                    call_order,
                    value,
                    exact=exact,
                    source=version.source,
                    kind=(f"invoked_{version.kind}" if exact else "invoked_dynamic_write"),
                    runtime_owner=function_owner,
                    runtime_source_order=source_order,
                )
                if kind == "binding":
                    self._append_binding_version(binding, invoked)
                else:
                    self._append_member_version(binding, member, invoked)
        finally:
            self._active_runtime_owner = previous_owner
            self._active_runtime_before_order = previous_before

    def _append_dynamic_invoked_cross_owner_writes(
        self,
        function_owner: int,
        call_order: int,
    ) -> None:
        for binding, version in self._cross_owner_binding_versions.get(
            function_owner,
            [],
        ):
            self._append_binding_version(
                binding,
                _RouteValueVersion(
                    call_order,
                    None,
                    exact=False,
                    source=version.source,
                    kind="invoked_dynamic_call",
                    runtime_owner=function_owner,
                    runtime_source_order=version.order,
                ),
            )
        for binding, member, version in self._cross_owner_member_versions.get(
            function_owner,
            [],
        ):
            self._append_member_version(
                binding,
                member,
                _RouteValueVersion(
                    call_order,
                    None,
                    exact=False,
                    source=version.source,
                    kind="invoked_dynamic_call",
                    runtime_owner=function_owner,
                    runtime_source_order=version.order,
                ),
            )

    def _index_route_function_invocations(
        self,
        nodes: list[dict[str, Any]],
    ) -> None:
        function_owner_ids = {
            owner_id
            for owner_id, owner in self._execution_owner_nodes.items()
            if owner.get("type")
            in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
            }
        }
        for node in nodes:
            if node.get("type") != "CallExpression":
                continue
            call_owner = self._catalog_execution_owner(node)
            if call_owner in function_owner_ids:
                continue
            call_order = self._node_order.get(id(node), 0)
            function = self._route_callable_identity(
                node.get("callee"),
                call_order,
            )
            if function is None:
                continue
            function_owner = id(function)
            direct = (
                node.get("optional") is not True
                and not (node.get("arguments") or [])
                and self._route_write_is_direct(node, call_owner)
            )
            if not direct:
                self._function_dynamic_invocations.add(function_owner)
                self._append_dynamic_invoked_cross_owner_writes(
                    function_owner,
                    call_order,
                )
                continue
            self._function_invocation_orders.setdefault(
                function_owner,
                [],
            ).append(call_order)
            self._append_invoked_cross_owner_writes(
                function_owner,
                call_order,
            )

        nested_calls: dict[int, list[tuple[int, bool, int]]] = {}
        for node in nodes:
            if node.get("type") != "CallExpression":
                continue
            call_owner = self._catalog_execution_owner(node)
            if call_owner not in function_owner_ids:
                continue
            function = self._route_callable_identity(
                node.get("callee"),
                self._node_order.get(id(node), 0),
            )
            if function is None:
                continue
            nested_calls.setdefault(call_owner, []).append(
                (
                    id(function),
                    bool(
                        node.get("optional") is not True
                        and not (node.get("arguments") or [])
                        and self._route_write_is_direct(node, call_owner)
                    ),
                    self._node_order.get(id(node), 0),
                )
            )

        pending = [
            (owner, call_order, frozenset({owner}))
            for owner, call_orders in self._function_invocation_orders.items()
            for call_order in call_orders
        ]
        expanded: set[tuple[int, int, int, int]] = set()
        while pending:
            owner, call_order, ancestry = pending.pop()
            for callee_owner, direct, nested_order in nested_calls.get(owner, ()):
                edge = (owner, callee_owner, call_order, nested_order)
                if edge in expanded:
                    continue
                expanded.add(edge)
                if not direct or callee_owner in ancestry:
                    self._function_dynamic_invocations.add(callee_owner)
                    self._append_dynamic_invoked_cross_owner_writes(
                        callee_owner,
                        call_order,
                    )
                    continue
                self._function_invocation_orders.setdefault(
                    callee_owner,
                    [],
                ).append(call_order)
                self._append_invoked_cross_owner_writes(
                    callee_owner,
                    call_order,
                )
                pending.append(
                    (
                        callee_owner,
                        call_order,
                        ancestry | {callee_owner},
                    )
                )

    def _route_scope_for(self, node: Any) -> _RouteScope:
        scope_id = self._node_scope.get(id(node), 0) if isinstance(node, dict) else 0
        return self._scopes[scope_id] if 0 <= scope_id < len(self._scopes) else self._scopes[0]

    def _route_binding(self, name: str, node: Any) -> tuple[int, str]:
        scope = self._route_scope_for(node)
        resolved = scope.resolve(name)
        return (resolved if resolved is not None else 0, name)

    def _read_order(
        self,
        node: dict[str, Any],
        evaluation_order: int | None,
    ) -> int:
        if evaluation_order is not None:
            return evaluation_order
        return self._node_order.get(id(node), self._final_snapshot_order)

    def _latest_route_version(
        self,
        versions: list[_RouteValueVersion] | None,
        read_order: int,
    ) -> _RouteValueVersion | None:
        eligible = [
            (index, version)
            for index, version in enumerate(versions or [])
            if (
                version.order <= read_order
                and not (
                    self._active_runtime_owner is not None
                    and version.runtime_owner == self._active_runtime_owner
                    and version.runtime_source_order >= self._active_runtime_before_order
                )
            )
        ]
        selected = max(
            eligible,
            key=lambda item: (item[1].order, item[0]),
            default=None,
        )
        return selected[1] if selected is not None else None

    def _note_dependency_dynamic(
        self,
        binding: tuple[int, str],
        version: _RouteValueVersion,
    ) -> None:
        location = (version.source.get("loc") or {}).get("start", {})
        self._observe_dependency_fact(
            binding[1],
            version.kind,
            location.get("line", 0),
            publish=True,
        )

    def _observe_dependency_dynamic(
        self,
        binding: tuple[int, str],
        version: _RouteValueVersion,
        *,
        publish: bool,
    ) -> None:
        location = (version.source.get("loc") or {}).get("start", {})
        self._observe_dependency_fact(
            binding[1],
            version.kind,
            location.get("line", 0),
            publish=publish,
        )

    def _observe_dependency_fact(
        self,
        declaration_name: str,
        mutation_kind: str,
        line: int,
        *,
        publish: bool,
    ) -> None:
        fact = (declaration_name, mutation_kind, line)
        if self._catalog_local_evidence_stack:
            evidence = self._catalog_local_evidence_stack[-1]
            if fact not in evidence.facts:
                evidence.facts.append(fact)
            if publish:
                self._note_incomplete(
                    "route_catalog_dynamic_mutation",
                    declaration_name=declaration_name,
                    mutation_kind=mutation_kind,
                    line=line,
                )
            return
        self._catalog_dependency_facts.append(fact)
        if not publish:
            return
        self._note_incomplete(
            "route_catalog_dynamic_mutation",
            declaration_name=declaration_name,
            mutation_kind=mutation_kind,
            line=line,
        )

    def _dependency_facts_since(
        self,
        start: int,
    ) -> tuple[tuple[str, str, int], ...]:
        return tuple(dict.fromkeys(self._catalog_dependency_facts[start:]))

    def _observe_dependency_facts(
        self,
        facts: tuple[tuple[str, str, int], ...],
        *,
        publish: bool,
    ) -> None:
        for declaration_name, mutation_kind, line in facts:
            self._observe_dependency_fact(
                declaration_name,
                mutation_kind,
                line,
                publish=publish,
            )

    def _replay_dependency_facts(
        self,
        facts: tuple[tuple[str, str, int], ...],
    ) -> None:
        self._observe_dependency_facts(facts, publish=True)

    def _binding_value_at(
        self,
        binding: tuple[int, str],
        read_order: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> tuple[dict[str, Any], int] | None:
        if binding in self._ambiguous_bindings:
            return None
        version = self._latest_route_version(
            self._binding_versions.get(binding),
            read_order,
        )
        if version is None:
            bound = self._binding_nodes.get(binding)
            if isinstance(bound, dict):
                return bound, read_order
            return None
        if not version.exact:
            self._observe_dependency_dynamic(
                binding,
                version,
                publish=report_dynamic_dependency,
            )
            return None
        if not isinstance(version.value, dict):
            return None
        return version.value, version.order - 1

    def _member_value_at(
        self,
        binding: tuple[int, str],
        member: str,
        read_order: int,
        depth: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> tuple[dict[str, Any] | None, int, bool] | None:
        specific = self._latest_route_version(
            self._member_versions.get((binding, member)),
            read_order,
        )
        wildcard = self._latest_route_version(
            self._member_versions.get((binding, "*")),
            read_order,
        )
        binding_version = self._latest_route_version(
            self._binding_versions.get(binding),
            read_order,
        )
        candidates = [
            (kind, version)
            for kind, version in (
                ("member", specific),
                ("member", wildcard),
                ("binding", binding_version),
            )
            if version is not None
        ]
        if not candidates:
            return None
        kind, version = max(candidates, key=lambda item: item[1].order)
        if not version.exact:
            self._observe_dependency_dynamic(
                binding,
                version,
                publish=report_dynamic_dependency,
            )
            return None, version.order - 1, False
        value_order = version.order - 1
        if kind == "member":
            return (
                version.value if isinstance(version.value, dict) else None,
                value_order,
                True,
            )
        if not isinstance(version.value, dict):
            return None, value_order, True
        resolved_container = self._resolve_node(
            version.value,
            set(),
            depth + 1,
            value_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if (
            not isinstance(resolved_container, dict)
            or resolved_container.get("type") != "ObjectExpression"
        ):
            self._observe_dependency_dynamic(
                binding,
                version,
                publish=report_dynamic_dependency,
            )
            return None, value_order, False
        value = self._prop_node(
            resolved_container,
            member,
            set(),
            depth + 1,
            value_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        return (
            value if isinstance(value, dict) else None,
            value_order,
            True,
        )

    def _catalog_value_is_known_absent(
        self,
        node: Any,
        depth: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return False
        member = self._static_member_name(
            node,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        owner = node.get("object") or {}
        owner_name = (
            owner.get("name")
            if isinstance(owner, dict) and owner.get("type") == "Identifier"
            else None
        )
        if not isinstance(owner_name, str) or not member:
            return False
        binding = self._route_binding(owner_name, owner)
        member_at = self._member_value_at(
            binding,
            member,
            self._read_order(node, None),
            depth,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        return member_at is not None and member_at[0] is None and member_at[2]

    def _is_sensitive(self, full: str) -> bool:
        """Classify exact path/camel tokens, plus a short allow-list of common glued names."""
        tokens: list[str] = []
        for segment in re.split(r"[^A-Za-z0-9]+", full or ""):
            if not segment:
                continue
            camel = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", segment)
            tokens.extend(part.lower() for part in camel)
            if segment.lower() in self._SENSITIVE_COMPOUNDS:
                return True
        return any(token in self.SENSITIVE for token in tokens)

    # ---- AST helpers (self-contained copies) ----
    def _iter_nodes(self, node: Any) -> Iterator[dict]:
        # Iterative pre-order DFS (children pushed reversed so they pop in source order),
        # byte-identical to the old recursive version but immune to RecursionError on a
        # deeply nested AST -- otherwise RouteDetector.match would yield ZERO routes for that
        # file, dropping unlinked admin/internal pages it exists to surface.
        if not isinstance(node, dict):
            return
        stack = [node]
        while stack:
            cur = stack.pop()
            yield cur
            children: list[dict] = []
            for value in cur.values():
                if isinstance(value, dict):
                    children.append(value)
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            children.append(item)
            stack.extend(reversed(children))

    @staticmethod
    def _extract_property_name(key: Any) -> str:
        if not isinstance(key, dict):
            return ""
        name = key.get("name")
        if isinstance(name, str) and name:
            return name
        val = key.get("value")
        return val if isinstance(val, str) else ""

    @classmethod
    def _callee_last_name(cls, callee: Any) -> str:
        if not isinstance(callee, dict):
            return ""
        if callee.get("type") == "Identifier":
            return callee.get("name", "") or ""
        if callee.get("type") in ("MemberExpression", "SequenceExpression"):
            if callee.get("type") == "SequenceExpression":
                exprs = callee.get("expressions", [])
                return cls._callee_last_name(exprs[-1]) if exprs else ""
            prop = callee.get("property") or {}
            return prop.get("name", "") or ""
        return ""

    @classmethod
    def _object_name(cls, callee: Any) -> str:
        if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
            obj = callee.get("object") or {}
            return obj.get("name", "") or cls._callee_last_name(obj)
        return ""

    def _resolve_static_string(
        self,
        node: Any,
        resolving: set[tuple[str, object]] | None = None,
        depth: int = 0,
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> str | None:
        if not isinstance(node, dict):
            return None
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_static_resolution_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return None
        if not self._spend_static_work():
            return None
        resolving = set() if resolving is None else set(resolving)
        token = ("node", id(node))
        if token in resolving:
            return None
        resolving.add(token)

        resolved = self._resolve_node(
            node,
            set(),
            depth,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if resolved is not node:
            return self._resolve_static_string(
                resolved,
                resolving,
                depth + 1,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )

        t = node.get("type")
        if t == "Literal":
            value = node.get("value")
            if not isinstance(value, str):
                return None
            if len(value) > _MAX_ROUTE_VALUE_LENGTH:
                self._note_incomplete(
                    "route_static_value_length_exhausted",
                    value_length=len(value),
                    max_value_length=_MAX_ROUTE_VALUE_LENGTH,
                )
                return None
            return value
        if t == "TemplateLiteral":
            quasis = node.get("quasis", []) or []
            expressions = node.get("expressions", []) or []
            parts: list[str] = []
            for index, quasi in enumerate(quasis):
                cooked = (quasi.get("value") or {}).get("cooked", "")
                parts.append(cooked if isinstance(cooked, str) else "")
                if index < len(expressions):
                    static_part = self._resolve_static_string(
                        expressions[index],
                        resolving,
                        depth + 1,
                        evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    parts.append(static_part if static_part is not None else "${...}")
                value_length = sum(len(part) for part in parts)
                if value_length > _MAX_ROUTE_VALUE_LENGTH:
                    self._note_incomplete(
                        "route_static_value_length_exhausted",
                        value_length=value_length,
                        max_value_length=_MAX_ROUTE_VALUE_LENGTH,
                    )
                    return None
            return "".join(parts)
        if t in {"BinaryExpression", "LogicalExpression"} and node.get("operator") == "+":
            left = self._resolve_static_string(
                node.get("left"),
                resolving,
                depth + 1,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            right = self._resolve_static_string(
                node.get("right"),
                resolving,
                depth + 1,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if left is None or right is None:
                return None
            value_length = len(left) + len(right)
            if value_length > _MAX_ROUTE_VALUE_LENGTH:
                self._note_incomplete(
                    "route_static_value_length_exhausted",
                    value_length=value_length,
                    max_value_length=_MAX_ROUTE_VALUE_LENGTH,
                )
                return None
            return left + right
        if t == "Identifier":
            name = node.get("name")
            if not isinstance(name, str):
                return None
            binding = self._route_binding(name, node)
            binding_token = ("binding", binding)
            if binding_token in resolving:
                return None
            read_order = self._read_order(node, evaluation_order)
            bound_at = self._binding_value_at(
                binding,
                read_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if bound_at is None:
                return None
            bound, value_order = bound_at
            resolving.add(binding_token)
            value = self._resolve_static_string(
                bound,
                resolving,
                depth + 1,
                value_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if value is None:
                version = self._latest_route_version(
                    self._binding_versions.get(binding),
                    read_order,
                )
                if version is not None:
                    self._observe_dependency_dynamic(
                        binding,
                        version,
                        publish=report_dynamic_dependency,
                    )
            return value
        if t == "MemberExpression":
            member = self._static_member_name(
                node,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            owner = node.get("object") or {}
            owner_name = (
                owner.get("name")
                if isinstance(owner, dict) and owner.get("type") == "Identifier"
                else None
            )
            if isinstance(owner_name, str) and not member:
                binding = self._route_binding(owner_name, owner)
                location = (node.get("loc") or {}).get("start", {})
                self._observe_dependency_fact(
                    binding[1],
                    "dynamic_member_read",
                    location.get("line", 0),
                    publish=report_dynamic_dependency,
                )
                return None
            if isinstance(owner_name, str) and member:
                binding = self._route_binding(owner_name, owner)
                enum_value = self._enum_members_by_binding.get(binding, {}).get(member)
                if isinstance(enum_value, dict):
                    return self._resolve_static_string(
                        enum_value,
                        resolving,
                        depth + 1,
                        evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                member_at = self._member_value_at(
                    binding,
                    member,
                    self._read_order(node, evaluation_order),
                    depth,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if member_at is not None:
                    assigned, value_order, exact = member_at
                    if not exact or not isinstance(assigned, dict):
                        return None
                    value = self._resolve_static_string(
                        assigned,
                        resolving,
                        depth + 1,
                        value_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if value is None:
                        version = self._latest_route_version(
                            self._member_versions.get((binding, member)),
                            self._read_order(node, evaluation_order),
                        )
                        if version is not None:
                            self._observe_dependency_dynamic(
                                binding,
                                version,
                                publish=report_dynamic_dependency,
                            )
                    return value
            prop_value = (
                self._prop_node(
                    owner,
                    member,
                    set(),
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if member
                else None
            )
            return (
                self._resolve_static_string(
                    prop_value,
                    resolving,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if isinstance(prop_value, dict)
                else None
            )
        if t in {"ArrowFunctionExpression", "FunctionExpression", "FunctionDeclaration"}:
            body = node.get("body")
            if isinstance(body, dict) and body.get("type") != "BlockStatement":
                return self._resolve_static_string(
                    body,
                    resolving,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
            returns = [
                child.get("argument")
                for child in (body or {}).get("body", [])
                if isinstance(child, dict)
                and child.get("type") == "ReturnStatement"
                and isinstance(child.get("argument"), dict)
            ]
            if len(returns) == 1:
                return self._resolve_static_string(
                    returns[0],
                    resolving,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
            return None
        if t == "SequenceExpression":
            expressions = node.get("expressions") or []
            return (
                self._resolve_static_string(
                    expressions[-1],
                    resolving,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if expressions
                else None
            )
        if t == "ConditionalExpression":
            consequent = self._resolve_static_string(
                node.get("consequent"),
                resolving,
                depth + 1,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            alternate = self._resolve_static_string(
                node.get("alternate"),
                resolving,
                depth + 1,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            return consequent if consequent is not None and consequent == alternate else None
        return None

    def _prop_node(
        self,
        obj: Any,
        key: str,
        visiting: set[int] | None = None,
        depth: int = 0,
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> Any | None:
        if depth > _MAX_ROUTE_STATIC_DEPTH or not self._spend_static_work():
            if depth > _MAX_ROUTE_STATIC_DEPTH:
                self._note_incomplete(
                    "route_static_resolution_depth_exhausted",
                    max_depth=_MAX_ROUTE_STATIC_DEPTH,
                )
            return None
        obj = self._resolve_node(
            obj,
            set(),
            depth,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(obj, dict) or obj.get("type") != "ObjectExpression":
            return None
        visiting = set() if visiting is None else set(visiting)
        if id(obj) in visiting:
            return None
        visiting.add(id(obj))
        # Object properties are last-write-wins. Walk spreads as well so a named base route such as
        # `{...baseRoute, element: Page}` retains its path and children.
        for prop in reversed(obj.get("properties", [])):
            if prop.get("type") == "SpreadElement":
                inherited = self._prop_node(
                    prop.get("argument"),
                    key,
                    visiting,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if inherited is not None:
                    return inherited
                continue
            if self._extract_property_name(prop.get("key", {})) == key:
                return prop.get("value")
        return None

    def _resolve_node(
        self,
        node: Any,
        resolving: set[str] | None = None,
        depth: int = 0,
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> Any:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return node
        node_type = node.get("type")
        if node_type in {
            "TSAsExpression",
            "TSSatisfiesExpression",
            "TSNonNullExpression",
            "ParenthesizedExpression",
        }:
            expression = node.get("expression")
            return (
                self._resolve_node(
                    expression,
                    resolving,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if isinstance(expression, dict)
                else node
            )
        if node_type == "CallExpression":
            callee = node.get("callee") or {}
            owner = callee.get("object") or {}
            arguments = node.get("arguments") or []
            if (
                callee.get("type") == "MemberExpression"
                and self._extract_property_name(callee.get("property")) in _INTEGRITY_OPERATIONS
                and owner.get("type") == "Identifier"
                and owner.get("name") == "Object"
                and self._route_scope_for(owner).resolve("Object") is None
                and arguments
                and isinstance(arguments[0], dict)
            ):
                return self._resolve_node(
                    arguments[0],
                    resolving,
                    depth + 1,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
            return node
        if node_type != "Identifier":
            return node
        name = node.get("name")
        if not isinstance(name, str):
            return node
        binding = self._route_binding(name, node)
        if binding in self._ambiguous_bindings:
            return node
        bound_at = self._binding_value_at(
            binding,
            self._read_order(node, evaluation_order),
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if bound_at is None:
            return node
        bound, value_order = bound_at
        resolving = set() if resolving is None else set(resolving)
        binding_key = f"{binding[0]}:{binding[1]}"
        if binding_key in resolving:
            return node
        resolving.add(binding_key)
        return self._resolve_node(
            bound,
            resolving,
            depth + 1,
            value_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )

    def _string_prop(
        self,
        obj: Any,
        key: str,
        *,
        report_dynamic_dependency: bool = False,
    ) -> str | None:
        return self._resolve_static_string(
            self._prop_node(
                obj,
                key,
                report_dynamic_dependency=report_dynamic_dependency,
            ),
            report_dynamic_dependency=report_dynamic_dependency,
        )

    def _bool_prop(
        self,
        obj: Any,
        key: str,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool | None:
        node = self._prop_node(
            obj,
            key,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if isinstance(node, dict) and node.get("type") == "Literal":
            v = node.get("value")
            if isinstance(v, bool):
                return v
        return None

    def _array_prop(
        self,
        obj: Any,
        key: str,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | None:
        node = self._resolve_node(
            self._prop_node(
                obj,
                key,
                report_dynamic_dependency=report_dynamic_dependency,
            ),
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if isinstance(node, dict) and node.get("type") == "ArrayExpression":
            return node
        return None

    def _object_has_key(
        self,
        obj: Any,
        key: str,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        return (
            self._prop_node(
                obj,
                key,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            is not None
        )

    def _props_have_strong_key(
        self,
        obj: Any,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        return any(
            self._prop_node(
                obj,
                key,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            is not None
            for key in self.STRONG_KEYS
        )

    def _is_jsx_route_component(self, node: Any) -> bool:
        """Accept actual Route components/wrappers, never intrinsic DOM tags such as ``a``."""
        name = self._callee_last_name(node).lower()
        return bool(name and (name in self._route_component_names or name.endswith("route")))

    @classmethod
    def _path_looks_route(cls, s: str) -> bool:
        if s in ("", "*", "/"):
            return True
        if any(c.isspace() for c in s) or "\\" in s:
            return False
        candidate = s[1:] if s.startswith("#/") else s
        parsed = safe_urlsplit(candidate)
        if parsed.scheme or parsed.netloc:
            return False
        path = parsed.path
        low_path = path.lower()
        if any(low_path.endswith(ext) for ext in cls.STATIC_ASSET_EXTENSIONS):
            return False
        if cls._SVG_CMD.match(path):
            return False
        if not cls._ROUTE_CHARS.fullmatch(path):
            return False
        return bool(
            cls._ROUTE_QUERY_FRAGMENT_CHARS.fullmatch(parsed.query)
            and cls._ROUTE_QUERY_FRAGMENT_CHARS.fullmatch(parsed.fragment)
        )

    def _catalog_path_looks_route(self, value: str) -> bool:
        if not value or len(value) > _MAX_ROUTE_VALUE_LENGTH:
            return False
        lowered = value.lower()
        if (
            value.startswith("//")
            or lowered.startswith(
                (
                    "data:",
                    "javascript:",
                    "application/",
                    "audio/",
                    "font/",
                    "image/",
                    "multipart/",
                    "text/",
                    "video/",
                )
            )
            or lowered.startswith(("rgb(", "rgba(", "hsl(", "hsla("))
            or (value.startswith("#") and not value.startswith("#/"))
        ):
            return False
        if not (value.startswith(("/", "#/")) or value == "*"):
            return False
        return self._path_looks_route(value)

    def _catalog_entries(
        self,
        node: Any,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> Iterator[tuple[str, dict[str, Any], str]]:
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_catalog_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return
        resolved = self._resolve_node(
            node,
            set(),
            depth,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(resolved, dict):
            return
        visiting = set() if visiting is None else set(visiting)
        if id(resolved) in visiting:
            return
        visiting.add(id(resolved))

        node_type = resolved.get("type")
        if node_type == "TSEnumDeclaration":
            for member in resolved.get("members", []) or []:
                if not isinstance(member, dict):
                    continue
                self._catalog_items += 1
                if self._catalog_items > _MAX_ROUTE_CATALOG_ITEMS:
                    self._note_incomplete(
                        "route_catalog_item_budget_exhausted",
                        processed=self._catalog_items,
                        limit=_MAX_ROUTE_CATALOG_ITEMS,
                    )
                    return
                initializer = member.get("initializer")
                value = self._resolve_static_string(
                    initializer,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if (
                    isinstance(initializer, dict)
                    and value is not None
                    and self._catalog_path_looks_route(value)
                ):
                    yield value, initializer, self._extract_property_name(member.get("id"))
            return
        if node_type == "ObjectExpression":
            for prop in resolved.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                self._catalog_items += 1
                if self._catalog_items > _MAX_ROUTE_CATALOG_ITEMS:
                    self._note_incomplete(
                        "route_catalog_item_budget_exhausted",
                        processed=self._catalog_items,
                        limit=_MAX_ROUTE_CATALOG_ITEMS,
                    )
                    return
                if prop.get("type") == "SpreadElement":
                    yield from self._catalog_entries(
                        prop.get("argument"),
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    continue
                if prop.get("type") != "Property":
                    continue
                member = self._extract_property_name(prop.get("key"))
                value_node = prop.get("value")
                value = self._resolve_static_string(
                    value_node,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if (
                    isinstance(value_node, dict)
                    and value is not None
                    and self._catalog_path_looks_route(value)
                ):
                    yield value, value_node, member
                    continue
                if isinstance(value_node, dict) and value_node.get("type") in {
                    "ArrayExpression",
                    "CallExpression",
                    "Identifier",
                    "ObjectExpression",
                }:
                    yield from self._catalog_entries(
                        value_node,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
            return
        if node_type == "ArrayExpression":
            for index, element in enumerate(resolved.get("elements", []) or []):
                if not isinstance(element, dict):
                    continue
                self._catalog_items += 1
                if self._catalog_items > _MAX_ROUTE_CATALOG_ITEMS:
                    self._note_incomplete(
                        "route_catalog_item_budget_exhausted",
                        processed=self._catalog_items,
                        limit=_MAX_ROUTE_CATALOG_ITEMS,
                    )
                    return
                if element.get("type") == "SpreadElement":
                    yield from self._catalog_entries(
                        element.get("argument"),
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    continue
                value = self._resolve_static_string(
                    element,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if value is not None and self._catalog_path_looks_route(value):
                    yield value, element, str(index)
                    continue
                if element.get("type") in {
                    "ArrayExpression",
                    "CallExpression",
                    "Identifier",
                    "ObjectExpression",
                }:
                    yield from self._catalog_entries(
                        element,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
            return
        value = self._resolve_static_string(
            resolved,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if value is not None and self._catalog_path_looks_route(value):
            yield value, resolved, ""

    def _emit_catalog_route(
        self,
        raw_path: str,
        source_node: dict[str, Any],
        *,
        declaration_name: str,
        member_name: str,
        framework: str,
        kind: str,
        confidence: Confidence,
        catalog_size: int,
        seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        if not self._catalog_path_looks_route(raw_path):
            return
        full = raw_path if raw_path.startswith("#/") else self._join("", raw_path, framework)
        if full in self._catalog_paths_seen:
            return
        self._catalog_findings += 1
        if self._catalog_findings > _MAX_ROUTE_FINDINGS:
            self._note_incomplete(
                "route_finding_budget_exhausted",
                produced=_MAX_ROUTE_FINDINGS,
                limit=_MAX_ROUTE_FINDINGS,
            )
            return
        location = (source_node.get("loc") or {}).get("start", {})
        line = location.get("line", 0)
        column = location.get("column", 0)
        self._catalog_paths_seen.add(full)
        seen.add((full, line))
        sensitive = self._is_sensitive(full)
        tags = ["route", "client-route", framework, kind]
        if sensitive:
            tags.extend(("sensitive-route", "sensitive"))
        yield RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.INFO,
            confidence=confidence,
            title=f"Client Route: {full[:60]}",
            description=f"{framework} declared client route {full}",
            extracted_value=full,
            value_type="client_route",
            line=line,
            column=column,
            ast_node_type=source_node.get("type", "Literal"),
            tags=tags,
            metadata={
                "framework": framework,
                "raw_path": raw_path,
                "parent_path": "",
                "component": None,
                "chunk": None,
                "redirect_to": None,
                "kind": kind,
                "declaration_name": declaration_name,
                "member_name": member_name,
                "resolution_status": "static",
                "catalog_size": catalog_size,
                "sensitive": sensitive,
                "reachability": "unknown",
            },
        )

    def _emit_catalog(
        self,
        node: dict[str, Any],
        *,
        declaration_name: str,
        framework: str,
        kind: str,
        confidence: Confidence,
        seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        item_count_before = self._catalog_items
        entries = list(
            self._catalog_entries(
                node,
                report_dynamic_dependency=True,
            )
        )
        if self._catalog_items > _MAX_ROUTE_CATALOG_ITEMS:
            self._catalog_items = item_count_before
            return
        for raw_path, source_node, member_name in entries:
            yield from self._emit_catalog_route(
                raw_path,
                source_node,
                declaration_name=declaration_name,
                member_name=member_name,
                framework=framework,
                kind=kind,
                confidence=confidence,
                catalog_size=len(entries),
                seen=seen,
            )

    @staticmethod
    def _literal_node(value: str, source_node: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = {
            "type": "Literal",
            "value": value,
            "raw": repr(value),
        }
        if isinstance(source_node.get("loc"), dict):
            result["loc"] = source_node["loc"]
        if isinstance(source_node.get("range"), list):
            result["range"] = source_node["range"]
        return result

    @staticmethod
    def _static_undefined_node() -> dict[str, Any]:
        return _JS_UNDEFINED

    @staticmethod
    def _dynamic_snapshot_node(
        source_node: dict[str, Any],
    ) -> dict[str, Any]:
        result: dict[str, Any] = {"type": "RouteDynamicValue"}
        if isinstance(source_node.get("loc"), dict):
            result["loc"] = source_node["loc"]
        if isinstance(source_node.get("range"), list):
            result["range"] = source_node["range"]
        return result

    @staticmethod
    def _synthetic_composition_node(
        node_type: str,
        source_node: dict[str, Any],
        *,
        elements: list[dict[str, Any]] | None = None,
        properties: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {"type": node_type}
        if elements is not None:
            result["elements"] = elements
        if properties is not None:
            result["properties"] = properties
        if isinstance(source_node.get("loc"), dict):
            result["loc"] = source_node["loc"]
        if isinstance(source_node.get("range"), list):
            result["range"] = source_node["range"]
        return result

    def _synthetic_composition_property(
        self,
        member: str,
        key_node: dict[str, Any],
        value_node: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "type": "Property",
            "key": self._literal_node(member, key_node),
            "value": value_node,
            "kind": "init",
            "method": False,
            "shorthand": False,
            "computed": member == "__proto__",
        }

    def _bounded_composition_array(
        self,
        elements: list[dict[str, Any]],
        source_node: dict[str, Any],
        *,
        member_names: list[str] | None = None,
    ) -> dict[str, Any] | _InvalidStaticComposition:
        if len(elements) > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return _INVALID_STATIC_COMPOSITION
        result = self._synthetic_composition_node(
            "ArrayExpression",
            source_node,
            elements=elements,
        )
        if member_names is not None and len(member_names) == len(elements):
            result["_route_catalog_member_names"] = list(member_names)
        return result

    def _bounded_composition_object(
        self,
        properties: list[dict[str, Any]],
        source_node: dict[str, Any],
    ) -> dict[str, Any] | _InvalidStaticComposition:
        if len(properties) > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return _INVALID_STATIC_COMPOSITION
        return self._synthetic_composition_node(
            "ObjectExpression",
            source_node,
            properties=properties,
        )

    @staticmethod
    def _javascript_array_index(name: str) -> int | None:
        if not name or not name.isascii() or not name.isdigit():
            return None
        value = int(name)
        if value >= 4_294_967_295 or str(value) != name:
            return None
        return value

    def _catalog_static_collection_key(
        self,
        node: Any,
        evaluation_order: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> str | None:
        value = self._resolve_static_string(
            node,
            evaluation_order=evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if value is not None:
            return value
        resolved = self._resolve_node(
            node,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(resolved, dict) or resolved.get("type") != "Literal":
            return None
        literal = resolved.get("value")
        if isinstance(literal, bool):
            return "true" if literal else "false"
        if literal is None:
            return "null"
        if isinstance(literal, int):
            return str(literal)
        if isinstance(literal, float) and math.isfinite(literal):
            return str(int(literal)) if literal.is_integer() else str(literal)
        return None

    def _catalog_container_binding_stable(
        self,
        node: Any,
        evaluation_order: int,
        *,
        allow_replayable_members: bool = True,
    ) -> bool:
        self._ensure_member_version_indexes()
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if not isinstance(current, dict) or current.get("type") != "Identifier":
            return True
        before = self._catalog_effective_order(current)
        resolution_order = self._read_order(current, evaluation_order)
        seen: set[tuple[int, str]] = set()
        while isinstance(current, dict) and current.get("type") == "Identifier":
            name = current.get("name")
            if not isinstance(name, str):
                return False
            binding = self._route_binding(name, current)
            if binding in seen or binding in self._ambiguous_bindings:
                return False
            seen.add(binding)
            replayable_sources = (
                self._member_version_source_ids.get(binding, set())
                if allow_replayable_members
                else set()
            )
            if any(
                event < before
                and not self._node_is_within(current, source_node)
                and id(source_node) not in replayable_sources
                for event, source_node in self._catalog_container_effects.get(
                    binding,
                    (),
                )
            ):
                return False
            bound_at = self._binding_value_at(binding, resolution_order)
            if bound_at is None:
                break
            bound, resolution_order = bound_at
            current = bound
            while isinstance(current, dict) and current.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                current = current.get("expression")
        return True

    def _catalog_container_binding_stable_for_consumer(
        self,
        node: Any,
        evaluation_order: int,
        *,
        allow_replayable_members: bool = True,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        stable = self._catalog_container_binding_stable(
            node,
            evaluation_order,
            allow_replayable_members=allow_replayable_members,
        )
        if report_dynamic_dependency:
            self._resolve_node(
                node,
                set(),
                0,
                evaluation_order,
                report_dynamic_dependency=True,
            )
        return stable

    def _catalog_member_effect_is_ledger_owned(
        self,
        binding: tuple[int, str],
        effect: dict[str, Any],
        versions: tuple[tuple[str, _RouteValueVersion], ...],
    ) -> bool:
        effect_type = effect.get("type")
        target: Any
        allowed_kinds: set[str]
        if effect_type == "AssignmentExpression":
            target = effect.get("left")
            operator = effect.get("operator")
            allowed_kinds = {
                "conditional_member_assignment",
                "member_assignment" if operator == "=" else "member_compound_assignment",
            }
        elif effect_type == "UpdateExpression":
            target = effect.get("argument")
            allowed_kinds = {"member_update"}
        elif effect_type == "UnaryExpression" and effect.get("operator") == "delete":
            target = effect.get("argument")
            allowed_kinds = {"conditional_member_delete", "member_delete"}
        else:
            return False
        if (
            not isinstance(target, dict)
            or target.get("type") != "MemberExpression"
            or self._catalog_plain_object_reference_binding(target.get("object")) != binding
        ):
            return False
        member = self._raw_static_member_name(target) or "*"
        invoked_kinds = {f"invoked_{kind}" for kind in allowed_kinds}
        allowed_kinds.update(invoked_kinds)
        allowed_kinds.update({"invoked_dynamic_call", "invoked_dynamic_write"})
        return any(
            version_member == member and version.source is effect and version.kind in allowed_kinds
            for version_member, version in versions
        )

    def _catalog_has_visible_opaque_container_effect(
        self,
        binding: tuple[int, str],
        node: dict[str, Any],
        *,
        after_order: int,
        read_order: int,
    ) -> bool:
        self._ensure_member_version_indexes()
        indexed = self._member_version_flat.get(binding, [])
        orders = self._member_version_flat_orders.get(binding, [])
        start = bisect_right(orders, after_order)
        end = bisect_right(orders, read_order)
        versions_by_source: dict[int, list[tuple[str, _RouteValueVersion]]] = {}
        for member, version in indexed[start:end]:
            if (
                self._active_runtime_owner is not None
                and version.runtime_owner == self._active_runtime_owner
                and version.runtime_source_order >= self._active_runtime_before_order
            ):
                continue
            if not version.kind.startswith("invoked_") and self._catalog_node_is_unreachable(
                version.source
            ):
                continue
            versions_by_source.setdefault(id(version.source), []).append((member, version))

        lower_bound = (after_order, after_order)
        upper_bound = (read_order, read_order)
        for effect_order, effect in self._catalog_container_effects.get(binding, ()):
            if (
                not (lower_bound < effect_order < upper_bound)
                or self._node_is_within(node, effect)
                or self._catalog_node_is_unreachable(effect)
            ):
                continue
            owned_versions = tuple(versions_by_source.get(id(effect), ()))
            if self._catalog_member_effect_is_ledger_owned(
                binding,
                effect,
                owned_versions,
            ):
                continue
            return True
        return False

    def _catalog_static_array_elements(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> list[dict[str, Any]] | _InvalidStaticComposition | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        if not self._spend_static_work():
            return None
        if not self._catalog_container_binding_stable_for_consumer(
            node,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        ):
            return None
        resolved = self._snapshot_catalog_value(
            node,
            evaluation_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if resolved is None or isinstance(resolved, _InvalidStaticComposition):
            return resolved
        if not isinstance(resolved, dict):
            return None
        if resolved.get("type") != "ArrayExpression":
            return None
        raw_elements = resolved.get("elements", []) or []
        if not isinstance(raw_elements, list):
            return None
        if len(raw_elements) > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return _INVALID_STATIC_COMPOSITION
        visiting = set() if visiting is None else set(visiting)
        if id(resolved) in visiting:
            return None
        visiting.add(id(resolved))
        elements: list[dict[str, Any]] = []
        for element in raw_elements:
            if not isinstance(element, dict):
                return None
            if element.get("type") == "SpreadElement":
                spread = self._catalog_static_array_elements(
                    element.get("argument"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if spread is None:
                    return None
                if isinstance(spread, _InvalidStaticComposition):
                    return spread
                elements.extend(spread)
                continue
            value = self._snapshot_catalog_value(
                element,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if isinstance(value, _InvalidStaticComposition):
                return value
            if value is None or not self._catalog_value_is_exact(
                value,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                return None
            elements.append(value)
        return elements

    def _catalog_static_object_properties(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> list[tuple[str, dict[str, Any], dict[str, Any]]] | _InvalidStaticComposition | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        if not self._spend_static_work():
            return None
        if not self._catalog_container_binding_stable_for_consumer(
            node,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        ):
            return None
        current = node
        transparent_target = self._catalog_transparent_proxy_target_for_consumer(
            current,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if transparent_target is not None:
            current = transparent_target
        if current.get("type") == "CallExpression":
            candidate = self._catalog_integrity_candidate_operation(current)
            if candidate is not None:
                arguments = current.get("arguments") or []
                if (
                    self._catalog_native_integrity_operation(current) is None
                    or not arguments
                    or not isinstance(arguments[0], dict)
                ):
                    return None
                current = arguments[0]
        composed = self._catalog_static_composition(
            current,
            evaluation_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if isinstance(composed, _InvalidStaticComposition):
            return composed
        if composed is not None:
            current = composed
        if isinstance(current, dict) and current.get("type") == "ArrayExpression":
            elements = self._catalog_static_array_elements(
                current,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if elements is None or isinstance(elements, _InvalidStaticComposition):
                return elements
            return [(str(index), element, element) for index, element in enumerate(elements)]
        resolved = self._snapshot_catalog_value(
            current,
            evaluation_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if isinstance(resolved, _InvalidStaticComposition):
            return resolved
        if not isinstance(resolved, dict) or resolved.get("type") != "ObjectExpression":
            raw_resolved = self._resolve_node(
                current,
                set(),
                depth + 1,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if (
                not isinstance(raw_resolved, dict)
                or raw_resolved.get("type") != "ObjectExpression"
                or not self._catalog_container_binding_stable_for_consumer(
                    current,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
            ):
                return None
            resolved = raw_resolved
        raw_properties = resolved.get("properties", []) or []
        if not isinstance(raw_properties, list):
            return None
        if len(raw_properties) > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return _INVALID_STATIC_COMPOSITION
        visiting = set() if visiting is None else set(visiting)
        if id(resolved) in visiting:
            return None
        visiting.add(id(resolved))
        members: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        insertion_order: list[str] = []
        raw_candidates = 0
        for prop in raw_properties:
            if not isinstance(prop, dict):
                return None
            if prop.get("type") == "SpreadElement":
                spread = self._catalog_static_object_properties(
                    prop.get("argument"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if spread is None or isinstance(spread, _InvalidStaticComposition):
                    return spread
                raw_candidates += len(spread)
                if raw_candidates > _MAX_ROUTE_CATALOG_ITEMS:
                    self._note_incomplete(
                        "route_catalog_item_budget_exhausted",
                        processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                        limit=_MAX_ROUTE_CATALOG_ITEMS,
                    )
                    return _INVALID_STATIC_COMPOSITION
                for member, spread_key_node, spread_value_node in spread:
                    if member not in members:
                        insertion_order.append(member)
                    members[member] = (spread_key_node, spread_value_node)
                continue
            if prop.get("type") != "Property":
                return None
            raw_candidates += 1
            if raw_candidates > _MAX_ROUTE_CATALOG_ITEMS:
                self._note_incomplete(
                    "route_catalog_item_budget_exhausted",
                    processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                    limit=_MAX_ROUTE_CATALOG_ITEMS,
                )
                return _INVALID_STATIC_COMPOSITION
            member = self._static_property_name_for_consumer(
                prop,
                evaluation_order=evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if not member:
                return None
            if (
                member == "__proto__"
                and prop.get("kind") in {None, "init"}
                and prop.get("computed") is not True
            ):
                continue
            property_key_node = prop.get("key")
            if not isinstance(property_key_node, dict):
                return None
            property_value = prop.get("value")
            property_snapshot: dict[str, Any] | _InvalidStaticComposition | None
            if prop.get("kind") == "set":
                continue
            if prop.get("kind") == "get":
                getter = self._resolve_node(
                    property_value,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if not isinstance(getter, dict):
                    return None
                getter_status, getter_value = self._catalog_accessor_projection(
                    getter,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if getter_status != "normal" or getter_value is None:
                    return None
                property_snapshot = getter_value
            elif prop.get("kind") in {None, "init"}:
                property_evaluation_order = prop.get("_route_catalog_value_order")
                if not isinstance(property_evaluation_order, int) or isinstance(
                    property_evaluation_order,
                    bool,
                ):
                    property_evaluation_order = evaluation_order
                property_snapshot = self._snapshot_catalog_value(
                    property_value,
                    property_evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
            else:
                return None
            if isinstance(property_snapshot, _InvalidStaticComposition):
                return property_snapshot
            if property_snapshot is None or not self._catalog_value_is_exact(
                property_snapshot,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                return None
            if member not in members:
                insertion_order.append(member)
            members[member] = (property_key_node, property_snapshot)
        integer_members = sorted(
            (
                (index, member)
                for member in insertion_order
                if (index := self._javascript_array_index(member)) is not None
            ),
            key=lambda item: item[0],
        )
        non_integer_members = [
            member for member in insertion_order if self._javascript_array_index(member) is None
        ]
        ordered_members = [member for _index, member in integer_members] + non_integer_members
        return [(member, members[member][0], members[member][1]) for member in ordered_members]

    def _catalog_static_object_values(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> list[dict[str, Any]] | _InvalidStaticComposition | None:
        properties = self._catalog_static_object_properties(
            node,
            evaluation_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if properties is None or isinstance(properties, _InvalidStaticComposition):
            return properties
        return [value_node for _member, _key_node, value_node in properties]

    def _catalog_finish_composition_outcome(
        self,
        evidence: _RouteLocalEvidence,
        status: str,
        value: dict[str, Any] | None = None,
        *,
        provenance: tuple[tuple[str, int, int], ...] = (),
    ) -> _RouteCompositionOutcome:
        facts = () if status == "abrupt" else tuple(dict.fromkeys(evidence.facts))
        self._finish_catalog_local_evidence(evidence, selected=False)
        return _RouteCompositionOutcome(
            status,
            value,
            facts=facts,
            provenance=provenance,
        )

    def _catalog_project_exact_value(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
    ) -> _RouteCompositionOutcome:
        evidence = self._begin_catalog_local_evidence()
        try:
            if node is _JS_UNDEFINED:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "exact",
                    _JS_UNDEFINED,
                )
            if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
                return self._catalog_finish_composition_outcome(evidence, "unsupported")
            current = node
            while current.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                expression = current.get("expression")
                if not isinstance(expression, dict):
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                current = expression
            node_type = current.get("type")
            if node_type == "Identifier":
                name = current.get("name")
                if not isinstance(name, str):
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                binding = self._route_binding(name, current)
                bound_at = self._binding_value_at(
                    binding,
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
                if bound_at is None:
                    status = "dynamic" if evidence.facts else "unsupported"
                    return self._catalog_finish_composition_outcome(evidence, status)
                bound, value_order = bound_at
                outcome = self._catalog_project_exact_value(
                    bound,
                    value_order,
                    visiting,
                    depth + 1,
                )
                self._observe_dependency_facts(outcome.facts, publish=False)
                return self._catalog_finish_composition_outcome(
                    evidence,
                    outcome.status,
                    outcome.value,
                    provenance=(
                        ("identifier", id(current), evaluation_order),
                        *outcome.provenance,
                    ),
                )
            if node_type == "MemberExpression":
                outcome = self._catalog_static_member_outcome(
                    current,
                    evaluation_order,
                    visiting,
                    depth + 1,
                )
                self._observe_dependency_facts(outcome.facts, publish=False)
                return self._catalog_finish_composition_outcome(
                    evidence,
                    outcome.status,
                    outcome.value,
                    provenance=outcome.provenance,
                )
            if node_type in {
                "ArrowFunctionExpression",
                "ClassExpression",
                "FunctionExpression",
                "Literal",
            }:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "exact",
                    current,
                    provenance=(("leaf", id(current), evaluation_order),),
                )
            if node_type == "UnaryExpression" and current.get("operator") in {
                "!",
                "+",
                "-",
                "void",
                "~",
            }:
                argument = self._catalog_project_exact_value(
                    current.get("argument"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                )
                self._observe_dependency_facts(argument.facts, publish=False)
                if argument.status != "exact" or argument.value is None:
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        argument.status,
                    )
                projected = dict(current)
                projected["argument"] = argument.value
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "exact",
                    projected,
                    provenance=argument.provenance,
                )
            if node_type in {"ArrayExpression", "ObjectExpression"}:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "unsupported",
                    current,
                    provenance=(("container", id(current), evaluation_order),),
                )
            return self._catalog_finish_composition_outcome(evidence, "unsupported")
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_projection_integrity_target(
        self,
        node: dict[str, Any],
    ) -> tuple[dict[str, Any], str]:
        if node.get("type") != "CallExpression":
            return node, "mutable"
        operation = self._catalog_native_integrity_operation(node)
        arguments = node.get("arguments") or []
        if (
            operation in _INTEGRITY_OPERATIONS
            and len(arguments) == 1
            and isinstance(arguments[0], dict)
        ):
            integrity = (
                "frozen"
                if operation == "freeze"
                else "sealed"
                if operation == "seal"
                else "nonextensible"
            )
            return arguments[0], integrity
        return node, "mutable"

    def _catalog_projection_target_details(
        self,
        node: Any,
        evaluation_order: int,
        depth: int = 0,
    ) -> tuple[
        str,
        dict[str, Any] | None,
        str,
        tuple[tuple[str, str, int], ...],
    ]:
        evidence = self._begin_catalog_local_evidence()

        def finish(
            status: str,
            value: dict[str, Any] | None = None,
            integrity: str = "mutable",
        ) -> tuple[
            str,
            dict[str, Any] | None,
            str,
            tuple[tuple[str, str, int], ...],
        ]:
            facts = tuple(dict.fromkeys(evidence.facts))
            self._finish_catalog_local_evidence(evidence, selected=False)
            return status, value, integrity, facts

        try:
            if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
                return finish("unsupported")
            current = node
            while current.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                expression = current.get("expression")
                if not isinstance(expression, dict):
                    return finish("unsupported")
                current = expression
            if current.get("type") == "Identifier":
                if self._catalog_value_is_static_undefined(current):
                    return finish("abrupt")
                name = current.get("name")
                if not isinstance(name, str):
                    return finish("unsupported")
                bound_at = self._binding_value_at(
                    self._route_binding(name, current),
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
                if bound_at is None:
                    return finish("dynamic" if evidence.facts else "unsupported")
                status, target, integrity, facts = self._catalog_projection_target_details(
                    bound_at[0],
                    bound_at[1],
                    depth + 1,
                )
                self._observe_dependency_facts(facts, publish=False)
                return finish(status, target, integrity)
            if current.get("type") == "CallExpression":
                operation = self._catalog_native_integrity_operation(current)
                arguments = current.get("arguments") or []
                if (
                    operation not in _INTEGRITY_OPERATIONS
                    or len(arguments) != 1
                    or not isinstance(arguments[0], dict)
                ):
                    return finish("unsupported")
                status, target, inner_integrity, facts = self._catalog_projection_target_details(
                    arguments[0],
                    evaluation_order,
                    depth + 1,
                )
                self._observe_dependency_facts(facts, publish=False)
                if status != "exact" or target is None:
                    return finish(status)
                requested_integrity = (
                    "frozen"
                    if operation == "freeze"
                    else "sealed"
                    if operation == "seal"
                    else "nonextensible"
                )
                integrity_rank = {
                    "mutable": 0,
                    "nonextensible": 1,
                    "sealed": 2,
                    "frozen": 3,
                }
                effective_integrity = max(
                    (inner_integrity, requested_integrity),
                    key=integrity_rank.__getitem__,
                )
                return finish("exact", target, effective_integrity)
            if current.get("type") == "Literal" and current.get("value") is None:
                return finish("abrupt")
            if (
                current.get("type")
                in {
                    "ArrayExpression",
                    "ClassExpression",
                    "FunctionExpression",
                    "ObjectExpression",
                }
                or current.get("type") == "Literal"
            ):
                return finish("exact", current)
            return finish("unsupported")
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_bulk_preflight_outcome(
        self,
        call: dict[str, Any],
        evaluation_order: int,
        depth: int = 0,
    ) -> _RouteCompositionOutcome:
        evidence = self._begin_catalog_local_evidence()
        try:
            operation = self._catalog_native_call(
                call,
                root="Object",
                operations={"assign", "defineProperties"},
            )
            arguments = call.get("arguments") or []
            if (
                operation is None
                or not arguments
                or not all(isinstance(argument, dict) for argument in arguments)
            ):
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "unsupported",
                )
            target_status, target_node, integrity, target_facts = (
                self._catalog_projection_target_details(
                    arguments[0],
                    evaluation_order,
                    depth + 1,
                )
            )
            self._observe_dependency_facts(target_facts, publish=False)
            if target_status != "exact" or target_node is None:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    target_status,
                )
            if target_node.get("type") == "Literal":
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "unsupported",
                )
            target_property_status, target_properties = self._catalog_plain_object_properties(
                target_node,
                evaluation_order,
                report_dynamic_dependency=False,
            )
            if target_property_status != "normal":
                return self._catalog_finish_composition_outcome(
                    evidence,
                    target_property_status,
                )
            target_descriptors = dict(target_properties)
            if operation == "assign":
                for source in arguments[1:]:
                    source_status, source_entries, source_facts = (
                        self._catalog_projection_source_entries(
                            source,
                            evaluation_order,
                            depth + 1,
                        )
                    )
                    self._observe_dependency_facts(source_facts, publish=False)
                    if source_status != "normal":
                        return self._catalog_finish_composition_outcome(
                            evidence,
                            source_status,
                        )
                    for source_member, _entry_kind, _entry_node in source_entries:
                        target_descriptor = target_descriptors.get(source_member)
                        has_setter = bool(
                            target_descriptor is not None
                            and target_descriptor.kind == "accessor"
                            and target_descriptor.setter is not None
                        )
                        blocked = bool(
                            not has_setter
                            and (
                                target_descriptor is not None
                                and (
                                    target_descriptor.kind == "accessor"
                                    or target_descriptor.writable is False
                                    or integrity == "frozen"
                                )
                                or target_descriptor is None
                                and integrity in {"frozen", "nonextensible", "sealed"}
                            )
                        )
                        if blocked:
                            return self._catalog_finish_composition_outcome(
                                evidence,
                                "abrupt",
                            )
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "exact",
                    target_node,
                )
            if len(arguments) != 2:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "unsupported",
                )
            descriptor_status, descriptor_properties = self._catalog_plain_object_properties(
                arguments[1],
                evaluation_order,
                report_dynamic_dependency=False,
            )
            if descriptor_status != "normal":
                return self._catalog_finish_composition_outcome(
                    evidence,
                    descriptor_status,
                )
            if integrity in {"frozen", "nonextensible", "sealed"} and any(
                descriptor.enumerable is True and defined_member not in target_descriptors
                for defined_member, descriptor in descriptor_properties
            ):
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "abrupt",
                )
            return self._catalog_finish_composition_outcome(
                evidence,
                "exact",
                target_node,
            )
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_object_member_outcome(
        self,
        node: Any,
        member: str,
        evaluation_order: int,
        visiting: set[int] | None,
        depth: int,
    ) -> _RouteCompositionOutcome:
        evidence = self._begin_catalog_local_evidence()
        try:
            if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
                return self._catalog_finish_composition_outcome(evidence, "unsupported")
            current, _integrity = self._catalog_projection_integrity_target(node)
            while current.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                expression = current.get("expression")
                if not isinstance(expression, dict):
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                current = expression
            if current.get("type") == "Identifier":
                name = current.get("name")
                if not isinstance(name, str):
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                binding = self._route_binding(name, current)
                bound_at = self._binding_value_at(
                    binding,
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
                if bound_at is None:
                    status = "dynamic" if evidence.facts else "unsupported"
                    return self._catalog_finish_composition_outcome(evidence, status)
                bound, value_order = bound_at
                outcome = self._catalog_object_member_outcome(
                    bound,
                    member,
                    value_order,
                    visiting,
                    depth + 1,
                )
                self._observe_dependency_facts(outcome.facts, publish=False)
                return self._catalog_finish_composition_outcome(
                    evidence,
                    outcome.status,
                    outcome.value,
                    provenance=(
                        ("object", id(current), evaluation_order),
                        *outcome.provenance,
                    ),
                )
            if current.get("type") == "CallExpression":
                operation = self._catalog_native_call(
                    current,
                    root="Object",
                    operations={"assign", "defineProperties"},
                )
                if operation == "assign":
                    outcome = self._catalog_assign_member_outcome(
                        current,
                        member,
                        evaluation_order,
                        visiting,
                        depth + 1,
                    )
                elif operation == "defineProperties":
                    outcome = self._catalog_define_member_outcome(
                        current,
                        member,
                        evaluation_order,
                        visiting,
                        depth + 1,
                    )
                else:
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                self._observe_dependency_facts(outcome.facts, publish=False)
                return self._catalog_finish_composition_outcome(
                    evidence,
                    outcome.status,
                    outcome.value,
                    provenance=outcome.provenance,
                )
            if current.get("type") == "Literal":
                if current.get("value") is None:
                    return self._catalog_finish_composition_outcome(evidence, "abrupt")
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "exact",
                    _JS_UNDEFINED,
                )
            if current.get("type") != "ObjectExpression":
                return self._catalog_finish_composition_outcome(evidence, "unsupported")
            visiting = set() if visiting is None else set(visiting)
            if id(current) in visiting:
                return self._catalog_finish_composition_outcome(evidence, "unsupported")
            visiting.add(id(current))
            selected = _RouteCompositionOutcome("exact")
            selected_kind: str | None = None
            for prop in current.get("properties", []) or []:
                if not isinstance(prop, dict):
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                if prop.get("type") == "SpreadElement":
                    spread = self._catalog_object_member_outcome(
                        prop.get("argument"),
                        member,
                        evaluation_order,
                        visiting,
                        depth + 1,
                    )
                    if spread.status in {"abrupt", "unsupported"}:
                        return self._catalog_finish_composition_outcome(
                            evidence,
                            spread.status,
                        )
                    if spread.status == "dynamic" or spread.value is not None:
                        selected = spread
                        selected_kind = "data"
                    continue
                if prop.get("type") != "Property":
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "unsupported",
                    )
                property_name = self._static_property_name(prop, evaluation_order)
                if not property_name:
                    return self._catalog_finish_composition_outcome(evidence, "dynamic")
                if property_name != member:
                    continue
                kind = prop.get("kind")
                value_node = prop.get("value")
                if kind == "set":
                    if selected_kind != "accessor":
                        selected = _RouteCompositionOutcome("exact", _JS_UNDEFINED)
                    selected_kind = "accessor"
                    continue
                if kind == "get":
                    selected_kind = "accessor"
                    accessor = self._resolve_node(value_node)
                    if not isinstance(accessor, dict):
                        selected = _RouteCompositionOutcome("dynamic")
                        continue
                    getter_status, getter_value = self._catalog_accessor_result_once(
                        ("member_projection", id(current), member),
                        accessor,
                        receiver_state=None,
                        states=None,
                        aliases=None,
                        report_dynamic_dependency=False,
                    )
                    if getter_status != "normal" or getter_value is None:
                        selected = _RouteCompositionOutcome(getter_status)
                        continue
                    selected = self._catalog_project_exact_value(
                        getter_value,
                        evaluation_order,
                        visiting,
                        depth + 1,
                    )
                    continue
                if kind not in {None, "init"}:
                    selected = _RouteCompositionOutcome("unsupported")
                    selected_kind = None
                    continue
                selected_kind = "data"
                selected = self._catalog_project_exact_value(
                    value_node,
                    evaluation_order,
                    visiting,
                    depth + 1,
                )
            self._observe_dependency_facts(selected.facts, publish=False)
            return self._catalog_finish_composition_outcome(
                evidence,
                selected.status,
                selected.value,
                provenance=selected.provenance,
            )
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_projection_expression_is_non_abrupt(
        self,
        node: Any,
        evaluation_order: int,
        depth: int = 0,
    ) -> bool:
        if node is _JS_UNDEFINED:
            return True
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return False
        current = node
        while current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            expression = current.get("expression")
            if not isinstance(expression, dict):
                return False
            current = expression
        node_type = current.get("type")
        if node_type in {"ArrowFunctionExpression", "FunctionExpression", "Literal"}:
            return True
        if node_type == "Identifier":
            name = current.get("name")
            if not isinstance(name, str):
                return False
            binding = self._route_binding(name, current)
            return (
                self._latest_route_version(
                    self._binding_versions.get(binding),
                    evaluation_order,
                )
                is not None
            )
        if node_type == "UnaryExpression" and current.get("operator") in {"!", "void"}:
            return self._catalog_projection_expression_is_non_abrupt(
                current.get("argument"),
                evaluation_order,
                depth + 1,
            )
        if node_type == "ArrayExpression":
            return all(
                element is None
                or (
                    isinstance(element, dict)
                    and element.get("type") != "SpreadElement"
                    and self._catalog_projection_expression_is_non_abrupt(
                        element,
                        evaluation_order,
                        depth + 1,
                    )
                )
                for element in current.get("elements", []) or []
            )
        if node_type != "ObjectExpression":
            return False
        for prop in current.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return False
            if prop.get("computed") is True or prop.get("method") is True:
                return False
            if prop.get("kind") in {"get", "set"}:
                continue
            if prop.get("kind") not in {None, "init"}:
                return False
            if not self._catalog_projection_expression_is_non_abrupt(
                prop.get("value"),
                evaluation_order,
                depth + 1,
            ):
                return False
        return True

    def _catalog_projection_accessor_is_non_abrupt(
        self,
        accessor: dict[str, Any],
    ) -> bool:
        if accessor.get("async") is True or accessor.get("generator") is True:
            return False
        body = accessor.get("body")
        if not isinstance(body, dict):
            return False
        if body.get("type") != "BlockStatement":
            return self._catalog_projection_expression_is_non_abrupt(
                body,
                self._read_order(body, None),
            )
        for statement in body.get("body", []) or []:
            if not isinstance(statement, dict):
                return False
            statement_type = statement.get("type")
            if statement_type == "EmptyStatement":
                continue
            if statement_type == "ExpressionStatement":
                expression = statement.get("expression")
                if (
                    isinstance(expression, dict)
                    and expression.get("type") == "Literal"
                    and isinstance(expression.get("value"), str)
                ):
                    continue
                return False
            if statement_type != "ReturnStatement":
                return False
            argument = statement.get("argument")
            return argument is None or self._catalog_projection_expression_is_non_abrupt(
                argument,
                self._read_order(argument, None),
            )
        return True

    def _catalog_projection_source_entries(
        self,
        node: Any,
        evaluation_order: int,
        depth: int = 0,
    ) -> tuple[
        str,
        tuple[tuple[str, str, dict[str, Any]], ...],
        tuple[tuple[str, str, int], ...],
    ]:
        evidence = self._begin_catalog_local_evidence()

        def finish(
            status: str,
            entries: tuple[tuple[str, str, dict[str, Any]], ...] = (),
        ) -> tuple[
            str,
            tuple[tuple[str, str, dict[str, Any]], ...],
            tuple[tuple[str, str, int], ...],
        ]:
            facts = tuple(dict.fromkeys(evidence.facts))
            self._finish_catalog_local_evidence(evidence, selected=False)
            return status, entries, facts

        try:
            if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
                return finish("unsupported")
            current, _integrity = self._catalog_projection_integrity_target(node)
            if current.get("type") == "Identifier":
                name = current.get("name")
                if not isinstance(name, str):
                    return finish("unsupported")
                bound_at = self._binding_value_at(
                    self._route_binding(name, current),
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
                if bound_at is None:
                    return finish("dynamic" if evidence.facts else "unsupported")
                status, entries, facts = self._catalog_projection_source_entries(
                    bound_at[0],
                    bound_at[1],
                    depth + 1,
                )
                self._observe_dependency_facts(facts, publish=False)
                return finish(status, entries)
            if self._catalog_value_is_static_undefined(current):
                return finish("normal")
            if current.get("type") == "Literal":
                value = current.get("value")
                if value is None or isinstance(value, (bool, int, float)):
                    return finish("normal")
                if isinstance(value, str):
                    entries = tuple(
                        (
                            str(index),
                            "data",
                            self._literal_node(character, current),
                        )
                        for index, character in enumerate(value)
                    )
                    return finish("normal", entries)
                return finish("unsupported")
            if current.get("type") != "ObjectExpression":
                proxy_entries = self._catalog_proxy_assign_source_entries(
                    current,
                    evaluation_order,
                    execution_id=id(current),
                    execute_accessors=False,
                    states={},
                    aliases={},
                    report_dynamic_dependency=False,
                )
                if proxy_entries is not None:
                    proxy_status, proxy_source_entries = proxy_entries
                    return finish(proxy_status, tuple(proxy_source_entries))
                property_status, projected_properties = self._catalog_plain_object_properties(
                    current,
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
                if property_status != "normal":
                    return finish(
                        property_status
                        if property_status in {"abrupt", "dynamic"}
                        else "unsupported",
                    )
                projected_entries: list[tuple[str, str, dict[str, Any]]] = []
                for projected_member, descriptor in projected_properties:
                    if descriptor.enumerable is not True:
                        continue
                    if descriptor.kind == "accessor":
                        projected_entries.append(
                            (
                                projected_member,
                                "getter",
                                descriptor.getter
                                if descriptor.getter is not None
                                else _JS_UNDEFINED,
                            ),
                        )
                    else:
                        projected_entries.append(
                            (
                                projected_member,
                                "data",
                                descriptor.value if descriptor.value is not None else _JS_UNDEFINED,
                            ),
                        )
                return finish("normal", tuple(projected_entries))
            entries_by_member: dict[str, tuple[str, dict[str, Any]]] = {}
            insertion_order: list[str] = []
            for prop in current.get("properties", []) or []:
                if not isinstance(prop, dict):
                    return finish("unsupported")
                if prop.get("type") == "SpreadElement":
                    spread_status, spread_entries, spread_facts = (
                        self._catalog_projection_source_entries(
                            prop.get("argument"),
                            evaluation_order,
                            depth + 1,
                        )
                    )
                    self._observe_dependency_facts(spread_facts, publish=False)
                    if spread_status != "normal":
                        return finish(spread_status)
                    for spread_member, spread_kind, spread_value in spread_entries:
                        if spread_member not in entries_by_member:
                            insertion_order.append(spread_member)
                        entries_by_member[spread_member] = (spread_kind, spread_value)
                    continue
                if prop.get("type") != "Property":
                    return finish("unsupported")
                member = self._static_property_name(prop, evaluation_order)
                if not member:
                    return finish("dynamic")
                if (
                    member == "__proto__"
                    and prop.get("kind") in {None, "init"}
                    and prop.get("computed") is not True
                ):
                    continue
                value_node = prop.get("value")
                if not isinstance(value_node, dict):
                    return finish("unsupported")
                kind = prop.get("kind")
                if kind == "get":
                    getter = self._resolve_node(value_node)
                    if not isinstance(getter, dict):
                        return finish("dynamic")
                    entry = ("getter", getter)
                elif kind == "set":
                    previous = entries_by_member.get(member)
                    entry = (
                        previous
                        if previous is not None and previous[0] == "getter"
                        else ("data", _JS_UNDEFINED)
                    )
                elif kind in {None, "init"}:
                    entry = ("data", value_node)
                else:
                    return finish("unsupported")
                if member not in entries_by_member:
                    insertion_order.append(member)
                entries_by_member[member] = entry
            integer_members = sorted(
                (
                    (index, member)
                    for member in insertion_order
                    if (index := self._javascript_array_index(member)) is not None
                ),
                key=lambda item: item[0],
            )
            ordered_members = [member for _index, member in integer_members]
            ordered_members.extend(
                member for member in insertion_order if self._javascript_array_index(member) is None
            )
            entries = tuple(
                (member, entries_by_member[member][0], entries_by_member[member][1])
                for member in ordered_members
            )
            return finish("normal", entries)
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_assign_member_outcome(
        self,
        call: dict[str, Any],
        member: str,
        evaluation_order: int,
        visiting: set[int] | None,
        depth: int,
    ) -> _RouteCompositionOutcome:
        evidence = self._begin_catalog_local_evidence()
        try:
            arguments = call.get("arguments") or []
            if not arguments or not all(isinstance(argument, dict) for argument in arguments):
                return self._catalog_finish_composition_outcome(evidence, "unsupported")
            target = arguments[0]
            target_proxy_chain: list[_RouteProxyReference] | None = None
            proxy_status, target_proxy = self._catalog_proxy_reference(
                target,
                evaluation_order,
            )
            target_status: str
            target_node: dict[str, Any] | None
            integrity: str
            target_facts: tuple[tuple[str, str, int], ...]
            if proxy_status == "normal" and target_proxy is not None:
                chain_status, target_proxy_chain, captured_target = self._catalog_proxy_chain(
                    target_proxy,
                    evaluation_order,
                )
                if chain_status != "normal" or captured_target is None:
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        chain_status,
                    )
                target_status = "exact"
                target_node = captured_target.value
                integrity = "mutable"
                target_facts = ()
            elif proxy_status == "not_proxy":
                target_status, target_node, integrity, target_facts = (
                    self._catalog_projection_target_details(
                        target,
                        evaluation_order,
                        depth + 1,
                    )
                )
            else:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    proxy_status,
                )
            self._observe_dependency_facts(target_facts, publish=False)
            if target_status != "exact" or target_node is None:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    target_status,
                )
            previous_suppression = evidence.suppresses_accessor_effects
            evidence.suppresses_accessor_effects = True
            try:
                selected = self._catalog_object_member_outcome(
                    target_node,
                    member,
                    evaluation_order,
                    visiting,
                    depth + 1,
                )
            finally:
                evidence.suppresses_accessor_effects = previous_suppression
            if selected.status == "abrupt":
                self._observe_dependency_facts(selected.facts, publish=False)
                return self._catalog_finish_composition_outcome(
                    evidence,
                    selected.status,
                    selected.value,
                    provenance=selected.provenance,
                )
            target_property_evidence = self._begin_catalog_local_evidence()
            try:
                target_property_status, target_properties = self._catalog_plain_object_properties(
                    target_node,
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
            except BaseException:
                self._finish_catalog_local_evidence(
                    target_property_evidence,
                    selected=False,
                )
                raise
            target_property_facts = tuple(dict.fromkeys(target_property_evidence.facts))
            self._finish_catalog_local_evidence(
                target_property_evidence,
                selected=False,
            )
            target_entries: tuple[tuple[str, str, dict[str, Any]], ...]
            target_setters: dict[str, dict[str, Any]]
            target_blocked_writes: set[str] = set()
            if target_property_status == "normal":
                self._observe_dependency_facts(
                    target_property_facts,
                    publish=False,
                )
                target_entries = tuple(
                    (
                        target_member,
                        target_descriptor.kind,
                        target_descriptor.value
                        if target_descriptor.kind == "data" and target_descriptor.value is not None
                        else _JS_UNDEFINED,
                    )
                    for target_member, target_descriptor in target_properties
                )
                target_setters = {
                    target_member: target_descriptor.setter
                    for target_member, target_descriptor in target_properties
                    if target_descriptor.kind == "accessor" and target_descriptor.setter is not None
                }
                target_blocked_writes = {
                    target_member
                    for target_member, target_descriptor in target_properties
                    if (target_descriptor.kind == "accessor" and target_descriptor.setter is None)
                    or (target_descriptor.kind == "data" and target_descriptor.writable is False)
                }
            else:
                target_status, target_entries, target_facts = (
                    self._catalog_projection_source_entries(
                        target_node,
                        evaluation_order,
                        depth + 1,
                    )
                )
                self._observe_dependency_facts(target_facts, publish=False)
                if target_status != "normal":
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        target_status,
                    )
                literal_setters = self._catalog_object_literal_setters(
                    target_node,
                    evaluation_order,
                )
                target_setters = literal_setters if literal_setters is not None else {}
            target_members = {entry_member for entry_member, _kind, _value in target_entries}
            receiver_state = _RouteCatalogState(
                (-1, "<object-assign-projection>"),
                "<object-assign-projection>",
                self._catalog_execution_owner(call),
            )
            receiver_state.whole_state = "container"
            receiver_state.integrity = integrity
            requested_member_state_stale = False
            property_descriptors = dict(target_properties)
            for target_member, target_kind, target_value in target_entries:
                target_descriptor = property_descriptors.get(target_member)
                receiver_state.member_configurable[target_member] = bool(
                    target_descriptor.configurable
                    if target_descriptor is not None
                    else integrity not in {"frozen", "sealed"}
                )
                receiver_state.member_enumerable[target_member] = bool(
                    target_descriptor.enumerable if target_descriptor is not None else True
                )
                receiver_state.member_writable[target_member] = bool(
                    target_descriptor.writable
                    if target_descriptor is not None
                    else integrity != "frozen"
                )
                receiver_state.member_getters[target_member] = (
                    target_descriptor.getter
                    if target_descriptor is not None and target_descriptor.kind == "accessor"
                    else None
                )
                receiver_state.member_setters[target_member] = target_setters.get(target_member)
                receiver_state.member_kinds[target_member] = target_kind
                if target_kind == "data":
                    receiver_state.members[target_member] = target_value
            for source in arguments[1:]:
                if source.get("type") == "SpreadElement":
                    return self._catalog_finish_composition_outcome(evidence, "dynamic")
                source_status, source_entries, source_facts = (
                    self._catalog_projection_source_entries(
                        source,
                        evaluation_order,
                        depth + 1,
                    )
                )
                self._observe_dependency_facts(source_facts, publish=False)
                if source_status != "normal":
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        source_status,
                    )
                for source_member, entry_kind, entry_node in source_entries:
                    proxy_set_status = "transparent"
                    setter = target_setters.get(source_member)
                    write_is_blocked = bool(
                        source_member in target_blocked_writes
                        or (
                            source_member not in target_members
                            and integrity in {"frozen", "nonextensible", "sealed"}
                        )
                        or (source_member in target_members and integrity == "frozen")
                    )
                    needs_value = bool(
                        entry_kind == "getter"
                        or source_member == member
                        or source_member in target_setters
                    )
                    effective = _RouteCompositionOutcome("exact", entry_node)
                    if entry_kind == "getter":
                        getter_evidence = self._begin_catalog_local_evidence()
                        try:
                            getter_status, getter_value = self._catalog_accessor_result_once(
                                (
                                    "object_assign_get",
                                    id(call),
                                    id(source),
                                    source_member,
                                ),
                                entry_node,
                                receiver_state=None,
                                states=None,
                                aliases=None,
                                report_dynamic_dependency=False,
                            )
                        except BaseException:
                            self._finish_catalog_local_evidence(
                                getter_evidence,
                                selected=False,
                            )
                            raise
                        getter_facts = tuple(dict.fromkeys(getter_evidence.facts))
                        self._finish_catalog_local_evidence(
                            getter_evidence,
                            selected=False,
                        )
                        getter_value_is_relevant = bool(
                            source_member == member or source_member in target_setters
                        )
                        if getter_status == "abrupt":
                            return self._catalog_finish_composition_outcome(
                                evidence,
                                getter_status,
                            )
                        if getter_status != "normal" or getter_value is None:
                            getter_is_non_abrupt = self._catalog_projection_accessor_is_non_abrupt(
                                entry_node,
                            )
                            if getter_is_non_abrupt and setter is None and write_is_blocked:
                                return self._catalog_finish_composition_outcome(
                                    evidence,
                                    "abrupt",
                                )
                            if not getter_value_is_relevant and getter_is_non_abrupt:
                                effective = _RouteCompositionOutcome(
                                    "exact",
                                    _JS_UNDEFINED,
                                )
                            else:
                                self._observe_dependency_facts(
                                    getter_facts,
                                    publish=False,
                                )
                                return self._catalog_finish_composition_outcome(
                                    evidence,
                                    getter_status,
                                )
                        elif getter_value_is_relevant:
                            self._observe_dependency_facts(
                                getter_facts,
                                publish=False,
                            )
                            effective = self._catalog_project_exact_value(
                                getter_value,
                                evaluation_order,
                                visiting,
                                depth + 1,
                            )
                        else:
                            effective = _RouteCompositionOutcome(
                                "exact",
                                getter_value,
                            )
                    elif needs_value:
                        effective = self._catalog_project_exact_value(
                            entry_node,
                            evaluation_order,
                            visiting,
                            depth + 1,
                        )
                    if target_proxy_chain is not None:
                        trap_value = effective.value if effective.status == "exact" else None
                        if effective.status == "abrupt":
                            return self._catalog_finish_composition_outcome(evidence, "abrupt")
                        if not isinstance(trap_value, dict) and (
                            entry_kind == "getter"
                            or not self._catalog_projection_expression_is_non_abrupt(
                                entry_node, evaluation_order,
                            )
                        ):
                            return self._catalog_finish_composition_outcome(evidence, "dynamic")
                        proxy_set_status = self._catalog_proxy_chain_set_trap_status(
                            target_proxy_chain,
                            evaluation_order,
                            member=source_member,
                            value=trap_value,
                        )
                        if proxy_set_status in {"abrupt", "false"}:
                            return self._catalog_finish_composition_outcome(evidence, "abrupt")
                        if proxy_set_status not in {"normal", "transparent"}:
                            return self._catalog_finish_composition_outcome(evidence, proxy_set_status)
                        if proxy_set_status == "normal":
                            continue
                    if entry_kind != "getter" and setter is None and write_is_blocked:
                        return self._catalog_finish_composition_outcome(
                            evidence,
                            "abrupt",
                        )
                    if effective.status != "exact" or effective.value is None:
                        if entry_kind == "getter" or setter is not None:
                            self._observe_dependency_facts(
                                effective.facts,
                                publish=False,
                            )
                            return self._catalog_finish_composition_outcome(
                                evidence,
                                effective.status,
                            )
                        if source_member == member:
                            selected = effective
                            requested_member_state_stale = proxy_set_status == "transparent"
                        continue
                    if proxy_set_status == "normal":
                        continue
                    if setter is not None and effective.value is not None:
                        setter_status, _setter_value = self._catalog_accessor_result_once(
                            (
                                "object_assign_set",
                                id(call),
                                id(target_node),
                                id(source),
                                source_member,
                            ),
                            setter,
                            receiver_state=receiver_state,
                            states=None,
                            aliases=None,
                            incoming_value=effective.value,
                            report_dynamic_dependency=False,
                        )
                        if setter_status != "normal":
                            return self._catalog_finish_composition_outcome(
                                evidence,
                                setter_status,
                            )
                        if member in receiver_state.members:
                            selected = self._catalog_project_exact_value(
                                receiver_state.members[member],
                                evaluation_order,
                                visiting,
                                depth + 1,
                            )
                        continue
                    if write_is_blocked:
                        return self._catalog_finish_composition_outcome(
                            evidence,
                            "abrupt",
                        )
                    target_members.add(source_member)
                    if effective.value is not None:
                        receiver_state.members[source_member] = effective.value
                    receiver_state.member_kinds[source_member] = "data"
                    receiver_state.member_writable[source_member] = True
                    receiver_state.member_enumerable[source_member] = True
                    receiver_state.member_configurable[source_member] = True
                    receiver_state.member_getters[source_member] = None
                    receiver_state.member_setters[source_member] = None
                    if source_member == member:
                        selected = effective
                        requested_member_state_stale = False
            proxy_get_status = "transparent"
            proxy_get_value: dict[str, Any] | None = None
            if target_proxy_chain is not None:
                proxy_get_status, proxy_get_value = self._catalog_proxy_chain_get_trap_result(
                    target_proxy_chain,
                    member,
                    evaluation_order,
                )
            if proxy_get_status == "normal" and proxy_get_value is not None:
                selected = self._catalog_project_exact_value(
                    proxy_get_value,
                    evaluation_order,
                    visiting,
                    depth + 1,
                )
            elif proxy_get_status == "transparent":
                if not requested_member_state_stale:
                    selected = self._catalog_state_member_outcome(
                        receiver_state,
                        member,
                        evaluation_order,
                        visiting,
                        depth + 1,
                        execution_key=("object_assign_final_get", id(call), member),
                    )
            else:
                selected = _RouteCompositionOutcome(proxy_get_status)
            self._observe_dependency_facts(selected.facts, publish=False)
            return self._catalog_finish_composition_outcome(
                evidence,
                selected.status,
                selected.value,
                provenance=(
                    ("assign", id(call), evaluation_order),
                    *selected.provenance,
                ),
            )
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_state_member_outcome(
        self,
        state: _RouteCatalogState,
        member: str,
        evaluation_order: int,
        visiting: set[int] | None,
        depth: int,
        *,
        execution_key: tuple[object, ...],
    ) -> _RouteCompositionOutcome:
        kind = state.member_kinds.get(member)
        if kind is None:
            return _RouteCompositionOutcome("exact", _JS_UNDEFINED)
        if kind == "accessor":
            getter = state.member_getters.get(member)
            if getter is None:
                return _RouteCompositionOutcome("exact", _JS_UNDEFINED)
            getter_status, getter_value = self._catalog_accessor_result_once(
                execution_key,
                getter,
                receiver_state=state,
                states=None,
                aliases=None,
                report_dynamic_dependency=False,
            )
            if getter_status != "normal" or getter_value is None:
                return _RouteCompositionOutcome(getter_status)
            return self._catalog_project_exact_value(
                getter_value,
                evaluation_order,
                visiting,
                depth + 1,
            )
        value = state.members.get(member, _JS_UNDEFINED)
        return self._catalog_project_exact_value(
            value,
            evaluation_order,
            visiting,
            depth + 1,
        )

    def _catalog_define_member_outcome(
        self,
        call: dict[str, Any],
        member: str,
        evaluation_order: int,
        visiting: set[int] | None,
        depth: int,
    ) -> _RouteCompositionOutcome:
        evidence = self._begin_catalog_local_evidence()
        try:
            arguments = call.get("arguments") or []
            if len(arguments) != 2 or not all(isinstance(argument, dict) for argument in arguments):
                return self._catalog_finish_composition_outcome(evidence, "unsupported")
            target_status, target_node, integrity, target_facts = (
                self._catalog_projection_target_details(
                    arguments[0],
                    evaluation_order,
                    depth + 1,
                )
            )
            self._observe_dependency_facts(target_facts, publish=False)
            if target_status != "exact" or target_node is None:
                return self._catalog_finish_composition_outcome(
                    evidence,
                    target_status,
                )
            if target_node.get("type") == "Literal":
                target_property_status = "normal"
                target_properties: list[tuple[str, _RoutePropertyDescriptor]] = []
            else:
                target_property_status, target_properties = self._catalog_plain_object_properties(
                    target_node,
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
            if target_property_status != "normal":
                return self._catalog_finish_composition_outcome(
                    evidence,
                    target_property_status,
                )
            descriptor_key_status, descriptor_key_properties = (
                self._catalog_plain_object_properties(
                    arguments[1],
                    evaluation_order,
                    report_dynamic_dependency=False,
                )
            )
            target_property_names = {
                target_member for target_member, _descriptor in target_properties
            }
            has_blocked_new_definition = bool(
                integrity in {"frozen", "nonextensible", "sealed"}
                and descriptor_key_status == "normal"
                and any(
                    descriptor.enumerable is True and defined_member not in target_property_names
                    for defined_member, descriptor in descriptor_key_properties
                )
            )
            descriptor_status, converted = self._catalog_define_properties_descriptors(
                arguments[1],
                evaluation_order,
                execution_id=id(call),
                states={},
                aliases={},
                report_dynamic_dependency=False,
            )

            def discard_descriptor_facts() -> None:
                self._catalog_define_properties_dependency_facts_cache[
                    (id(call), evaluation_order)
                ] = ()
                for _defined_member, descriptor in converted:
                    descriptor.dependency_facts = ()
                    descriptor.provenance = ()

            if descriptor_status != "normal":
                if descriptor_status == "abrupt" or has_blocked_new_definition:
                    discard_descriptor_facts()
                if has_blocked_new_definition:
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "abrupt",
                    )
                return self._catalog_finish_composition_outcome(
                    evidence,
                    descriptor_status,
                )
            effective_properties: dict[str, _RoutePropertyDescriptor] = {}
            for target_member, target_descriptor in target_properties:
                effective_properties[target_member] = _RoutePropertyDescriptor(
                    kind=target_descriptor.kind,
                    value=target_descriptor.value,
                    value_present=target_descriptor.value_present,
                    getter=target_descriptor.getter,
                    getter_present=target_descriptor.getter_present,
                    setter=target_descriptor.setter,
                    setter_present=target_descriptor.setter_present,
                    writable=(
                        False
                        if integrity == "frozen" and target_descriptor.kind == "data"
                        else target_descriptor.writable
                    ),
                    enumerable=target_descriptor.enumerable,
                    configurable=(
                        False
                        if integrity in {"frozen", "sealed"}
                        else target_descriptor.configurable
                    ),
                    dependency_facts=target_descriptor.dependency_facts,
                    provenance=target_descriptor.provenance,
                )
            for defined_member, parsed_descriptor in converted:
                current_descriptor = effective_properties.get(defined_member)
                if current_descriptor is None and integrity in {
                    "frozen",
                    "nonextensible",
                    "sealed",
                }:
                    discard_descriptor_facts()
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        "abrupt",
                    )
                definition_status, updated_descriptor = self._catalog_apply_plain_object_descriptor(
                    current_descriptor,
                    parsed_descriptor,
                    report_dynamic_dependency=False,
                )
                if definition_status != "normal" or updated_descriptor is None:
                    if definition_status == "abrupt":
                        discard_descriptor_facts()
                    return self._catalog_finish_composition_outcome(
                        evidence,
                        definition_status,
                    )
                updated_descriptor.dependency_facts = parsed_descriptor.dependency_facts
                updated_descriptor.provenance = parsed_descriptor.provenance
                effective_properties[defined_member] = updated_descriptor
            receiver_state = _RouteCatalogState(
                (-1, "<object-define-properties-projection>"),
                "<object-define-properties-projection>",
                self._catalog_execution_owner(call),
            )
            receiver_state.whole_state = "container"
            receiver_state.integrity = integrity
            for defined_member, descriptor in effective_properties.items():
                receiver_state.member_configurable[defined_member] = bool(
                    descriptor.configurable,
                )
                receiver_state.member_enumerable[defined_member] = bool(
                    descriptor.enumerable,
                )
                receiver_state.member_writable[defined_member] = bool(
                    descriptor.writable,
                )
                receiver_state.member_getters[defined_member] = descriptor.getter
                receiver_state.member_setters[defined_member] = descriptor.setter
                receiver_state.member_kinds[defined_member] = descriptor.kind
                if descriptor.kind == "data" and descriptor.value is not None:
                    receiver_state.members[defined_member] = descriptor.value
            requested = effective_properties.get(member)
            if requested is None:
                projected = _RouteCompositionOutcome("exact", _JS_UNDEFINED)
            else:
                self._observe_dependency_facts(
                    requested.dependency_facts,
                    publish=False,
                )
                projected = self._catalog_state_member_outcome(
                    receiver_state,
                    member,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    execution_key=("defined_member_get", id(call), member),
                )
            self._observe_dependency_facts(projected.facts, publish=False)
            return self._catalog_finish_composition_outcome(
                evidence,
                projected.status,
                projected.value,
                provenance=(
                    ("define", id(call), evaluation_order),
                    *projected.provenance,
                ),
            )
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_static_member_outcome(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
    ) -> _RouteCompositionOutcome:
        if (
            not isinstance(node, dict)
            or node.get("type") != "MemberExpression"
            or depth > _MAX_ROUTE_STATIC_DEPTH
        ):
            return _RouteCompositionOutcome("unsupported")
        evidence = self._begin_catalog_local_evidence()
        try:
            member = self._static_member_name(node)
            owner = node.get("object")
            if not member or not isinstance(owner, dict):
                return self._catalog_finish_composition_outcome(
                    evidence,
                    "unsupported",
                )
            if owner.get("type") == "Identifier":
                owner_name = owner.get("name")
                if isinstance(owner_name, str):
                    owner_binding = self._route_binding(owner_name, owner)
                    specific_version = self._latest_route_version(
                        self._member_versions.get((owner_binding, member)),
                        evaluation_order,
                    )
                    wildcard_version = self._latest_route_version(
                        self._member_versions.get((owner_binding, "*")),
                        evaluation_order,
                    )
                    binding_version = self._latest_route_version(
                        self._binding_versions.get(owner_binding),
                        evaluation_order,
                    )
                    member_versions = [
                        version
                        for version in (specific_version, wildcard_version)
                        if version is not None
                    ]
                    authoritative_member_version = (
                        max(member_versions, key=lambda version: version.order)
                        if member_versions
                        else None
                    )
                    if authoritative_member_version is not None and (
                        binding_version is None
                        or authoritative_member_version.order >= binding_version.order
                    ):
                        direct_evidence = self._begin_catalog_local_evidence()
                        try:
                            member_at = self._member_value_at(
                                owner_binding,
                                member,
                                evaluation_order,
                                depth + 1,
                                report_dynamic_dependency=False,
                            )
                        except BaseException:
                            self._finish_catalog_local_evidence(
                                direct_evidence,
                                selected=False,
                            )
                            raise
                        if member_at is not None:
                            member_value, member_order, member_exact = member_at
                            self._finish_catalog_local_evidence(
                                direct_evidence,
                                selected=True,
                            )
                            if not member_exact:
                                return self._catalog_finish_composition_outcome(
                                    evidence,
                                    "dynamic" if evidence.facts else "unsupported",
                                )
                            if member_value is None:
                                return self._catalog_finish_composition_outcome(
                                    evidence,
                                    "exact",
                                    _JS_UNDEFINED,
                                )
                            projected = self._catalog_project_exact_value(
                                member_value,
                                member_order,
                                visiting,
                                depth + 1,
                            )
                            self._observe_dependency_facts(
                                projected.facts,
                                publish=False,
                            )
                            return self._catalog_finish_composition_outcome(
                                evidence,
                                projected.status,
                                projected.value,
                                provenance=projected.provenance,
                            )
                        self._finish_catalog_local_evidence(
                            direct_evidence,
                            selected=False,
                        )
            transparent_owner = self._catalog_transparent_proxy_target_for_consumer(
                owner,
                evaluation_order,
                report_dynamic_dependency=False,
            )
            outcome = self._catalog_object_member_outcome(
                transparent_owner if transparent_owner is not None else owner,
                member,
                evaluation_order,
                visiting,
                depth + 1,
            )
            self._observe_dependency_facts(outcome.facts, publish=False)
            return self._catalog_finish_composition_outcome(
                evidence,
                outcome.status,
                outcome.value,
                provenance=outcome.provenance,
            )
        except BaseException:
            if (
                self._catalog_local_evidence_stack
                and self._catalog_local_evidence_stack[-1] is evidence
            ):
                self._finish_catalog_local_evidence(evidence, selected=False)
            raise

    def _catalog_static_member_snapshot(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | _InvalidStaticComposition | None:
        outcome = self._catalog_static_member_outcome(
            node,
            evaluation_order,
            visiting,
            depth + 1,
        )
        if outcome.status == "abrupt":
            return _INVALID_STATIC_COMPOSITION
        if outcome.status == "exact":
            self._observe_dependency_facts(
                outcome.facts,
                publish=report_dynamic_dependency,
            )
            return outcome.value
        if outcome.status == "dynamic":
            self._observe_dependency_facts(
                outcome.facts,
                publish=report_dynamic_dependency,
            )
            return None
        if isinstance(outcome.value, dict) and outcome.value.get("type") in {
            "ArrayExpression",
            "ObjectExpression",
        }:
            captured_order = next(
                (
                    provenance_order
                    for family, _node_id, provenance_order in reversed(outcome.provenance)
                    if family == "container"
                ),
                evaluation_order,
            )
            self._observe_dependency_facts(
                outcome.facts,
                publish=report_dynamic_dependency,
            )
            return self._snapshot_catalog_value(
                outcome.value,
                captured_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        member = self._static_member_name(
            node,
            evaluation_order=evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        owner = node.get("object")
        if not member or not isinstance(owner, dict):
            return None
        legacy_value = self._prop_node(
            owner,
            member,
            set(),
            depth + 1,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        return (
            self._snapshot_catalog_value(
                legacy_value,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if isinstance(legacy_value, dict)
            else None
        )

    def _catalog_native_constructor(
        self,
        node: dict[str, Any],
        root: str,
        *,
        prototype_member: str,
    ) -> bool:
        callee = node.get("callee")
        return bool(
            isinstance(callee, dict)
            and callee.get("type") == "Identifier"
            and self._catalog_native_root(callee) == root
            and self._catalog_native_member_stable(
                node,
                root,
                prototype_member,
                include_binding=not self._catalog_native_owner_is_alias(callee),
            )
        )

    def _catalog_fluent_collection_kind(
        self,
        node: dict[str, Any],
        *,
        report_dynamic_dependency: bool = False,
    ) -> str | None:
        calls: list[dict[str, Any]] = []
        current: Any = node
        operation = ""
        while isinstance(current, dict) and current.get("type") == "CallExpression":
            callee = current.get("callee")
            if (
                current.get("optional") is True
                or not isinstance(callee, dict)
                or callee.get("type") != "MemberExpression"
                or callee.get("optional") is True
            ):
                return None
            current_operation = self._static_member_name(
                callee,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if current_operation not in {"add", "set"}:
                return None
            if operation and current_operation != operation:
                return None
            operation = current_operation
            calls.append(current)
            current = callee.get("object")
        if not isinstance(current, dict) or current.get("type") != "NewExpression":
            return None
        collection_kind = "Set" if operation == "add" else "Map"
        if not self._catalog_native_constructor(
            current,
            collection_kind,
            prototype_member=operation,
        ):
            return None
        if any(
            not self._catalog_native_member_stable(call, collection_kind, operation)
            for call in calls
        ):
            return None
        return collection_kind

    def _catalog_static_composition(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | _InvalidStaticComposition | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        node_type = node.get("type")
        if node_type == "CallExpression":
            bulk_operation = self._catalog_native_call(
                node,
                root="Object",
                operations={"assign", "defineProperties"},
            )
            bulk_arguments = node.get("arguments") or []
            if (
                bulk_operation is not None
                and bulk_arguments
                and isinstance(bulk_arguments[0], dict)
            ):
                target_outcome = self._catalog_bulk_preflight_outcome(
                    node,
                    evaluation_order,
                    depth + 1,
                )
                self._observe_dependency_facts(
                    target_outcome.facts,
                    publish=report_dynamic_dependency,
                )
                if target_outcome.status == "abrupt":
                    return _INVALID_STATIC_COMPOSITION
                if target_outcome.status == "dynamic":
                    return None
        if not self._spend_static_work():
            return None
        if node_type == "SequenceExpression":
            expressions = node.get("expressions") or []
            if not expressions or any(
                not self._catalog_sequence_prefix_is_inert(prefix) for prefix in expressions[:-1]
            ):
                return None
            return self._snapshot_catalog_value(
                expressions[-1],
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node_type == "ConditionalExpression":
            test = node.get("test")
            if not isinstance(test, dict) or test.get("type") != "Literal":
                return None
            selected = (
                node.get("consequent")
                if test.get("value") is True
                else node.get("alternate")
                if test.get("value") is False
                else None
            )
            return (
                self._snapshot_catalog_value(
                    selected,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if isinstance(selected, dict)
                else None
            )
        if node_type == "MemberExpression":
            return self._catalog_static_member_snapshot(
                node,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node_type == "CallExpression":
            if node.get("optional") is True:
                return None
            callee = node.get("callee") or {}
            arguments = node.get("arguments") or []
            if any(
                not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
                for argument in arguments
            ):
                return None
            object_assign = self._catalog_native_call(
                node,
                root="Object",
                operations={"assign"},
            )
            if object_assign == "assign":
                if not arguments:
                    return None
                target = arguments[0]
                if (
                    target.get("type") == "CallExpression"
                    and self._catalog_integrity_candidate_operation(target) is not None
                ):
                    return None
                assign_members: dict[
                    str,
                    tuple[dict[str, Any], dict[str, Any]],
                ] = {}
                assign_insertion_order: list[str] = []
                selected_dependency_facts: list[tuple[str, str, int]] = []
                raw_candidates = 0
                target_setters = self._catalog_object_literal_setters(
                    target,
                    evaluation_order,
                )
                for argument_index, argument in enumerate(arguments):
                    if argument_index > 0:
                        selected_dependency_facts.extend(
                            self._catalog_assign_dependency_facts_cache.get(
                                (id(argument), evaluation_order),
                                (),
                            )
                        )
                    assign_source_properties = self._catalog_static_object_properties(
                        argument,
                        evaluation_order,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if assign_source_properties is None or isinstance(
                        assign_source_properties,
                        _InvalidStaticComposition,
                    ):
                        return assign_source_properties
                    raw_candidates += len(assign_source_properties)
                    if raw_candidates > _MAX_ROUTE_CATALOG_ITEMS:
                        self._note_incomplete(
                            "route_catalog_item_budget_exhausted",
                            processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                            limit=_MAX_ROUTE_CATALOG_ITEMS,
                        )
                        return _INVALID_STATIC_COMPOSITION
                    for member, key_node, value_node in assign_source_properties:
                        setter = (
                            target_setters.get(member)
                            if argument_index > 0 and target_setters is not None
                            else None
                        )
                        if setter is not None:
                            setter_status, setter_writes = self._catalog_setter_projection(
                                setter,
                                incoming_value=value_node,
                                report_dynamic_dependency=report_dynamic_dependency,
                            )
                            if setter_status == "abrupt":
                                return _INVALID_STATIC_COMPOSITION
                            if setter_status != "normal":
                                return None
                            for write_member, write_key, write_value in setter_writes:
                                if write_member not in assign_members:
                                    assign_insertion_order.append(write_member)
                                assign_members[write_member] = (write_key, write_value)
                            continue
                        if member not in assign_members:
                            assign_insertion_order.append(member)
                        assign_members[member] = (key_node, value_node)
                integer_members = sorted(
                    (
                        (index, member)
                        for member in assign_insertion_order
                        if (index := self._javascript_array_index(member)) is not None
                    ),
                    key=lambda item: item[0],
                )
                ordered_members = [member for _index, member in integer_members]
                ordered_members.extend(
                    member
                    for member in assign_insertion_order
                    if self._javascript_array_index(member) is None
                )
                assign_properties = [
                    self._synthetic_composition_property(
                        member,
                        assign_members[member][0],
                        assign_members[member][1],
                    )
                    for member in ordered_members
                ]
                self._observe_dependency_facts(
                    tuple(dict.fromkeys(selected_dependency_facts)),
                    publish=report_dynamic_dependency,
                )
                return self._bounded_composition_object(assign_properties, node)
            object_values = self._catalog_native_call(
                node,
                root="Object",
                operations={"values"},
            )
            object_entries = self._catalog_native_call(
                node,
                root="Object",
                operations={"entries"},
            )
            if object_entries == "entries":
                if len(arguments) != 1:
                    return None
                entries_source = arguments[0]
                transparent_entries_source = self._catalog_transparent_proxy_target_for_consumer(
                    entries_source,
                    evaluation_order,
                    required_traps=("ownKeys", "getOwnPropertyDescriptor", "get"),
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if transparent_entries_source is not None:
                    entries_source = transparent_entries_source
                entries_properties = self._catalog_static_object_properties(
                    entries_source,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if entries_properties is None or isinstance(
                    entries_properties,
                    _InvalidStaticComposition,
                ):
                    return entries_properties
                entry_pairs: list[dict[str, Any]] = []
                for member, key_node, value_node in entries_properties:
                    entry_pair = self._bounded_composition_array(
                        [
                            self._literal_node(member, key_node),
                            value_node,
                        ],
                        key_node,
                    )
                    if isinstance(entry_pair, _InvalidStaticComposition):
                        return entry_pair
                    entry_pairs.append(entry_pair)
                return self._bounded_composition_array(entry_pairs, node)
            object_from_entries = self._catalog_native_call(
                node,
                root="Object",
                operations={"fromEntries"},
            )
            if object_from_entries == "fromEntries":
                if len(arguments) != 1:
                    return None
                from_entries_elements = self._catalog_static_array_elements(
                    arguments[0],
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if from_entries_elements is None or isinstance(
                    from_entries_elements,
                    _InvalidStaticComposition,
                ):
                    return from_entries_elements
                from_entries_members: dict[
                    str,
                    tuple[dict[str, Any], dict[str, Any]],
                ] = {}
                from_entries_order: list[str] = []
                for entry in from_entries_elements:
                    from_entry_pair = self._catalog_static_array_elements(
                        entry,
                        evaluation_order,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if from_entry_pair is None or isinstance(
                        from_entry_pair,
                        _InvalidStaticComposition,
                    ):
                        return from_entry_pair
                    if len(from_entry_pair) != 2:
                        return None
                    from_entry_member = self._catalog_static_collection_key(
                        from_entry_pair[0],
                        evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if from_entry_member is None:
                        return None
                    if from_entry_member not in from_entries_members:
                        from_entries_order.append(from_entry_member)
                    from_entries_members[from_entry_member] = (
                        from_entry_pair[0],
                        from_entry_pair[1],
                    )
                return self._bounded_composition_object(
                    [
                        self._synthetic_composition_property(
                            from_entry_member,
                            from_entries_members[from_entry_member][0],
                            from_entries_members[from_entry_member][1],
                        )
                        for from_entry_member in from_entries_order
                    ],
                    node,
                )
            if object_values == "values":
                if len(arguments) != 1:
                    return None
                if not self._catalog_container_binding_stable_for_consumer(
                    arguments[0],
                    evaluation_order,
                    allow_replayable_members=False,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return None
                values_source = arguments[0]
                transparent_values_source = self._catalog_transparent_proxy_target_for_consumer(
                    values_source,
                    evaluation_order,
                    required_traps=("ownKeys", "getOwnPropertyDescriptor", "get"),
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if transparent_values_source is not None:
                    values_source = transparent_values_source
                properties = self._catalog_static_object_properties(
                    values_source,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if properties is None or isinstance(
                    properties,
                    _InvalidStaticComposition,
                ):
                    return properties
                return self._bounded_composition_array(
                    [value_node for _member, _key_node, value_node in properties],
                    node,
                    member_names=[member for member, _key_node, _value_node in properties],
                )
            array_of = self._catalog_native_call(
                node,
                root="Array",
                operations={"of"},
            )
            if array_of == "of":
                array_of_elements: list[dict[str, Any]] = []
                for argument in arguments:
                    array_of_value = self._snapshot_catalog_value(
                        argument,
                        evaluation_order,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if isinstance(array_of_value, _InvalidStaticComposition):
                        return array_of_value
                    if array_of_value is None or not self._catalog_value_is_exact(
                        array_of_value,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    ):
                        return None
                    array_of_elements.append(array_of_value)
                return self._bounded_composition_array(array_of_elements, node)
            array_from = self._catalog_native_call(
                node,
                root="Array",
                operations={"from"},
            )
            if array_from == "from":
                if len(arguments) != 1 or not self._catalog_native_member_stable(
                    node,
                    "Array",
                    "iterator",
                ):
                    return None
                array_from_elements = self._catalog_static_array_elements(
                    arguments[0],
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if array_from_elements is None or isinstance(
                    array_from_elements,
                    _InvalidStaticComposition,
                ):
                    return array_from_elements
                return self._bounded_composition_array(array_from_elements, node)
            collection_kind = self._catalog_fluent_collection_kind(
                node,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if collection_kind == "Set":
                if len(arguments) != 1:
                    return None
                set_receiver = self._catalog_static_array_elements(
                    callee.get("object"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                set_value = self._snapshot_catalog_value(
                    arguments[0],
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if (
                    set_receiver is None
                    or isinstance(set_receiver, _InvalidStaticComposition)
                    or set_value is None
                    or isinstance(set_value, _InvalidStaticComposition)
                    or not self._catalog_value_is_exact(
                        set_value,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    return (
                        set_receiver
                        if isinstance(set_receiver, _InvalidStaticComposition)
                        else set_value
                        if isinstance(set_value, _InvalidStaticComposition)
                        else None
                    )
                value_key = self._resolve_static_string(
                    set_value,
                    evaluation_order=evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if value_key is None:
                    return None
                values: dict[str, dict[str, Any]] = {}
                for receiver_value in set_receiver:
                    receiver_key = self._resolve_static_string(
                        receiver_value,
                        evaluation_order=evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if receiver_key is None:
                        return None
                    values.setdefault(receiver_key, receiver_value)
                values.setdefault(value_key, set_value)
                return self._bounded_composition_array(list(values.values()), node)
            if collection_kind == "Map":
                if len(arguments) != 2:
                    return None
                map_receiver = self._catalog_static_object_properties(
                    callee.get("object"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                map_member = self._catalog_static_collection_key(
                    arguments[0],
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                map_value = self._snapshot_catalog_value(
                    arguments[1],
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if (
                    map_receiver is None
                    or isinstance(map_receiver, _InvalidStaticComposition)
                    or map_member is None
                    or map_value is None
                    or isinstance(map_value, _InvalidStaticComposition)
                    or not self._catalog_value_is_exact(
                        map_value,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    return (
                        map_receiver
                        if isinstance(map_receiver, _InvalidStaticComposition)
                        else map_value
                        if isinstance(map_value, _InvalidStaticComposition)
                        else None
                    )
                map_members = {
                    receiver_member: (key_node, receiver_value)
                    for receiver_member, key_node, receiver_value in map_receiver
                }
                map_insertion_order = [
                    receiver_member for receiver_member, _key_node, _receiver_value in map_receiver
                ]
                if map_member not in map_members:
                    map_insertion_order.append(map_member)
                map_members[map_member] = (arguments[0], map_value)
                return self._bounded_composition_object(
                    [
                        self._synthetic_composition_property(
                            receiver_member,
                            map_members[receiver_member][0],
                            map_members[receiver_member][1],
                        )
                        for receiver_member in map_insertion_order
                    ],
                    node,
                )
            if (
                callee.get("type") != "MemberExpression"
                or self._static_member_name(
                    callee,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                != "concat"
                or callee.get("optional") is True
                or self._route_scope_for(node).resolve("Array") is not None
                or not self._catalog_native_member_stable(
                    node,
                    "Array",
                    "concat",
                )
            ):
                return None
            if not self._catalog_container_binding_stable_for_consumer(
                callee.get("object"),
                evaluation_order,
                allow_replayable_members=False,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                return None
            concat_receiver = self._catalog_static_array_elements(
                callee.get("object"),
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if concat_receiver is None:
                return None
            if isinstance(concat_receiver, _InvalidStaticComposition):
                return concat_receiver
            concat_elements = list(concat_receiver)
            for argument in arguments:
                appended = self._catalog_static_array_elements(
                    argument,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if appended is None:
                    scalar = self._snapshot_catalog_value(
                        argument,
                        evaluation_order,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if isinstance(scalar, _InvalidStaticComposition):
                        return scalar
                    if scalar is None or not self._catalog_value_is_exact(
                        scalar,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    ):
                        return None
                    appended = [scalar]
                if isinstance(appended, _InvalidStaticComposition):
                    return appended
                concat_elements.extend(appended)
            return self._bounded_composition_array(concat_elements, node)

        if node_type != "NewExpression":
            return None
        arguments = node.get("arguments") or []
        if len(arguments) > 1 or any(
            not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
            for argument in arguments
        ):
            return None
        if self._catalog_native_constructor(node, "Set", prototype_member="add"):
            if not arguments:
                return self._bounded_composition_array([], node)
            if self._route_scope_for(node).resolve(
                "Array"
            ) is not None or not self._catalog_native_member_stable(
                node,
                "Array",
                "iterator",
            ):
                return None
            set_constructor_values = self._catalog_static_array_elements(
                arguments[0],
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if set_constructor_values is None:
                return None
            if isinstance(set_constructor_values, _InvalidStaticComposition):
                return set_constructor_values
            unique_set_values: dict[str, dict[str, Any]] = {}
            for value_node in set_constructor_values:
                unique_key = self._resolve_static_string(
                    value_node,
                    evaluation_order=evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if unique_key is None:
                    return None
                unique_set_values.setdefault(unique_key, value_node)
            return self._bounded_composition_array(
                list(unique_set_values.values()),
                node,
            )

        if not self._catalog_native_constructor(node, "Map", prototype_member="set"):
            return None
        if not arguments:
            return self._bounded_composition_object([], node)
        if self._route_scope_for(node).resolve(
            "Array"
        ) is not None or not self._catalog_native_member_stable(
            node,
            "Array",
            "iterator",
        ):
            return None
        map_constructor_entries = self._catalog_static_array_elements(
            arguments[0],
            evaluation_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if map_constructor_entries is None:
            return None
        if isinstance(map_constructor_entries, _InvalidStaticComposition):
            return map_constructor_entries
        map_constructor_members: dict[
            str,
            tuple[dict[str, Any], dict[str, Any]],
        ] = {}
        for entry in map_constructor_entries:
            map_constructor_pair = self._catalog_static_array_elements(
                entry,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if isinstance(map_constructor_pair, _InvalidStaticComposition):
                return map_constructor_pair
            if map_constructor_pair is None or len(map_constructor_pair) != 2:
                return None
            map_constructor_member = self._catalog_static_collection_key(
                map_constructor_pair[0],
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if map_constructor_member is None:
                key = map_constructor_pair[0]
                literal = key.get("value") if key.get("type") == "Literal" else None
                if (
                    not isinstance(literal, (int, float))
                    or isinstance(literal, bool)
                    or not math.isfinite(literal)
                ):
                    return None
                map_constructor_member = (
                    str(int(literal))
                    if literal == 0 or float(literal).is_integer()
                    else format(literal, ".15g")
                )
            if map_constructor_member is None:
                return None
            map_constructor_members[map_constructor_member] = (
                map_constructor_pair[0],
                map_constructor_pair[1],
            )
        map_constructor_properties: list[dict[str, Any]] = []
        for member, (key_node, value_node) in map_constructor_members.items():
            prop: dict[str, Any] = {
                "type": "Property",
                "key": self._literal_node(member, key_node),
                "value": value_node,
                "kind": "init",
                "method": False,
                "shorthand": False,
                "computed": False,
            }
            if isinstance(value_node.get("loc"), dict):
                prop["loc"] = value_node["loc"]
            if isinstance(value_node.get("range"), list):
                prop["range"] = value_node["range"]
            map_constructor_properties.append(prop)
        return self._bounded_composition_object(map_constructor_properties, node)

    def _catalog_callable_return(
        self,
        node: Any,
        evaluation_order: int,
        resolving: set[tuple[int, str]] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        resolving = set() if resolving is None else set(resolving)
        node_type = node.get("type")
        if node_type in {
            "TSAsExpression",
            "TSSatisfiesExpression",
            "TSNonNullExpression",
            "ParenthesizedExpression",
        }:
            return self._catalog_callable_return(
                node.get("expression"),
                evaluation_order,
                resolving,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions") or []
            if not expressions:
                return None
            for prefix in expressions[:-1]:
                if not isinstance(prefix, dict):
                    return None
                prefix_type = prefix.get("type")
                if prefix_type == "Literal":
                    continue
                if (
                    prefix_type == "UnaryExpression"
                    and prefix.get("operator") == "void"
                    and isinstance(prefix.get("argument"), dict)
                    and (prefix.get("argument") or {}).get("type") == "Literal"
                ):
                    continue
                return None
            return (
                self._catalog_callable_return(
                    expressions[-1],
                    evaluation_order,
                    resolving,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if expressions
                else None
            )
        if node_type == "Identifier":
            name = node.get("name")
            if not isinstance(name, str):
                return None
            binding = self._route_binding(name, node)
            if binding in resolving:
                return None
            bound_at = self._binding_value_at(
                binding,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if bound_at is None:
                return None
            bound, value_order = bound_at
            resolving.add(binding)
            return self._catalog_callable_return(
                bound,
                value_order,
                resolving,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node_type not in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return None
        if node.get("async") is True or node.get("generator") is True or (node.get("params") or []):
            return None
        body = node.get("body")
        if not isinstance(body, dict):
            return None
        if body.get("type") != "BlockStatement":
            return body
        statements = [
            statement for statement in body.get("body", []) or [] if isinstance(statement, dict)
        ]
        prefix_size = 0
        while (
            prefix_size < len(statements)
            and statements[prefix_size].get("type") == "ExpressionStatement"
            and isinstance(
                (statements[prefix_size].get("expression") or {}).get("value"),
                str,
            )
        ):
            prefix_size += 1
        remaining = statements[prefix_size:]
        if len(remaining) != 1 or remaining[0].get("type") != "ReturnStatement":
            return None
        returned = remaining[0].get("argument")
        return returned if isinstance(returned, dict) else None

    @staticmethod
    def _catalog_sequence_prefix_is_inert(node: Any) -> bool:
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Literal":
            return True
        return bool(
            node.get("type") == "UnaryExpression"
            and node.get("operator") == "void"
            and isinstance(node.get("argument"), dict)
            and (node.get("argument") or {}).get("type") == "Literal"
        )

    def _catalog_visible_member_versions(
        self,
        binding: tuple[int, str],
        *,
        after_order: int,
        read_order: int,
    ) -> list[tuple[str, _RouteValueVersion]]:
        self._ensure_member_version_indexes()
        indexed = self._member_version_flat.get(binding, [])
        orders = self._member_version_flat_orders.get(binding, [])
        start = bisect_right(orders, after_order)
        end = bisect_right(orders, read_order)
        cache_key = (
            binding,
            start,
            end,
            self._catalog_charge_visible_member_versions,
            self._active_runtime_owner,
            self._active_runtime_before_order,
            self._catalog_unreachable_epoch,
            self._member_version_epoch,
        )
        cached = self._catalog_visible_member_versions_cache.get(cache_key)
        if cached is not None:
            return list(cached)
        versions: list[tuple[str, _RouteValueVersion]] = []
        for member, version in indexed[start:end]:
            if (
                self._active_runtime_owner is not None
                and version.runtime_owner == self._active_runtime_owner
                and version.runtime_source_order >= self._active_runtime_before_order
            ):
                continue
            if not version.kind.startswith("invoked_") and self._catalog_node_is_unreachable(
                version.source
            ):
                continue
            if self._catalog_charge_visible_member_versions and not self._spend_static_work():
                return []
            versions.append((member, version))
        self._catalog_visible_member_versions_cache[cache_key] = tuple(versions)
        return versions

    def _replay_catalog_binding_members(
        self,
        snapshot: dict[str, Any],
        binding: tuple[int, str],
        *,
        after_order: int,
        read_order: int,
        visiting: set[int] | None,
        depth: int,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | _InvalidStaticComposition | None:
        member_versions = self._catalog_visible_member_versions(
            binding,
            after_order=after_order,
            read_order=read_order,
        )
        if not member_versions:
            return snapshot
        node_type = snapshot.get("type")
        if node_type not in {"ArrayExpression", "ObjectExpression"}:
            version = member_versions[-1][1]
            self._observe_dependency_dynamic(
                binding,
                version,
                publish=report_dynamic_dependency,
            )
            return None

        if node_type == "ObjectExpression":
            properties = self._catalog_static_object_properties(
                snapshot,
                after_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if properties is None:
                self._observe_dependency_dynamic(
                    binding,
                    member_versions[-1][1],
                    publish=report_dynamic_dependency,
                )
                return None
            if isinstance(properties, _InvalidStaticComposition):
                return properties
            members = {
                member: (key_node, value_node) for member, key_node, value_node in properties
            }
            insertion_order = [member for member, _key_node, _value_node in properties]
            for member, version in member_versions:
                if version.kind == "member_delete" and version.exact:
                    members.pop(member, None)
                    if member in insertion_order:
                        insertion_order.remove(member)
                    continue
                if (
                    member == "*"
                    or member == "__proto__"
                    or not version.exact
                    or not isinstance(version.value, dict)
                ):
                    self._observe_dependency_dynamic(
                        binding,
                        version,
                        publish=report_dynamic_dependency,
                    )
                    return None
                value = self._snapshot_catalog_value(
                    version.value,
                    version.order - 1,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if isinstance(value, _InvalidStaticComposition):
                    return value
                if value is None or not self._catalog_value_is_exact(
                    value,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    self._observe_dependency_dynamic(
                        binding,
                        version,
                        publish=report_dynamic_dependency,
                    )
                    return None
                if member not in members:
                    insertion_order.append(member)
                members[member] = (version.source, value)
            replayed_properties = [
                self._synthetic_composition_property(
                    member,
                    members[member][0],
                    members[member][1],
                )
                for member in insertion_order
            ]
            return self._bounded_composition_object(replayed_properties, snapshot)

        elements = self._catalog_static_array_elements(
            snapshot,
            after_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if elements is None or isinstance(elements, _InvalidStaticComposition):
            return elements
        for member, version in member_versions:
            if member == "length" and version.exact and isinstance(version.value, dict):
                length_value = (
                    version.value.get("value") if version.value.get("type") == "Literal" else None
                )
                if (
                    not isinstance(length_value, int)
                    or isinstance(length_value, bool)
                    or length_value < 0
                    or length_value >= 4_294_967_296
                ):
                    self._observe_dependency_dynamic(
                        binding,
                        version,
                        publish=report_dynamic_dependency,
                    )
                    return None
                if length_value < len(elements):
                    del elements[length_value:]
                else:
                    elements.extend(
                        self._static_undefined_node()
                        for _index in range(length_value - len(elements))
                    )
                continue
            index = self._javascript_array_index(member)
            if index is not None and version.kind == "member_delete" and version.exact:
                if index < len(elements):
                    elements[index] = self._static_undefined_node()
                continue
            if index is None or not version.exact or not isinstance(version.value, dict):
                self._observe_dependency_dynamic(
                    binding,
                    version,
                    publish=report_dynamic_dependency,
                )
                return None
            value = self._snapshot_catalog_value(
                version.value,
                version.order - 1,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if isinstance(value, _InvalidStaticComposition):
                return value
            if value is None or not self._catalog_value_is_exact(
                value,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                self._observe_dependency_dynamic(
                    binding,
                    version,
                    publish=report_dynamic_dependency,
                )
                return None
            if index > len(elements):
                self._observe_dependency_dynamic(
                    binding,
                    version,
                    publish=report_dynamic_dependency,
                )
                return None
            if index == len(elements):
                elements.append(value)
            else:
                elements[index] = value
        return self._bounded_composition_array(elements, snapshot)

    def _snapshot_catalog_identifier(
        self,
        node: dict[str, Any],
        evaluation_order: int,
        visiting: set[int] | None,
        depth: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | _InvalidStaticComposition | None:
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._route_binding(name, node)
        if binding in self._ambiguous_bindings:
            return None
        visiting = set() if visiting is None else set(visiting)
        if id(node) in visiting:
            return None
        visiting.add(id(node))
        version = self._latest_route_version(
            self._binding_versions.get(binding),
            evaluation_order,
        )
        bound_at = self._binding_value_at(
            binding,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if bound_at is None:
            return None
        bound, value_order = bound_at
        if self._catalog_has_visible_opaque_container_effect(
            binding,
            node,
            after_order=version.order if version is not None else value_order,
            read_order=evaluation_order,
        ):
            property_status, final_properties = self._catalog_plain_object_properties(
                node,
                evaluation_order,
                effect_read_order=evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if property_status == "abrupt":
                return _INVALID_STATIC_COMPOSITION
            if property_status == "normal":
                receiver_state = self._catalog_state_from_plain_properties(
                    dict(final_properties),
                    declaration_name="<plain-object-snapshot>",
                    execution_owner=self._catalog_execution_owner(node),
                )
                synthetic_properties: list[dict[str, Any]] = []
                for member, descriptor in final_properties:
                    snapshot_value: dict[str, Any] | None
                    if descriptor.kind == "accessor":
                        if descriptor.getter is None:
                            snapshot_value = self._static_undefined_node()
                        else:
                            getter_status, getter_value = self._catalog_accessor_result_once(
                                (
                                    "plain_object_snapshot_get",
                                    id(node),
                                    evaluation_order,
                                    member,
                                ),
                                descriptor.getter,
                                receiver_state=receiver_state,
                                states=None,
                                aliases=None,
                                report_dynamic_dependency=report_dynamic_dependency,
                            )
                            if getter_status == "abrupt":
                                return _INVALID_STATIC_COMPOSITION
                            if getter_status != "normal" or getter_value is None:
                                return None
                            snapshot_value = getter_value
                    else:
                        snapshot_value = descriptor.value
                    if not isinstance(snapshot_value, dict):
                        return None
                    synthetic_property = self._synthetic_composition_property(
                        member,
                        snapshot_value,
                        snapshot_value,
                    )
                    if descriptor.kind == "data":
                        capture_order = self._node_order.get(id(snapshot_value))
                        if capture_order is not None:
                            synthetic_property["_route_catalog_value_order"] = min(
                                capture_order,
                                evaluation_order,
                            )
                    synthetic_properties.append(synthetic_property)
                snapshot = self._bounded_composition_object(
                    synthetic_properties,
                    bound,
                )
                if isinstance(snapshot, _InvalidStaticComposition):
                    return snapshot
                return self._replay_catalog_binding_members(
                    snapshot,
                    binding,
                    after_order=version.order if version is not None else -1,
                    read_order=evaluation_order,
                    visiting=visiting,
                    depth=depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
        base_snapshot = self._snapshot_catalog_value(
            bound,
            value_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if base_snapshot is None or isinstance(base_snapshot, _InvalidStaticComposition):
            return base_snapshot
        return self._replay_catalog_binding_members(
            base_snapshot,
            binding,
            after_order=version.order if version is not None else -1,
            read_order=evaluation_order,
            visiting=visiting,
            depth=depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )

    def _snapshot_catalog_value(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | _InvalidStaticComposition | None:
        if node is _JS_UNDEFINED:
            return cast(_StaticUndefinedNode, _JS_UNDEFINED)
        if not isinstance(node, dict):
            return None
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_catalog_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return None
        if not self._spend_static_work():
            return None
        if node.get("type") == "Identifier":
            transparent_target = self._catalog_transparent_proxy_target_for_consumer(
                node,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if transparent_target is not None:
                return transparent_target
            return self._snapshot_catalog_identifier(
                node,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if node.get("type") == "SequenceExpression":
            expressions = node.get("expressions") or []
            if not expressions or any(
                not self._catalog_sequence_prefix_is_inert(prefix) for prefix in expressions[:-1]
            ):
                return self._dynamic_snapshot_node(node)
            return self._snapshot_catalog_value(
                expressions[-1],
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if (
            node.get("type") == "CallExpression"
            and node.get("optional") is not True
            and not (node.get("arguments") or [])
        ):
            returned = self._catalog_callable_return(
                node.get("callee"),
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if returned is not None:
                return self._snapshot_catalog_value(
                    returned,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
        if node.get("type") == "CallExpression":
            candidate = self._catalog_integrity_candidate_operation(node)
            if candidate is not None:
                effective_value, _integrity, authoritative = self._catalog_integrity_initializer(
                    node
                )
                if not authoritative or effective_value is node:
                    return self._dynamic_snapshot_node(node)
                return self._snapshot_catalog_value(
                    effective_value,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
        composition = self._catalog_static_composition(
            node,
            evaluation_order,
            visiting,
            depth + 1,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if isinstance(composition, _InvalidStaticComposition):
            return composition
        if composition is not None:
            return composition
        static_value = self._resolve_static_string(
            node,
            depth=depth + 1,
            evaluation_order=evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if static_value is not None:
            return self._literal_node(static_value, node)
        resolved = self._resolve_node(
            node,
            set(),
            depth + 1,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if resolved is not node:
            return self._snapshot_catalog_value(
                resolved,
                evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        node_type = node.get("type")
        if node_type not in {"ArrayExpression", "ObjectExpression"}:
            if node_type in {
                "ArrowFunctionExpression",
                "ClassExpression",
                "FunctionExpression",
                "Literal",
            }:
                return dict(node)
            if node_type == "UnaryExpression" and node.get("operator") in {
                "!",
                "+",
                "-",
                "void",
                "~",
            }:
                argument = self._snapshot_catalog_value(
                    node.get("argument"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if argument is None or isinstance(
                    argument,
                    _InvalidStaticComposition,
                ):
                    return argument
                copied = dict(node)
                copied["argument"] = argument
                return copied
            return self._dynamic_snapshot_node(node)

        raw_items = (
            node.get("elements", []) or []
            if node_type == "ArrayExpression"
            else node.get("properties", []) or []
        )
        if not isinstance(raw_items, list):
            return None
        if len(raw_items) > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return _INVALID_STATIC_COMPOSITION

        visiting = set() if visiting is None else set(visiting)
        if id(node) in visiting:
            return None
        visiting.add(id(node))
        snapshot = dict(node)
        if node_type == "ArrayExpression":
            elements: list[Any] = []
            for element in node.get("elements", []) or []:
                if element is None:
                    elements.append(None)
                    continue
                if not isinstance(element, dict):
                    return None
                copied = dict(element)
                if element.get("type") == "SpreadElement":
                    argument = self._snapshot_catalog_value(
                        element.get("argument"),
                        evaluation_order,
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if isinstance(argument, _InvalidStaticComposition):
                        return argument
                    if argument is None:
                        return None
                    copied["argument"] = argument
                    elements.append(copied)
                    continue
                value = self._snapshot_catalog_value(
                    element,
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if isinstance(value, _InvalidStaticComposition):
                    return value
                if value is None:
                    return None
                elements.append(value)
            snapshot["elements"] = elements
            return snapshot

        properties: list[dict[str, Any]] = []
        for prop in node.get("properties", []) or []:
            if not isinstance(prop, dict):
                return None
            copied = dict(prop)
            if prop.get("type") == "SpreadElement":
                argument = self._snapshot_catalog_value(
                    prop.get("argument"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if isinstance(argument, _InvalidStaticComposition):
                    return argument
                if argument is None:
                    return None
                copied["argument"] = argument
                properties.append(copied)
                continue
            if prop.get("type") != "Property":
                properties.append(copied)
                continue
            if prop.get("kind") not in {None, "init"} or prop.get("method") is True:
                return None
            if prop.get("computed"):
                key = prop.get("key")
                key_value = self._resolve_static_string(
                    key,
                    depth=depth + 1,
                    evaluation_order=evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                copied["key"] = (
                    self._literal_node(key_value, key)
                    if key_value is not None and isinstance(key, dict)
                    else self._dynamic_snapshot_node(key)
                    if isinstance(key, dict)
                    else key
                )
            property_evaluation_order = prop.get("_route_catalog_value_order")
            if not isinstance(property_evaluation_order, int) or isinstance(
                property_evaluation_order,
                bool,
            ):
                property_evaluation_order = evaluation_order
            value = self._snapshot_catalog_value(
                prop.get("value"),
                property_evaluation_order,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if isinstance(value, _InvalidStaticComposition):
                return value
            if value is None:
                return None
            copied["value"] = value
            properties.append(copied)
        snapshot["properties"] = properties
        return snapshot

    def _catalog_factory_value(
        self,
        value_node: dict[str, Any],
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | _InvalidStaticComposition | None:
        node_type = value_node.get("type")
        if node_type == "CallExpression":
            if value_node.get("optional") is True or (value_node.get("arguments") or []):
                return None
            evaluation_order = self._read_order(value_node, evaluation_order)
            returned = self._catalog_callable_return(
                value_node.get("callee"),
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        elif node_type in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
            "Identifier",
            "ParenthesizedExpression",
            "SequenceExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            if evaluation_order is None:
                evaluation_order = self._final_snapshot_order
            returned = self._catalog_callable_return(
                value_node,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        else:
            return None
        if returned is None:
            return None
        properties = self._catalog_static_object_properties(
            returned,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if isinstance(properties, _InvalidStaticComposition):
            return properties
        if properties is not None:
            return self._bounded_composition_object(
                [
                    self._synthetic_composition_property(
                        member,
                        key_node,
                        property_value,
                    )
                    for member, key_node, property_value in properties
                ],
                returned,
            )
        return self._snapshot_catalog_value(
            returned,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )

    def _static_member_name(
        self,
        member: Any,
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> str:
        if not isinstance(member, dict) or member.get("type") != "MemberExpression":
            return ""
        prop = member.get("property")
        if not member.get("computed"):
            return self._extract_property_name(prop)
        value = self._resolve_static_string(
            prop,
            evaluation_order=self._read_order(member, evaluation_order),
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if value is not None:
            return value
        if isinstance(prop, dict) and prop.get("type") == "Literal":
            literal = prop.get("value")
            if isinstance(literal, (int, float)) and not isinstance(literal, bool):
                return str(literal)
        return ""

    def _finite_static_member_candidates(
        self,
        member: Any,
        evaluation_order: int | None = None,
    ) -> set[str] | None:
        """Return a small, string-literal key set for an unresolved computed member.

        This deliberately accepts only conditional trees whose leaves are string literals.  It
        is used to preserve catalog members that provably cannot be overwritten; it must never
        guess at JavaScript ToPropertyKey coercion or execute arbitrary key expressions.
        """
        if (
            not isinstance(member, dict)
            or member.get("type") != "MemberExpression"
            or not member.get("computed")
        ):
            return None
        if not self._spend_static_work():
            return None
        resolved = self._resolve_node(
            member.get("property"),
            evaluation_order=self._read_order(member, evaluation_order),
        )

        def inert_test(node: Any, depth: int = 0) -> bool:
            if not isinstance(node, dict) or depth > 8 or not self._spend_static_work():
                return False
            while node.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                node = node.get("expression")
                if not isinstance(node, dict) or not self._spend_static_work():
                    return False
            if node.get("type") == "Literal":
                return True
            if node.get("type") == "Identifier":
                name = node.get("name")
                return bool(
                    isinstance(name, str)
                    and self._route_scope_for(node).resolve(name) is not None
                )
            return False

        def collect(node: Any, depth: int = 0) -> set[str] | None:
            if not isinstance(node, dict) or depth > 8 or not self._spend_static_work():
                return None
            while node.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                node = node.get("expression")
                if not isinstance(node, dict) or not self._spend_static_work():
                    return None
            if node.get("type") == "Literal":
                value = node.get("value")
                if isinstance(value, str):
                    return {value}
                return None
            if node.get("type") != "ConditionalExpression" or not inert_test(
                node.get("test"), depth + 1
            ):
                return None
            consequent = collect(node.get("consequent"), depth + 1)
            alternate = collect(node.get("alternate"), depth + 1)
            if consequent is None or alternate is None:
                return None
            candidates = consequent | alternate
            return candidates if 0 < len(candidates) <= 16 else None

        return collect(resolved)

    def _static_member_path(
        self,
        node: Any,
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, ...] | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Identifier":
            name = node.get("name")
            return (name,) if isinstance(name, str) and name else None
        if node.get("type") != "MemberExpression":
            return None
        owner = self._static_member_path(
            node.get("object"),
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        member = self._static_member_name(
            node,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if owner is None or not member:
            return None
        return (*owner, member)

    def _static_property_name(
        self,
        prop: dict[str, Any],
        evaluation_order: int | None = None,
    ) -> str:
        key = prop.get("key")
        if not prop.get("computed"):
            name = self._extract_property_name(key)
            if name:
                return name
            return (
                self._catalog_static_collection_key(
                    key,
                    self._read_order(prop, evaluation_order),
                )
                or ""
            )
        value = self._resolve_static_string(
            key,
            evaluation_order=self._read_order(prop, evaluation_order),
        )
        if value is not None:
            return value
        if isinstance(key, dict) and key.get("type") == "Literal":
            literal = key.get("value")
            if isinstance(literal, (int, float)) and not isinstance(literal, bool):
                return str(literal)
        return ""

    def _static_property_name_for_consumer(
        self,
        prop: dict[str, Any],
        evaluation_order: int | None = None,
        *,
        report_dynamic_dependency: bool = False,
    ) -> str:
        name = self._static_property_name(prop, evaluation_order)
        if report_dynamic_dependency:
            key = prop.get("key")
            if isinstance(key, dict):
                self._resolve_node(
                    key,
                    set(),
                    0,
                    self._read_order(prop, evaluation_order),
                    report_dynamic_dependency=True,
                )
        return name

    def _catalog_container_members(
        self,
        node: Any,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> tuple[dict[str, dict[str, Any]], bool] | None:
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_catalog_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return None
        if not self._spend_static_work():
            return None
        resolved = self._resolve_node(
            node,
            set(),
            depth,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(resolved, dict):
            return None
        transparent_target = self._catalog_transparent_proxy_target_for_consumer(
            resolved,
            self._read_order(resolved, None),
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if transparent_target is not None:
            resolved = transparent_target
        node_type = resolved.get("type")
        if node_type not in {"ArrayExpression", "ObjectExpression"}:
            return None
        visiting = set() if visiting is None else set(visiting)
        if id(resolved) in visiting:
            return None
        visiting.add(id(resolved))
        members: dict[str, dict[str, Any]] = {}
        complete = True
        if node_type == "ObjectExpression":
            for prop in resolved.get("properties", []) or []:
                if not isinstance(prop, dict):
                    complete = False
                    members.clear()
                    continue
                if prop.get("type") == "SpreadElement":
                    spread = self._catalog_container_members(
                        prop.get("argument"),
                        visiting,
                        depth + 1,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if spread is None:
                        complete = False
                        members.clear()
                        continue
                    spread_members, spread_complete = spread
                    if not spread_complete:
                        complete = False
                        members.clear()
                    members.update(spread_members)
                    continue
                if prop.get("type") != "Property":
                    complete = False
                    members.clear()
                    continue
                member = self._static_property_name_for_consumer(
                    prop,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if not member:
                    complete = False
                    members.clear()
                    continue
                if (
                    member == "__proto__"
                    and prop.get("kind") in {None, "init"}
                    and prop.get("computed") is not True
                ):
                    continue
                value_node = prop.get("value")
                if prop.get("kind") == "set":
                    continue
                if prop.get("kind") == "get":
                    getter = self._resolve_node(
                        value_node,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if not isinstance(getter, dict):
                        complete = False
                        members.clear()
                        continue
                    getter_status, getter_value = self._catalog_accessor_projection(
                        getter,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if getter_status != "normal" or getter_value is None:
                        complete = False
                        members.clear()
                        continue
                    value_node = getter_value
                elif prop.get("kind") not in {None, "init"}:
                    complete = False
                    members.clear()
                    continue
                if (
                    isinstance(value_node, dict)
                    and value_node.get("type") == "ObjectExpression"
                    and self._is_route_object(
                        value_node,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    members[member] = value_node
                    continue
                if self._catalog_value_is_known_absent(
                    value_node,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    members.pop(member, None)
                    continue
                projected = (
                    self._catalog_project_exact_value(
                        value_node,
                        self._read_order(value_node, None),
                        visiting,
                        depth + 1,
                    )
                    if isinstance(value_node, dict)
                    else _RouteCompositionOutcome("unsupported")
                )
                self._observe_dependency_facts(
                    projected.facts,
                    publish=report_dynamic_dependency,
                )
                if projected.status == "exact" and projected.value is not None:
                    if self._spend_static_work():
                        members[member] = projected.value
                    else:
                        members.pop(member, None)
                        complete = False
                elif isinstance(value_node, dict) and self._catalog_value_is_exact(
                    value_node,
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    members[member] = value_node
                else:
                    members.pop(member, None)
                    complete = False
            return members, complete

        member_names = resolved.get("_route_catalog_member_names")
        if not (
            isinstance(member_names, list)
            and len(member_names) == len(resolved.get("elements", []) or [])
            and all(isinstance(member, str) and member for member in member_names)
        ):
            member_names = None
        for index, element in enumerate(resolved.get("elements", []) or []):
            if element is None:
                continue
            if not isinstance(element, dict):
                complete = False
                continue
            if element.get("type") == "SpreadElement":
                spread = self._catalog_container_members(
                    element.get("argument"),
                    visiting,
                    depth + 1,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if spread is None:
                    complete = False
                    members.clear()
                    continue
                spread_members, spread_complete = spread
                if not spread_complete:
                    complete = False
                    members.clear()
                for value_node in spread_members.values():
                    members[str(len(members))] = value_node
                continue
            if element.get("type") == "ObjectExpression" and self._is_route_object(
                element,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                member = member_names[index] if member_names is not None else str(index)
                members[member] = element
                continue
            if self._catalog_value_is_known_absent(
                element,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                continue
            projected = self._catalog_project_exact_value(
                element,
                self._read_order(element, None),
                visiting,
                depth + 1,
            )
            self._observe_dependency_facts(
                projected.facts,
                publish=report_dynamic_dependency,
            )
            if projected.status == "exact" and projected.value is not None:
                if self._spend_static_work():
                    member = member_names[index] if member_names is not None else str(index)
                    members[member] = projected.value
                else:
                    complete = False
            elif self._catalog_value_is_exact(
                element,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                member = member_names[index] if member_names is not None else str(index)
                members[member] = element
            else:
                complete = False
        return members, complete

    def _catalog_value_is_exact(
        self,
        node: Any,
        visiting: set[int] | None = None,
        depth: int = 0,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        if node is _JS_UNDEFINED:
            return True
        if not isinstance(node, dict):
            return False
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            reason = (
                "route_catalog_depth_exhausted"
                if node.get("type") in {"ArrayExpression", "ObjectExpression"}
                else "route_static_resolution_depth_exhausted"
            )
            self._note_incomplete(
                reason,
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return False
        if (
            self._resolve_static_string(
                node,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            is not None
        ):
            return True
        resolved = self._resolve_node(
            node,
            set(),
            depth,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(resolved, dict):
            return False
        node_type = resolved.get("type")
        if node_type in {
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
        }:
            return True
        if node_type in {"ArrayExpression", "ObjectExpression"}:
            container = self._catalog_container_members(
                resolved,
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            return container is not None and container[1]
        if node_type == "UnaryExpression" and resolved.get("operator") in {
            "!",
            "+",
            "-",
            "void",
            "~",
        }:
            return self._catalog_value_is_exact(
                resolved.get("argument"),
                visiting,
                depth + 1,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        return False

    def _catalog_execution_owner(self, node: dict[str, Any]) -> int:
        current: dict[str, Any] | None = node
        while current is not None:
            if current.get("type") in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
                "Program",
                "StaticBlock",
            }:
                return id(current)
            current = self._parent_node.get(id(current))
        return 0

    def _catalog_node_is_unreachable(self, node: dict[str, Any]) -> bool:
        if id(node) in self._catalog_unreachable_nodes:
            return True
        catch_handler = self._catalog_catch_handler_by_node.get(id(node))
        if catch_handler is not None and catch_handler not in self._catalog_active_catch_handlers:
            return True
        owner = self._catalog_execution_owner(node)
        return owner in self._catalog_interpreted_callable_owners

    def _mark_catalog_subtree_unreachable(self, node: dict[str, Any]) -> None:
        unreachable = {id(child) for child in self._iter_nodes(node)}
        if not unreachable.issubset(self._catalog_unreachable_nodes):
            self._catalog_unreachable_nodes.update(unreachable)
            self._catalog_unreachable_epoch += 1
            self._catalog_visible_member_versions_cache.clear()
            self._catalog_proxy_handler_properties_cache.clear()

    def _mark_catalog_abrupt(self, node: dict[str, Any]) -> None:
        node_id = id(node)
        if node_id in self._catalog_abrupt_marked_nodes:
            return
        self._catalog_abrupt_marked_nodes.add(node_id)
        current: dict[str, Any] | None = node
        while current is not None:
            parent = self._parent_node.get(id(current))
            if parent is None:
                return
            parent_type = parent.get("type")
            body = parent.get("body")
            if parent_type in {"BlockStatement", "Program", "StaticBlock"} and isinstance(
                body, list
            ):
                try:
                    index = next(
                        item_index
                        for item_index, item in enumerate(body)
                        if isinstance(item, dict) and item is current
                    )
                except StopIteration:
                    index = -1
                if index >= 0:
                    for sibling in body[index + 1 :]:
                        if isinstance(sibling, dict):
                            self._mark_catalog_subtree_unreachable(sibling)
                grandparent = self._parent_node.get(id(parent))
                if (
                    isinstance(grandparent, dict)
                    and grandparent.get("type") == "TryStatement"
                    and grandparent.get("block") is parent
                    and isinstance(grandparent.get("handler"), dict)
                ):
                    handler_id = id(grandparent["handler"])
                    if handler_id not in self._catalog_active_catch_handlers:
                        self._catalog_active_catch_handlers.add(handler_id)
                        self._catalog_unreachable_epoch += 1
                        self._catalog_visible_member_versions_cache.clear()
                        self._catalog_proxy_handler_properties_cache.clear()
                    return
            if id(parent) == self._catalog_execution_owner(node):
                if parent.get("type") in {
                    "ArrowFunctionExpression",
                    "FunctionDeclaration",
                    "FunctionExpression",
                }:
                    self._catalog_abrupt_callable_owners.add(id(parent))
                    return
                if parent.get("type") == "Program":
                    return
            current = parent

    @staticmethod
    def _catalog_statement_list_has_use_strict(owner: dict[str, Any]) -> bool:
        body = owner.get("body")
        if not isinstance(body, list):
            function_body = owner.get("body")
            body = (
                function_body.get("body")
                if isinstance(function_body, dict) and function_body.get("type") == "BlockStatement"
                else None
            )
        if not isinstance(body, list):
            return False
        for statement in body:
            if not isinstance(statement, dict) or statement.get("type") != "ExpressionStatement":
                break
            expression = statement.get("expression")
            if not (
                isinstance(expression, dict)
                and expression.get("type") == "Literal"
                and isinstance(expression.get("value"), str)
            ):
                break
            raw = expression.get("raw")
            if expression.get("value") == "use strict" and (
                raw in {"'use strict'", '"use strict"'}
                or raw is None
                and statement.get("directive") == "use strict"
            ):
                return True
        return False

    @staticmethod
    def _catalog_program_has_module_syntax(program: dict[str, Any]) -> bool:
        return any(
            isinstance(statement, dict)
            and (
                str(statement.get("type") or "").startswith("Export")
                or statement.get("type")
                in {
                    "ImportDeclaration",
                    "TSExportAssignment",
                    "TSImportEqualsDeclaration",
                }
            )
            for statement in program.get("body", []) or []
        )

    def _catalog_is_strict(self, node: dict[str, Any]) -> bool:
        current: dict[str, Any] | None = node
        while current is not None:
            current_type = current.get("type")
            if current_type in {
                "ClassBody",
                "MethodDefinition",
                "PropertyDefinition",
                "StaticBlock",
            }:
                return True
            if current_type == "Program":
                return bool(
                    self._catalog_program_has_module_syntax(current)
                    or self._catalog_statement_list_has_use_strict(current)
                )
            if current_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
            } and self._catalog_statement_list_has_use_strict(current):
                return True
            current = self._parent_node.get(id(current))
        return False

    def _route_write_is_direct(
        self,
        node: dict[str, Any],
        execution_owner: int,
    ) -> bool:
        if self._catalog_execution_owner(node) != execution_owner:
            return False
        current = self._parent_node.get(id(node))
        while current is not None and id(current) != execution_owner:
            if current.get("type") in {
                "ConditionalExpression",
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "IfStatement",
                "LogicalExpression",
                "SwitchCase",
                "SwitchStatement",
                "WhileStatement",
            }:
                return False
            current = self._parent_node.get(id(current))
        return True

    def _catalog_mutation_is_direct(
        self,
        node: dict[str, Any],
        state: _RouteCatalogState,
    ) -> bool:
        if self._route_write_is_direct(node, state.execution_owner):
            return True
        runtime_owner = self._catalog_execution_owner(node)
        if (
            runtime_owner == state.execution_owner
            or runtime_owner in self._function_dynamic_invocations
        ):
            return False
        invocations = self._function_invocation_orders.get(runtime_owner, [])
        if len(invocations) != 1:
            return False
        declaration_value = self._binding_nodes.get(state.binding)
        declaration_order = (
            self._node_order.get(id(declaration_value), 0)
            if isinstance(declaration_value, dict)
            else 0
        )
        if declaration_order <= 0 or invocations[0] <= declaration_order:
            return False
        return self._route_write_is_direct(node, runtime_owner)

    def _semantic_object_initializer_candidate(self, node: Any) -> bool:
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if not isinstance(current, dict):
            return False
        if current.get("type") == "ObjectExpression":
            return True
        if current.get("type") != "CallExpression":
            return False
        arguments = current.get("arguments") or []
        return bool(
            self._catalog_integrity_candidate_operation(current) is not None
            and arguments
            and self._semantic_object_initializer_candidate(arguments[0])
        )

    def _catalog_integrity_initializer(
        self,
        node: Any,
    ) -> tuple[Any, str, bool]:
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if not isinstance(current, dict) or current.get("type") != "CallExpression":
            return node, "mutable", True
        arguments = current.get("arguments") or []
        operation = self._catalog_integrity_candidate_operation(current)
        if operation is None or not arguments:
            return node, "mutable", True
        native_operation = self._catalog_native_integrity_operation(current)
        if native_operation is None:
            return node, "mutable", False
        integrity = {
            "freeze": "frozen",
            "preventExtensions": "nonextensible",
            "seal": "sealed",
        }[native_operation]
        return (
            arguments[0],
            integrity,
            True,
        )

    def _catalog_members_are_absolute_routes(
        self,
        state: _RouteCatalogState,
        *,
        minimum: int,
        recursive: bool = False,
    ) -> bool:
        if recursive:
            route_leaves = 0
            for value_node in state.members.values():
                leaf_count = self._catalog_route_leaf_count(value_node)
                if leaf_count is None:
                    return False
                route_leaves += leaf_count
            return route_leaves >= minimum
        if len(state.members) < minimum:
            return False
        for value_node in state.members.values():
            value = self._resolve_static_string(value_node)
            if (
                value is None
                or not (value.startswith(("/", "#/")) or value == "*")
                or not self._catalog_path_looks_route(value)
            ):
                return False
        return True

    def _catalog_route_leaf_count(
        self,
        node: Any,
        visiting: set[int] | None = None,
        depth: int = 0,
    ) -> int | None:
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_catalog_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return None
        value = self._resolve_static_string(node)
        if value is not None:
            return (
                1
                if (value.startswith(("/", "#/")) or value == "*")
                and self._catalog_path_looks_route(value)
                else None
            )
        resolved = self._resolve_node(node, set(), depth)
        if not isinstance(resolved, dict):
            return None
        visiting = set() if visiting is None else set(visiting)
        if id(resolved) in visiting:
            return None
        container = self._catalog_container_members(resolved, visiting, depth)
        if container is None:
            return None
        members, complete = container
        if not complete or not members:
            return None
        visiting.add(id(resolved))
        route_leaves = 0
        for value_node in members.values():
            leaf_count = self._catalog_route_leaf_count(
                value_node,
                visiting,
                depth + 1,
            )
            if leaf_count is None:
                return None
            route_leaves += leaf_count
        return route_leaves

    def _catalog_state_has_mixed_scalar_routes(
        self,
        state: _RouteCatalogState,
    ) -> bool:
        if not state.members:
            return False
        values = [
            self._resolve_static_string(
                value_node,
                report_dynamic_dependency=True,
            )
            for value_node in state.members.values()
        ]
        return all(value is not None for value in values) and not all(
            value is not None
            and (value.startswith(("/", "#/")) or value == "*")
            and self._catalog_path_looks_route(value)
            for value in values
        )

    def _catalog_state_is_frozen_scalar(
        self,
        state: _RouteCatalogState,
    ) -> bool:
        return bool(
            state.integrity == "frozen"
            and self._catalog_members_are_absolute_routes(state, minimum=1)
        )

    def _note_catalog_dynamic(
        self,
        state: _RouteCatalogState,
        node: dict[str, Any],
        mutation_kind: str,
        *,
        invalidate_atomic: bool = True,
    ) -> None:
        if state.atomic_inventory and invalidate_atomic:
            state.atomic_inventory_valid = False
        location = (node.get("loc") or {}).get("start", {})
        self._note_incomplete(
            "route_catalog_dynamic_mutation",
            declaration_name=state.declaration_name,
            mutation_kind=mutation_kind,
            line=location.get("line", 0),
        )

    def _replace_catalog_state(
        self,
        state: _RouteCatalogState,
        value_node: Any,
        source_node: dict[str, Any],
        mutation_kind: str,
        *,
        integrity: str = "mutable",
    ) -> None:
        previous_state = self._active_catalog_work_state
        self._active_catalog_work_state = state
        try:
            self._replace_catalog_state_impl(
                state,
                value_node,
                source_node,
                mutation_kind,
                integrity=integrity,
            )
        finally:
            self._active_catalog_work_state = previous_state

    def _replace_catalog_state_impl(
        self,
        state: _RouteCatalogState,
        value_node: Any,
        source_node: dict[str, Any],
        mutation_kind: str,
        *,
        integrity: str = "mutable",
    ) -> None:
        state.framework = "static-catalog"
        state.kind = "route_catalog"
        state.confidence = Confidence.MEDIUM
        state.integrity = integrity
        state.member_configurable.clear()
        state.member_enumerable.clear()
        state.member_getters.clear()
        state.member_kinds.clear()
        state.member_setters.clear()
        state.member_writable.clear()
        state.sequence_like = False
        state.sequence_members.clear()
        effective_value = value_node
        if isinstance(value_node, dict):
            evaluation_order: int | None = None
            callable_value = self._route_callable_identity(
                value_node,
                self._read_order(value_node, None),
                report_dynamic_dependency=True,
            )
            callable_owner = id(callable_value) if isinstance(callable_value, dict) else None
            if callable_owner is not None and callable_owner in self._function_dynamic_invocations:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(
                    state,
                    source_node,
                    "dynamic_callable_catalog_invocation",
                )
                return
            callable_invocations = (
                self._function_invocation_orders.get(callable_owner, [])
                if callable_owner is not None
                else []
            )
            if len(callable_invocations) > 1:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(
                    state,
                    source_node,
                    "multiple_callable_catalog_invocations",
                )
                return
            if callable_invocations:
                evaluation_order = callable_invocations[0]
            owner = self._execution_owner_nodes.get(state.execution_owner)
            runtime_owner = (
                state.execution_owner
                if isinstance(owner, dict)
                and owner.get("type")
                in {
                    "ArrowFunctionExpression",
                    "FunctionDeclaration",
                    "FunctionExpression",
                }
                else None
            )
            if runtime_owner is not None:
                if runtime_owner in self._function_dynamic_invocations:
                    state.members.clear()
                    state.whole_state = "unknown"
                    self._note_catalog_dynamic(
                        state,
                        source_node,
                        "dynamic_catalog_execution_context",
                    )
                    return
                invocation_orders = self._function_invocation_orders.get(
                    runtime_owner,
                    [],
                )
                if len(invocation_orders) > 1:
                    state.members.clear()
                    state.whole_state = "unknown"
                    self._note_catalog_dynamic(
                        state,
                        source_node,
                        "multiple_catalog_execution_contexts",
                    )
                    return
                if evaluation_order is None:
                    evaluation_order = (
                        invocation_orders[0] if invocation_orders else self._final_snapshot_order
                    )
            previous_owner = self._active_runtime_owner
            previous_before = self._active_runtime_before_order
            if runtime_owner is not None:
                self._active_runtime_owner = runtime_owner
                self._active_runtime_before_order = self._node_order.get(
                    id(value_node),
                    self._node_order.get(id(source_node), 0),
                )
            try:
                effective_order = self._read_order(
                    value_node,
                    evaluation_order,
                )
                factory_value = self._catalog_static_composition(
                    value_node,
                    effective_order,
                    report_dynamic_dependency=True,
                )
                if factory_value is None:
                    factory_value = self._catalog_factory_value(
                        value_node,
                        evaluation_order,
                        report_dynamic_dependency=True,
                    )
                if factory_value is None and (
                    value_node.get("type") == "Identifier"
                    or (
                        evaluation_order is not None
                        and value_node.get("type") in {"ArrayExpression", "ObjectExpression"}
                    )
                ):
                    factory_value = self._snapshot_catalog_value(
                        value_node,
                        effective_order,
                        report_dynamic_dependency=True,
                    )
            finally:
                self._active_runtime_owner = previous_owner
                self._active_runtime_before_order = previous_before
            if isinstance(factory_value, _InvalidStaticComposition):
                state.members.clear()
                state.whole_state = "unknown"
                if state.atomic_inventory:
                    state.atomic_inventory_valid = False
                if state.semantic_object:
                    state.semantic_admitted = False
                return
            if factory_value is not None:
                effective_value = factory_value
        container = self._catalog_container_members(
            effective_value,
            report_dynamic_dependency=True,
        )
        if container is not None:
            members, complete = container
            state.members = members
            for member in members:
                state.member_configurable[member] = True
                state.member_enumerable[member] = True
                state.member_getters[member] = None
                state.member_kinds[member] = "data"
                state.member_setters[member] = None
                state.member_writable[member] = True
            state.sequence_like = bool(
                isinstance(effective_value, dict)
                and effective_value.get("type") == "ArrayExpression"
            )
            if state.sequence_like:
                raw_member_names = effective_value.get("_route_catalog_member_names")
                raw_elements = effective_value.get("elements", []) or []
                state.sequence_members = (
                    list(raw_member_names)
                    if isinstance(raw_member_names, list)
                    and len(raw_member_names) == len(raw_elements)
                    and all(isinstance(member, str) for member in raw_member_names)
                    else [str(index) for index in range(len(raw_elements))]
                )
            state.whole_state = "container"
            if state.atomic_inventory:
                state.atomic_inventory_valid = complete
            if state.semantic_object:
                state.semantic_admitted = self._catalog_members_are_absolute_routes(
                    state,
                    minimum=2,
                    recursive=True,
                )
            if not complete:
                self._note_catalog_dynamic(state, source_node, mutation_kind)
            return
        state.members.clear()
        if state.semantic_object:
            state.semantic_admitted = False
        if isinstance(value_node, dict) and self._catalog_value_is_exact(
            value_node,
            report_dynamic_dependency=True,
        ):
            state.whole_state = "other"
            if state.atomic_inventory:
                state.atomic_inventory_valid = True
            return
        state.whole_state = "unknown"
        self._note_catalog_dynamic(state, source_node, mutation_kind)

    def _catalog_known_transpiled_receiver_binding(
        self,
        receiver: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> tuple[int, str] | None:
        if (
            not isinstance(receiver, dict)
            or receiver.get("type") != "Identifier"
            or not isinstance(receiver.get("name"), str)
        ):
            return None
        binding = self._route_binding(receiver["name"], receiver)
        seen: set[tuple[int, str]] = set()
        while binding in aliases and binding not in seen:
            seen.add(binding)
            binding = aliases[binding]
        binding = self._canonical_catalog_root_binding(binding)
        state = states.get(binding)
        return (
            binding
            if state is not None
            and state.framework == "transpiled-enum"
            and state.whole_state == "container"
            else None
        )

    def _catalog_receiver_binding(
        self,
        receiver: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> tuple[int, str] | None:
        if not isinstance(receiver, dict):
            return None
        known_transpiled = self._catalog_known_transpiled_receiver_binding(
            receiver,
            states,
            aliases,
        )
        if known_transpiled is not None:
            return known_transpiled
        proxy_status, proxy_target = self._catalog_proxy_target_status(
            receiver,
            self._read_order(receiver, None),
            required_traps=("set",),
        )
        if proxy_status == "transparent" and proxy_target is not None:
            return self._catalog_receiver_binding(proxy_target, states, aliases)
        if receiver.get("type") == "MemberExpression":
            identity = self._static_catalog_member_identity(receiver)
            if identity is None:
                return None
            binding, _declaration_name, _member_name = identity
            member_seen: set[tuple[int, str]] = set()
            while binding in self._catalog_path_aliases and binding not in member_seen:
                member_seen.add(binding)
                binding = self._catalog_path_aliases[binding]
            return binding if binding in states else None
        if receiver.get("type") != "Identifier":
            return None
        name = receiver.get("name")
        if not isinstance(name, str):
            return None
        binding = self._route_binding(name, receiver)
        identifier_seen: set[tuple[int, str]] = set()
        while binding in aliases and binding not in identifier_seen:
            identifier_seen.add(binding)
            binding = aliases[binding]
        binding = self._canonical_catalog_root_binding(binding)
        while binding in self._catalog_path_aliases and binding not in identifier_seen:
            identifier_seen.add(binding)
            binding = self._catalog_path_aliases[binding]
        return binding if binding in states else None

    def _catalog_set_receiver_binding(
        self,
        receiver: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> tuple[int, str] | None:
        if not isinstance(receiver, dict):
            return None
        known_transpiled = self._catalog_known_transpiled_receiver_binding(
            receiver,
            states,
            aliases,
        )
        if known_transpiled is not None:
            return known_transpiled
        evaluation_order = self._read_order(receiver, None)
        proxy_status, proxy = self._catalog_proxy_reference(
            receiver,
            evaluation_order,
        )
        if proxy_status == "normal" and proxy is not None:
            chain_status, chain, proxy_target = self._catalog_proxy_chain(
                proxy,
                evaluation_order,
            )
            if (
                chain_status == "normal"
                and proxy_target is not None
                and self._catalog_proxy_chain_trap_status(
                    chain,
                    "set",
                    evaluation_order,
                )
                == "transparent"
            ):
                return self._catalog_receiver_binding(proxy_target.node, states, aliases)
            return None
        return self._catalog_receiver_binding(receiver, states, aliases)

    def _canonical_catalog_root_binding(
        self,
        binding: tuple[int, str],
    ) -> tuple[int, str]:
        seen: set[tuple[int, str]] = set()
        while binding in self._catalog_root_aliases and binding not in seen:
            seen.add(binding)
            binding = self._catalog_root_aliases[binding]
        return binding

    def _canonical_catalog_object_path_binding(
        self,
        binding: tuple[int, str],
    ) -> tuple[int, str]:
        path = tuple(binding[1].split("\0"))
        if not path or not all(path):
            return binding
        root_binding = self._canonical_catalog_root_binding((binding[0], path[0]))
        binding = (
            root_binding[0],
            "\0".join((root_binding[1], *path[1:])),
        )
        seen: set[tuple[int, str]] = set()
        while binding not in seen:
            seen.add(binding)
            parts = tuple(binding[1].split("\0"))
            replacement: tuple[int, str] | None = None
            suffix: tuple[str, ...] = ()
            for size in range(len(parts), 0, -1):
                prefix = (binding[0], "\0".join(parts[:size]))
                target = self._catalog_object_path_aliases.get(prefix)
                if target is None:
                    continue
                replacement = target
                suffix = parts[size:]
                break
            if replacement is None:
                break
            target_parts = tuple(replacement[1].split("\0"))
            binding = (
                replacement[0],
                "\0".join((*target_parts, *suffix)),
            )
        return binding

    def _static_catalog_member_identity(
        self,
        member: Any,
    ) -> tuple[tuple[int, str], str, str] | None:
        path = self._static_member_path(member)
        if path is None or len(path) < 2:
            return None
        root = member
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = root.get("object")
        return self._static_catalog_path_identity(path, root)

    def _static_catalog_descriptor_identity(
        self,
        owner: Any,
        member_name: str,
    ) -> tuple[tuple[int, str], str, str] | None:
        owner_path = self._static_member_path(owner)
        if owner_path is None or not member_name:
            return None
        root = owner
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = root.get("object")
        owner_identity = self._static_catalog_path_identity(owner_path, root)
        if owner_identity is None:
            return None
        owner_binding, owner_name, _owner_member = owner_identity
        binding = (owner_binding[0], f"{owner_binding[1]}\0{member_name}")
        return binding, f"{owner_name}.{member_name}", member_name

    def _raw_static_catalog_descriptor_identity(
        self,
        owner: Any,
        member_name: str,
    ) -> tuple[tuple[int, str], str, str] | None:
        owner_path = self._static_member_path(owner)
        if owner_path is None or not member_name:
            return None
        root = owner
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = root.get("object")
        raw_binding = self._raw_catalog_path_binding(
            (*owner_path, member_name),
            root,
        )
        if raw_binding is None:
            return None
        declaration_name = ".".join((*owner_path, member_name))
        return raw_binding, declaration_name, member_name

    def _retarget_catalog_slot_replacement(
        self,
        owner: Any,
        member_name: str,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> tuple[tuple[int, str], str, str] | None:
        raw_identity = self._raw_static_catalog_descriptor_identity(
            owner,
            member_name,
        )
        canonical_identity = self._static_catalog_descriptor_identity(
            owner,
            member_name,
        )
        if raw_identity is None:
            return canonical_identity
        raw_binding = raw_identity[0]
        if (
            raw_binding in self._catalog_path_aliases
            or raw_binding in self._catalog_object_path_aliases
        ):
            owner_path = self._static_member_path(owner)
            root = owner
            while isinstance(root, dict) and root.get("type") == "MemberExpression":
                root = root.get("object")
            if owner_path is not None and isinstance(root, dict):
                self._retire_catalog_destination_slot(
                    destination_root=root,
                    destination_path=(*owner_path, member_name),
                    states=states,
                )
            return raw_identity
        if (
            canonical_identity is not None
            and canonical_identity[0] in states
            and self._promote_catalog_source_slot(
                canonical_identity[0],
                states,
                aliases,
            )
        ):
            return raw_identity
        return canonical_identity or raw_identity

    def _static_catalog_mutation_slot_identity(
        self,
        member: Any,
    ) -> tuple[tuple[int, str], str, str] | None:
        path = self._static_member_path(member)
        if path is None or len(path) < 2:
            return None
        root = member
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = root.get("object")
        owner_identity = self._static_catalog_path_identity(path[:-1], root)
        if owner_identity is None:
            return None
        owner_binding, owner_name, _owner_member = owner_identity
        member_name = path[-1]
        binding = (owner_binding[0], f"{owner_binding[1]}\0{member_name}")
        return binding, f"{owner_name}.{member_name}", member_name

    def _static_catalog_path_identity(
        self,
        path: tuple[str, ...],
        root: Any,
    ) -> tuple[tuple[int, str], str, str] | None:
        if not isinstance(root, dict) or root.get("type") != "Identifier":
            return None
        root_name = root.get("name")
        if not isinstance(root_name, str) or root_name != path[0]:
            return None
        root_binding = self._route_binding(root_name, root)
        if self._route_scope_for(root).resolve(root_name) is None:
            explicit_runtime_root = bool(
                root_name == "exports"
                or (root_name == "module" and len(path) >= 2 and path[1] == "exports")
                or root_name == "__webpack_exports__"
                or (root_name in {"globalThis", "self", "window"} and len(path) == 2)
            )
            if not explicit_runtime_root:
                return None
        if root_binding in self._ambiguous_bindings:
            return None
        binding = self._canonical_catalog_object_path_binding((root_binding[0], "\0".join(path)))
        canonical_path = tuple(binding[1].split("\0"))
        declaration_name = ".".join(canonical_path)
        return binding, declaration_name, canonical_path[-1]

    def _raw_catalog_path_binding(
        self,
        path: tuple[str, ...],
        root: Any,
    ) -> tuple[int, str] | None:
        if not path or not isinstance(root, dict) or root.get("type") != "Identifier":
            return None
        root_name = root.get("name")
        if not isinstance(root_name, str) or root_name != path[0]:
            return None
        root_binding = self._route_binding(root_name, root)
        if root_binding in self._ambiguous_bindings:
            return None
        return root_binding[0], "\0".join(path)

    @staticmethod
    def _static_catalog_state_path(
        state: _RouteCatalogState,
    ) -> tuple[str, ...] | None:
        encoded_path = state.binding[1]
        if "\0" not in encoded_path:
            return None
        path = tuple(encoded_path.split("\0"))
        return path if len(path) >= 2 and all(path) else None

    @staticmethod
    def _catalog_binding_has_prefix(
        binding: tuple[int, str],
        prefix: tuple[int, str],
    ) -> bool:
        if binding[0] != prefix[0]:
            return False
        binding_path = tuple(binding[1].split("\0"))
        prefix_path = tuple(prefix[1].split("\0"))
        return (
            len(binding_path) >= len(prefix_path)
            and binding_path[: len(prefix_path)] == prefix_path
        )

    def _catalog_bindings_with_prefix(
        self,
        mapping: dict[tuple[int, str], Any],
        prefix: tuple[int, str],
    ) -> tuple[tuple[int, str], ...]:
        if isinstance(mapping, _CatalogBindingIndex):
            return mapping.bindings_with_prefix(prefix)
        return tuple(
            binding for binding in mapping if self._catalog_binding_has_prefix(binding, prefix)
        )

    def _catalog_items_targeting_prefix(
        self,
        mapping: dict[tuple[int, str], Any],
        prefix: tuple[int, str],
    ) -> tuple[tuple[tuple[int, str], tuple[int, str]], ...]:
        if isinstance(mapping, _CatalogBindingIndex):
            return mapping.items_targeting_prefix(prefix)
        return tuple(
            (binding, target)
            for binding, target in mapping.items()
            if (
                isinstance(target, tuple)
                and len(target) == 2
                and isinstance(target[0], int)
                and isinstance(target[1], str)
                and self._catalog_binding_has_prefix(target, prefix)
            )
        )

    def _retire_catalog_destination_slot(
        self,
        *,
        destination_root: dict[str, Any],
        destination_path: tuple[str, ...],
        states: dict[tuple[int, str], _RouteCatalogState],
    ) -> tuple[int, str] | None:
        destination_binding = self._raw_catalog_path_binding(
            destination_path,
            destination_root,
        )
        if destination_binding is None:
            return None
        for alias_binding in self._catalog_bindings_with_prefix(
            self._catalog_path_aliases,
            destination_binding,
        ):
            self._catalog_path_aliases.pop(alias_binding, None)
        for alias_binding in self._catalog_bindings_with_prefix(
            self._catalog_object_path_aliases,
            destination_binding,
        ):
            self._catalog_object_path_aliases.pop(alias_binding, None)
        for state_binding in self._catalog_bindings_with_prefix(
            states,
            destination_binding,
        ):
            self._clear_static_catalog_state(states[state_binding])
        return destination_binding

    @staticmethod
    def _rebase_catalog_binding(
        binding: tuple[int, str],
        old_prefix: tuple[int, str],
        new_prefix: tuple[int, str],
    ) -> tuple[int, str]:
        binding_path = tuple(binding[1].split("\0"))
        old_path = tuple(old_prefix[1].split("\0"))
        new_path = tuple(new_prefix[1].split("\0"))
        return new_prefix[0], "\0".join((*new_path, *binding_path[len(old_path) :]))

    def _promote_catalog_source_slot(
        self,
        source_binding: tuple[int, str],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
    ) -> bool:
        object_candidates = sorted(
            alias_binding
            for alias_binding, target_binding in self._catalog_items_targeting_prefix(
                self._catalog_object_path_aliases,
                source_binding,
            )
            if target_binding == source_binding and alias_binding != source_binding
        )
        path_candidates = sorted(
            alias_binding
            for alias_binding, target_binding in self._catalog_items_targeting_prefix(
                self._catalog_path_aliases,
                source_binding,
            )
            if target_binding == source_binding and alias_binding != source_binding
        )
        eligible_candidates = [
            *((candidate, 0) for candidate in object_candidates),
            *((candidate, 1) for candidate in path_candidates if source_binding in states),
        ]
        authoritative_candidates = [
            candidate
            for candidate in eligible_candidates
            if self._catalog_binding_is_route_authoritative(candidate[0])
        ]
        if authoritative_candidates:
            promoted_prefix = min(
                authoritative_candidates,
                key=lambda candidate: (candidate[1], candidate[0]),
            )[0]
        elif "\0" not in source_binding[1] and source_binding in states:
            return False
        elif eligible_candidates:
            promoted_prefix = min(
                eligible_candidates,
                key=lambda candidate: (candidate[1], candidate[0]),
            )[0]
        else:
            return False

        moved_states = [
            (binding, states[binding])
            for binding in self._catalog_bindings_with_prefix(
                states,
                source_binding,
            )
        ]
        if not moved_states:
            return False
        rebased_states = [
            (
                binding,
                self._rebase_catalog_binding(
                    binding,
                    source_binding,
                    promoted_prefix,
                ),
                state,
            )
            for binding, state in moved_states
        ]
        if any(
            new_binding in states
            and all(new_binding != old_binding for old_binding, _state in moved_states)
            for _old_binding, new_binding, _state in rebased_states
        ):
            return False

        for old_binding, _new_binding, _state in rebased_states:
            states.pop(old_binding, None)
        for _old_binding, new_binding, state in rebased_states:
            state.binding = new_binding
            state.declaration_name = ".".join(new_binding[1].split("\0"))
            states[new_binding] = state

        for alias_binding, target_binding in self._catalog_items_targeting_prefix(
            self._catalog_path_aliases,
            source_binding,
        ):
            if alias_binding == promoted_prefix:
                self._catalog_path_aliases.pop(alias_binding, None)
                continue
            self._catalog_path_aliases[alias_binding] = self._rebase_catalog_binding(
                target_binding,
                source_binding,
                promoted_prefix,
            )
        for alias_binding, target_binding in self._catalog_items_targeting_prefix(
            self._catalog_object_path_aliases,
            source_binding,
        ):
            if alias_binding == promoted_prefix:
                self._catalog_object_path_aliases.pop(alias_binding, None)
                continue
            self._catalog_object_path_aliases[alias_binding] = self._rebase_catalog_binding(
                target_binding,
                source_binding,
                promoted_prefix,
            )
        if aliases is not None:
            for alias_binding, target_binding in self._catalog_items_targeting_prefix(
                aliases,
                source_binding,
            ):
                aliases[alias_binding] = self._rebase_catalog_binding(
                    target_binding,
                    source_binding,
                    promoted_prefix,
                )
        return True

    def _catalog_binding_is_route_authoritative(
        self,
        binding: tuple[int, str],
    ) -> bool:
        return any(
            self._is_route_catalog_name(segment) or self._is_semantic_route_enum_name(segment)
            for segment in binding[1].split("\0")
        )

    def _promote_catalog_root_source(
        self,
        source_binding: tuple[int, str],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> bool:
        candidates = sorted(
            [
                alias_binding
                for alias_binding, target_binding in self._catalog_root_aliases.items()
                if self._canonical_catalog_root_binding(target_binding) == source_binding
                and alias_binding != source_binding
            ],
            key=lambda binding: (
                not self._catalog_binding_is_route_authoritative(binding),
                binding,
            ),
        )
        if not candidates:
            return False
        promoted_root = candidates[0]
        source_prefix = (source_binding[0], source_binding[1])
        promoted_prefix = (promoted_root[0], promoted_root[1])
        moved_states = [
            (binding, states[binding])
            for binding in self._catalog_bindings_with_prefix(
                states,
                source_prefix,
            )
        ]
        if not moved_states:
            return False
        rebased_states = [
            (
                binding,
                self._rebase_catalog_binding(
                    binding,
                    source_prefix,
                    promoted_prefix,
                ),
                state,
            )
            for binding, state in moved_states
        ]
        if any(
            new_binding in states
            and all(new_binding != old_binding for old_binding, _state in moved_states)
            for _old_binding, new_binding, _state in rebased_states
        ):
            return False
        for old_binding, _new_binding, _state in rebased_states:
            states.pop(old_binding, None)
        for _old_binding, new_binding, state in rebased_states:
            state.binding = new_binding
            state.declaration_name = ".".join(new_binding[1].split("\0"))
            states[new_binding] = state
        self._catalog_root_aliases.pop(promoted_root, None)
        for alias_binding, target_binding in tuple(self._catalog_root_aliases.items()):
            if self._canonical_catalog_root_binding(target_binding) == source_binding:
                self._catalog_root_aliases[alias_binding] = promoted_root
        for alias_map in (
            self._catalog_path_aliases,
            self._catalog_object_path_aliases,
        ):
            for alias_binding, target_binding in self._catalog_items_targeting_prefix(
                alias_map,
                source_prefix,
            ):
                alias_map[alias_binding] = self._rebase_catalog_binding(
                    target_binding,
                    source_prefix,
                    promoted_prefix,
                )
        for alias_binding, target_binding in self._catalog_items_targeting_prefix(
            aliases,
            source_prefix,
        ):
            aliases[alias_binding] = self._rebase_catalog_binding(
                target_binding,
                source_prefix,
                promoted_prefix,
            )
        return True

    def _promote_catalog_root_child_slots(
        self,
        source_binding: tuple[int, str],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> bool:
        source_prefix = (source_binding[0], source_binding[1])
        candidate_prefixes = {
            target_binding
            for alias_map in (
                self._catalog_path_aliases,
                self._catalog_object_path_aliases,
            )
            for _alias_binding, target_binding in self._catalog_items_targeting_prefix(
                alias_map,
                source_prefix,
            )
            if self._catalog_bindings_with_prefix(states, target_binding)
        }
        promoted = False
        for candidate in sorted(
            candidate_prefixes,
            key=lambda binding: (len(binding[1].split("\0")), binding),
        ):
            promoted = (
                self._promote_catalog_source_slot(
                    candidate,
                    states,
                    aliases,
                )
                or promoted
            )
        return promoted

    def _static_catalog_owner_identity(
        self,
        owner: Any,
    ) -> tuple[int, tuple[str, ...]] | None:
        path = self._static_member_path(owner)
        if path is None:
            return None
        root = owner
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = root.get("object")
        if not isinstance(root, dict) or root.get("type") != "Identifier":
            return None
        root_name = root.get("name")
        if not isinstance(root_name, str) or root_name != path[0]:
            return None
        root_binding = self._route_binding(root_name, root)
        if root_binding in self._ambiguous_bindings:
            return None
        binding = self._canonical_catalog_object_path_binding((root_binding[0], "\0".join(path)))
        return binding[0], tuple(binding[1].split("\0"))

    def _static_catalog_owner_states(
        self,
        owner: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
    ) -> list[tuple[_RouteCatalogState, tuple[str, ...]]]:
        identity = self._static_catalog_owner_identity(owner)
        if identity is None:
            return []
        scope_id, owner_path = identity
        matches: list[tuple[_RouteCatalogState, tuple[str, ...]]] = []
        owner_binding = (scope_id, "\0".join(owner_path))
        for state_binding in self._catalog_bindings_with_prefix(
            states,
            owner_binding,
        ):
            if state_binding == owner_binding:
                continue
            state = states[state_binding]
            state_path = self._static_catalog_state_path(state)
            if (
                state_path is not None
                and state.binding[0] == scope_id
                and len(state_path) > len(owner_path)
                and state_path[: len(owner_path)] == owner_path
            ):
                matches.append((state, state_path[len(owner_path) :]))
        return matches

    def _detach_catalog_aliases(
        self,
        binding: tuple[int, str],
        aliases: dict[tuple[int, str], tuple[int, str]],
        *,
        identity_replaced: bool = False,
    ) -> None:
        for alias_binding, target_binding in self._catalog_items_targeting_prefix(
            aliases,
            binding,
        ):
            if target_binding == binding:
                aliases.pop(alias_binding, None)
        if not identity_replaced:
            return
        for alias_map in (
            self._catalog_path_aliases,
            self._catalog_object_path_aliases,
        ):
            for alias_binding, _target_binding in self._catalog_items_targeting_prefix(
                alias_map,
                binding,
            ):
                alias_map.pop(alias_binding, None)

    def _retarget_catalog_rebound_source_identity(
        self,
        source_binding: tuple[int, str],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> None:
        identity_targets = {
            target
            for alias_map in (
                self._catalog_path_aliases,
                self._catalog_object_path_aliases,
            )
            if (target := alias_map.get(source_binding)) is not None and target != source_binding
        }
        if len(identity_targets) != 1:
            return
        identity_target = next(iter(identity_targets))
        for alias_map in (
            aliases,
            self._catalog_root_aliases,
            self._catalog_path_aliases,
            self._catalog_object_path_aliases,
        ):
            for alias_binding, target_binding in self._catalog_items_targeting_prefix(
                alias_map,
                source_binding,
            ):
                if alias_binding == source_binding:
                    continue
                alias_map[alias_binding] = self._rebase_catalog_binding(
                    target_binding,
                    source_binding,
                    identity_target,
                )

    def _retire_catalog_rebound_source_aliases(
        self,
        source_binding: tuple[int, str],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> None:
        for alias_map in (
            aliases,
            self._catalog_root_aliases,
            self._catalog_path_aliases,
            self._catalog_object_path_aliases,
        ):
            alias_map.pop(source_binding, None)
            for alias_binding, _target_binding in self._catalog_items_targeting_prefix(
                alias_map,
                source_binding,
            ):
                alias_map.pop(alias_binding, None)

    @staticmethod
    def _clear_static_catalog_state(state: _RouteCatalogState) -> None:
        state.members.clear()
        state.member_configurable.clear()
        state.member_enumerable.clear()
        state.member_getters.clear()
        state.member_kinds.clear()
        state.member_setters.clear()
        state.member_writable.clear()
        state.static_configurable = True
        state.static_enumerable = True
        state.static_present = False
        state.static_writable = True
        state.sequence_like = False
        state.sequence_members.clear()
        state.whole_state = "other"
        if state.semantic_object:
            state.semantic_admitted = False

    def _static_owner_replacement_value(
        self,
        value_node: Any,
        member_path: tuple[str, ...],
    ) -> tuple[bool, dict[str, Any] | None]:
        current = value_node
        for member in member_path:
            container = self._catalog_container_members(
                current,
                report_dynamic_dependency=True,
            )
            if container is None:
                return False, None
            members, complete = container
            if not complete:
                return False, None
            current = members.get(member)
            if current is None:
                return True, None
        return isinstance(current, dict), current if isinstance(current, dict) else None

    def _apply_static_owner_assignment(
        self,
        node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> bool:
        left = node.get("left")
        matches = self._static_catalog_owner_states(left, states)
        if not matches:
            return False
        operator = node.get("operator")
        if operator in {"??=", "||="}:
            return True
        direct = all(self._catalog_mutation_is_direct(node, state) for state, _path in matches)
        if not direct or operator not in {"=", "&&="}:
            for state, _path in matches:
                self._invalidate_catalog_mutation(
                    state,
                    node,
                    "static_catalog_owner_reassignment",
                )
                self._detach_catalog_aliases(state.binding, aliases)
            return True
        right = node.get("right")
        right_identity = self._static_catalog_owner_identity(right)
        left_identity = self._static_catalog_owner_identity(left)
        if right_identity is not None and right_identity == left_identity:
            return True
        for state, member_path in matches:
            exact, replacement = self._static_owner_replacement_value(right, member_path)
            self._detach_catalog_aliases(
                state.binding,
                aliases,
                identity_replaced=True,
            )
            if not exact:
                self._invalidate_catalog_mutation(
                    state,
                    node,
                    "static_catalog_owner_reassignment",
                )
            elif replacement is None:
                self._clear_static_catalog_state(state)
            else:
                self._replace_catalog_state(
                    state,
                    replacement,
                    node,
                    "static_catalog_owner_reassignment",
                )
                state.static_configurable = True
                state.static_present = True
                state.static_writable = True
        return True

    def _invalidate_static_owner_mutation(
        self,
        owner: Any,
        member_name: str,
        source_node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        mutation_kind: str,
    ) -> bool:
        invalidated = False
        for state, member_path in self._static_catalog_owner_states(owner, states):
            if member_name and member_path[0] != member_name:
                continue
            self._invalidate_catalog_mutation(state, source_node, mutation_kind)
            self._detach_catalog_aliases(state.binding, aliases)
            invalidated = True
        return invalidated

    def _apply_catalog_member_assignment(
        self,
        state: _RouteCatalogState,
        member: str,
        operator: str,
        value_node: Any,
        source_node: dict[str, Any],
    ) -> None:
        if state.integrity == "frozen":
            return
        if state.sequence_like and member == "length":
            resolved_length = self._resolve_node(
                value_node,
                report_dynamic_dependency=True,
            )
            length_value = (
                resolved_length.get("value")
                if isinstance(resolved_length, dict) and resolved_length.get("type") == "Literal"
                else None
            )
            if (
                operator != "="
                or not isinstance(length_value, (int, float))
                or isinstance(length_value, bool)
                or not math.isfinite(length_value)
                or length_value < 0
                or not float(length_value).is_integer()
                or length_value >= 4_294_967_295
            ):
                self._invalidate_catalog_mutation(
                    state,
                    source_node,
                    "dynamic_array_length_assignment",
                )
                return
            retained_length = int(length_value)
            removed_members = state.sequence_members[retained_length:]
            del state.sequence_members[retained_length:]
            for existing_member in removed_members:
                state.members.pop(existing_member, None)
                state.member_configurable.pop(existing_member, None)
                state.member_enumerable.pop(existing_member, None)
                state.member_getters.pop(existing_member, None)
                state.member_kinds.pop(existing_member, None)
                state.member_setters.pop(existing_member, None)
                state.member_writable.pop(existing_member, None)
            while len(state.sequence_members) < retained_length:
                state.sequence_members.append(str(len(state.sequence_members)))
            state.whole_state = "container"
            return
        if state.sequence_like:
            sequence_index = self._javascript_array_index(member)
            if sequence_index is not None:
                while len(state.sequence_members) < sequence_index:
                    state.sequence_members.append(str(len(state.sequence_members)))
                if sequence_index == len(state.sequence_members):
                    state.sequence_members.append(member)
                else:
                    member = state.sequence_members[sequence_index]
        if state.integrity in {"nonextensible", "sealed"} and member not in state.members:
            return
        if member in state.members and not state.member_writable.get(member, True):
            return
        if operator == "=":
            if isinstance(value_node, dict) and self._catalog_value_is_exact(
                value_node,
                report_dynamic_dependency=True,
            ):
                is_new = member not in state.members
                state.members[member] = value_node
                if is_new:
                    state.member_configurable.pop(member, None)
                    state.member_writable.pop(member, None)
            else:
                state.members.pop(member, None)
                state.member_configurable.pop(member, None)
                state.member_writable.pop(member, None)
                self._note_catalog_dynamic(
                    state,
                    source_node,
                    "member_assignment",
                )
            state.whole_state = "container"
            return
        current_node = state.members.get(member)
        if operator == "+=":
            current = self._resolve_static_string(
                current_node,
                report_dynamic_dependency=True,
            )
            suffix = self._resolve_static_string(
                value_node,
                report_dynamic_dependency=True,
            )
            if (
                current is not None
                and suffix is not None
                and len(current) + len(suffix) <= _MAX_ROUTE_VALUE_LENGTH
            ):
                state.members[member] = self._literal_node(
                    current + suffix,
                    value_node if isinstance(value_node, dict) else source_node,
                )
                state.whole_state = "container"
                return
        elif operator in {"&&=", "??=", "||="} and isinstance(current_node, dict):
            current = self._resolve_node(
                current_node,
                report_dynamic_dependency=True,
            )
            if isinstance(current, dict) and current.get("type") == "Literal":
                current_value = current.get("value")
                should_assign = (
                    (operator == "&&=" and bool(current_value))
                    or (operator == "||=" and not bool(current_value))
                    or (operator == "??=" and current_value is None)
                )
                if not should_assign:
                    return
                self._apply_catalog_member_assignment(
                    state,
                    member,
                    "=",
                    value_node,
                    source_node,
                )
                return
        elif (
            isinstance(current_node, dict)
            and self._catalog_value_is_exact(
                current_node,
                report_dynamic_dependency=True,
            )
            and isinstance(value_node, dict)
            and self._catalog_value_is_exact(
                value_node,
                report_dynamic_dependency=True,
            )
        ):
            state.members.pop(member, None)
            state.member_configurable.pop(member, None)
            state.member_writable.pop(member, None)
            state.whole_state = "container"
            return
        state.members.pop(member, None)
        state.member_configurable.pop(member, None)
        state.member_writable.pop(member, None)
        state.whole_state = "container"
        self._note_catalog_dynamic(
            state,
            source_node,
            "compound_member_assignment",
        )

    def _compiled_enum_outer_name(self, argument: Any) -> str:
        if not isinstance(argument, dict):
            return ""
        if argument.get("type") == "AssignmentExpression" and argument.get("operator") in {
            "??=",
            "||=",
        }:
            target = argument.get("left") or {}
            value = argument.get("right") or {}
            if target.get("type") == "Identifier" and value.get("type") == "ObjectExpression":
                return str(target.get("name") or "")
            return ""
        if argument.get("type") == "LogicalExpression" and argument.get("operator") in {"??", "||"}:
            left = argument.get("left") or {}
            right = argument.get("right") or {}
            if left.get("type") != "Identifier":
                return ""
            if right.get("type") == "ObjectExpression":
                return str(left.get("name") or "")
            name = str(left.get("name") or "")
            if self._compiled_enum_initializer_chain(right, name):
                return name
        return ""

    def _compiled_enum_initializer_chain(
        self,
        node: Any,
        name: str,
    ) -> bool:
        if not name:
            return False
        current = node
        targets: list[dict[str, Any]] = []
        while (
            isinstance(current, dict)
            and current.get("type") == "AssignmentExpression"
            and current.get("operator") == "="
        ):
            target = current.get("left")
            if not isinstance(target, dict):
                return False
            targets.append(target)
            current = current.get("right")
        if not isinstance(current, dict) or current.get("type") != "ObjectExpression":
            return False
        local_target = False
        for target in targets:
            if target.get("type") == "Identifier" and target.get("name") == name:
                local_target = True
                continue
            path = self._static_member_path(target)
            if path not in {
                ("exports", name),
                ("module", "exports", name),
            }:
                return False
        return local_target

    def _compiled_enum_function(self, callee: Any) -> dict[str, Any] | None:
        current = callee
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if isinstance(current, dict) and current.get("type") == "SequenceExpression":
            expressions = current.get("expressions") or []
            if not expressions:
                return None
            for prefix in expressions[:-1]:
                if not isinstance(prefix, dict):
                    return None
                prefix_type = prefix.get("type")
                if prefix_type == "Literal":
                    continue
                if (
                    prefix_type == "UnaryExpression"
                    and prefix.get("operator") == "void"
                    and isinstance(prefix.get("argument"), dict)
                    and (prefix.get("argument") or {}).get("type") == "Literal"
                ):
                    continue
                return None
            current = expressions[-1]
        if isinstance(current, dict) and current.get("type") in {
            "ArrowFunctionExpression",
            "FunctionExpression",
        }:
            return current
        return None

    def _compiled_enum_invocation(
        self,
        call: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        arguments = call.get("arguments") or []
        callee_node = call.get("callee")
        callee = self._compiled_enum_function(callee_node)
        if (
            callee is not None
            and len(arguments) == 1
            and isinstance(arguments[0], dict)
            and arguments[0].get("type") != "SpreadElement"
        ):
            return callee, arguments[0]
        if (
            not isinstance(callee_node, dict)
            or callee_node.get("type") != "MemberExpression"
            or callee_node.get("optional") is True
            or self._static_member_name(callee_node) != "call"
            or len(arguments) != 2
        ):
            return None
        receiver, argument = arguments
        callee = self._compiled_enum_function(callee_node.get("object"))
        if (
            callee is None
            or not isinstance(receiver, dict)
            or receiver.get("type") != "Literal"
            or receiver.get("value") is not None
            or not isinstance(argument, dict)
            or argument.get("type") == "SpreadElement"
            or not self._catalog_native_member_stable(
                call,
                "Function",
                "call",
            )
        ):
            return None
        return callee, argument

    def _compiled_enum_parent_name(self, call: dict[str, Any]) -> str:
        current: dict[str, Any] = call
        parent = self._parent_node.get(id(current))
        while (
            isinstance(parent, dict)
            and parent.get("type")
            in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }
            and parent.get("expression") is current
        ):
            current = parent
            parent = self._parent_node.get(id(current))
        if isinstance(parent, dict) and parent.get("type") == "VariableDeclarator":
            ident = parent.get("id") or {}
            if parent.get("init") is current and ident.get("type") == "Identifier":
                name = ident.get("name")
                normalized = str(name or "")
                return (
                    normalized
                    if self._is_route_catalog_name(normalized)
                    or self._is_semantic_route_enum_name(normalized)
                    else ""
                )
        if (
            isinstance(parent, dict)
            and parent.get("type") in {"FieldDefinition", "PropertyDefinition"}
            and parent.get("static") is True
            and parent.get("value") is current
        ):
            name = self._static_property_name(parent)
            return (
                name
                if self._is_route_catalog_name(name) or self._is_semantic_route_enum_name(name)
                else ""
            )
        return ""

    def _compiled_enum_body(
        self,
        function: dict[str, Any],
        parameter_name: str,
        *,
        route_named: bool,
    ) -> tuple[dict[str, tuple[str, dict[str, Any]]], bool, bool, bool]:
        assignments: dict[str, tuple[str, dict[str, Any]]] = {}
        dynamic_mutation = False
        invalid = False
        returned_parameter = False

        def apply_expression(
            expression: Any,
            depth: int = 0,
            *,
            allow_return_marker: bool = False,
        ) -> None:
            nonlocal dynamic_mutation, invalid, returned_parameter
            if depth > _MAX_ROUTE_STATIC_DEPTH:
                self._note_incomplete(
                    "route_catalog_depth_exhausted",
                    max_depth=_MAX_ROUTE_STATIC_DEPTH,
                )
                invalid = True
                return
            if not self._spend_static_work():
                invalid = True
                return
            if not isinstance(expression, dict):
                invalid = True
                return
            if expression.get("type") == "SequenceExpression":
                expressions = expression.get("expressions") or []
                for index, item in enumerate(expressions):
                    apply_expression(
                        item,
                        depth + 1,
                        allow_return_marker=(allow_return_marker and index == len(expressions) - 1),
                    )
                return
            if (
                allow_return_marker
                and expression.get("type") == "Identifier"
                and expression.get("name") == parameter_name
            ):
                returned_parameter = True
                return
            if expression.get("type") != "AssignmentExpression":
                invalid = True
                return
            left = expression.get("left") or {}
            owner = left.get("object") or {}
            member = self._static_member_name(left)
            if (
                left.get("type") != "MemberExpression"
                or owner.get("type") != "Identifier"
                or owner.get("name") != parameter_name
            ):
                invalid = True
                return
            if not member:
                assignments.clear()
                dynamic_mutation = True
                invalid = True
                return
            operator = expression.get("operator")
            value_node = expression.get("right")
            if operator == "=":
                value = self._resolve_static_string(value_node)
            elif operator == "+=" and member in assignments:
                previous = assignments[member][0]
                suffix = self._resolve_static_string(value_node)
                value = (
                    previous + suffix
                    if suffix is not None and len(previous) + len(suffix) <= _MAX_ROUTE_VALUE_LENGTH
                    else None
                )
                if value is not None and isinstance(value_node, dict):
                    value_node = self._literal_node(value, value_node)
            else:
                value = None
            if not isinstance(value_node, dict) or value is None:
                assignments.pop(member, None)
                dynamic_mutation = True
                invalid = True
                return
            if not self._catalog_path_looks_route(value) or (
                not route_named and not self._minified_compiled_route_path(value)
            ):
                assignments.pop(member, None)
                if not route_named:
                    invalid = True
                return
            assignments[member] = (value, value_node)

        body = function.get("body")
        if not isinstance(body, dict):
            return {}, True, False, False
        if body.get("type") != "BlockStatement":
            apply_expression(body, allow_return_marker=True)
            return assignments, invalid, returned_parameter, dynamic_mutation
        terminated = False
        for statement in body.get("body", []) or []:
            if not self._spend_static_work():
                invalid = True
                break
            if not isinstance(statement, dict):
                invalid = True
                continue
            statement_type = statement.get("type")
            if statement_type == "EmptyStatement":
                continue
            if terminated:
                invalid = True
                continue
            if statement_type == "ExpressionStatement":
                expression = statement.get("expression")
                if (
                    isinstance(expression, dict)
                    and expression.get("type") == "Literal"
                    and isinstance(expression.get("value"), str)
                ):
                    continue
                apply_expression(expression)
                continue
            if statement_type == "ReturnStatement":
                argument = statement.get("argument") or {}
                if argument.get("type") == "Identifier" and argument.get("name") == parameter_name:
                    returned_parameter = True
                    terminated = True
                else:
                    invalid = True
                continue
            invalid = True
        return assignments, invalid, returned_parameter, dynamic_mutation

    def _compiled_enum_entries(
        self,
        call: dict[str, Any],
    ) -> tuple[str, list[tuple[str, dict[str, Any], str]]]:
        cached = self._compiled_enum_cache.get(id(call))
        if cached is not None:
            return cached
        result = self._compiled_enum_entries_uncached(call)
        self._compiled_enum_cache[id(call)] = result
        return result

    @staticmethod
    def _minified_compiled_route_path(value: str) -> bool:
        return (
            value == "/"
            or value.startswith("#/")
            or (value.startswith("/") and not value.startswith("//"))
        )

    def _compiled_enum_entries_uncached(
        self,
        call: dict[str, Any],
    ) -> tuple[str, list[tuple[str, dict[str, Any], str]]]:
        invocation = self._compiled_enum_invocation(call)
        if invocation is None:
            return "", []
        callee, argument = invocation
        params = callee.get("params") or []
        if len(params) != 1:
            return "", []
        parameter = params[0] or {}
        if parameter.get("type") != "Identifier":
            return "", []
        parameter_name = parameter.get("name") or ""
        outer_name = self._compiled_enum_outer_name(argument)
        direct_parent = False
        if not outer_name and argument.get("type") == "ObjectExpression":
            outer_name = self._compiled_enum_parent_name(call)
            direct_parent = bool(outer_name)
        route_named = self._is_route_catalog_name(outer_name)
        semantic_named = self._is_semantic_route_enum_name(outer_name)
        minified_name = bool(outer_name and self._MINIFIED_COMPILER_BINDING.fullmatch(outer_name))
        if (
            not parameter_name
            or not outer_name
            or not (route_named or semantic_named or minified_name)
        ):
            return "", []

        assignments, invalid, returned_parameter, dynamic_mutation = self._compiled_enum_body(
            callee,
            str(parameter_name),
            route_named=route_named,
        )
        if (route_named or semantic_named) and dynamic_mutation:
            location = (call.get("loc") or {}).get("start", {})
            self._note_incomplete(
                "route_catalog_dynamic_mutation",
                declaration_name=outer_name,
                mutation_kind="compiler_iife",
                line=location.get("line", 0),
            )
            return "", []
        if direct_parent and (invalid or not returned_parameter):
            return "", []
        if not route_named and (invalid or len(assignments) < 2):
            return "", []
        entries = [
            (value, value_node, member) for member, (value, value_node) in assignments.items()
        ]
        return outer_name, entries

    def _catalog_compiler_binding(
        self,
        call: dict[str, Any],
        outer_name: str,
    ) -> tuple[int, str] | None:
        invocation = self._compiled_enum_invocation(call)
        argument = invocation[1] if invocation is not None else {}
        candidate: Any = None
        if isinstance(argument, dict) and argument.get("type") == "AssignmentExpression":
            candidate = argument.get("left")
        elif isinstance(argument, dict) and argument.get("type") == "LogicalExpression":
            candidate = argument.get("left")
        if (
            isinstance(candidate, dict)
            and candidate.get("type") == "Identifier"
            and candidate.get("name") == outer_name
        ):
            return self._route_binding(outer_name, candidate)
        current: dict[str, Any] = call
        parent = self._parent_node.get(id(current))
        while (
            isinstance(parent, dict)
            and parent.get("type")
            in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }
            and parent.get("expression") is current
        ):
            current = parent
            parent = self._parent_node.get(id(current))
        if isinstance(parent, dict) and parent.get("type") == "VariableDeclarator":
            ident = parent.get("id") or {}
            if ident.get("type") == "Identifier" and ident.get("name") == outer_name:
                return self._route_binding(outer_name, ident)
        return None

    def _catalog_reassigned_bindings(
        self,
        nodes: list[dict[str, Any]],
    ) -> set[tuple[int, str]]:
        written: set[tuple[int, str]] = set()
        for node in nodes:
            node_type = node.get("type")
            target: Any = None
            if node_type == "AssignmentExpression":
                target = node.get("left")
            elif node_type == "UpdateExpression":
                target = node.get("argument")
            if not isinstance(target, dict):
                continue
            for name in self._route_pattern_names(target):
                written.add(self._route_binding(name, target))
        return written

    def _catalog_effective_order(
        self,
        node: dict[str, Any],
    ) -> tuple[int, int]:
        source_order = self._node_order.get(id(node), self._final_snapshot_order)
        owner_id = self._catalog_execution_owner(node)
        owner = self._execution_owner_nodes.get(owner_id)
        if not isinstance(owner, dict):
            return source_order, source_order
        owner_type = owner.get("type")
        if owner_type in {"Program", "StaticBlock"}:
            return (
                self._node_order.get(id(owner), source_order)
                if owner_type == "StaticBlock"
                else source_order,
                source_order,
            )
        if owner_id in self._function_dynamic_invocations:
            return -1, source_order
        invocations = self._function_invocation_orders.get(owner_id, [])
        if invocations:
            return min(invocations), source_order
        return (
            self._final_snapshot_order + self._node_order.get(id(owner), source_order),
            source_order,
        )

    def _catalog_native_root(self, node: Any) -> str | None:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        if name in _ROUTE_NATIVE_ROOTS and self._route_scope_for(node).resolve(name) is None:
            return name
        binding = self._route_binding(name, node)
        alias = self._catalog_native_aliases.get(binding)
        if alias is None:
            return None
        root, declaration_order = alias
        return root if declaration_order < self._node_order.get(id(node), 0) else None

    def _catalog_native_target_alias_root(
        self,
        node: Any,
        resolving: set[tuple[int, str]] | None = None,
        depth: int = 0,
    ) -> str | None:
        if (
            not isinstance(node, dict)
            or node.get("type") != "Identifier"
            or depth > _MAX_ROUTE_STATIC_DEPTH
        ):
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._route_binding(name, node)
        resolving = set() if resolving is None else set(resolving)
        if binding in resolving or binding in self._ambiguous_bindings:
            return None
        resolving.add(binding)
        alias = self._catalog_native_target_aliases.get(binding)
        if alias is not None:
            root, declaration_order = alias
            if declaration_order < self._node_order.get(id(node), 0):
                return root
        read_order = self._read_order(node, None)
        version = self._latest_route_version(
            self._binding_versions.get(binding),
            read_order,
        )
        bound: Any
        if version is not None:
            if not version.exact or not isinstance(version.value, dict):
                return None
            bound = version.value
        else:
            bound = self._binding_nodes.get(binding)
            if not isinstance(bound, dict):
                return None
        current: Any = bound
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if not isinstance(current, dict):
            return None
        if (
            current.get("type") == "MemberExpression"
            and self._static_member_name(current) == "prototype"
        ):
            return self._catalog_native_root(current.get("object"))
        if current.get("type") == "Identifier":
            return self._catalog_native_target_alias_root(
                current,
                resolving,
                depth + 1,
            )
        return None

    def _catalog_native_mutation_target(
        self,
        node: Any,
    ) -> tuple[str, str] | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Identifier":
            root = self._catalog_native_root(node) or self._catalog_native_target_alias_root(node)
            return (root, _NATIVE_BINDING_MUTATION) if root is not None else None
        if node.get("type") != "MemberExpression":
            return None
        path = self._static_member_path(node)
        if (
            path is not None
            and len(path) == 3
            and path[0] in {"globalThis", "self", "window"}
            and path[1] in _ROUTE_NATIVE_ROOTS
            and self._route_scope_for(node).resolve(path[0]) is None
        ):
            return path[1], path[2]
        current: Any = node
        while isinstance(current, dict) and current.get("type") == "MemberExpression":
            current = current.get("object")
        root = self._catalog_native_root(current) or self._catalog_native_target_alias_root(current)
        if root is None:
            return None
        path = self._static_member_path(node)
        if path is None or len(path) != 2:
            return root, "*"
        return root, path[1]

    def _index_catalog_native_authority(
        self,
        nodes: list[dict[str, Any]],
        reassigned_bindings: set[tuple[int, str]],
    ) -> None:
        aliases: dict[tuple[int, str], tuple[str, int]] = {}
        alias_nodes: dict[tuple[int, str], dict[str, Any]] = {}
        self._catalog_native_aliases = aliases
        self._catalog_native_alias_candidates = {}
        self._catalog_integrity_alias_candidates = {}
        self._catalog_native_method_aliases = {}
        for node in nodes:
            if node.get("type") != "VariableDeclarator":
                continue
            declaration = self._parent_node.get(id(node)) or {}
            ident = node.get("id") or {}
            initializer = node.get("init")
            if (
                declaration.get("type") != "VariableDeclaration"
                or ident.get("type") != "Identifier"
                or not isinstance(initializer, dict)
                or initializer.get("type") != "Identifier"
            ):
                continue
            name = ident.get("name")
            if not isinstance(name, str):
                continue
            binding = self._route_binding(name, ident)
            root = self._catalog_native_root(initializer)
            initializer_name = initializer.get("name")
            inherited_candidate = (
                self._catalog_native_alias_candidates.get(
                    self._route_binding(initializer_name, initializer)
                )
                if isinstance(initializer_name, str)
                else None
            )
            candidate_root = (
                root
                if root is not None
                else inherited_candidate
                if inherited_candidate is not None
                else initializer_name
                if initializer_name in _ROUTE_NATIVE_ROOTS
                else None
            )
            if candidate_root is None:
                continue
            self._catalog_native_alias_candidates[binding] = candidate_root
            if (
                declaration.get("kind") != "const"
                or binding in reassigned_bindings
                or binding in self._ambiguous_bindings
                or root is None
            ):
                continue
            aliases[binding] = (
                root,
                self._node_order.get(id(node), 0),
            )
            alias_nodes[binding] = initializer

        target_aliases: dict[tuple[int, str], tuple[str, int]] = {}
        self._catalog_native_target_aliases = target_aliases
        for node in nodes:
            if node.get("type") != "VariableDeclarator":
                continue
            declaration = self._parent_node.get(id(node)) or {}
            ident = node.get("id") or {}
            initializer = node.get("init")
            if (
                declaration.get("type") != "VariableDeclaration"
                or declaration.get("kind") != "const"
                or ident.get("type") != "Identifier"
                or not isinstance(initializer, dict)
                or initializer.get("type") != "MemberExpression"
                or self._static_member_name(initializer) != "prototype"
            ):
                continue
            name = ident.get("name")
            if not isinstance(name, str):
                continue
            binding = self._route_binding(name, ident)
            root = self._catalog_native_root(initializer.get("object"))
            if (
                root is None
                or binding in reassigned_bindings
                or binding in self._ambiguous_bindings
            ):
                continue
            target_aliases[binding] = (
                root,
                self._node_order.get(id(node), 0),
            )

        mutations: dict[tuple[str, str], list[tuple[int, int]]] = {}
        self._catalog_native_mutations = mutations

        def record(root: str, member: str, node: dict[str, Any]) -> None:
            mutations.setdefault((root, member or "*"), []).append(
                self._catalog_effective_order(node)
            )

        for node in nodes:
            node_type = node.get("type")
            target: Any = None
            if node_type == "AssignmentExpression":
                target = node.get("left")
            elif node_type == "UpdateExpression":
                target = node.get("argument")
            elif node_type == "UnaryExpression" and node.get("operator") == "delete":
                target = node.get("argument")
            if isinstance(target, dict):
                native_target = self._catalog_native_mutation_target(target)
                if native_target is not None:
                    record(*native_target, node)

            if node_type != "CallExpression":
                continue
            callee = node.get("callee") or {}
            if callee.get("type") != "MemberExpression":
                for argument in node.get("arguments") or []:
                    native_target = self._catalog_native_mutation_target(argument)
                    if native_target is not None:
                        record(native_target[0], "*", node)
                continue
            caller_root = self._catalog_native_root(callee.get("object"))
            operation = self._static_member_name(callee)
            arguments = node.get("arguments") or []
            if (
                caller_root == "Object"
                and operation in {"assign", "defineProperties", "defineProperty"}
                and arguments
            ):
                target = self._catalog_native_mutation_target(arguments[0])
                if target is None:
                    continue
                target_root, target_member = target
                if operation == "defineProperty" and len(arguments) >= 2:
                    member = (
                        self._resolve_static_string(arguments[1]) or "*"
                        if target_member == _NATIVE_BINDING_MUTATION
                        else "*"
                    )
                    record(target_root, member, node)
                elif operation == "defineProperties" and len(arguments) >= 2:
                    descriptors = self._resolve_node(arguments[1])
                    if (
                        target_member == _NATIVE_BINDING_MUTATION
                        and isinstance(descriptors, dict)
                        and descriptors.get("type") == "ObjectExpression"
                    ):
                        for prop in descriptors.get("properties") or []:
                            member = (
                                self._static_property_name(prop) if isinstance(prop, dict) else ""
                            )
                            record(target_root, member, node)
                    else:
                        record(target_root, "*", node)
                else:
                    source = self._resolve_node(arguments[1]) if len(arguments) >= 2 else None
                    if (
                        target_member == _NATIVE_BINDING_MUTATION
                        and isinstance(source, dict)
                        and source.get("type") == "ObjectExpression"
                    ):
                        for prop in source.get("properties") or []:
                            member = (
                                self._static_property_name(prop) if isinstance(prop, dict) else ""
                            )
                            record(target_root, member, node)
                    else:
                        record(target_root, "*", node)
                continue
            if caller_root == "Reflect" and operation in {"set", "deleteProperty"} and arguments:
                target = self._catalog_native_mutation_target(arguments[0])
                if target is not None:
                    target_root, target_member = target
                    reflected_member = (
                        self._resolve_static_string(arguments[1])
                        if target_member == _NATIVE_BINDING_MUTATION and len(arguments) >= 2
                        else None
                    )
                    record(target_root, reflected_member or "*", node)
                continue
            for argument in arguments:
                native_target = self._catalog_native_mutation_target(argument)
                if native_target is not None:
                    record(native_target[0], "*", node)

        for events in mutations.values():
            events.sort()

        for binding, (root, _declaration_order) in tuple(aliases.items()):
            initializer = alias_nodes[binding]
            capture_order = self._catalog_effective_order(initializer)
            if any(
                event < capture_order
                for event in mutations.get((root, _NATIVE_BINDING_MUTATION), ())
            ):
                aliases.pop(binding, None)

        for node in nodes:
            if node.get("type") != "VariableDeclarator":
                continue
            declaration = self._parent_node.get(id(node)) or {}
            ident = node.get("id") or {}
            initializer = node.get("init")
            current = initializer
            while isinstance(current, dict) and current.get("type") in {
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                current = current.get("expression")
            if (
                declaration.get("type") != "VariableDeclaration"
                or ident.get("type") != "Identifier"
                or not isinstance(current, dict)
            ):
                continue
            name = ident.get("name")
            if not isinstance(name, str):
                continue
            binding = self._route_binding(name, ident)
            if current.get("type") == "Identifier":
                source_name = current.get("name")
                if not isinstance(source_name, str):
                    continue
                source_binding = self._route_binding(source_name, current)
                alias_operation = self._catalog_integrity_alias_candidates.get(source_binding)
                if alias_operation is None:
                    continue
                self._catalog_integrity_alias_candidates[binding] = alias_operation
                source_alias = self._catalog_native_method_aliases.get(source_binding)
                capture_order = self._catalog_effective_order(current)
                if (
                    declaration.get("kind") != "const"
                    or binding in reassigned_bindings
                    or binding in self._ambiguous_bindings
                    or source_alias is None
                    or source_alias[1] != alias_operation
                    or source_alias[2] >= capture_order
                ):
                    continue
                self._catalog_native_method_aliases[binding] = (
                    source_alias[0],
                    alias_operation,
                    capture_order,
                )
                continue
            if current.get("type") != "MemberExpression":
                continue
            operation = self._static_member_name(current)
            owner = current.get("object")
            native_root = self._catalog_native_root(owner)
            candidate_root = native_root or self._catalog_native_alias_candidate_root(owner)
            syntactic_object = bool(
                isinstance(owner, dict)
                and owner.get("type") == "Identifier"
                and owner.get("name") == "Object"
            )
            if operation not in _OBJECT_METHOD_ALIASES or (
                candidate_root != "Object" and not syntactic_object
            ):
                continue
            if operation in _INTEGRITY_OPERATIONS:
                self._catalog_integrity_alias_candidates[binding] = operation
            if (
                declaration.get("kind") != "const"
                or binding in reassigned_bindings
                or binding in self._ambiguous_bindings
                or native_root != "Object"
                or not self._catalog_native_member_stable(
                    current,
                    "Object",
                    operation,
                    include_binding=not self._catalog_native_owner_is_alias(owner),
                )
            ):
                continue
            self._catalog_native_method_aliases[binding] = (
                "Object",
                operation,
                self._catalog_effective_order(current),
            )

        for node in nodes:
            if node.get("type") != "VariableDeclarator":
                continue
            declaration = self._parent_node.get(id(node)) or {}
            pattern = node.get("id") or {}
            initializer = node.get("init")
            if (
                declaration.get("type") != "VariableDeclaration"
                or pattern.get("type") != "ObjectPattern"
                or not isinstance(initializer, dict)
                or initializer.get("type") != "Identifier"
            ):
                continue
            native_root = self._catalog_native_root(initializer)
            initializer_name = initializer.get("name")
            candidate_root = (
                native_root
                or self._catalog_native_alias_candidate_root(initializer)
                or (initializer_name if initializer_name in _ROUTE_NATIVE_ROOTS else None)
            )
            if candidate_root != "Object":
                continue
            for prop in pattern.get("properties") or []:
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                    or prop.get("kind") not in {None, "init"}
                    or prop.get("computed") is True
                    or prop.get("method") is True
                ):
                    continue
                operation = self._extract_property_name(prop.get("key") or {})
                local = prop.get("value")
                if (
                    operation not in _INTEGRITY_OPERATIONS
                    or not isinstance(local, dict)
                    or local.get("type") != "Identifier"
                ):
                    continue
                name = local.get("name")
                if not isinstance(name, str):
                    continue
                binding = self._route_binding(name, local)
                self._catalog_integrity_alias_candidates[binding] = operation
                if (
                    declaration.get("kind") != "const"
                    or binding in reassigned_bindings
                    or binding in self._ambiguous_bindings
                    or native_root != "Object"
                    or not self._catalog_native_member_stable(
                        node,
                        "Object",
                        operation,
                        include_binding=not self._catalog_native_owner_is_alias(initializer),
                    )
                ):
                    continue
                self._catalog_native_method_aliases[binding] = (
                    "Object",
                    operation,
                    self._catalog_effective_order(node),
                )

        descriptor_aliases: dict[
            tuple[int, str],
            tuple[str, str, tuple[int, int]],
        ] = {}
        self._catalog_native_descriptor_aliases = descriptor_aliases
        for node in nodes:
            if node.get("type") != "VariableDeclarator":
                continue
            declaration = self._parent_node.get(id(node)) or {}
            ident = node.get("id") or {}
            initializer = node.get("init") or {}
            callee = initializer.get("callee") or {}
            arguments = initializer.get("arguments") or []
            if (
                declaration.get("type") != "VariableDeclaration"
                or declaration.get("kind") != "const"
                or ident.get("type") != "Identifier"
                or initializer.get("type") != "CallExpression"
                or callee.get("type") != "MemberExpression"
                or self._catalog_native_root(callee.get("object")) != "Object"
                or self._static_member_name(callee) != "getOwnPropertyDescriptor"
                or len(arguments) != 2
            ):
                continue
            name = ident.get("name")
            target = self._catalog_native_mutation_target(arguments[0])
            descriptor_member = self._resolve_static_string(
                arguments[1],
                evaluation_order=self._read_order(initializer, None),
            )
            if (
                not isinstance(name, str)
                or target is None
                or target[1] != _NATIVE_BINDING_MUTATION
                or not descriptor_member
            ):
                continue
            binding = self._route_binding(name, ident)
            if (
                binding in reassigned_bindings
                or binding in self._ambiguous_bindings
                or not self._catalog_native_member_stable(
                    initializer,
                    target[0],
                    descriptor_member,
                )
            ):
                continue
            descriptor_aliases[binding] = (
                target[0],
                descriptor_member,
                self._catalog_effective_order(initializer),
            )

        restores: dict[tuple[str, str], list[tuple[int, int]]] = {}
        self._catalog_native_restores = restores

        def record_restore(root: str, member: str, node: dict[str, Any]) -> None:
            restores.setdefault((root, member), []).append(self._catalog_effective_order(node))

        for node in nodes:
            if node.get("type") == "AssignmentExpression" and node.get("operator") == "=":
                target = self._catalog_native_mutation_target(node.get("left"))
                right = node.get("right") or {}
                name = right.get("name") if right.get("type") == "Identifier" else None
                alias = (
                    self._catalog_native_method_aliases.get(self._route_binding(name, right))
                    if isinstance(name, str)
                    else None
                )
                if (
                    target is not None
                    and target[1] != _NATIVE_BINDING_MUTATION
                    and alias is not None
                    and alias[0] == target[0]
                    and alias[1] == target[1]
                    and alias[2] < self._catalog_effective_order(node)
                ):
                    record_restore(target[0], target[1], node)
                continue
            if node.get("type") != "CallExpression":
                continue
            callee = node.get("callee") or {}
            arguments = node.get("arguments") or []
            if (
                callee.get("type") != "MemberExpression"
                or self._catalog_native_root(callee.get("object")) != "Object"
                or self._static_member_name(callee) != "defineProperty"
                or len(arguments) != 3
            ):
                continue
            target = self._catalog_native_mutation_target(arguments[0])
            restore_member = self._resolve_static_string(
                arguments[1],
                evaluation_order=self._read_order(node, None),
            )
            descriptor = arguments[2]
            descriptor_name = (
                descriptor.get("name")
                if isinstance(descriptor, dict) and descriptor.get("type") == "Identifier"
                else None
            )
            alias = (
                descriptor_aliases.get(self._route_binding(descriptor_name, descriptor))
                if isinstance(descriptor_name, str)
                else None
            )
            if (
                target is not None
                and target[1] == _NATIVE_BINDING_MUTATION
                and restore_member
                and alias is not None
                and alias[0] == target[0]
                and alias[1] == restore_member
                and alias[2] < self._catalog_effective_order(node)
            ):
                record_restore(target[0], restore_member, node)

        for events in restores.values():
            events.sort()

        container_effects: dict[
            tuple[int, str],
            list[tuple[tuple[int, int], dict[str, Any]]],
        ] = {}
        self._catalog_container_effects = container_effects

        def container_binding(reference: Any) -> tuple[int, str] | None:
            current = reference
            while isinstance(current, dict) and current.get("type") in {
                "MemberExpression",
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
            }:
                current = (
                    current.get("object")
                    if current.get("type") == "MemberExpression"
                    else current.get("expression")
                )
            if not isinstance(current, dict) or current.get("type") != "Identifier":
                return None
            name = current.get("name")
            return self._route_binding(name, current) if isinstance(name, str) else None

        def record_container_effect(reference: Any, source_node: dict[str, Any]) -> None:
            binding = container_binding(reference)
            if binding is None:
                return
            container_effects.setdefault(binding, []).append(
                (self._catalog_effective_order(source_node), source_node)
            )

        for node in nodes:
            node_type = node.get("type")
            effect_target: Any = None
            if node_type == "AssignmentExpression":
                effect_target = node.get("left")
            elif node_type == "UpdateExpression":
                effect_target = node.get("argument")
            elif node_type == "UnaryExpression" and node.get("operator") == "delete":
                effect_target = node.get("argument")
            if isinstance(effect_target, dict) and effect_target.get("type") == "MemberExpression":
                record_container_effect(effect_target, node)

            if node_type == "CallExpression":
                callee = node.get("callee") or {}
                native_read = self._catalog_native_call(
                    node,
                    root="Object",
                    operations={"entries", "values"},
                ) in {"entries", "values"}
                native_concat = bool(
                    callee.get("type") == "MemberExpression"
                    and self._static_member_name(callee) == "concat"
                    and self._route_scope_for(node).resolve("Array") is None
                    and self._catalog_native_member_stable(
                        node,
                        "Array",
                        "concat",
                    )
                )
                if native_read or native_concat:
                    continue
                if callee.get("type") == "MemberExpression":
                    record_container_effect(callee.get("object"), node)
                for argument in node.get("arguments", []) or []:
                    record_container_effect(argument, node)
                continue

            if node_type != "NewExpression":
                continue
            native_collection = self._catalog_native_constructor(
                node,
                "Set",
                prototype_member="add",
            ) or self._catalog_native_constructor(
                node,
                "Map",
                prototype_member="set",
            )
            if not native_collection:
                for argument in node.get("arguments", []) or []:
                    record_container_effect(argument, node)

        for container_events in container_effects.values():
            container_events.sort(key=lambda item: item[0])

    def _catalog_native_owner_is_alias(self, node: Any) -> bool:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name")
        return bool(
            isinstance(name, str)
            and self._route_binding(name, node) in self._catalog_native_aliases
        )

    def _catalog_native_alias_candidate_root(self, node: Any) -> str | None:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        return self._catalog_native_alias_candidates.get(self._route_binding(name, node))

    def _catalog_native_member_stable(
        self,
        node: dict[str, Any],
        root: str,
        member: str,
        *,
        include_binding: bool = True,
    ) -> bool:
        before = self._catalog_effective_order(node)
        keys = [(root, "*"), (root, member)]
        if include_binding:
            keys.append((root, _NATIVE_BINDING_MUTATION))
        timeline = [
            (event, 0, False)
            for key in keys
            for event in self._catalog_native_mutations.get(key, ())
            if event < before
        ]
        timeline.extend(
            (event, 1, True)
            for event in self._catalog_native_restores.get((root, member), ())
            if event < before
        )
        return max(timeline, default=((0, 0), -1, True))[2]

    def _catalog_native_call(
        self,
        call: dict[str, Any],
        *,
        root: str,
        operations: set[str],
    ) -> str | None:
        callee = call.get("callee") or {}
        if callee.get("type") == "Identifier":
            name = callee.get("name")
            if not isinstance(name, str):
                return None
            alias = self._catalog_native_method_aliases.get(self._route_binding(name, callee))
            if alias is None:
                return None
            alias_root, operation, capture_order = alias
            if (
                alias_root != root
                or operation not in operations
                or capture_order >= self._catalog_effective_order(call)
            ):
                return None
            return operation
        if callee.get("type") != "MemberExpression":
            return None
        if self._catalog_native_root(callee.get("object")) != root:
            return None
        operation = self._static_member_name(callee)
        if operation not in operations or not self._catalog_native_member_stable(
            call,
            root,
            operation,
            include_binding=not self._catalog_native_owner_is_alias(callee.get("object")),
        ):
            return None
        return operation

    def _catalog_integrity_candidate_operation(
        self,
        call: dict[str, Any],
    ) -> str | None:
        callee = call.get("callee") or {}
        if callee.get("type") == "MemberExpression":
            operation = self._static_member_name(callee)
            owner = callee.get("object")
            if operation not in _INTEGRITY_OPERATIONS:
                return None
            if self._catalog_native_root(owner) == "Object":
                return operation
            if self._catalog_native_alias_candidate_root(owner) == "Object":
                return operation
            if (
                isinstance(owner, dict)
                and owner.get("type") == "Identifier"
                and owner.get("name") == "Object"
            ):
                return operation
            return None
        if callee.get("type") != "Identifier":
            return None
        name = callee.get("name")
        if not isinstance(name, str):
            return None
        return self._catalog_integrity_alias_candidates.get(self._route_binding(name, callee))

    def _catalog_native_integrity_operation(
        self,
        call: dict[str, Any],
    ) -> str | None:
        callee = call.get("callee") or {}
        if callee.get("type") == "MemberExpression":
            return self._catalog_native_call(
                call,
                root="Object",
                operations=_INTEGRITY_OPERATIONS,
            )
        if callee.get("type") != "Identifier":
            return None
        name = callee.get("name")
        if not isinstance(name, str):
            return None
        alias = self._catalog_native_method_aliases.get(self._route_binding(name, callee))
        if alias is None:
            return None
        root, operation, capture_order = alias
        if root != "Object" or capture_order >= self._catalog_effective_order(call):
            return None
        return operation

    def _invalidate_catalog_mutation(
        self,
        state: _RouteCatalogState,
        source_node: dict[str, Any],
        mutation_kind: str,
    ) -> None:
        state.members.clear()
        state.member_configurable.clear()
        state.member_writable.clear()
        state.sequence_like = False
        state.sequence_members.clear()
        state.whole_state = "unknown"
        if state.semantic_object:
            state.semantic_admitted = False
        self._note_catalog_dynamic(state, source_node, mutation_kind)

    def _catalog_plain_object_reference_binding(
        self,
        node: Any,
    ) -> tuple[int, str] | None:
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if not isinstance(current, dict) or current.get("type") != "Identifier":
            return None
        name = current.get("name")
        return self._route_binding(name, current) if isinstance(name, str) else None

    def _catalog_apply_plain_object_descriptor(
        self,
        current: _RoutePropertyDescriptor | None,
        parsed: _RoutePropertyDescriptor,
        *,
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, _RoutePropertyDescriptor | None]:
        exists = current is not None
        current_kind = current.kind if current is not None else "data"
        descriptor_selects_kind = bool(
            parsed.value_present
            or parsed.writable is not None
            or parsed.getter_present
            or parsed.setter_present
        )
        effective_kind = parsed.kind if not exists or descriptor_selects_kind else current_kind
        current_configurable = bool(current.configurable) if current is not None else False
        current_enumerable = bool(current.enumerable) if current is not None else False
        current_writable = bool(current.writable) if current is not None else False
        if current is not None and not current_configurable:
            if parsed.configurable is True:
                return "abrupt", None
            if parsed.enumerable is not None and parsed.enumerable != current_enumerable:
                return "abrupt", None
            if effective_kind != current_kind:
                return "abrupt", None
            if current_kind == "data":
                if not current_writable and parsed.writable is True:
                    return "abrupt", None
                if (
                    not current_writable
                    and parsed.value_present
                    and not self._catalog_same_value(
                        current.value,
                        parsed.value,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    return "abrupt", None
            else:
                if parsed.getter_present and parsed.getter is not current.getter:
                    return "abrupt", None
                if parsed.setter_present and parsed.setter is not current.setter:
                    return "abrupt", None

        configurable = (
            bool(parsed.configurable)
            if parsed.configurable is not None
            else current_configurable
            if exists
            else False
        )
        enumerable = (
            bool(parsed.enumerable)
            if parsed.enumerable is not None
            else current_enumerable
            if exists
            else False
        )
        if effective_kind == "data":
            value: dict[str, Any] | None
            if parsed.value_present:
                value = parsed.value if parsed.value is not None else self._static_undefined_node()
            elif current is not None and current_kind == "data":
                value = current.value
            else:
                value = self._static_undefined_node()
            writable = (
                bool(parsed.writable)
                if parsed.writable is not None
                else current_writable
                if exists and current_kind == "data"
                else False
            )
            return (
                "normal",
                _RoutePropertyDescriptor(
                    kind="data",
                    value=value,
                    value_present=True,
                    writable=writable,
                    enumerable=enumerable,
                    configurable=configurable,
                ),
            )
        getter = (
            parsed.getter
            if parsed.getter_present
            else current.getter
            if current is not None and current_kind == "accessor"
            else None
        )
        setter = (
            parsed.setter
            if parsed.setter_present
            else current.setter
            if current is not None and current_kind == "accessor"
            else None
        )
        return (
            "normal",
            _RoutePropertyDescriptor(
                kind="accessor",
                getter=getter,
                getter_present=True,
                setter=setter,
                setter_present=True,
                writable=False,
                enumerable=enumerable,
                configurable=configurable,
            ),
        )

    def _catalog_state_from_plain_properties(
        self,
        properties: dict[str, _RoutePropertyDescriptor],
        *,
        declaration_name: str,
        execution_owner: int,
    ) -> _RouteCatalogState:
        state = _RouteCatalogState(
            (-1, declaration_name),
            declaration_name,
            execution_owner,
        )
        state.whole_state = "container"
        for member, descriptor in properties.items():
            state.member_configurable[member] = bool(descriptor.configurable)
            state.member_enumerable[member] = bool(descriptor.enumerable)
            state.member_getters[member] = descriptor.getter
            state.member_kinds[member] = descriptor.kind
            state.member_setters[member] = descriptor.setter
            state.member_writable[member] = bool(descriptor.writable)
            if descriptor.kind == "data":
                state.members[member] = (
                    descriptor.value
                    if descriptor.value is not None
                    else self._static_undefined_node()
                )
        return state

    def _catalog_sync_plain_properties_from_state(
        self,
        state: _RouteCatalogState,
        properties: dict[str, _RoutePropertyDescriptor],
        insertion_order: list[str],
    ) -> None:
        for member, kind in state.member_kinds.items():
            if member not in properties:
                insertion_order.append(member)
            properties[member] = _RoutePropertyDescriptor(
                kind=kind,
                value=state.members.get(member) if kind == "data" else None,
                value_present=kind == "data",
                getter=state.member_getters.get(member) if kind == "accessor" else None,
                getter_present=kind == "accessor",
                setter=state.member_setters.get(member) if kind == "accessor" else None,
                setter_present=kind == "accessor",
                writable=state.member_writable.get(member, False),
                enumerable=state.member_enumerable.get(member, False),
                configurable=state.member_configurable.get(member, False),
            )

    def _catalog_plain_object_properties(
        self,
        node: Any,
        evaluation_order: int,
        *,
        states: dict[tuple[int, str], _RouteCatalogState] | None = None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
        resolving: set[int] | None = None,
        effect_read_order: int | None = None,
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, list[tuple[str, _RoutePropertyDescriptor]]]:
        if not isinstance(node, dict):
            return "dynamic", []
        resolving = set() if resolving is None else set(resolving)
        if id(node) in resolving:
            return "dynamic", []
        resolving.add(id(node))
        binding = self._catalog_plain_object_reference_binding(node)
        base_order = -1
        current: Any = node
        if binding is not None:
            version = self._latest_route_version(
                self._binding_versions.get(binding),
                evaluation_order,
            )
            if version is None:
                return "dynamic", []
            if not version.exact:
                self._observe_dependency_dynamic(
                    binding,
                    version,
                    publish=report_dynamic_dependency,
                )
                return "dynamic", []
            if not isinstance(version.value, dict):
                return "dynamic", []
            current = version.value
            base_order = version.order
        current = self._resolve_node(
            current,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if (
            isinstance(current, dict)
            and current.get("type") == "CallExpression"
            and self._catalog_native_call(
                current,
                root="Object",
                operations={"defineProperties"},
            )
            == "defineProperties"
        ):
            arguments = current.get("arguments") or []
            if len(arguments) != 2 or not all(isinstance(argument, dict) for argument in arguments):
                return "dynamic", []
            target_status, target_properties = self._catalog_plain_object_properties(
                arguments[0],
                evaluation_order,
                states=states,
                aliases=aliases,
                resolving=resolving,
                effect_read_order=effect_read_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if target_status != "normal":
                return target_status, []
            descriptor_status, descriptors = self._catalog_define_properties_descriptors(
                arguments[1],
                evaluation_order,
                execution_id=id(current),
                states=states if states is not None else {},
                aliases=aliases if aliases is not None else {},
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if descriptor_status != "normal":
                return descriptor_status, []
            defined_properties = dict(target_properties)
            defined_order = [member for member, _descriptor in target_properties]
            for defined_member, descriptor in descriptors:
                status, updated = self._catalog_apply_plain_object_descriptor(
                    defined_properties.get(defined_member),
                    descriptor,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if status != "normal" or updated is None:
                    return status, []
                if defined_member not in defined_properties:
                    defined_order.append(defined_member)
                defined_properties[defined_member] = updated
            integer_members = sorted(
                (
                    (index, member)
                    for member in defined_order
                    if member in defined_properties
                    and (index := self._javascript_array_index(member)) is not None
                ),
                key=lambda item: item[0],
            )
            ordered_members = [member for _index, member in integer_members]
            ordered_members.extend(
                member
                for member in defined_order
                if member in defined_properties and self._javascript_array_index(member) is None
            )
            return "normal", [(member, defined_properties[member]) for member in ordered_members]
        if not isinstance(current, dict) or current.get("type") != "ObjectExpression":
            return "dynamic", []

        properties: dict[str, _RoutePropertyDescriptor] = {}
        insertion_order: list[str] = []
        for prop in current.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return "dynamic", []
            member = self._static_property_name_for_consumer(
                prop,
                evaluation_order=evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            value = prop.get("value")
            if not member or not isinstance(value, dict):
                return "dynamic", []
            if (
                member == "__proto__"
                and prop.get("kind") in {None, "init"}
                and prop.get("computed") is not True
            ):
                continue
            if member not in properties:
                insertion_order.append(member)
            kind = prop.get("kind")
            if kind in {None, "init", "method"}:
                properties[member] = _RoutePropertyDescriptor(
                    kind="data",
                    value=value,
                    value_present=True,
                    writable=True,
                    enumerable=True,
                    configurable=True,
                )
                continue
            if kind not in {"get", "set"}:
                return "dynamic", []
            accessor = self._resolve_node(
                value,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if not (
                isinstance(accessor, dict)
                and accessor.get("type") in {"ArrowFunctionExpression", "FunctionExpression"}
            ):
                return "dynamic", []
            previous = properties.get(member)
            getter = (
                accessor
                if kind == "get"
                else previous.getter
                if previous is not None and previous.kind == "accessor"
                else None
            )
            setter = (
                accessor
                if kind == "set"
                else previous.setter
                if previous is not None and previous.kind == "accessor"
                else None
            )
            properties[member] = _RoutePropertyDescriptor(
                kind="accessor",
                getter=getter,
                getter_present=True,
                setter=setter,
                setter_present=True,
                writable=False,
                enumerable=True,
                configurable=True,
            )

        if binding is not None:
            before = (
                (effect_read_order, effect_read_order)
                if effect_read_order is not None
                else self._catalog_effective_order(node)
            )
            base_effective_order = (base_order, base_order)
            for effect_order, effect in self._catalog_container_effects.get(binding, ()):
                if (
                    not (base_effective_order < effect_order < before)
                    or self._node_is_within(node, effect)
                    or self._catalog_node_is_unreachable(effect)
                ):
                    continue
                effect_type = effect.get("type")
                if effect_type == "AssignmentExpression":
                    left = effect.get("left")
                    if (
                        not isinstance(left, dict)
                        or left.get("type") != "MemberExpression"
                        or self._catalog_plain_object_reference_binding(
                            left.get("object"),
                        )
                        != binding
                    ):
                        continue
                    member = self._static_member_name(
                        left,
                        evaluation_order=self._node_order.get(id(effect), evaluation_order),
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    value = effect.get("right")
                    if (
                        not member
                        or effect.get("operator") != "="
                        or not self._route_write_is_direct(
                            effect,
                            self._catalog_execution_owner(effect),
                        )
                        or not isinstance(value, dict)
                    ):
                        return "dynamic", []
                    existing = properties.get(member)
                    if existing is not None and existing.kind == "accessor":
                        return "dynamic", []
                    if existing is None:
                        insertion_order.append(member)
                        existing = _RoutePropertyDescriptor(
                            kind="data",
                            value=value,
                            value_present=True,
                            writable=True,
                            enumerable=True,
                            configurable=True,
                        )
                    else:
                        existing = _RoutePropertyDescriptor(
                            kind="data",
                            value=value,
                            value_present=True,
                            writable=existing.writable,
                            enumerable=existing.enumerable,
                            configurable=existing.configurable,
                        )
                    properties[member] = existing
                    continue
                if effect_type == "UnaryExpression" and effect.get("operator") == "delete":
                    target = effect.get("argument")
                    if (
                        not isinstance(target, dict)
                        or target.get("type") != "MemberExpression"
                        or self._catalog_plain_object_reference_binding(
                            target.get("object"),
                        )
                        != binding
                    ):
                        continue
                    member = self._static_member_name(
                        target,
                        evaluation_order=self._node_order.get(id(effect), evaluation_order),
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if not member or not self._route_write_is_direct(
                        effect,
                        self._catalog_execution_owner(effect),
                    ):
                        return "dynamic", []
                    existing = properties.get(member)
                    if existing is None or existing.configurable is not False:
                        properties.pop(member, None)
                        if member in insertion_order:
                            insertion_order.remove(member)
                    continue
                if effect_type != "CallExpression":
                    continue
                arguments = effect.get("arguments") or []
                target_binding = (
                    self._catalog_plain_object_reference_binding(
                        arguments[0],
                    )
                    if arguments
                    else None
                )
                if target_binding != binding:
                    callee = effect.get("callee")
                    if not (
                        isinstance(callee, dict)
                        and callee.get("type") == "MemberExpression"
                        and self._catalog_plain_object_reference_binding(
                            callee.get("object"),
                        )
                        == binding
                    ):
                        continue
                    return "dynamic", []
                operation = self._catalog_native_call(
                    effect,
                    root="Object",
                    operations={"assign", "defineProperty"},
                )
                if operation == "assign":
                    if not arguments:
                        return "dynamic", []
                    target_state = self._catalog_state_from_plain_properties(
                        properties,
                        declaration_name="<plain-object-assign-effect>",
                        execution_owner=self._catalog_execution_owner(effect),
                    )
                    effect_abrupt = False
                    effect_evaluation_order = self._node_order.get(
                        id(effect),
                        evaluation_order,
                    )
                    for source_index, source in enumerate(arguments[1:]):
                        if not isinstance(source, dict):
                            return "dynamic", []
                        source_status, source_entries, source_facts = (
                            self._catalog_projection_source_entries(
                                source,
                                effect_evaluation_order,
                            )
                        )
                        self._observe_dependency_facts(
                            source_facts,
                            publish=report_dynamic_dependency,
                        )
                        if source_status == "abrupt":
                            effect_abrupt = True
                            break
                        if source_status != "normal":
                            return source_status, []
                        source_property_status, source_properties = (
                            self._catalog_plain_object_properties(
                                source,
                                effect_evaluation_order,
                                states=states,
                                aliases=aliases,
                                resolving=resolving,
                                report_dynamic_dependency=report_dynamic_dependency,
                            )
                        )
                        source_receiver = (
                            self._catalog_state_from_plain_properties(
                                dict(source_properties),
                                declaration_name="<plain-object-assign-source>",
                                execution_owner=self._catalog_execution_owner(effect),
                            )
                            if source_property_status == "normal"
                            else None
                        )
                        for source_member, entry_kind, entry_node in source_entries:
                            if entry_kind == "getter":
                                getter_status, getter_value = self._catalog_accessor_result_once(
                                    (
                                        "plain_object_assign_get",
                                        id(effect),
                                        source_index,
                                        source_member,
                                    ),
                                    entry_node,
                                    receiver_state=source_receiver,
                                    states=states,
                                    aliases=aliases,
                                    report_dynamic_dependency=report_dynamic_dependency,
                                )
                                if getter_status == "abrupt":
                                    effect_abrupt = True
                                    break
                                if getter_status != "normal" or getter_value is None:
                                    return "dynamic", []
                                value_node = getter_value
                            else:
                                value_node = entry_node
                            projected = self._catalog_project_exact_value(
                                value_node,
                                effect_evaluation_order,
                            )
                            self._observe_dependency_facts(
                                projected.facts,
                                publish=report_dynamic_dependency,
                            )
                            if projected.status == "abrupt":
                                effect_abrupt = True
                                break
                            if projected.status != "exact" or projected.value is None:
                                return "dynamic", []
                            write_status = self._catalog_assign_member(
                                target_state,
                                source_member,
                                projected.value,
                                states=states if states is not None else {},
                                aliases=aliases if aliases is not None else {},
                                execution_key=(
                                    "plain_object_assign_set",
                                    id(effect),
                                    source_index,
                                    source_member,
                                ),
                            )
                            if write_status == "abrupt":
                                effect_abrupt = True
                                break
                            if write_status != "normal":
                                return write_status, []
                            self._catalog_sync_plain_properties_from_state(
                                target_state,
                                properties,
                                insertion_order,
                            )
                        if effect_abrupt:
                            break
                    if effect_abrupt:
                        break
                    continue
                if operation != "defineProperty" or len(arguments) != 3:
                    return "dynamic", []
                property_member = self._resolve_static_string(
                    arguments[1],
                    evaluation_order=self._node_order.get(id(effect), evaluation_order),
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if not property_member:
                    return "dynamic", []
                parsed = self._catalog_property_descriptor(
                    arguments[2],
                    self._node_order.get(id(effect), evaluation_order),
                    execution_key=(
                        "plain_object_define_property",
                        id(effect),
                        property_member,
                    ),
                    states=states,
                    aliases=aliases,
                    resolving=resolving,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if parsed is _ABRUPT_DESCRIPTOR:
                    return "abrupt", []
                if not isinstance(parsed, _RoutePropertyDescriptor):
                    return "dynamic", []
                status, updated = self._catalog_apply_plain_object_descriptor(
                    properties.get(property_member),
                    parsed,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if status != "normal" or updated is None:
                    return status, []
                if property_member not in properties:
                    insertion_order.append(property_member)
                properties[property_member] = updated

            for member, version in self._catalog_visible_member_versions(
                binding,
                after_order=base_order,
                read_order=evaluation_order,
            ):
                if not version.kind.startswith("invoked_"):
                    continue
                if member == "*" or not version.exact:
                    return "dynamic", []
                if version.kind == "invoked_member_delete":
                    existing = properties.get(member)
                    if existing is None or existing.configurable is not False:
                        properties.pop(member, None)
                        if member in insertion_order:
                            insertion_order.remove(member)
                    continue
                if not isinstance(version.value, dict):
                    return "dynamic", []
                effective_value = version.value
                source_value = version.source.get("right")
                if (
                    isinstance(source_value, dict)
                    and self._catalog_value_is_exact(
                        source_value,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    and self._resolve_static_string(
                        source_value,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    == self._resolve_static_string(
                        version.value,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    effective_value = source_value
                existing = properties.get(member)
                if existing is not None and existing.kind == "accessor":
                    return "dynamic", []
                if existing is None:
                    insertion_order.append(member)
                properties[member] = _RoutePropertyDescriptor(
                    kind="data",
                    value=effective_value,
                    value_present=True,
                    writable=existing.writable if existing is not None else True,
                    enumerable=existing.enumerable if existing is not None else True,
                    configurable=existing.configurable if existing is not None else True,
                )

        integer_members = sorted(
            (
                (index, member)
                for member in insertion_order
                if member in properties
                and (index := self._javascript_array_index(member)) is not None
            ),
            key=lambda item: item[0],
        )
        ordered_members = [member for _index, member in integer_members]
        ordered_members.extend(
            member
            for member in insertion_order
            if member in properties and self._javascript_array_index(member) is None
        )
        return "normal", [(member, properties[member]) for member in ordered_members]

    def _catalog_charge_descriptor_field_work(
        self,
        descriptor: Any,
        evaluation_order: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        current = descriptor
        if isinstance(current, dict) and current.get("type") == "Identifier":
            name = current.get("name")
            if not isinstance(name, str):
                return True
            binding = self._route_binding(name, current)
            version = self._latest_route_version(
                self._binding_versions.get(binding),
                evaluation_order,
            )
            if version is None:
                return True
            if not version.exact:
                self._observe_dependency_dynamic(
                    binding,
                    version,
                    publish=report_dynamic_dependency,
                )
                return True
            if not isinstance(version.value, dict):
                return True
            current = version.value
        current = self._resolve_node(
            current,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(current, dict) or current.get("type") != "ObjectExpression":
            return True
        for prop in current.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                continue
            occurrence = id(prop)
            if occurrence in self._catalog_descriptor_field_work_charged:
                continue
            if self._active_catalog_work_state is not None:
                self._catalog_pending_atomic_work_state = self._active_catalog_work_state
            if not self._spend_static_work():
                return False
            self._catalog_descriptor_field_work_charged.add(occurrence)
        return True

    def _catalog_property_descriptor(
        self,
        descriptor: Any,
        evaluation_order: int | None = None,
        *,
        execution_key: tuple[object, ...] = (),
        states: dict[tuple[int, str], _RouteCatalogState] | None = None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
        resolving: set[int] | None = None,
        report_dynamic_dependency: bool = False,
    ) -> _RoutePropertyDescriptor | object | None:
        evidence = self._begin_catalog_local_evidence()
        try:
            result = self._catalog_property_descriptor_impl(
                descriptor,
                evaluation_order,
                execution_key=execution_key,
                states=states,
                aliases=aliases,
                resolving=resolving,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        except BaseException:
            self._finish_catalog_local_evidence(evidence, selected=False)
            raise
        facts = tuple(dict.fromkeys(evidence.facts))
        if isinstance(result, _RoutePropertyDescriptor):
            result.dependency_facts = facts
            result.provenance = tuple(
                ("descriptor", id(descriptor), self._read_order(descriptor, evaluation_order))
                for _fact in facts
            )
        self._finish_catalog_local_evidence(evidence, selected=True)
        return result

    def _catalog_property_descriptor_impl(
        self,
        descriptor: Any,
        evaluation_order: int | None = None,
        *,
        execution_key: tuple[object, ...] = (),
        states: dict[tuple[int, str], _RouteCatalogState] | None = None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
        resolving: set[int] | None = None,
        report_dynamic_dependency: bool = False,
    ) -> _RoutePropertyDescriptor | object | None:
        if evaluation_order is not None:
            if not self._catalog_charge_descriptor_field_work(
                descriptor,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                return None
            property_status, ordered_properties = self._catalog_plain_object_properties(
                descriptor,
                evaluation_order,
                states=states,
                aliases=aliases,
                resolving=resolving,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if property_status == "abrupt":
                return _ABRUPT_DESCRIPTOR
            if property_status != "normal":
                return None
        else:
            resolved = self._resolve_node(
                descriptor,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if not isinstance(resolved, dict) or resolved.get("type") != "ObjectExpression":
                return None
            ordered_properties = []
            for prop in resolved.get("properties") or []:
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    return None
                name = self._static_property_name_for_consumer(
                    prop,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                value_node = prop.get("value")
                if not name or not isinstance(value_node, dict):
                    return None
                kind = prop.get("kind")
                if kind in {None, "init", "method"}:
                    property_descriptor = _RoutePropertyDescriptor(
                        kind="data",
                        value=value_node,
                        value_present=True,
                        writable=True,
                        enumerable=True,
                        configurable=True,
                    )
                elif kind in {"get", "set"}:
                    accessor = self._resolve_node(
                        value_node,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if not isinstance(accessor, dict):
                        return None
                    property_descriptor = _RoutePropertyDescriptor(
                        kind="accessor",
                        getter=accessor if kind == "get" else None,
                        getter_present=True,
                        setter=accessor if kind == "set" else None,
                        setter_present=True,
                        writable=False,
                        enumerable=True,
                        configurable=True,
                    )
                else:
                    return None
                ordered_properties.append((name, property_descriptor))
        values: dict[str, dict[str, Any]] = {}
        for name, property_descriptor in ordered_properties:
            if name not in {
                "configurable",
                "enumerable",
                "get",
                "set",
                "value",
                "writable",
            }:
                continue
            if property_descriptor.kind == "accessor":
                field_getter = property_descriptor.getter
                if field_getter is None or evaluation_order is None:
                    value_node = self._static_undefined_node()
                else:
                    getter_status, getter_value = self._catalog_accessor_result_once(
                        (
                            "descriptor_field_get",
                            id(descriptor),
                            *execution_key,
                            name,
                        ),
                        field_getter,
                        receiver_state=None,
                        states=states,
                        aliases=aliases,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if getter_status == "abrupt":
                        return _ABRUPT_DESCRIPTOR
                    if getter_status != "normal" or getter_value is None:
                        return None
                    value_node = getter_value
            else:
                value_node = property_descriptor.value
            if not isinstance(value_node, dict):
                return None
            values[name] = value_node
        accessor_present = "get" in values or "set" in values
        data_present = "value" in values or "writable" in values
        if accessor_present and data_present:
            return _ABRUPT_DESCRIPTOR
        value_node = values.get("value")
        if value_node is not None and not self._catalog_value_is_static_undefined(
            value_node,
            report_dynamic_dependency=report_dynamic_dependency,
        ):
            projected_value = self._catalog_project_exact_value(
                value_node,
                self._read_order(value_node, evaluation_order),
            )
            self._observe_dependency_facts(
                projected_value.facts,
                publish=report_dynamic_dependency,
            )
            if projected_value.status == "exact" and projected_value.value is not None:
                value_node = projected_value.value
                values["value"] = value_node
            elif not (
                projected_value.status == "unsupported"
                and self._catalog_value_is_exact(
                    value_node,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
            ):
                return None

        def optional_bool(name: str) -> bool | None | object:
            node = values.get(name)
            if node is None:
                return None
            resolved_value = self._resolve_node(
                node,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if (
                not isinstance(resolved_value, dict)
                or resolved_value.get("type") != "Literal"
                or not isinstance(resolved_value.get("value"), bool)
            ):
                return _DYNAMIC_DESCRIPTOR
            return bool(resolved_value["value"])

        writable = optional_bool("writable")
        configurable = optional_bool("configurable")
        enumerable = optional_bool("enumerable")
        if _DYNAMIC_DESCRIPTOR in {writable, configurable, enumerable}:
            return None
        getter_present = "get" in values
        setter_present = "set" in values
        getter: dict[str, Any] | None = None
        setter: dict[str, Any] | None = None
        for name in ("get", "set"):
            if name not in values:
                continue
            accessor = values[name]
            if self._catalog_value_is_static_undefined(
                accessor,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                continue
            resolved_accessor = self._resolve_node(
                accessor,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if not (
                isinstance(resolved_accessor, dict)
                and resolved_accessor.get("type")
                in {
                    "ArrowFunctionExpression",
                    "FunctionDeclaration",
                    "FunctionExpression",
                }
            ):
                return (
                    _ABRUPT_DESCRIPTOR
                    if self._catalog_value_is_exact(
                        accessor,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    else None
                )
            if name == "get":
                getter = resolved_accessor
            else:
                setter = resolved_accessor
        return _RoutePropertyDescriptor(
            kind="accessor" if accessor_present else "data",
            value=value_node,
            value_present=value_node is not None,
            getter=getter,
            getter_present=getter_present,
            setter=setter,
            setter_present=setter_present,
            writable=writable if isinstance(writable, bool) else None,
            enumerable=enumerable if isinstance(enumerable, bool) else None,
            configurable=configurable if isinstance(configurable, bool) else None,
        )

    def _catalog_data_descriptor(
        self,
        descriptor: Any,
    ) -> tuple[dict[str, Any] | None, bool | None, bool | None] | None:
        parsed = self._catalog_property_descriptor(descriptor)
        if not isinstance(parsed, _RoutePropertyDescriptor) or parsed.kind != "data":
            return None
        return parsed.value, parsed.writable, parsed.configurable

    def _catalog_value_is_static_undefined(
        self,
        node: Any,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        if node is _JS_UNDEFINED:
            return True
        if not isinstance(node, dict):
            return False
        current = self._resolve_node(
            node,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(current, dict):
            return False
        if current.get("type") == "Identifier" and current.get("name") == "undefined":
            return self._route_scope_for(current).resolve("undefined") is None
        return bool(
            current.get("type") == "UnaryExpression"
            and current.get("operator") == "void"
            and isinstance(current.get("argument"), dict)
            and self._catalog_value_is_exact(
                current.get("argument"),
                report_dynamic_dependency=report_dynamic_dependency,
            )
        )

    def _catalog_same_value(
        self,
        left: Any,
        right: Any,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        if self._catalog_value_is_static_undefined(
            left,
            report_dynamic_dependency=report_dynamic_dependency,
        ):
            return self._catalog_value_is_static_undefined(
                right,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        if self._catalog_value_is_static_undefined(
            right,
            report_dynamic_dependency=report_dynamic_dependency,
        ):
            return False
        left_value = self._resolve_node(
            left,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        right_value = self._resolve_node(
            right,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if left_value is right_value and isinstance(left_value, dict):
            return True
        if not isinstance(left_value, dict) or not isinstance(right_value, dict):
            return False
        if left_value.get("type") != "Literal" or right_value.get("type") != "Literal":
            return False
        left_literal = left_value.get("value")
        right_literal = right_value.get("value")
        left_number = isinstance(left_literal, (int, float)) and not isinstance(
            left_literal,
            bool,
        )
        right_number = isinstance(right_literal, (int, float)) and not isinstance(
            right_literal,
            bool,
        )
        if left_number or right_number:
            if not (left_number and right_number):
                return False
            if not isinstance(left_literal, (int, float)) or not isinstance(
                right_literal,
                (int, float),
            ):
                return False
            if math.isnan(float(left_literal)) and math.isnan(float(right_literal)):
                return True
            if left_literal == 0 and right_literal == 0:
                return math.copysign(1.0, float(left_literal)) == math.copysign(
                    1.0,
                    float(right_literal),
                )
            return bool(left_literal == right_literal)
        return bool(type(left_literal) is type(right_literal) and left_literal == right_literal)

    def _catalog_accessor_result(
        self,
        accessor: dict[str, Any],
        *,
        receiver_state: _RouteCatalogState | None,
        states: dict[tuple[int, str], _RouteCatalogState] | None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None,
        incoming_value: dict[str, Any] | None = None,
        allow_cross_owner_writes: bool = False,
        report_dynamic_dependency: bool = False,
        effect_targets: list[_RouteAccessorEffectTarget] | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        if accessor.get("async") is True or accessor.get("generator") is True:
            return "dynamic", None
        self._catalog_interpreted_callable_owners.add(id(accessor))
        parameters = [
            parameter
            for parameter in accessor.get("params", []) or []
            if isinstance(parameter, dict)
        ]
        parameter_name = (
            parameters[0].get("name")
            if len(parameters) == 1 and parameters[0].get("type") == "Identifier"
            else None
        )
        body = accessor.get("body")
        if not isinstance(body, dict):
            return "dynamic", None
        if body.get("type") != "BlockStatement":
            projected_body = self._catalog_project_exact_value(
                body,
                self._read_order(body, None),
            )
            self._observe_dependency_facts(
                projected_body.facts,
                publish=report_dynamic_dependency,
            )
            return (
                ("normal", projected_body.value)
                if projected_body.status == "exact" and projected_body.value is not None
                else ("dynamic", None)
            )
        statements = [
            statement for statement in body.get("body", []) or [] if isinstance(statement, dict)
        ]
        recorded_cross_owner_sources = (
            {
                id(version.source)
                for _binding, version in self._cross_owner_binding_versions.get(
                    id(accessor),
                    (),
                )
            }
            | {
                id(version.source)
                for _binding, _member, version in self._cross_owner_member_versions.get(
                    id(accessor),
                    (),
                )
            }
            if allow_cross_owner_writes
            else set()
        )
        returned: dict[str, Any] | None = None
        for statement in statements:
            if not self._spend_static_work():
                return "dynamic", None
            statement_type = statement.get("type")
            if statement_type == "EmptyStatement":
                continue
            if statement_type == "ExpressionStatement":
                expression = statement.get("expression")
                if (
                    not isinstance(expression, dict)
                    or expression.get("type") != "AssignmentExpression"
                    or expression.get("operator") != "="
                ):
                    return "dynamic", None
                left = expression.get("left")
                right = expression.get("right")
                if (
                    not isinstance(left, dict)
                    or left.get("type") != "MemberExpression"
                    or not isinstance(right, dict)
                ):
                    return "dynamic", None
                member = self._static_member_name(
                    left,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                owner = left.get("object")
                target_state: _RouteCatalogState | None = None
                target_kind: str | None = None
                target_binding: tuple[int, str] | None = None
                if isinstance(owner, dict) and owner.get("type") == "ThisExpression":
                    if accessor.get("type") == "ArrowFunctionExpression":
                        effective_right = (
                            incoming_value
                            if (
                                incoming_value is not None
                                and right.get("type") == "Identifier"
                                and right.get("name") == parameter_name
                            )
                            else right
                        )
                        if not isinstance(
                            effective_right,
                            dict,
                        ) or not self._catalog_value_is_exact(
                            effective_right,
                            report_dynamic_dependency=report_dynamic_dependency,
                        ):
                            return "dynamic", None
                        continue
                    target_state = receiver_state
                    target_kind = "receiver"
                elif states is not None and aliases is not None:
                    target_binding = self._catalog_set_receiver_binding(
                        owner,
                        states,
                        aliases,
                    )
                    target_state = (
                        states.get(target_binding) if target_binding is not None else None
                    )
                    target_kind = "state"
                if target_state is None or not member:
                    if id(expression) in recorded_cross_owner_sources:
                        continue
                    return "dynamic", None
                effective_right = (
                    incoming_value
                    if (
                        incoming_value is not None
                        and right.get("type") == "Identifier"
                        and right.get("name") == parameter_name
                    )
                    else right
                )
                if not isinstance(effective_right, dict) or not self._catalog_value_is_exact(
                    effective_right,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return "dynamic", None
                if target_state.integrity == "frozen":
                    return "abrupt", None
                if (
                    target_state.integrity in {"nonextensible", "sealed"}
                    and member not in target_state.members
                ):
                    return "abrupt", None
                if (
                    member in target_state.members
                    and target_state.member_kinds.get(member, "data") == "data"
                    and not target_state.member_writable.get(member, True)
                ):
                    return "abrupt", None
                if effect_targets is not None and target_kind is not None:
                    self._catalog_capture_accessor_effect_target(
                        effect_targets,
                        target_kind=target_kind,
                        binding=target_binding,
                        state=target_state,
                        member=member,
                    )
                target_state.members[member] = effective_right
                if member not in target_state.member_kinds:
                    target_state.member_kinds[member] = "data"
                    target_state.member_writable[member] = True
                    target_state.member_enumerable[member] = True
                    target_state.member_configurable[member] = True
                    target_state.member_getters[member] = None
                    target_state.member_setters[member] = None
                target_state.whole_state = "container"
                continue
            if statement_type == "ReturnStatement":
                argument = statement.get("argument")
                if argument is None:
                    return "normal", self._static_undefined_node()
                if self._catalog_value_is_static_undefined(
                    argument,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return "normal", self._static_undefined_node()
                if not isinstance(argument, dict):
                    return "dynamic", None
                effective_argument = argument
                if (
                    receiver_state is not None
                    and accessor.get("type") != "ArrowFunctionExpression"
                    and argument.get("type") == "MemberExpression"
                    and isinstance(argument.get("object"), dict)
                    and argument["object"].get("type") == "ThisExpression"
                ):
                    receiver_member = self._static_member_name(
                        argument,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if not receiver_member:
                        return "dynamic", None
                    if receiver_state.member_kinds.get(receiver_member) == "accessor":
                        return "dynamic", None
                    if effect_targets is not None:
                        self._catalog_capture_accessor_effect_target(
                            effect_targets,
                            target_kind="receiver",
                            binding=None,
                            state=receiver_state,
                            member=receiver_member,
                        )
                    effective_argument = receiver_state.members.get(
                        receiver_member,
                        self._static_undefined_node(),
                    )
                projected_return = self._catalog_project_exact_value(
                    effective_argument,
                    self._read_order(argument, None),
                )
                self._observe_dependency_facts(
                    projected_return.facts,
                    publish=report_dynamic_dependency,
                )
                projected_return_exact = bool(
                    projected_return.value is not None
                    and (
                        projected_return.status == "exact"
                        or (
                            projected_return.status == "unsupported"
                            and projected_return.value.get("type")
                            in {"ArrayExpression", "ObjectExpression"}
                            and self._catalog_value_is_exact(
                                projected_return.value,
                                report_dynamic_dependency=report_dynamic_dependency,
                            )
                        )
                    )
                )
                if not projected_return_exact:
                    return "dynamic", None
                returned = projected_return.value
                return "normal", returned
            if statement_type == "ThrowStatement":
                return "abrupt", None
            return "dynamic", None
        return (
            "normal",
            returned if returned is not None else self._static_undefined_node(),
        )

    @staticmethod
    def _catalog_state_effect_projection(
        state: _RouteCatalogState,
        tracked_members: tuple[str, ...],
    ) -> _RouteCatalogStateProjection:
        tracked_members = tuple(dict.fromkeys(tracked_members))
        return _RouteCatalogStateProjection(
            tracked_members=tracked_members,
            member_configurable=tuple(
                (member, state.member_configurable[member])
                for member in tracked_members
                if member in state.member_configurable
            ),
            member_enumerable=tuple(
                (member, state.member_enumerable[member])
                for member in tracked_members
                if member in state.member_enumerable
            ),
            member_getters=tuple(
                (member, state.member_getters[member])
                for member in tracked_members
                if member in state.member_getters
            ),
            member_kinds=tuple(
                (member, state.member_kinds[member])
                for member in tracked_members
                if member in state.member_kinds
            ),
            member_setters=tuple(
                (member, state.member_setters[member])
                for member in tracked_members
                if member in state.member_setters
            ),
            member_writable=tuple(
                (member, state.member_writable[member])
                for member in tracked_members
                if member in state.member_writable
            ),
            members=tuple(
                (member, state.members[member])
                for member in tracked_members
                if member in state.members
            ),
            whole_state=state.whole_state,
        )

    @staticmethod
    def _catalog_apply_state_effect_projection(
        state: _RouteCatalogState,
        projection: _RouteCatalogStateProjection,
    ) -> None:
        configurable = dict(projection.member_configurable)
        enumerable = dict(projection.member_enumerable)
        getters = dict(projection.member_getters)
        kinds = dict(projection.member_kinds)
        setters = dict(projection.member_setters)
        writable = dict(projection.member_writable)
        members = dict(projection.members)
        for member in projection.tracked_members:
            if member in configurable:
                state.member_configurable[member] = configurable[member]
            else:
                state.member_configurable.pop(member, None)
            if member in enumerable:
                state.member_enumerable[member] = enumerable[member]
            else:
                state.member_enumerable.pop(member, None)
            if member in getters:
                state.member_getters[member] = getters[member]
            else:
                state.member_getters.pop(member, None)
            if member in kinds:
                state.member_kinds[member] = kinds[member]
            else:
                state.member_kinds.pop(member, None)
            if member in setters:
                state.member_setters[member] = setters[member]
            else:
                state.member_setters.pop(member, None)
            if member in writable:
                state.member_writable[member] = writable[member]
            else:
                state.member_writable.pop(member, None)
            if member in members:
                state.members[member] = members[member]
            else:
                state.members.pop(member, None)
        state.whole_state = projection.whole_state

    @staticmethod
    def _catalog_clone_effect_state(state: _RouteCatalogState) -> _RouteCatalogState:
        clone = _RouteCatalogState(
            state.binding,
            state.declaration_name,
            state.execution_owner,
            framework=state.framework,
            kind=state.kind,
            confidence=state.confidence,
        )
        clone.member_configurable.update(state.member_configurable)
        clone.member_enumerable.update(state.member_enumerable)
        clone.member_getters.update(state.member_getters)
        clone.member_kinds.update(state.member_kinds)
        clone.member_setters.update(state.member_setters)
        clone.member_writable.update(state.member_writable)
        clone.members.update(state.members)
        clone.whole_state = state.whole_state
        return clone

    @staticmethod
    def _catalog_apply_full_effect_state(
        state: _RouteCatalogState,
        source: _RouteCatalogState,
    ) -> None:
        state.member_configurable.clear()
        state.member_configurable.update(source.member_configurable)
        state.member_enumerable.clear()
        state.member_enumerable.update(source.member_enumerable)
        state.member_getters.clear()
        state.member_getters.update(source.member_getters)
        state.member_kinds.clear()
        state.member_kinds.update(source.member_kinds)
        state.member_setters.clear()
        state.member_setters.update(source.member_setters)
        state.member_writable.clear()
        state.member_writable.update(source.member_writable)
        state.members.clear()
        state.members.update(source.members)
        state.whole_state = source.whole_state

    def _catalog_capture_accessor_effect_target(
        self,
        targets: list[_RouteAccessorEffectTarget],
        *,
        target_kind: str,
        binding: tuple[int, str] | None,
        state: _RouteCatalogState,
        member: str,
    ) -> None:
        for index, target in enumerate(targets):
            if target.state is not state:
                continue
            if member in target.before.tracked_members:
                return
            member_projection = self._catalog_state_effect_projection(
                state,
                (member,),
            )
            targets[index] = target._replace(
                before=_RouteCatalogStateProjection(
                    tracked_members=(*target.before.tracked_members, member),
                    member_configurable=(
                        *target.before.member_configurable,
                        *member_projection.member_configurable,
                    ),
                    member_enumerable=(
                        *target.before.member_enumerable,
                        *member_projection.member_enumerable,
                    ),
                    member_getters=(
                        *target.before.member_getters,
                        *member_projection.member_getters,
                    ),
                    member_kinds=(
                        *target.before.member_kinds,
                        *member_projection.member_kinds,
                    ),
                    member_setters=(
                        *target.before.member_setters,
                        *member_projection.member_setters,
                    ),
                    member_writable=(
                        *target.before.member_writable,
                        *member_projection.member_writable,
                    ),
                    members=(*target.before.members, *member_projection.members),
                    whole_state=target.before.whole_state,
                ),
            )
            return
        targets.append(
            _RouteAccessorEffectTarget(
                target_kind=target_kind,
                binding=binding,
                state=state,
                before=self._catalog_state_effect_projection(state, (member,)),
            )
        )

    def _catalog_replay_effect_state(
        self,
        binding: tuple[int, str],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]] | None,
    ) -> _RouteCatalogState | None:
        candidate = binding
        seen: set[tuple[int, str]] = set()
        while aliases is not None and candidate in aliases and candidate not in seen:
            seen.add(candidate)
            candidate = aliases[candidate]
        candidate = self._canonical_catalog_root_binding(candidate)
        while candidate in self._catalog_path_aliases and candidate not in seen:
            seen.add(candidate)
            candidate = self._catalog_path_aliases[candidate]
        return states.get(candidate) or states.get(binding)

    def _catalog_replay_accessor_effects(
        self,
        effect_keys: tuple[tuple[object, ...], ...],
        *,
        receiver_state: _RouteCatalogState | None,
        states: dict[tuple[int, str], _RouteCatalogState] | None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None,
    ) -> bool:
        expanded: list[
            tuple[
                tuple[object, ...],
                _RouteAccessorExecution | tuple[str, dict[str, Any] | None],
            ]
        ] = []
        active: set[tuple[object, ...]] = set()

        def expand(
            cache_key: tuple[object, ...],
            depth: int,
            *,
            child: bool,
        ) -> bool:
            if depth > _MAX_ROUTE_STATIC_DEPTH or cache_key in active:
                return False
            cached = self._catalog_accessor_execution_cache.get(cache_key)
            if cached is None:
                return False
            if isinstance(cached, _RouteAccessorExecution):
                if child and any(effect.target_kind != "state" for effect in cached.effects):
                    return False
                active.add(cache_key)
                for child_key in cached.accessor_effect_keys:
                    if not expand(child_key, depth + 1, child=True):
                        active.remove(cache_key)
                        return False
                active.remove(cache_key)
            expanded.append((cache_key, cached))
            return True

        for cache_key in effect_keys:
            if not expand(cache_key, 0, child=False):
                return False

        planned_targets: dict[
            int,
            tuple[_RouteCatalogState, _RouteCatalogState],
        ] = {}
        updated_records: dict[
            tuple[object, ...],
            _RouteAccessorExecution,
        ] = {}
        for cache_key, cached in expanded:
            if not isinstance(cached, _RouteAccessorExecution):
                continue
            updated = updated_records.get(cache_key, cached)
            updated_effects = list(updated.effects)
            record_changed = False
            for index, effect in enumerate(cached.effects):
                target: _RouteCatalogState | None
                if effect.target_kind == "receiver":
                    target = receiver_state
                elif (
                    effect.target_kind == "state"
                    and effect.binding is not None
                    and states is not None
                ):
                    target = self._catalog_replay_effect_state(
                        effect.binding,
                        states,
                        aliases,
                    )
                else:
                    target = None
                if target is None:
                    return False
                if target is effect.original_target or any(
                    target is applied for applied in effect.applied_targets
                ):
                    continue
                target_id = id(target)
                planned = planned_targets.get(target_id)
                virtual_target = (
                    planned[1] if planned is not None else self._catalog_clone_effect_state(target)
                )
                current_projection = self._catalog_state_effect_projection(
                    virtual_target,
                    effect.before.tracked_members,
                )
                if current_projection == effect.before:
                    self._catalog_apply_state_effect_projection(
                        virtual_target,
                        effect.after,
                    )
                    planned_targets[target_id] = (target, virtual_target)
                elif current_projection != effect.after:
                    return False
                updated_effect = updated_effects[index]
                if not any(target is applied for applied in updated_effect.applied_targets):
                    updated_effects[index] = updated_effect._replace(
                        applied_targets=(*updated_effect.applied_targets, target),
                    )
                    record_changed = True
            if record_changed:
                updated_records[cache_key] = updated._replace(
                    effects=tuple(updated_effects),
                )
        for target, virtual_target in planned_targets.values():
            self._catalog_apply_full_effect_state(target, virtual_target)
        for cache_key, record in updated_records.items():
            self._catalog_accessor_execution_cache[cache_key] = record
        return True

    def _catalog_accessor_result_once(
        self,
        execution_key: tuple[object, ...],
        accessor: dict[str, Any],
        *,
        receiver_state: _RouteCatalogState | None,
        states: dict[tuple[int, str], _RouteCatalogState] | None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None,
        incoming_value: dict[str, Any] | None = None,
        allow_cross_owner_writes: bool = False,
        report_dynamic_dependency: bool = False,
        cache_state_effects: bool = True,
    ) -> tuple[str, dict[str, Any] | None]:
        cache_key = (id(accessor), allow_cross_owner_writes, *execution_key)
        cached = self._catalog_accessor_execution_cache.get(cache_key)
        if cached is not None:
            if isinstance(cached, _RouteAccessorExecution):
                if not self._catalog_replay_accessor_effects(
                    (cache_key,),
                    receiver_state=receiver_state,
                    states=states,
                    aliases=aliases,
                ):
                    return "dynamic", None
                cached_result = cached.result
            else:
                cached_result = cached
            self._observe_dependency_facts(
                self._catalog_accessor_dependency_facts_cache.get(cache_key, ()),
                publish=report_dynamic_dependency,
            )
            self._record_catalog_accessor_effect_keys((cache_key,))
            return cached_result
        evidence = self._begin_catalog_local_evidence(
            owns_accessor_effects=True,
        )
        effect_targets: list[_RouteAccessorEffectTarget] = []
        try:
            result = self._catalog_accessor_result(
                accessor,
                receiver_state=receiver_state,
                states=states,
                aliases=aliases,
                incoming_value=incoming_value,
                allow_cross_owner_writes=allow_cross_owner_writes,
                report_dynamic_dependency=report_dynamic_dependency,
                effect_targets=effect_targets if cache_state_effects else None,
            )
        except BaseException:
            self._finish_catalog_local_evidence(evidence, selected=False)
            raise
        facts = tuple(dict.fromkeys(evidence.facts))
        effects = tuple(
            _RouteAccessorStateEffect(
                target_kind=target.target_kind,
                binding=target.binding,
                before=target.before,
                after=self._catalog_state_effect_projection(
                    target.state,
                    target.before.tracked_members,
                ),
                original_target=target.state,
                applied_targets=(),
            )
            for target in effect_targets
        )
        self._catalog_accessor_execution_cache[cache_key] = _RouteAccessorExecution(
            result=result,
            effects=effects,
            accessor_effect_keys=tuple(evidence.accessor_effect_keys),
        )
        self._catalog_accessor_dependency_facts_cache[cache_key] = facts
        self._finish_catalog_local_evidence(
            evidence,
            selected=True,
            propagate_accessor_effects=False,
        )
        self._record_catalog_accessor_effect_keys((cache_key,))
        return result

    def _catalog_accessor_projection(
        self,
        accessor: dict[str, Any],
        *,
        incoming_value: dict[str, Any] | None = None,
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, dict[str, Any] | None]:
        if accessor.get("async") is True or accessor.get("generator") is True:
            return "dynamic", None
        parameters = [
            parameter
            for parameter in accessor.get("params", []) or []
            if isinstance(parameter, dict)
        ]
        parameter_name = (
            parameters[0].get("name")
            if len(parameters) == 1 and parameters[0].get("type") == "Identifier"
            else None
        )
        body = accessor.get("body")
        if not isinstance(body, dict):
            return "dynamic", None
        if body.get("type") != "BlockStatement":
            projected_body = self._catalog_project_exact_value(
                body,
                self._read_order(body, None),
            )
            self._observe_dependency_facts(
                projected_body.facts,
                publish=report_dynamic_dependency,
            )
            projected_body_exact = bool(
                projected_body.value is not None
                and (
                    projected_body.status == "exact"
                    or (
                        projected_body.status == "unsupported"
                        and projected_body.value.get("type")
                        in {"ArrayExpression", "ObjectExpression"}
                        and self._catalog_value_is_exact(
                            projected_body.value,
                            report_dynamic_dependency=report_dynamic_dependency,
                        )
                    )
                )
            )
            return ("normal", projected_body.value) if projected_body_exact else ("dynamic", None)
        for statement in body.get("body", []) or []:
            if not isinstance(statement, dict) or not self._spend_static_work():
                return "dynamic", None
            statement_type = statement.get("type")
            if statement_type == "EmptyStatement":
                continue
            if statement_type == "ExpressionStatement":
                expression = statement.get("expression")
                if (
                    isinstance(expression, dict)
                    and expression.get("type") == "Literal"
                    and isinstance(expression.get("value"), str)
                ):
                    continue
                if (
                    not isinstance(expression, dict)
                    or expression.get("type") != "AssignmentExpression"
                    or expression.get("operator") != "="
                ):
                    return "dynamic", None
                right = expression.get("right")
                if not isinstance(right, dict):
                    return "dynamic", None
                effective_right = (
                    incoming_value
                    if (
                        incoming_value is not None
                        and right.get("type") == "Identifier"
                        and right.get("name") == parameter_name
                    )
                    else right
                )
                if not isinstance(effective_right, dict) or not self._catalog_value_is_exact(
                    effective_right,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return "dynamic", None
                continue
            if statement_type == "ReturnStatement":
                argument = statement.get("argument")
                if argument is None:
                    return "normal", self._static_undefined_node()
                if not isinstance(argument, dict):
                    return "dynamic", None
                projected_return = self._catalog_project_exact_value(
                    argument,
                    self._read_order(argument, None),
                )
                self._observe_dependency_facts(
                    projected_return.facts,
                    publish=report_dynamic_dependency,
                )
                projected_return_exact = bool(
                    projected_return.value is not None
                    and (
                        projected_return.status == "exact"
                        or (
                            projected_return.status == "unsupported"
                            and projected_return.value.get("type")
                            in {"ArrayExpression", "ObjectExpression"}
                            and self._catalog_value_is_exact(
                                projected_return.value,
                                report_dynamic_dependency=report_dynamic_dependency,
                            )
                        )
                    )
                )
                return (
                    ("normal", projected_return.value)
                    if projected_return_exact
                    else ("dynamic", None)
                )
            if statement_type == "ThrowStatement":
                return "abrupt", None
            return "dynamic", None
        return "normal", self._static_undefined_node()

    def _catalog_setter_projection(
        self,
        accessor: dict[str, Any],
        *,
        incoming_value: dict[str, Any],
        report_dynamic_dependency: bool = False,
    ) -> tuple[
        str,
        list[tuple[str, dict[str, Any], dict[str, Any]]],
    ]:
        if accessor.get("async") is True or accessor.get("generator") is True:
            return "dynamic", []
        parameters = [
            parameter
            for parameter in accessor.get("params", []) or []
            if isinstance(parameter, dict)
        ]
        parameter_name = (
            parameters[0].get("name")
            if len(parameters) == 1 and parameters[0].get("type") == "Identifier"
            else None
        )
        body = accessor.get("body")
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return "dynamic", []
        writes: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for statement in body.get("body", []) or []:
            if not isinstance(statement, dict):
                return "dynamic", []
            statement_type = statement.get("type")
            if statement_type == "EmptyStatement":
                continue
            if statement_type == "ExpressionStatement":
                expression = statement.get("expression")
                if (
                    isinstance(expression, dict)
                    and expression.get("type") == "Literal"
                    and isinstance(expression.get("value"), str)
                ):
                    continue
                if (
                    not isinstance(expression, dict)
                    or expression.get("type") != "AssignmentExpression"
                    or expression.get("operator") != "="
                ):
                    return "dynamic", []
                left = expression.get("left")
                right = expression.get("right")
                if (
                    not isinstance(left, dict)
                    or left.get("type") != "MemberExpression"
                    or not isinstance(right, dict)
                ):
                    return "dynamic", []
                effective_right = (
                    incoming_value
                    if (right.get("type") == "Identifier" and right.get("name") == parameter_name)
                    else right
                )
                if not self._catalog_value_is_exact(
                    effective_right,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return "dynamic", []
                if (left.get("object") or {}).get("type") == "ThisExpression" and accessor.get(
                    "type"
                ) != "ArrowFunctionExpression":
                    member = self._static_member_name(
                        left,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if not member:
                        return "dynamic", []
                    writes.append((member, left, effective_right))
                continue
            if statement_type == "ThrowStatement":
                return "abrupt", []
            if statement_type == "ReturnStatement":
                argument = statement.get("argument")
                if argument is not None and (
                    not isinstance(argument, dict)
                    or not self._catalog_value_is_exact(
                        argument,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    return "dynamic", []
                return "normal", writes
            return "dynamic", []
        return "normal", writes

    def _apply_catalog_property_descriptor(
        self,
        state: _RouteCatalogState,
        member: str,
        parsed: _RoutePropertyDescriptor,
        *,
        states: dict[tuple[int, str], _RouteCatalogState] | None = None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
    ) -> str:
        exists = member in state.members or member in state.member_kinds
        current_kind = state.member_kinds.get(member, "data")
        descriptor_selects_kind = bool(
            parsed.value_present
            or parsed.writable is not None
            or parsed.getter_present
            or parsed.setter_present
        )
        effective_kind = parsed.kind if not exists or descriptor_selects_kind else current_kind
        current_writable = state.member_writable.get(member, True)
        current_enumerable = state.member_enumerable.get(member, True)
        current_configurable = state.member_configurable.get(member, True)
        if state.integrity == "frozen":
            current_writable = False
            current_configurable = False
        elif state.integrity == "sealed":
            current_configurable = False
        if not exists and state.integrity in {"frozen", "nonextensible", "sealed"}:
            return "abrupt"
        if exists and not current_configurable:
            if parsed.configurable is True:
                return "abrupt"
            if parsed.enumerable is not None and parsed.enumerable != current_enumerable:
                return "abrupt"
            if effective_kind != current_kind:
                return "abrupt"
            if current_kind == "data":
                if not current_writable and parsed.writable is True:
                    return "abrupt"
                if (
                    not current_writable
                    and parsed.value_present
                    and not self._catalog_same_value(
                        state.members.get(member),
                        parsed.value,
                        report_dynamic_dependency=True,
                    )
                ):
                    return "abrupt"
            else:
                if parsed.getter_present and parsed.getter is not state.member_getters.get(member):
                    return "abrupt"
                if parsed.setter_present and parsed.setter is not state.member_setters.get(member):
                    return "abrupt"
        if not exists:
            state.member_configurable[member] = parsed.configurable is True
            state.member_enumerable[member] = parsed.enumerable is True
            state.member_writable[member] = (
                parsed.writable is True if effective_kind == "data" else False
            )
        else:
            if parsed.configurable is not None:
                state.member_configurable[member] = parsed.configurable
            if parsed.enumerable is not None:
                state.member_enumerable[member] = parsed.enumerable
            if effective_kind == "data" and parsed.writable is not None:
                state.member_writable[member] = parsed.writable
        state.member_kinds[member] = effective_kind
        if effective_kind == "data":
            state.member_getters[member] = None
            state.member_setters[member] = None
            if parsed.value_present:
                state.members[member] = (
                    parsed.value if parsed.value is not None else self._static_undefined_node()
                )
            elif not exists:
                state.members[member] = self._static_undefined_node()
        else:
            state.member_writable[member] = False
            if parsed.getter_present:
                state.member_getters[member] = parsed.getter
            elif not exists:
                state.member_getters[member] = None
            if parsed.setter_present:
                state.member_setters[member] = parsed.setter
            elif not exists:
                state.member_setters[member] = None
            for accessor in (
                state.member_getters.get(member),
                state.member_setters.get(member),
            ):
                if accessor is not None:
                    self._catalog_interpreted_callable_owners.add(id(accessor))
            getter = state.member_getters.get(member)
            if getter is None:
                state.members.pop(member, None)
            else:
                getter_status, getter_value = self._catalog_accessor_projection(
                    getter,
                    report_dynamic_dependency=True,
                )
                if getter_status != "normal" or getter_value is None:
                    return "dynamic"
                state.members[member] = getter_value
        state.whole_state = "container"
        return "normal"

    def _apply_catalog_data_descriptor(
        self,
        state: _RouteCatalogState,
        member: str,
        descriptor: Any,
        source_node: dict[str, Any],
        mutation_kind: str,
    ) -> bool:
        parsed = self._catalog_property_descriptor(
            descriptor,
            report_dynamic_dependency=True,
        )
        if not isinstance(parsed, _RoutePropertyDescriptor):
            self._invalidate_catalog_mutation(
                state,
                source_node,
                mutation_kind,
            )
            return False
        status = self._apply_catalog_property_descriptor(
            state,
            member,
            parsed,
        )
        if status != "normal":
            self._invalidate_catalog_mutation(
                state,
                source_node,
                mutation_kind,
            )
            return False
        return True

    def _catalog_capture_reference(
        self,
        node: Any,
        capture_order: int,
    ) -> _RouteCapturedReference | None:
        if not isinstance(node, dict):
            return None
        current = node
        while current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            expression = current.get("expression")
            if not isinstance(expression, dict):
                return None
            current = expression
        if current.get("type") != "Identifier":
            resolved = self._resolve_node(
                current,
                set(),
                0,
                capture_order,
            )
            value = resolved if isinstance(resolved, dict) else current
            return _RouteCapturedReference(
                current,
                value,
                binding=None,
                base_order=-1,
                read_limit=self._final_snapshot_order,
            )
        name = current.get("name")
        if not isinstance(name, str):
            return None
        binding = self._route_binding(name, current)
        version = self._latest_route_version(
            self._binding_versions.get(binding),
            capture_order,
        )
        if version is None or not version.exact or not isinstance(version.value, dict):
            return None
        next_orders = [
            candidate.order
            for candidate in self._binding_versions.get(binding, ())
            if (
                candidate.order > capture_order
                and (
                    candidate.kind.startswith("invoked_")
                    or not self._catalog_node_is_unreachable(candidate.source)
                )
            )
        ]
        return _RouteCapturedReference(
            current,
            version.value,
            binding=binding,
            base_order=version.order,
            read_limit=(min(next_orders) - 1 if next_orders else self._final_snapshot_order),
        )

    def _catalog_proxy_reference_from_captured(
        self,
        reference: _RouteCapturedReference,
        evaluation_order: int,
    ) -> tuple[str, _RouteProxyReference | None]:
        effective_order = min(evaluation_order, reference.read_limit)
        current = self._resolve_node(
            reference.value,
            set(),
            0,
            effective_order,
        )
        if not isinstance(current, dict) or current.get("type") != "NewExpression":
            return "not_proxy", None
        callee = current.get("callee")
        arguments = current.get("arguments") or []
        if (
            not isinstance(callee, dict)
            or callee.get("type") != "Identifier"
            or self._catalog_native_root(callee) != "Proxy"
        ):
            return "not_proxy", None
        if (
            not self._catalog_native_member_stable(
                current,
                "Proxy",
                "prototype",
            )
            or len(arguments) != 2
        ):
            return "dynamic", None
        construction_order = self._read_order(current, None)
        target = self._catalog_capture_reference(
            arguments[0],
            construction_order,
        )
        handler = self._catalog_capture_reference(
            arguments[1],
            construction_order,
        )
        if target is None or handler is None:
            return "dynamic", None
        return "normal", _RouteProxyReference(current, target, handler)

    def _catalog_reference_identity(
        self,
        node: Any,
        evaluation_order: int,
    ) -> int | None:
        reference = self._catalog_capture_reference(node, evaluation_order)
        if reference is None:
            return None
        resolved = self._resolve_node(
            reference.value,
            set(),
            0,
            min(evaluation_order, reference.read_limit),
        )
        if not isinstance(resolved, dict) or resolved.get("type") not in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionDeclaration",
            "FunctionExpression",
            "NewExpression",
            "ObjectExpression",
        }:
            return None
        return id(resolved)

    def _catalog_proxy_reference(
        self,
        node: Any,
        evaluation_order: int,
    ) -> tuple[str, _RouteProxyReference | None]:
        revocable_reference = self._catalog_revocable_proxy_reference(
            node,
            evaluation_order,
        )
        if revocable_reference is not None:
            return revocable_reference
        reference = self._catalog_capture_reference(
            node,
            evaluation_order,
        )
        if reference is None:
            resolved = self._resolve_node(
                node,
                set(),
                0,
                evaluation_order,
            )
            if self._catalog_value_is_static_undefined(node) or (
                isinstance(resolved, dict)
                and resolved.get("type") == "Literal"
                and (
                    resolved.get("value") is None
                    or isinstance(resolved.get("value"), (str, bool, int, float))
                )
            ):
                return "not_proxy", None
            return "dynamic", None
        return self._catalog_proxy_reference_from_captured(
            reference,
            evaluation_order,
        )

    def _catalog_revocable_proxy_reference(
        self,
        node: Any,
        evaluation_order: int,
    ) -> tuple[str, _RouteProxyReference | None] | None:
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if (
            not isinstance(current, dict)
            or current.get("type") != "MemberExpression"
            or self._static_member_name(current) != "proxy"
        ):
            return None
        owner = current.get("object")
        if not isinstance(owner, dict) or owner.get("type") != "Identifier":
            return None
        owner_name = owner.get("name")
        if not isinstance(owner_name, str):
            return None
        binding = self._route_binding(owner_name, owner)
        version = self._latest_route_version(
            self._binding_versions.get(binding),
            evaluation_order,
        )
        if version is None or not version.exact or not isinstance(version.value, dict):
            return None
        revocable_call = self._resolve_node(
            version.value,
            set(),
            0,
            evaluation_order,
        )
        if (
            not isinstance(revocable_call, dict)
            or revocable_call.get("type") != "CallExpression"
            or self._catalog_native_call(
                revocable_call,
                root="Proxy",
                operations={"revocable"},
            )
            != "revocable"
        ):
            return None
        arguments = revocable_call.get("arguments") or []
        if len(arguments) != 2:
            return "dynamic", None
        construction_order = self._read_order(revocable_call, None)
        target = self._catalog_capture_reference(arguments[0], construction_order)
        handler = self._catalog_capture_reference(arguments[1], construction_order)
        if target is None or handler is None:
            return "dynamic", None

        creation_order = (version.order, version.order)
        read_order = (evaluation_order, evaluation_order)
        for effect_order, effect in self._catalog_container_effects.get(binding, ()):
            if not (
                creation_order < effect_order < read_order
            ) or self._catalog_node_is_unreachable(effect):
                continue
            callee = effect.get("callee") if effect.get("type") == "CallExpression" else None
            if (
                isinstance(callee, dict)
                and callee.get("type") == "MemberExpression"
                and self._static_member_name(callee) == "revoke"
                and self._catalog_plain_object_reference_binding(callee.get("object")) == binding
                and not (effect.get("arguments") or [])
            ):
                return "abrupt", None
            return "dynamic", None
        return "normal", _RouteProxyReference(revocable_call, target, handler)

    def _catalog_captured_proxy_handler_properties(
        self,
        reference: _RouteCapturedReference,
        evaluation_order: int,
        *,
        visiting: set[tuple[object, ...]] | None = None,
        depth: int = 0,
    ) -> tuple[dict[str, tuple[str, dict[str, Any]]], bool] | None:
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_static_resolution_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return None
        reference_key = (
            reference.binding,
            id(reference.value),
            reference.base_order,
            reference.read_limit,
        )
        visiting = set() if visiting is None else set(visiting)
        if reference_key in visiting:
            self._note_incomplete("route_static_resolution_cycle_detected")
            return None
        visiting.add(reference_key)
        effective_order = min(evaluation_order, reference.read_limit)
        cache_key: tuple[object, ...] | None = None
        if reference.binding is not None:
            self._ensure_member_version_indexes()
            orders = self._member_version_flat_orders.get(reference.binding, [])
            start = bisect_right(orders, reference.base_order)
            end = bisect_right(orders, effective_order)
            opaque_effects = tuple(
                id(effect)
                for effect_order, effect in self._catalog_container_effects.get(
                    reference.binding,
                    (),
                )
                if (
                    (reference.base_order, reference.base_order)
                    < effect_order
                    <= (effective_order, effective_order)
                    and effect.get("type") == "CallExpression"
                    and self._catalog_native_call(
                        effect,
                        root="Object",
                        operations={"create"},
                    )
                    != "create"
                    and not self._catalog_node_is_unreachable(effect)
                )
            )
            descriptor_calls = self._catalog_descriptor_calls_by_binding.get(
                reference.binding,
                [],
            )
            visible_descriptor_calls = tuple(
                id(call)
                for order, call in descriptor_calls
                if (
                    reference.base_order < order <= effective_order
                    and not self._catalog_node_is_unreachable(call)
                )
            )
            cache_key = (
                reference.binding,
                id(reference.value),
                reference.base_order,
                start,
                end,
                self._active_runtime_owner,
                self._active_runtime_before_order,
                self._catalog_unreachable_epoch,
                self._member_version_epoch,
                opaque_effects,
                visible_descriptor_calls,
            )
            if opaque_effects or visible_descriptor_calls:
                self._catalog_proxy_handler_properties_cache[cache_key] = None
                return None
        current = self._resolve_node(
            reference.value,
            set(),
            0,
            effective_order,
        )
        if not isinstance(current, dict):
            if cache_key is not None:
                self._catalog_proxy_handler_properties_cache[cache_key] = None
            return None

        inherited_reference: _RouteCapturedReference | None = None
        inherited_properties: dict[str, tuple[str, dict[str, Any]]] = {}
        if (
            current.get("type") == "CallExpression"
            and self._catalog_native_call(
                current,
                root="Object",
                operations={"create"},
            )
            == "create"
        ):
            arguments = current.get("arguments") or []
            null_argument = bool(
                len(arguments) == 1
                and isinstance(arguments[0], dict)
                and arguments[0].get("type") == "Literal"
                and arguments[0].get("value") is None
            )
            if not null_argument:
                if len(arguments) != 1 or not isinstance(arguments[0], dict):
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                inherited_reference = self._catalog_capture_reference(
                    arguments[0],
                    self._read_order(current, None),
                )
                if inherited_reference is None or inherited_reference.binding is None:
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                self._ensure_member_version_indexes()
                inherited_orders = self._member_version_flat_orders.get(
                    inherited_reference.binding,
                    [],
                )
                activity_floor = self._read_order(
                    reference.node,
                    reference.base_order,
                )
                inherited_start = bisect_right(inherited_orders, activity_floor)
                inherited_end = bisect_right(inherited_orders, effective_order)
                if inherited_start == inherited_end:
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                if cache_key is not None:
                    cache_key = (
                        *cache_key,
                        "inherited",
                        inherited_reference.binding,
                        id(inherited_reference.value),
                        inherited_reference.base_order,
                        inherited_start,
                        inherited_end,
                    )
        if cache_key is not None and cache_key in self._catalog_proxy_handler_properties_cache:
            return self._catalog_proxy_handler_properties_cache[cache_key]
        if not self._spend_static_work():
            return None

        properties: dict[str, tuple[str, dict[str, Any]]] = {}
        null_prototype = False
        if current.get("type") == "ObjectExpression":
            for prop in current.get("properties", []) or []:
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                member = self._static_property_name(
                    prop,
                    evaluation_order=effective_order,
                )
                value = prop.get("value")
                if not member or not isinstance(value, dict):
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                if (
                    member == "__proto__"
                    and prop.get("kind") in {None, "init"}
                    and prop.get("computed") is not True
                    and value.get("type") == "Literal"
                    and value.get("value") is None
                ):
                    null_prototype = True
                    continue
                kind = prop.get("kind")
                if kind in {None, "init"}:
                    properties[member] = ("data", value)
                elif kind in {"get", "set"}:
                    properties[member] = ("accessor", value)
                else:
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
        elif (
            current.get("type") == "CallExpression"
            and self._catalog_native_call(
                current,
                root="Object",
                operations={"create"},
            )
            == "create"
        ):
            arguments = current.get("arguments") or []
            if (
                len(arguments) == 1
                and isinstance(arguments[0], dict)
                and arguments[0].get("type") == "Literal"
                and arguments[0].get("value") is None
            ):
                null_prototype = True
            elif inherited_reference is not None:
                inherited_state = self._catalog_captured_proxy_handler_properties(
                    inherited_reference,
                    effective_order,
                    visiting=visiting,
                    depth=depth + 1,
                )
                if inherited_state is None:
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                inherited_properties, null_prototype = inherited_state
                properties.update(inherited_properties)
            else:
                if cache_key is not None:
                    self._catalog_proxy_handler_properties_cache[cache_key] = None
                return None
        else:
            if cache_key is not None:
                self._catalog_proxy_handler_properties_cache[cache_key] = None
            return None

        if reference.binding is not None:
            previous_charge = self._catalog_charge_visible_member_versions
            self._catalog_charge_visible_member_versions = True
            try:
                member_versions = self._catalog_visible_member_versions(
                    reference.binding,
                    after_order=reference.base_order,
                    read_order=effective_order,
                )
            finally:
                self._catalog_charge_visible_member_versions = previous_charge
            if self._static_work > _MAX_ROUTE_STATIC_WORK:
                return None
            for member, version in member_versions:
                if member == "*" or not version.exact:
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                if version.kind == "member_delete":
                    if member in inherited_properties:
                        properties[member] = inherited_properties[member]
                    else:
                        properties.pop(member, None)
                    continue
                if not isinstance(version.value, dict):
                    if cache_key is not None:
                        self._catalog_proxy_handler_properties_cache[cache_key] = None
                    return None
                properties[member] = ("data", version.value)
        result = (properties, null_prototype)
        if cache_key is not None:
            self._catalog_proxy_handler_properties_cache[cache_key] = result
        return result

    def _catalog_proxy_trap_status(
        self,
        proxy: _RouteProxyReference,
        trap: str,
        evaluation_order: int,
    ) -> str:
        handler_state = self._catalog_captured_proxy_handler_properties(
            proxy.handler,
            evaluation_order,
        )
        if self._static_work > _MAX_ROUTE_STATIC_WORK:
            return "budget"
        if handler_state is None:
            return "dynamic"
        properties, null_prototype = handler_state
        property_state = properties.get(trap)
        if property_state is None:
            if null_prototype or self._catalog_native_member_stable(
                proxy.node,
                "Object",
                "prototype",
            ):
                return "transparent"
            return "dynamic"
        kind, value = property_state
        if kind == "accessor":
            getter_status, getter_value = self._catalog_accessor_result_once(
                (
                    "proxy_handler_trap_get",
                    id(proxy.node),
                    trap,
                    evaluation_order,
                ),
                value,
                receiver_state=None,
                states=None,
                aliases=None,
            )
            if getter_status != "normal" or getter_value is None:
                return getter_status
            value = getter_value
        elif kind != "data":
            return "dynamic"
        if self._catalog_value_is_static_undefined(value):
            return "transparent"
        effective_order = min(evaluation_order, proxy.handler.read_limit)
        resolved_value = self._resolve_node(
            value,
            set(),
            0,
            effective_order,
        )
        if (
            isinstance(resolved_value, dict)
            and resolved_value.get("type") == "Literal"
            and resolved_value.get("value") is None
        ):
            return "transparent"
        if isinstance(resolved_value, dict) and resolved_value.get("type") in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return "dynamic"
        return "abrupt"

    def _catalog_proxy_chain(
        self,
        proxy: _RouteProxyReference,
        evaluation_order: int,
    ) -> tuple[
        str,
        list[_RouteProxyReference],
        _RouteCapturedReference | None,
    ]:
        chain: list[_RouteProxyReference] = []
        current = proxy
        seen: set[int] = set()
        while True:
            if id(current.node) in seen:
                return "dynamic", chain, None
            seen.add(id(current.node))
            chain.append(current)
            status, nested = self._catalog_proxy_reference_from_captured(
                current.target,
                evaluation_order,
            )
            if status == "not_proxy":
                return "normal", chain, current.target
            if status != "normal" or nested is None:
                return status, chain, None
            current = nested

    def _catalog_captured_object_properties(
        self,
        reference: _RouteCapturedReference,
        evaluation_order: int,
        *,
        states: dict[tuple[int, str], _RouteCatalogState] | None = None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
    ) -> tuple[str, list[tuple[str, _RoutePropertyDescriptor]]]:
        effective_order = min(evaluation_order, reference.read_limit)
        source = reference.node if reference.binding is not None else reference.value
        status, captured_properties = self._catalog_plain_object_properties(
            source,
            effective_order,
            states=states,
            aliases=aliases,
            effect_read_order=effective_order,
        )
        if status != "normal":
            resolved_source = self._resolve_node(
                source,
                set(),
                0,
                effective_order,
            )
            if (
                not isinstance(resolved_source, dict)
                or resolved_source.get("type") != "ArrayExpression"
                or not self._catalog_container_binding_stable(
                    source,
                    effective_order,
                )
            ):
                return status, captured_properties
            snapshot = self._snapshot_catalog_value(source, effective_order)
            if not isinstance(snapshot, dict) or snapshot.get("type") != "ArrayExpression":
                return "dynamic", []
            captured_properties = []
            for index, element in enumerate(snapshot.get("elements") or []):
                if element is None:
                    continue
                if (
                    not isinstance(element, dict)
                    or element.get("type") == "SpreadElement"
                    or not self._catalog_value_is_exact(element)
                ):
                    return "dynamic", []
                captured_properties.append(
                    (
                        str(index),
                        _RoutePropertyDescriptor(
                            kind="data",
                            value=element,
                            value_present=True,
                            writable=True,
                            enumerable=True,
                            configurable=True,
                        ),
                    )
                )
        properties = dict(captured_properties)
        insertion_order = [member for member, _descriptor in captured_properties]
        for mutation_order, _source_id, operation, member, value in sorted(
            self._catalog_proxy_target_mutations.get(id(reference.value), ()),
            key=lambda mutation: mutation[0],
        ):
            if not (reference.base_order < mutation_order <= effective_order):
                continue
            if operation == "delete":
                existing = properties.get(member)
                if existing is None or existing.configurable is not False:
                    properties.pop(member, None)
                    if member in insertion_order:
                        insertion_order.remove(member)
                continue
            if not isinstance(value, dict):
                return "dynamic", []
            existing = properties.get(member)
            if existing is not None and existing.kind != "data":
                return "dynamic", []
            if existing is None:
                insertion_order.append(member)
            properties[member] = _RoutePropertyDescriptor(
                kind="data",
                value=value,
                value_present=True,
                writable=existing.writable if existing is not None else True,
                enumerable=existing.enumerable if existing is not None else True,
                configurable=existing.configurable if existing is not None else True,
            )
        return "normal", [(member, properties[member]) for member in insertion_order]

    def _catalog_record_proxy_target_mutation(
        self,
        target: _RouteCapturedReference,
        source_node: dict[str, Any],
        evaluation_order: int,
        operation: str,
        member: str,
        value: dict[str, Any] | None = None,
    ) -> None:
        mutation = (
            evaluation_order,
            id(source_node),
            operation,
            member,
            value,
        )
        mutations = self._catalog_proxy_target_mutations.setdefault(
            id(target.value),
            [],
        )
        if mutation not in mutations:
            mutations.append(mutation)
        self._catalog_assign_source_entries_cache.clear()
        self._catalog_assign_dependency_facts_cache.clear()

    def _catalog_proxy_chain_trap_status(
        self,
        chain: list[_RouteProxyReference],
        trap: str,
        evaluation_order: int,
    ) -> str:
        for proxy in chain:
            status = self._catalog_proxy_trap_status(
                proxy,
                trap,
                evaluation_order,
            )
            if status != "transparent":
                return status
        return "transparent"

    def _catalog_proxy_chain_get_trap_result(
        self,
        chain: list[_RouteProxyReference],
        member: str,
        evaluation_order: int,
    ) -> tuple[str, dict[str, Any] | None]:
        for proxy in chain:
            status = self._catalog_proxy_trap_status(
                proxy,
                "get",
                evaluation_order,
            )
            if status == "transparent":
                continue
            if status != "dynamic":
                return status, None
            handler_state = self._catalog_captured_proxy_handler_properties(
                proxy.handler,
                evaluation_order,
            )
            if handler_state is None:
                return "dynamic", None
            property_state = handler_state[0].get("get")
            if property_state is None or property_state[0] != "data":
                return "dynamic", None
            callable_node = self._resolve_node(
                property_state[1],
                set(),
                0,
                min(evaluation_order, proxy.handler.read_limit),
            )
            if not (
                isinstance(callable_node, dict)
                and callable_node.get("type")
                in {"ArrowFunctionExpression", "FunctionDeclaration", "FunctionExpression"}
                and callable_node.get("async") is not True
                and callable_node.get("generator") is not True
            ):
                return "dynamic", None
            parameters = callable_node.get("params") or []
            if not (
                len(parameters) >= 2
                and all(isinstance(parameter, dict) for parameter in parameters[:2])
                and parameters[0].get("type") == "Identifier"
                and parameters[1].get("type") == "Identifier"
                and isinstance(parameters[0].get("name"), str)
                and isinstance(parameters[1].get("name"), str)
            ):
                return "dynamic", None
            target_name = parameters[0]["name"]
            key_name = parameters[1]["name"]
            body = callable_node.get("body")
            if not isinstance(body, dict) or body.get("type") != "BlockStatement":
                return "dynamic", None
            for statement in body.get("body") or []:
                if not isinstance(statement, dict):
                    return "dynamic", None
                statement_type = statement.get("type")
                if statement_type == "IfStatement" and statement.get("alternate") is None:
                    test = statement.get("test")
                    if not (
                        isinstance(test, dict)
                        and test.get("type") == "BinaryExpression"
                        and test.get("operator") in {"==", "===", "!=", "!=="}
                    ):
                        return "dynamic", None
                    left = test.get("left")
                    right = test.get("right")
                    key_literal: str | None = None
                    if (
                        isinstance(left, dict)
                        and left.get("type") == "Identifier"
                        and left.get("name") == key_name
                        and isinstance(right, dict)
                        and right.get("type") == "Literal"
                        and isinstance(right.get("value"), str)
                    ):
                        key_literal = right["value"]
                    elif (
                        isinstance(right, dict)
                        and right.get("type") == "Identifier"
                        and right.get("name") == key_name
                        and isinstance(left, dict)
                        and left.get("type") == "Literal"
                        and isinstance(left.get("value"), str)
                    ):
                        key_literal = left["value"]
                    if key_literal is None:
                        return "dynamic", None
                    matches = member == key_literal
                    if test.get("operator") in {"!=", "!=="}:
                        matches = not matches
                    if not matches:
                        continue
                    consequent = statement.get("consequent")
                    if (
                        isinstance(consequent, dict)
                        and consequent.get("type") == "BlockStatement"
                        and len(consequent.get("body") or []) == 1
                    ):
                        consequent = consequent["body"][0]
                    if not isinstance(consequent, dict):
                        return "dynamic", None
                    if consequent.get("type") == "ThrowStatement":
                        return "abrupt", None
                    if consequent.get("type") != "ReturnStatement":
                        return "dynamic", None
                    statement = consequent
                    statement_type = "ReturnStatement"
                if statement_type == "ThrowStatement":
                    return "abrupt", None
                if statement_type != "ReturnStatement":
                    return "dynamic", None
                argument = statement.get("argument")
                if argument is None:
                    return "normal", self._static_undefined_node()
                if not isinstance(argument, dict):
                    return "dynamic", None
                if argument.get("type") == "MemberExpression":
                    owner = argument.get("object")
                    key = argument.get("property")
                    if (
                        argument.get("computed") is True
                        and isinstance(owner, dict)
                        and owner.get("type") == "Identifier"
                        and owner.get("name") == target_name
                        and isinstance(key, dict)
                        and key.get("type") == "Identifier"
                        and key.get("name") == key_name
                    ):
                        break
                    return "dynamic", None
                projected = self._catalog_project_exact_value(
                    argument,
                    self._read_order(argument, evaluation_order),
                )
                if projected.status != "exact" or projected.value is None:
                    return "dynamic", None
                return "normal", projected.value
        return "transparent", None

    def _catalog_proxy_chain_set_trap_status(
        self,
        chain: list[_RouteProxyReference],
        evaluation_order: int,
        *,
        member: str,
        value: dict[str, Any] | None,
        states: dict[tuple[int, str], _RouteCatalogState] | None = None,
        aliases: dict[tuple[int, str], tuple[int, str]] | None = None,
    ) -> str:
        for proxy in chain:
            status = self._catalog_proxy_trap_status(
                proxy,
                "set",
                evaluation_order,
            )
            if status != "dynamic":
                if status != "transparent":
                    return status
                continue
            handler_state = self._catalog_captured_proxy_handler_properties(
                proxy.handler,
                evaluation_order,
            )
            if handler_state is None:
                if self._catalog_captured_proxy_set_method_is_callable(
                    proxy.handler,
                    evaluation_order,
                ):
                    return "dynamic"
                return "unsupported"
            properties, _null_prototype = handler_state
            property_state = properties.get("set")
            if property_state is None or property_state[0] != "data":
                return "unsupported"
            callable_node = self._resolve_node(
                property_state[1],
                set(),
                0,
                min(evaluation_order, proxy.handler.read_limit),
            )
            if not (
                isinstance(callable_node, dict)
                and callable_node.get("type")
                in {"ArrowFunctionExpression", "FunctionDeclaration", "FunctionExpression"}
            ):
                return "dynamic"
            trap_status, trap_value = self._catalog_accessor_result_once(
                ("proxy_set_trap", id(proxy.node), evaluation_order),
                callable_node,
                receiver_state=None,
                states=None,
                aliases=None,
                report_dynamic_dependency=False,
            )
            if trap_status != "normal" or trap_value is None:
                return trap_status
            if self._catalog_value_is_static_undefined(trap_value):
                return "false"
            resolved_value = self._resolve_node(
                trap_value,
                set(),
                0,
                evaluation_order,
            )
            if not isinstance(resolved_value, dict) or resolved_value.get("type") != "Literal":
                return "dynamic"
            literal = resolved_value.get("value")
            if isinstance(literal, (int, float)) and not isinstance(literal, bool):
                truthy = bool(literal) and not (isinstance(literal, float) and math.isnan(literal))
            else:
                truthy = bool(literal)
            if not truthy:
                return "false"
            # A true trap result does not bypass the immediate target's own
            # non-configurable data/accessor invariants (ECMA-262 10.5.9).
            # A nested proxy descriptor is not interchangeable with the
            # innermost ordinary object's descriptor.
            property_status, target_properties = self._catalog_captured_object_properties(
                proxy.target,
                evaluation_order,
                states=states,
                aliases=aliases,
            )
            if property_status != "normal":
                return property_status
            descriptor = next(
                (item for name, item in target_properties if name == member), None,
            )
            if descriptor is None or descriptor.configurable is True:
                return "normal"
            if descriptor.configurable is not False:
                return "dynamic"
            if descriptor.kind == "accessor":
                return "abrupt" if descriptor.setter is None else "normal"
            if descriptor.writable is True:
                return "normal"
            if descriptor.writable is not False:
                return "dynamic"
            # A constant successful trap can ignore a dynamic incoming value on
            # a configurable/writable target. Frozen data still requires an exact
            # SameValue proof; an unknown value cannot satisfy that invariant.
            if value is None:
                return "dynamic"
            if self._catalog_same_value(descriptor.value, value):
                return "normal"
            left_value = self._resolve_node(descriptor.value, set(), 0, evaluation_order)
            right_value = self._resolve_node(value, set(), 0, evaluation_order)
            if all(
                isinstance(item, dict) and item.get("type") == "Literal" and "regex" not in item
                for item in (left_value, right_value)
            ):
                return "abrupt"
            return "dynamic"
        return "transparent"

    def _catalog_captured_proxy_set_method_is_callable(
        self,
        reference: _RouteCapturedReference,
        evaluation_order: int,
    ) -> bool:
        effective_order = min(evaluation_order, reference.read_limit)
        if reference.binding is not None and self._catalog_visible_member_versions(
            reference.binding,
            after_order=reference.base_order,
            read_order=effective_order,
        ):
            return False
        current = self._resolve_node(
            reference.value,
            set(),
            0,
            effective_order,
        )
        if not isinstance(current, dict) or current.get("type") != "ObjectExpression":
            return False
        set_method: dict[str, Any] | None = None
        for prop in current.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return False
            member = self._static_property_name(
                prop,
                evaluation_order=effective_order,
            )
            value = prop.get("value")
            if not member or not isinstance(value, dict):
                return False
            kind = prop.get("kind")
            if member == "set":
                set_method = value if kind == "method" else None
                continue
            if kind not in {None, "get", "init", "set"}:
                return False
        return bool(
            isinstance(set_method, dict)
            and set_method.get("type")
            in {
                "ArrowFunctionExpression",
                "FunctionExpression",
            }
        )

    def _catalog_setter_result(
        self,
        setter: dict[str, Any],
        value: dict[str, Any],
        *,
        receiver_state: _RouteCatalogState | None,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
        execution_key: tuple[object, ...],
    ) -> str:
        previous_cache_key = (id(setter), False, *execution_key)
        if previous_cache_key in self._catalog_accessor_execution_cache:
            setter_status, _setter_value = self._catalog_accessor_result_once(
                execution_key,
                setter,
                receiver_state=receiver_state,
                states=states,
                aliases=aliases,
                incoming_value=value,
                report_dynamic_dependency=receiver_state is not None,
            )
            return setter_status
        setter_status, _setter_value = self._catalog_accessor_result_once(
            execution_key,
            setter,
            receiver_state=receiver_state,
            states=states,
            aliases=aliases,
            incoming_value=value,
            allow_cross_owner_writes=True,
            report_dynamic_dependency=receiver_state is not None,
        )
        if self._static_work > _MAX_ROUTE_STATIC_WORK:
            return "budget"
        publication_key = (id(setter), *execution_key)
        if (
            setter_status in {"normal", "abrupt"}
            and publication_key not in self._catalog_published_accessor_executions
        ):
            self._catalog_published_accessor_executions.add(publication_key)
            self._append_invoked_cross_owner_writes(
                id(setter),
                evaluation_order,
            )
        return setter_status

    def _catalog_proxy_set_context(
        self,
        receiver: Any,
        evaluation_order: int,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> (
        tuple[
            str,
            list[_RouteProxyReference],
            _RouteCapturedReference | None,
            _RouteCatalogState | None,
        ]
        | None
    ):
        if (
            self._catalog_known_transpiled_receiver_binding(
                receiver,
                states,
                aliases,
            )
            is not None
        ):
            return None
        proxy_status, proxy = self._catalog_proxy_reference(
            receiver,
            evaluation_order,
        )
        if proxy_status == "not_proxy":
            return None
        if proxy_status != "normal" or proxy is None:
            return proxy_status, [], None, None
        chain_status, chain, target = self._catalog_proxy_chain(
            proxy,
            evaluation_order,
        )
        if chain_status != "normal" or target is None:
            return chain_status, chain, None, None
        target_state = states.get(target.binding) if target.binding is not None else None
        if target_state is None:
            target_binding = self._catalog_receiver_binding(
                target.node,
                states,
                aliases,
            )
            target_state = states.get(target_binding) if target_binding is not None else None
        return "normal", chain, target, target_state

    def _catalog_proxy_operation_context(
        self,
        receiver: Any,
        evaluation_order: int,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> (
        tuple[
            str,
            list[_RouteProxyReference],
            _RouteCapturedReference | None,
            _RouteCatalogState | None,
        ]
        | None
    ):
        if (
            self._catalog_known_transpiled_receiver_binding(
                receiver,
                states,
                aliases,
            )
            is not None
        ):
            return None
        proxy_status, proxy = self._catalog_proxy_reference(
            receiver,
            evaluation_order,
        )
        if proxy_status == "not_proxy":
            return None
        if proxy_status != "normal" or proxy is None:
            return proxy_status, [], None, None
        chain_status, chain, target = self._catalog_proxy_chain(
            proxy,
            evaluation_order,
        )
        if chain_status != "normal" or target is None:
            return chain_status, chain, None, None
        target_state = states.get(target.binding) if target.binding is not None else None
        if target_state is None:
            target_binding = self._catalog_receiver_binding(
                target.node,
                states,
                aliases,
            )
            target_state = states.get(target_binding) if target_binding is not None else None
        return "normal", chain, target, target_state

    @staticmethod
    def _catalog_remove_state_member(
        state: _RouteCatalogState,
        member: str,
    ) -> None:
        state.members.pop(member, None)
        state.member_configurable.pop(member, None)
        state.member_enumerable.pop(member, None)
        state.member_getters.pop(member, None)
        state.member_kinds.pop(member, None)
        state.member_setters.pop(member, None)
        state.member_writable.pop(member, None)
        state.whole_state = "container"

    def _catalog_proxy_delete_member(
        self,
        receiver: Any,
        member: str,
        source_node: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> tuple[str, _RouteCatalogState | None] | None:
        context = self._catalog_proxy_operation_context(
            receiver,
            evaluation_order,
            states,
            aliases,
        )
        if context is None:
            return None
        context_status, chain, target, target_state = context
        if context_status != "normal" or target is None:
            return context_status, target_state
        if target_state is not None and not self._catalog_mutation_is_direct(
            source_node,
            target_state,
        ):
            return "dynamic", target_state
        delete_status = self._catalog_proxy_chain_trap_status(
            chain,
            "deleteProperty",
            evaluation_order,
        )
        if delete_status != "transparent":
            return delete_status, target_state
        if target_state is None:
            property_status, properties = self._catalog_captured_object_properties(
                target,
                evaluation_order,
                states=states,
                aliases=aliases,
            )
            if self._static_work > _MAX_ROUTE_STATIC_WORK:
                return "budget", None
            if property_status != "normal":
                return property_status, None
            descriptor = next(
                (candidate for property_name, candidate in properties if property_name == member),
                None,
            )
            if descriptor is None:
                return "normal", None
            if descriptor.configurable is False:
                return "false", None
            self._catalog_record_proxy_target_mutation(
                target,
                source_node,
                evaluation_order,
                "delete",
                member,
            )
            return "normal", None
        if target_state.integrity in {
            "frozen",
            "sealed",
        } or not target_state.member_configurable.get(
            member,
            True,
        ):
            return "false", target_state
        self._catalog_remove_state_member(target_state, member)
        return "normal", target_state

    def _catalog_proxy_define_member(
        self,
        receiver: Any,
        member: str,
        descriptor: _RoutePropertyDescriptor,
        source_node: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> tuple[str, _RouteCatalogState | None] | None:
        context = self._catalog_proxy_operation_context(
            receiver,
            evaluation_order,
            states,
            aliases,
        )
        if context is None:
            return None
        context_status, chain, target, target_state = context
        if context_status != "normal" or target is None:
            return context_status, target_state
        if target_state is not None and not self._catalog_mutation_is_direct(
            source_node,
            target_state,
        ):
            return "dynamic", target_state
        define_status = self._catalog_proxy_chain_trap_status(
            chain,
            "defineProperty",
            evaluation_order,
        )
        if define_status != "transparent":
            return define_status, target_state
        if target_state is None:
            return "unsupported", None
        status = self._apply_catalog_property_descriptor(
            target_state,
            member,
            descriptor,
            states=states,
            aliases=aliases,
        )
        return ("false" if status == "abrupt" else status), target_state

    def _catalog_proxy_integrity_operation(
        self,
        receiver: Any,
        operation: str,
        source_node: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> tuple[str, _RouteCatalogState | None] | None:
        context = self._catalog_proxy_operation_context(
            receiver,
            evaluation_order,
            states,
            aliases,
        )
        if context is None:
            return None
        context_status, chain, target, target_state = context
        if context_status != "normal" or target is None:
            return context_status, target_state
        if target_state is not None and not self._catalog_mutation_is_direct(
            source_node,
            target_state,
        ):
            return "dynamic", target_state
        prevent_status = self._catalog_proxy_chain_trap_status(
            chain,
            "preventExtensions",
            evaluation_order,
        )
        if prevent_status != "transparent":
            return prevent_status, target_state
        if target_state is None:
            return "unsupported", None

        if target_state.integrity == "mutable":
            target_state.integrity = "nonextensible"
        if operation == "preventExtensions":
            return "normal", target_state

        own_keys_status = self._catalog_proxy_chain_trap_status(
            chain,
            "ownKeys",
            evaluation_order,
        )
        if own_keys_status != "transparent":
            return own_keys_status, target_state
        members = list(target_state.member_kinds)
        members.extend(
            member for member in target_state.members if member not in target_state.member_kinds
        )
        for member in members:
            if operation == "freeze":
                descriptor_status = self._catalog_proxy_chain_trap_status(
                    chain,
                    "getOwnPropertyDescriptor",
                    evaluation_order,
                )
                if descriptor_status != "transparent":
                    return descriptor_status, target_state
            define_status = self._catalog_proxy_chain_trap_status(
                chain,
                "defineProperty",
                evaluation_order,
            )
            if define_status != "transparent":
                return define_status, target_state
            target_state.member_configurable[member] = False
            if operation == "freeze" and target_state.member_kinds.get(member, "data") == "data":
                target_state.member_writable[member] = False
        target_state.integrity = "frozen" if operation == "freeze" else "sealed"
        return "normal", target_state

    def _catalog_finish_proxy_operation(
        self,
        result: tuple[str, _RouteCatalogState | None],
        source_node: dict[str, Any],
        mutation_kind: str,
        *,
        abrupt_on_false: bool,
    ) -> str:
        status, target_state = result
        if status in {"dynamic", "unsupported"} and target_state is not None:
            self._invalidate_catalog_mutation(
                target_state,
                source_node,
                mutation_kind,
            )
        elif status == "abrupt" or (status == "false" and abrupt_on_false):
            self._mark_catalog_abrupt(source_node)
        return status

    def _catalog_proxy_get_member(
        self,
        receiver: Any,
        member: str,
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> tuple[str, _RouteCatalogState | None, dict[str, Any] | None] | None:
        context = self._catalog_proxy_operation_context(
            receiver,
            evaluation_order,
            states,
            aliases,
        )
        if context is None:
            return None
        context_status, chain, target, target_state = context
        if context_status != "normal" or target is None:
            return context_status, target_state, None
        get_status = self._catalog_proxy_chain_trap_status(
            chain,
            "get",
            evaluation_order,
        )
        if get_status != "transparent":
            return get_status, target_state, None
        if target_state is None:
            return "unsupported", None, None
        if target_state.member_kinds.get(member, "data") != "data":
            return "dynamic", target_state, None
        value = target_state.members.get(member, self._static_undefined_node())
        return "normal", target_state, value

    def _catalog_proxy_compound_member_assignment(
        self,
        receiver: Any,
        member: str,
        operator: str,
        value: dict[str, Any],
        source_node: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> bool:
        read = self._catalog_proxy_get_member(
            receiver,
            member,
            states=states,
            aliases=aliases,
            evaluation_order=evaluation_order,
        )
        if read is None:
            return False
        read_status, target_state, current = read
        if read_status != "normal" or current is None:
            self._catalog_finish_proxy_operation(
                (read_status, target_state),
                source_node,
                "proxy_compound_get",
                abrupt_on_false=False,
            )
            return True
        assigned: dict[str, Any] | None = None
        if operator == "+=":
            current_value = self._resolve_static_string(
                current,
                report_dynamic_dependency=True,
            )
            suffix = self._resolve_static_string(
                value,
                report_dynamic_dependency=True,
            )
            if (
                current_value is not None
                and suffix is not None
                and len(current_value) + len(suffix) <= _MAX_ROUTE_VALUE_LENGTH
            ):
                assigned = self._literal_node(current_value + suffix, value)
        if assigned is None:
            if target_state is not None:
                self._invalidate_catalog_mutation(
                    target_state,
                    source_node,
                    "proxy_compound_assignment",
                )
            return True
        write = self._catalog_proxy_set_member(
            receiver,
            member,
            assigned,
            states=states,
            aliases=aliases,
            evaluation_order=evaluation_order,
            execution_key=(
                "proxy_compound_set",
                id(source_node),
                id(receiver),
                member,
            ),
        )
        if write is None:
            return False
        self._catalog_finish_proxy_operation(
            write,
            source_node,
            "proxy_compound_set",
            abrupt_on_false=self._catalog_is_strict(source_node),
        )
        return True

    @staticmethod
    def _catalog_numeric_update_value(
        current: dict[str, Any],
        operator: str,
        source_node: dict[str, Any],
    ) -> dict[str, Any] | None:
        if current is _JS_UNDEFINED:
            number = math.nan
        elif current.get("type") == "Literal":
            value = current.get("value")
            if value is None:
                number = 0.0
            elif isinstance(value, bool):
                number = 1.0 if value else 0.0
            elif isinstance(value, (int, float)):
                number = float(value)
            elif isinstance(value, str):
                stripped = value.strip()
                if not stripped:
                    number = 0.0
                else:
                    try:
                        number = float(stripped)
                    except ValueError:
                        number = math.nan
            else:
                return None
        else:
            return None
        result_value = number + (1.0 if operator == "++" else -1.0)
        result: dict[str, Any] = {
            "type": "Literal",
            "value": result_value,
            "raw": str(result_value),
        }
        if isinstance(source_node.get("loc"), dict):
            result["loc"] = source_node["loc"]
        if isinstance(source_node.get("range"), list):
            result["range"] = source_node["range"]
        return result

    def _catalog_proxy_update_member(
        self,
        receiver: Any,
        member: str,
        operator: str,
        source_node: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> bool:
        read = self._catalog_proxy_get_member(
            receiver,
            member,
            states=states,
            aliases=aliases,
            evaluation_order=evaluation_order,
        )
        if read is None:
            return False
        read_status, target_state, current = read
        if read_status != "normal" or current is None:
            self._catalog_finish_proxy_operation(
                (read_status, target_state),
                source_node,
                "proxy_update_get",
                abrupt_on_false=False,
            )
            return True
        assigned = self._catalog_numeric_update_value(
            current,
            operator,
            source_node,
        )
        if assigned is None:
            if target_state is not None:
                self._invalidate_catalog_mutation(
                    target_state,
                    source_node,
                    "proxy_update",
                )
            return True
        write = self._catalog_proxy_set_member(
            receiver,
            member,
            assigned,
            states=states,
            aliases=aliases,
            evaluation_order=evaluation_order,
            execution_key=(
                "proxy_update_set",
                id(source_node),
                id(receiver),
                member,
            ),
        )
        if write is None:
            return False
        self._catalog_finish_proxy_operation(
            write,
            source_node,
            "proxy_update_set",
            abrupt_on_false=self._catalog_is_strict(source_node),
        )
        return True

    def _apply_catalog_proxy_operation_call(
        self,
        call: dict[str, Any],
        operation: str,
        native_root: str,
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> bool:
        arguments = call.get("arguments") or []
        if not arguments:
            return False
        evaluation_order = self._read_order(call, None)
        proxy_status, proxy = self._catalog_proxy_reference(
            arguments[0],
            evaluation_order,
        )
        if proxy_status != "normal" or proxy is None:
            return False

        if native_root == "Reflect" and operation == "deleteProperty":
            if len(arguments) < 2:
                return False
            member = self._resolve_static_string(arguments[1])
            if member is None:
                return False
            result = self._catalog_proxy_delete_member(
                arguments[0],
                member,
                call,
                states=states,
                aliases=aliases,
                evaluation_order=evaluation_order,
            )
            if result is None:
                return False
            self._catalog_finish_proxy_operation(
                result,
                call,
                "proxy_reflect_delete_property",
                abrupt_on_false=False,
            )
            return True

        if operation == "defineProperty":
            if len(arguments) != 3:
                return False
            member = self._resolve_static_string(arguments[1])
            if member is None:
                return False
            parsed = self._catalog_property_descriptor(
                arguments[2],
                evaluation_order,
                execution_key=(
                    "proxy_define_property",
                    id(call),
                    member,
                ),
                states=states,
                aliases=aliases,
            )
            if parsed is _ABRUPT_DESCRIPTOR:
                self._mark_catalog_abrupt(call)
                return True
            if not isinstance(parsed, _RoutePropertyDescriptor):
                context = self._catalog_proxy_operation_context(
                    arguments[0],
                    evaluation_order,
                    states,
                    aliases,
                )
                if context is None:
                    return False
                self._catalog_finish_proxy_operation(
                    ("dynamic", context[3]),
                    call,
                    "proxy_define_property",
                    abrupt_on_false=native_root == "Object",
                )
                return True
            result = self._catalog_proxy_define_member(
                arguments[0],
                member,
                parsed,
                call,
                states=states,
                aliases=aliases,
                evaluation_order=evaluation_order,
            )
            if result is None:
                return False
            self._catalog_finish_proxy_operation(
                result,
                call,
                "proxy_define_property",
                abrupt_on_false=native_root == "Object",
            )
            return True

        if native_root == "Object" and operation == "defineProperties":
            if len(arguments) != 2:
                return False
            descriptor_status, converted = self._catalog_define_properties_descriptors(
                arguments[1],
                evaluation_order,
                execution_id=id(call),
                states=states,
                aliases=aliases,
            )
            if descriptor_status == "abrupt":
                self._mark_catalog_abrupt(call)
                return True
            if descriptor_status != "normal":
                context = self._catalog_proxy_operation_context(
                    arguments[0],
                    evaluation_order,
                    states,
                    aliases,
                )
                if context is None:
                    return False
                self._catalog_finish_proxy_operation(
                    ("dynamic", context[3]),
                    call,
                    "proxy_define_properties",
                    abrupt_on_false=True,
                )
                return True
            for member, descriptor in converted:
                result = self._catalog_proxy_define_member(
                    arguments[0],
                    member,
                    descriptor,
                    call,
                    states=states,
                    aliases=aliases,
                    evaluation_order=evaluation_order,
                )
                if result is None:
                    return False
                status = self._catalog_finish_proxy_operation(
                    result,
                    call,
                    "proxy_define_properties",
                    abrupt_on_false=True,
                )
                if status != "normal":
                    return True
            return True

        if operation in _INTEGRITY_OPERATIONS:
            result = self._catalog_proxy_integrity_operation(
                arguments[0],
                operation,
                call,
                states=states,
                aliases=aliases,
                evaluation_order=evaluation_order,
            )
            if result is None:
                return False
            self._catalog_finish_proxy_operation(
                result,
                call,
                f"proxy_{operation}",
                abrupt_on_false=native_root == "Object",
            )
            return True
        return False

    def _catalog_proxy_set_member(
        self,
        receiver: Any,
        member: str,
        value: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
        execution_key: tuple[object, ...],
        reflect_receiver: Any = None,
    ) -> tuple[str, _RouteCatalogState | None] | None:
        context = self._catalog_proxy_set_context(
            receiver,
            evaluation_order,
            states,
            aliases,
        )
        if context is None:
            return None
        context_status, chain, target, target_state = context
        if context_status != "normal" or target is None:
            return context_status, target_state
        if target_state is not None and target_state.whole_state != "container":
            return "dynamic", target_state
        set_status = self._catalog_proxy_chain_set_trap_status(
            chain,
            evaluation_order,
            member=member,
            value=value,
            states=states,
            aliases=aliases,
        )
        if set_status != "transparent":
            return set_status, target_state

        distinct_receiver = False
        receiver_state = target_state
        if reflect_receiver is not None:
            target_identity = self._catalog_reference_identity(
                receiver,
                evaluation_order,
            )
            receiver_identity = self._catalog_reference_identity(
                reflect_receiver,
                evaluation_order,
            )
            if target_identity is None or receiver_identity is None:
                return "dynamic", target_state
            distinct_receiver = target_identity != receiver_identity
            if distinct_receiver:
                receiver_binding = self._catalog_set_receiver_binding(
                    reflect_receiver,
                    states,
                    aliases,
                )
                receiver_state = (
                    states.get(receiver_binding) if receiver_binding is not None else None
                )

        exists = False
        kind = "data"
        setter: dict[str, Any] | None = None
        writable: bool | None = True
        if target_state is not None:
            exists = member in target_state.members or member in target_state.member_kinds
            kind = target_state.member_kinds.get(member, "data")
            setter = target_state.member_setters.get(member) if kind == "accessor" else None
            writable = target_state.member_writable.get(member, True) if kind == "data" else False
        else:
            property_status, properties = self._catalog_captured_object_properties(
                target,
                evaluation_order,
                states=states,
                aliases=aliases,
            )
            if self._static_work > _MAX_ROUTE_STATIC_WORK:
                return "budget", None
            if property_status != "normal":
                return property_status, None
            descriptor = next(
                (candidate for property_name, candidate in properties if property_name == member),
                None,
            )
            if descriptor is not None:
                exists = True
                kind = descriptor.kind
                setter = descriptor.setter if kind == "accessor" else None
                writable = descriptor.writable if kind == "data" else False

        if exists and kind == "accessor":
            if setter is None:
                return "false", target_state
            return (
                self._catalog_setter_result(
                    setter,
                    value,
                    receiver_state=receiver_state,
                    states=states,
                    aliases=aliases,
                    evaluation_order=evaluation_order,
                    execution_key=execution_key,
                ),
                target_state,
            )
        if exists and writable is not True:
            return ("false" if writable is False else "dynamic"), target_state

        if distinct_receiver:
            if receiver_state is not None:
                if receiver_state.whole_state != "container":
                    return "dynamic", target_state
                receiver_status = self._catalog_assign_member(
                    receiver_state,
                    member,
                    value,
                    states=states,
                    aliases=aliases,
                    execution_key=execution_key,
                )
                return (
                    "false" if receiver_status == "abrupt" else receiver_status,
                    target_state,
                )
            receiver_status, receiver_properties = self._catalog_plain_object_properties(
                reflect_receiver,
                evaluation_order,
                states=states,
                aliases=aliases,
                effect_read_order=evaluation_order,
            )
            if receiver_status != "normal":
                return receiver_status, target_state
            receiver_descriptor = next(
                (
                    candidate
                    for property_name, candidate in receiver_properties
                    if property_name == member
                ),
                None,
            )
            if receiver_descriptor is not None and (
                receiver_descriptor.kind != "data" or receiver_descriptor.writable is not True
            ):
                return "dynamic", target_state
            return "normal", target_state

        descriptor_status = self._catalog_proxy_chain_trap_status(
            chain,
            "getOwnPropertyDescriptor",
            evaluation_order,
        )
        if descriptor_status != "transparent":
            return descriptor_status, target_state
        define_status = self._catalog_proxy_chain_trap_status(
            chain,
            "defineProperty",
            evaluation_order,
        )
        if define_status != "transparent":
            return define_status, target_state
        if target_state is None:
            self._catalog_record_proxy_target_mutation(
                target,
                value,
                evaluation_order,
                "set",
                member,
                value,
            )
            return "normal", None
        if not exists and target_state.integrity in {"frozen", "nonextensible", "sealed"}:
            return "false", target_state
        write_status = self._catalog_assign_member(
            target_state,
            member,
            value,
            states=states,
            aliases=aliases,
            execution_key=execution_key,
        )
        return ("false" if write_status == "abrupt" else write_status), target_state

    def _catalog_plain_setter_result(
        self,
        receiver: Any,
        member: str,
        value: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
        execution_key: tuple[object, ...],
    ) -> str | None:
        property_status, properties = self._catalog_plain_object_properties(
            receiver,
            evaluation_order,
            states=states,
            aliases=aliases,
            effect_read_order=evaluation_order,
        )
        if property_status != "normal":
            return None
        descriptor = next(
            (candidate for property_name, candidate in properties if property_name == member),
            None,
        )
        if descriptor is None or descriptor.kind != "accessor":
            return None
        if descriptor.setter is None:
            return "false"
        return self._catalog_setter_result(
            descriptor.setter,
            value,
            receiver_state=None,
            states=states,
            aliases=aliases,
            evaluation_order=evaluation_order,
            execution_key=execution_key,
        )

    def _catalog_finish_proxy_set(
        self,
        result: tuple[str, _RouteCatalogState | None],
        source_node: dict[str, Any],
        mutation_kind: str,
        *,
        abrupt_on_false: bool,
    ) -> str:
        status, target_state = result
        if status in {"dynamic", "unsupported"} and target_state is not None:
            self._invalidate_catalog_mutation(
                target_state,
                source_node,
                mutation_kind,
            )
        elif status == "abrupt" or (status == "false" and abrupt_on_false):
            self._mark_catalog_abrupt(source_node)
        return status

    def _catalog_proxy_logical_assignment_should_set(
        self,
        receiver: Any,
        member: str,
        operator: str,
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        evaluation_order: int,
    ) -> tuple[str, bool | None, _RouteCatalogState | None] | None:
        context = self._catalog_proxy_set_context(
            receiver,
            evaluation_order,
            states,
            aliases,
        )
        if context is None:
            return None
        context_status, chain, target, target_state = context
        if context_status != "normal" or target is None:
            return context_status, None, target_state
        get_status = self._catalog_proxy_chain_trap_status(
            chain,
            "get",
            evaluation_order,
        )
        if get_status != "transparent":
            return get_status, None, target_state
        if target_state is None:
            return "dynamic", None, None
        if target_state.member_kinds.get(member, "data") == "accessor":
            return "dynamic", None, target_state
        current = target_state.members.get(member)
        if current is None or self._catalog_value_is_static_undefined(
            current,
            report_dynamic_dependency=True,
        ):
            truthy = False
            nullish = True
        else:
            resolved = self._resolve_node(
                current,
                set(),
                0,
                evaluation_order,
                report_dynamic_dependency=True,
            )
            if not isinstance(resolved, dict) or resolved.get("type") != "Literal":
                return "dynamic", None, target_state
            current_value = resolved.get("value")
            nullish = current_value is None
            if isinstance(current_value, (int, float)) and not isinstance(
                current_value,
                bool,
            ):
                truthy = bool(current_value) and not (
                    isinstance(current_value, float) and math.isnan(current_value)
                )
            else:
                truthy = bool(current_value)
        should_set = (
            operator == "&&="
            and truthy
            or operator == "||="
            and not truthy
            or operator == "??="
            and nullish
        )
        return "normal", should_set, target_state

    def _catalog_proxy_assign_source_context(
        self,
        source: Any,
        evaluation_order: int,
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        report_dynamic_dependency: bool = False,
    ) -> (
        tuple[
            str,
            list[_RouteProxyReference],
            _RouteCapturedReference | None,
            tuple[str, ...],
        ]
        | None
    ):
        if report_dynamic_dependency:
            resolved_source = self._resolve_node(
                source,
                set(),
                0,
                evaluation_order,
                report_dynamic_dependency=True,
            )
            if isinstance(resolved_source, dict) and resolved_source.get("type") == "NewExpression":
                for argument in (resolved_source.get("arguments") or [])[:2]:
                    self._resolve_node(
                        argument,
                        set(),
                        0,
                        evaluation_order,
                        report_dynamic_dependency=True,
                    )
        proxy_status, proxy = self._catalog_proxy_reference(
            source,
            evaluation_order,
        )
        if proxy_status == "not_proxy":
            return None
        if proxy_status != "normal" or proxy is None:
            return proxy_status, [], None, ()
        chain_status, chain, target = self._catalog_proxy_chain(
            proxy,
            evaluation_order,
        )
        if chain_status != "normal" or target is None:
            return chain_status, chain, None, ()
        own_keys_status = self._catalog_proxy_chain_trap_status(
            chain,
            "ownKeys",
            evaluation_order,
        )
        if own_keys_status != "transparent":
            return own_keys_status, chain, target, ()
        property_status, properties = self._catalog_captured_object_properties(
            target,
            evaluation_order,
            states=states,
            aliases=aliases,
        )
        if self._static_work > _MAX_ROUTE_STATIC_WORK:
            return "budget", chain, target, ()
        if property_status != "normal":
            return property_status, chain, target, ()
        return "normal", chain, target, tuple(member for member, _descriptor in properties)

    def _catalog_proxy_assign_source_entry(
        self,
        chain: list[_RouteProxyReference],
        target: _RouteCapturedReference,
        member: str,
        evaluation_order: int,
        *,
        execution_id: int,
        source: Any,
        execute_accessor: bool,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, str | None, dict[str, Any] | None]:
        refreshed_status, refreshed_properties = self._catalog_captured_object_properties(
            target,
            evaluation_order,
            states=states,
            aliases=aliases,
        )
        if refreshed_status != "normal":
            return refreshed_status, None, None
        descriptor = next(
            (
                candidate
                for property_name, candidate in refreshed_properties
                if property_name == member
            ),
            None,
        )
        if descriptor is None:
            return "skip", None, None
        descriptor_status = self._catalog_proxy_chain_trap_status(
            chain,
            "getOwnPropertyDescriptor",
            evaluation_order,
        )
        if descriptor_status != "transparent":
            return descriptor_status, None, None
        if descriptor.enumerable is False:
            return "skip", None, None
        if descriptor.enumerable is not True:
            return "dynamic", None, None
        get_status, trapped_value = self._catalog_proxy_chain_get_trap_result(
            chain,
            member,
            evaluation_order,
        )
        if get_status == "normal":
            if trapped_value is None:
                return "dynamic", None, None
            return "normal", "data", trapped_value
        if get_status != "transparent":
            return get_status, None, None
        if descriptor.kind == "accessor":
            getter = descriptor.getter
            if getter is None:
                value_node = self._static_undefined_node()
            elif not execute_accessor:
                return "normal", "getter", getter
            else:
                execution_key = (
                    "proxy_object_assign_get",
                    execution_id,
                    id(source),
                    member,
                )
                getter_status, getter_value = self._catalog_accessor_result_once(
                    execution_key,
                    getter,
                    receiver_state=None,
                    states=states,
                    aliases=aliases,
                    allow_cross_owner_writes=True,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if self._static_work > _MAX_ROUTE_STATIC_WORK:
                    return "budget", None, None
                publication_key = (id(getter), *execution_key)
                if (
                    getter_status in {"normal", "abrupt"}
                    and publication_key not in self._catalog_published_accessor_executions
                ):
                    self._catalog_published_accessor_executions.add(publication_key)
                    self._append_invoked_cross_owner_writes(
                        id(getter),
                        evaluation_order,
                    )
                if getter_status != "normal" or getter_value is None:
                    return getter_status, None, None
                value_node = getter_value
        else:
            value = descriptor.value
            if not isinstance(value, dict):
                return "dynamic", None, None
            snapshot = self._snapshot_catalog_value(
                value,
                min(evaluation_order, target.read_limit),
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if self._static_work > _MAX_ROUTE_STATIC_WORK:
                return "budget", None, None
            if not isinstance(snapshot, dict) or not self._catalog_value_is_exact(
                snapshot,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                return "dynamic", None, None
            value_node = snapshot
        return "normal", "data", value_node

    def _catalog_proxy_assign_source_entries(
        self,
        source: Any,
        evaluation_order: int,
        *,
        execution_id: int,
        execute_accessors: bool,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, list[tuple[str, str, dict[str, Any]]]] | None:
        context = self._catalog_proxy_assign_source_context(
            source,
            evaluation_order,
            states=states,
            aliases=aliases,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if context is None:
            return None
        status, chain, target, members = context
        entries: list[tuple[str, str, dict[str, Any]]] = []
        if status != "normal" or target is None:
            return status, entries
        for member in members:
            entry_status, entry_kind, entry_node = self._catalog_proxy_assign_source_entry(
                chain,
                target,
                member,
                evaluation_order,
                execution_id=execution_id,
                source=source,
                execute_accessor=execute_accessors,
                states=states,
                aliases=aliases,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if entry_status == "skip":
                continue
            if entry_status != "normal" or entry_kind is None or entry_node is None:
                return entry_status, entries
            entries.append((member, entry_kind, entry_node))
        return "normal", entries

    def _catalog_proxy_assign_source_definitely_abrupt(
        self,
        source: Any,
        evaluation_order: int,
    ) -> bool:
        proxy_status, proxy = self._catalog_proxy_reference(
            source,
            evaluation_order,
        )
        if proxy_status != "normal" or proxy is None:
            return proxy_status == "abrupt"
        chain_status, chain, target = self._catalog_proxy_chain(
            proxy,
            evaluation_order,
        )
        if chain_status != "normal" or target is None:
            return chain_status == "abrupt"
        own_keys_status = self._catalog_proxy_chain_trap_status(
            chain,
            "ownKeys",
            evaluation_order,
        )
        if own_keys_status != "transparent":
            return own_keys_status == "abrupt"
        property_status, properties = self._catalog_captured_object_properties(
            target,
            evaluation_order,
        )
        if property_status != "normal":
            return property_status == "abrupt"
        for _member, descriptor in properties:
            descriptor_status = self._catalog_proxy_chain_trap_status(
                chain,
                "getOwnPropertyDescriptor",
                evaluation_order,
            )
            if descriptor_status != "transparent":
                return descriptor_status == "abrupt"
            if descriptor.enumerable is not True:
                continue
            get_status = self._catalog_proxy_chain_trap_status(
                chain,
                "get",
                evaluation_order,
            )
            if get_status != "transparent":
                return get_status == "abrupt"
            if descriptor.kind == "accessor":
                return False
        return False

    def _catalog_proxy_handler_properties(
        self,
        node: Any,
        evaluation_order: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> tuple[dict[str, tuple[str, dict[str, Any]]], bool] | None:
        current = node
        binding: tuple[int, str] | None = None
        base_order = -1
        if isinstance(current, dict) and current.get("type") == "Identifier":
            name = current.get("name")
            if not isinstance(name, str):
                return None
            binding = self._route_binding(name, current)
            version = self._latest_route_version(
                self._binding_versions.get(binding),
                evaluation_order,
            )
            if version is None:
                return None
            if not version.exact:
                self._observe_dependency_dynamic(
                    binding,
                    version,
                    publish=report_dynamic_dependency,
                )
                return None
            if not isinstance(version.value, dict):
                return None
            current = version.value
            base_order = version.order
        current = self._resolve_node(
            current,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(current, dict):
            return None

        properties: dict[str, tuple[str, dict[str, Any]]] = {}
        null_prototype = False
        if current.get("type") == "ObjectExpression":
            for prop in current.get("properties", []) or []:
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    return None
                member = self._static_property_name_for_consumer(
                    prop,
                    evaluation_order=evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                value = prop.get("value")
                if not member or not isinstance(value, dict):
                    return None
                if (
                    member == "__proto__"
                    and prop.get("kind") in {None, "init"}
                    and prop.get("computed") is not True
                    and value.get("type") == "Literal"
                    and value.get("value") is None
                ):
                    null_prototype = True
                    continue
                kind = prop.get("kind")
                if kind in {None, "init"}:
                    properties[member] = ("data", value)
                elif kind in {"get", "set"}:
                    properties[member] = ("accessor", value)
                else:
                    return None
        elif (
            current.get("type") == "CallExpression"
            and self._catalog_native_call(
                current,
                root="Object",
                operations={"create"},
            )
            == "create"
        ):
            arguments = current.get("arguments") or []
            if not (
                len(arguments) == 1
                and isinstance(arguments[0], dict)
                and arguments[0].get("type") == "Literal"
                and arguments[0].get("value") is None
            ):
                return None
            null_prototype = True
        else:
            return None

        if binding is None:
            return properties, null_prototype
        for member, version in self._catalog_visible_member_versions(
            binding,
            after_order=base_order,
            read_order=evaluation_order,
        ):
            if member == "*" or not version.exact:
                if not version.exact:
                    self._observe_dependency_dynamic(
                        binding,
                        version,
                        publish=report_dynamic_dependency,
                    )
                return None
            if version.kind == "member_delete":
                properties.pop(member, None)
                continue
            if not isinstance(version.value, dict):
                return None
            properties[member] = ("data", version.value)
        return properties, null_prototype

    def _catalog_proxy_target_status(
        self,
        node: Any,
        evaluation_order: int,
        *,
        required_traps: tuple[str, ...],
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, dict[str, Any] | None]:
        current = self._resolve_node(
            node,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if not isinstance(current, dict) or current.get("type") != "NewExpression":
            return "dynamic", None
        callee = current.get("callee")
        arguments = current.get("arguments") or []
        if (
            not isinstance(callee, dict)
            or callee.get("type") != "Identifier"
            or self._catalog_native_root(callee) != "Proxy"
            or not self._catalog_native_member_stable(
                current,
                "Proxy",
                "prototype",
            )
            or len(arguments) != 2
        ):
            return "dynamic", None
        target_node = arguments[0]
        target = self._resolve_node(
            target_node,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if (
            not isinstance(target, dict)
            or target.get("type") not in {"ArrayExpression", "ObjectExpression"}
            or not self._catalog_container_binding_stable(
                target_node,
                evaluation_order,
            )
        ):
            return "dynamic", None
        handler_state = self._catalog_proxy_handler_properties(
            arguments[1],
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if handler_state is None:
            return "dynamic", None
        properties, null_prototype = handler_state
        if properties:
            for trap in required_traps:
                property_state = properties.get(trap)
                if property_state is None:
                    continue
                kind, value = property_state
                if kind == "accessor":
                    getter_status, getter_value = self._catalog_accessor_result_once(
                        (
                            "transparent_proxy_handler_trap_get",
                            id(current),
                            trap,
                            evaluation_order,
                        ),
                        value,
                        receiver_state=None,
                        states=None,
                        aliases=None,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    if getter_status != "normal" or getter_value is None:
                        return getter_status, None
                    value = getter_value
                elif kind != "data":
                    return "dynamic", None
                if self._catalog_value_is_static_undefined(
                    value,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    continue
                resolved_value = self._resolve_node(
                    value,
                    set(),
                    0,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if (
                    isinstance(resolved_value, dict)
                    and resolved_value.get("type") == "Literal"
                    and resolved_value.get("value") is None
                ):
                    continue
                if isinstance(resolved_value, dict) and resolved_value.get("type") in {
                    "ArrowFunctionExpression",
                    "FunctionExpression",
                }:
                    return "dynamic", None
                return "abrupt", None
        if not null_prototype and not self._catalog_native_member_stable(
            current,
            "Object",
            "prototype",
        ):
            return "dynamic", None
        return "transparent", target_node

    def _catalog_transparent_proxy_target(
        self,
        node: Any,
        evaluation_order: int,
        *,
        required_traps: tuple[str, ...] | None = None,
    ) -> dict[str, Any] | None:
        status, target_node = self._catalog_proxy_target_status(
            node,
            evaluation_order,
            required_traps=required_traps
            or (
                "defineProperty",
                "deleteProperty",
                "get",
                "getOwnPropertyDescriptor",
                "has",
                "isExtensible",
                "ownKeys",
                "preventExtensions",
                "set",
                "setPrototypeOf",
            ),
        )
        if status != "transparent" or target_node is None:
            return None
        proxy_status, proxy = self._catalog_proxy_reference(
            node,
            evaluation_order,
        )
        if proxy_status == "normal" and proxy is not None:
            chain_status, _chain, captured_target = self._catalog_proxy_chain(
                proxy,
                evaluation_order,
            )
            if (
                chain_status == "normal"
                and captured_target is not None
                and self._catalog_proxy_target_mutations.get(id(captured_target.value))
            ):
                property_status, captured_properties = self._catalog_captured_object_properties(
                    captured_target,
                    evaluation_order,
                )
                if property_status != "normal" or any(
                    descriptor.kind != "data" or not isinstance(descriptor.value, dict)
                    for _member, descriptor in captured_properties
                ):
                    return None
                replayed_target = self._bounded_composition_object(
                    [
                        self._synthetic_composition_property(
                            member,
                            descriptor.value,
                            descriptor.value,
                        )
                        for member, descriptor in captured_properties
                        if isinstance(descriptor.value, dict)
                    ],
                    captured_target.value,
                )
                return replayed_target if isinstance(replayed_target, dict) else None
        target = self._snapshot_catalog_value(
            target_node,
            evaluation_order,
        )
        if isinstance(target, dict) and target.get("type") in {
            "ArrayExpression",
            "ObjectExpression",
        }:
            return target
        if isinstance(target_node, dict) and target_node.get("type") in {
            "ArrayExpression",
            "ObjectExpression",
        }:
            return target_node
        return None

    def _catalog_transparent_proxy_target_for_consumer(
        self,
        node: Any,
        evaluation_order: int,
        *,
        required_traps: tuple[str, ...] | None = None,
        report_dynamic_dependency: bool = False,
    ) -> dict[str, Any] | None:
        target = (
            self._catalog_transparent_proxy_target(
                node,
                evaluation_order,
                required_traps=required_traps,
            )
            if required_traps is not None
            else self._catalog_transparent_proxy_target(node, evaluation_order)
        )
        if not report_dynamic_dependency:
            return target
        resolved = self._resolve_node(
            node,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=True,
        )
        if isinstance(resolved, dict) and resolved.get("type") == "NewExpression":
            arguments = resolved.get("arguments") or []
            for argument in arguments[:2]:
                self._resolve_node(
                    argument,
                    set(),
                    0,
                    evaluation_order,
                    report_dynamic_dependency=True,
                )
        return target

    def _catalog_object_own_properties_in_key_order(
        self,
        node: dict[str, Any],
        evaluation_order: int,
    ) -> list[tuple[str, dict[str, Any]]] | None:
        if node.get("type") != "ObjectExpression":
            return None
        properties: dict[str, dict[str, Any]] = {}
        insertion_order: list[str] = []
        for prop in node.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return None
            member = self._static_property_name(
                prop,
                evaluation_order=evaluation_order,
            )
            if not member:
                return None
            if (
                member == "__proto__"
                and prop.get("kind") in {None, "init"}
                and prop.get("computed") is not True
            ):
                continue
            if member not in properties:
                insertion_order.append(member)
            properties[member] = prop
        integer_members = sorted(
            (
                (index, member)
                for member in insertion_order
                if (index := self._javascript_array_index(member)) is not None
            ),
            key=lambda item: item[0],
        )
        ordered_members = [member for _index, member in integer_members]
        ordered_members.extend(
            member for member in insertion_order if self._javascript_array_index(member) is None
        )
        return [(member, properties[member]) for member in ordered_members]

    def _catalog_define_properties_descriptors(
        self,
        descriptors_node: Any,
        evaluation_order: int,
        *,
        execution_id: int,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, list[tuple[str, _RoutePropertyDescriptor]]]:
        evidence = self._begin_catalog_local_evidence()
        try:
            result = self._catalog_define_properties_descriptors_impl(
                descriptors_node,
                evaluation_order,
                execution_id=execution_id,
                states=states,
                aliases=aliases,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        except BaseException:
            self._finish_catalog_local_evidence(evidence, selected=False)
            raise
        self._finish_catalog_local_evidence(evidence, selected=True)
        return result

    def _catalog_define_properties_descriptors_impl(
        self,
        descriptors_node: Any,
        evaluation_order: int,
        *,
        execution_id: int,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, list[tuple[str, _RoutePropertyDescriptor]]]:
        cache_key = (execution_id, evaluation_order)
        cached = self._catalog_define_properties_cache.get(cache_key)
        if cached is not None:
            if isinstance(cached, _RouteDefinePropertiesExecution):
                if not self._catalog_replay_accessor_effects(
                    cached.accessor_effect_keys,
                    receiver_state=None,
                    states=states,
                    aliases=aliases,
                ):
                    return "dynamic", []
                self._record_catalog_accessor_effect_keys(
                    cached.accessor_effect_keys,
                )
                cached_result = cached.result
            else:
                cached_result = cached
            self._observe_dependency_facts(
                self._catalog_define_properties_dependency_facts_cache.get(
                    cache_key,
                    (),
                ),
                publish=report_dynamic_dependency,
            )
            return cached_result
        fact_evidence = self._catalog_local_evidence_stack[-1]
        fact_start = len(fact_evidence.facts)
        accessor_effect_start = len(fact_evidence.accessor_effect_keys)
        result: tuple[
            str,
            list[tuple[str, _RoutePropertyDescriptor]],
        ]

        def cache_result(
            value: tuple[str, list[tuple[str, _RoutePropertyDescriptor]]],
        ) -> tuple[str, list[tuple[str, _RoutePropertyDescriptor]]]:
            accessor_effect_keys = tuple(fact_evidence.accessor_effect_keys[accessor_effect_start:])
            self._catalog_define_properties_cache[cache_key] = _RouteDefinePropertiesExecution(
                result=value,
                accessor_effect_keys=accessor_effect_keys,
            )
            self._catalog_define_properties_dependency_facts_cache[cache_key] = tuple(
                dict.fromkeys(fact_evidence.facts[fact_start:])
            )
            return value

        descriptor_map_status, descriptor_properties = self._catalog_plain_object_properties(
            descriptors_node,
            evaluation_order,
            states=states,
            aliases=aliases,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if descriptor_map_status == "abrupt":
            result = ("abrupt", [])
            return cache_result(result)
        if descriptor_map_status != "normal":
            result = ("dynamic", [])
            return cache_result(result)
        converted: list[tuple[str, _RoutePropertyDescriptor]] = []
        for member, descriptor_prop in descriptor_properties:
            if descriptor_prop.enumerable is not True:
                continue
            member_fact_start = len(fact_evidence.facts)
            if not self._spend_static_work():
                result = ("dynamic", [])
                return cache_result(result)
            descriptor_value = descriptor_prop.value
            if descriptor_prop.kind == "accessor":
                getter = descriptor_prop.getter
                if getter is None:
                    descriptor_value = self._static_undefined_node()
                else:
                    getter_status, getter_value = self._catalog_accessor_result_once(
                        (
                            "define_properties_get",
                            execution_id,
                            member,
                        ),
                        getter,
                        receiver_state=None,
                        states=states,
                        aliases=aliases,
                        allow_cross_owner_writes=True,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                    publication_key = (
                        id(getter),
                        "define_properties_get",
                        execution_id,
                        member,
                    )
                    if (
                        getter_status in {"normal", "abrupt"}
                        and publication_key not in self._catalog_published_accessor_executions
                    ):
                        self._catalog_published_accessor_executions.add(publication_key)
                        self._append_invoked_cross_owner_writes(
                            id(getter),
                            evaluation_order,
                        )
                    if getter_status == "abrupt":
                        result = ("abrupt", [])
                        return cache_result(result)
                    if getter_status != "normal" or getter_value is None:
                        result = ("dynamic", [])
                        return cache_result(result)
                    descriptor_value = getter_value
            if self._catalog_value_is_static_undefined(
                descriptor_value,
                report_dynamic_dependency=report_dynamic_dependency,
            ):
                result = ("abrupt", [])
                return cache_result(result)
            parsed_descriptor = self._catalog_property_descriptor(
                descriptor_value,
                evaluation_order,
                execution_key=("define_properties_descriptor", execution_id, member),
                states=states,
                aliases=aliases,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if parsed_descriptor is _ABRUPT_DESCRIPTOR:
                result = ("abrupt", [])
                return cache_result(result)
            if not isinstance(parsed_descriptor, _RoutePropertyDescriptor):
                result = ("dynamic", [])
                return cache_result(result)
            member_facts = tuple(dict.fromkeys(fact_evidence.facts[member_fact_start:]))
            parsed_descriptor.dependency_facts = tuple(
                dict.fromkeys((*parsed_descriptor.dependency_facts, *member_facts))
            )
            if member_facts:
                parsed_descriptor.provenance = (
                    *parsed_descriptor.provenance,
                    ("define", execution_id, evaluation_order),
                )
            converted.append((member, parsed_descriptor))
        result = ("normal", converted)
        return cache_result(result)

    def _catalog_assign_source_entries(
        self,
        source: Any,
        evaluation_order: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> list[tuple[str, str, dict[str, Any]]] | None:
        evidence = self._begin_catalog_local_evidence()
        try:
            result = self._catalog_assign_source_entries_impl(
                source,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        except BaseException:
            self._finish_catalog_local_evidence(evidence, selected=False)
            raise
        self._finish_catalog_local_evidence(evidence, selected=True)
        return result

    def _catalog_assign_source_entries_impl(
        self,
        source: Any,
        evaluation_order: int,
        *,
        report_dynamic_dependency: bool = False,
    ) -> list[tuple[str, str, dict[str, Any]]] | None:
        cache_key = (id(source), evaluation_order)
        if cache_key in self._catalog_assign_source_entries_cache:
            self._observe_dependency_facts(
                self._catalog_assign_dependency_facts_cache.get(cache_key, ()),
                publish=report_dynamic_dependency,
            )
            return self._catalog_assign_source_entries_cache[cache_key]
        fact_evidence = self._catalog_local_evidence_stack[-1]
        fact_start = len(fact_evidence.facts)

        def cache_result(
            value: list[tuple[str, str, dict[str, Any]]] | None,
        ) -> list[tuple[str, str, dict[str, Any]]] | None:
            self._catalog_assign_source_entries_cache[cache_key] = value
            self._catalog_assign_dependency_facts_cache[cache_key] = tuple(
                dict.fromkeys(fact_evidence.facts[fact_start:])
            )
            return value

        resolved_primitive = self._resolve_node(
            source,
            set(),
            0,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if self._catalog_value_is_static_undefined(
            source,
            report_dynamic_dependency=report_dynamic_dependency,
        ) or (
            isinstance(resolved_primitive, dict)
            and resolved_primitive.get("type") == "Literal"
            and (
                resolved_primitive.get("value") is None
                or isinstance(resolved_primitive.get("value"), bool)
                or isinstance(resolved_primitive.get("value"), (int, float))
                and not isinstance(resolved_primitive.get("value"), bool)
            )
        ):
            return cache_result([])
        property_status, final_properties = self._catalog_plain_object_properties(
            source,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        if property_status == "abrupt":
            return cache_result(None)
        if property_status == "normal":
            final_entries: list[tuple[str, str, dict[str, Any]]] = []
            for member, property_descriptor in final_properties:
                if property_descriptor.enumerable is not True:
                    continue
                if property_descriptor.kind == "accessor":
                    if property_descriptor.getter is None:
                        final_entries.append(
                            (
                                member,
                                "data",
                                self._static_undefined_node(),
                            )
                        )
                    else:
                        final_entries.append(
                            (
                                member,
                                "getter",
                                property_descriptor.getter,
                            )
                        )
                    continue
                value = property_descriptor.value
                if not isinstance(value, dict):
                    return cache_result(None)
                projected = self._catalog_project_exact_value(
                    value,
                    evaluation_order,
                )
                self._observe_dependency_facts(
                    projected.facts,
                    publish=report_dynamic_dependency,
                )
                if projected.status == "exact" and projected.value is not None:
                    final_entries.append((member, "data", projected.value))
                    continue
                transparent_value = self._catalog_transparent_proxy_target_for_consumer(
                    value,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                snapshot = (
                    transparent_value
                    if transparent_value is not None
                    else self._snapshot_catalog_value(
                        value,
                        evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                )
                if not isinstance(snapshot, dict) or not self._catalog_value_is_exact(
                    snapshot,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return cache_result(None)
                final_entries.append((member, "data", snapshot))
            return cache_result(final_entries)
        transparent_target = self._catalog_transparent_proxy_target_for_consumer(
            source,
            evaluation_order,
            report_dynamic_dependency=report_dynamic_dependency,
        )
        current: dict[str, Any] | _InvalidStaticComposition | None
        if transparent_target is not None:
            current = transparent_target
        else:
            current = self._snapshot_catalog_value(
                source,
                evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if not isinstance(current, dict) or current.get("type") != "ObjectExpression":
                raw_current = self._resolve_node(
                    source,
                    set(),
                    0,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if (
                    not isinstance(raw_current, dict)
                    or raw_current.get("type") != "ObjectExpression"
                    or not self._catalog_container_binding_stable_for_consumer(
                        source,
                        evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                ):
                    return None
                current = raw_current
        if current.get("type") != "ObjectExpression":
            return None
        entries: dict[str, tuple[str, dict[str, Any]]] = {}
        insertion_order: list[str] = []
        for prop in current.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return None
            member = self._static_property_name_for_consumer(
                prop,
                evaluation_order=evaluation_order,
                report_dynamic_dependency=report_dynamic_dependency,
            )
            if not member:
                return None
            if (
                member == "__proto__"
                and prop.get("kind") in {None, "init"}
                and prop.get("computed") is not True
            ):
                continue
            value = prop.get("value")
            if not isinstance(value, dict):
                return None
            kind = prop.get("kind")
            if kind == "get":
                resolved_getter = self._resolve_node(
                    value,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                if not (
                    isinstance(resolved_getter, dict)
                    and resolved_getter.get("type")
                    in {"ArrowFunctionExpression", "FunctionExpression"}
                ):
                    return None
                entry = ("getter", resolved_getter)
            elif kind in {None, "init"}:
                projected = self._catalog_project_exact_value(
                    value,
                    evaluation_order,
                )
                self._observe_dependency_facts(
                    projected.facts,
                    publish=report_dynamic_dependency,
                )
                if projected.status == "exact" and projected.value is not None:
                    entry = ("data", projected.value)
                    if member not in entries:
                        insertion_order.append(member)
                    entries[member] = entry
                    continue
                transparent_value = self._catalog_transparent_proxy_target_for_consumer(
                    value,
                    evaluation_order,
                    report_dynamic_dependency=report_dynamic_dependency,
                )
                snapshot = (
                    transparent_value
                    if transparent_value is not None
                    else self._snapshot_catalog_value(
                        value,
                        evaluation_order,
                        report_dynamic_dependency=report_dynamic_dependency,
                    )
                )
                if not isinstance(snapshot, dict) or not self._catalog_value_is_exact(
                    snapshot,
                    report_dynamic_dependency=report_dynamic_dependency,
                ):
                    return None
                entry = ("data", snapshot)
            elif kind == "set":
                entry = ("data", self._static_undefined_node())
            else:
                return None
            if member not in entries:
                insertion_order.append(member)
            entries[member] = entry
        integer_members = sorted(
            (
                (index, member)
                for member in insertion_order
                if (index := self._javascript_array_index(member)) is not None
            ),
            key=lambda item: item[0],
        )
        ordered_members = [member for _index, member in integer_members]
        ordered_members.extend(
            member for member in insertion_order if self._javascript_array_index(member) is None
        )
        result = [(member, entries[member][0], entries[member][1]) for member in ordered_members]
        return cache_result(result)

    def _catalog_assign_member(
        self,
        state: _RouteCatalogState,
        member: str,
        value: dict[str, Any],
        *,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        execution_key: tuple[object, ...],
    ) -> str:
        exists = member in state.members or member in state.member_kinds
        if state.integrity == "frozen":
            return "abrupt"
        if not exists and state.integrity in {"nonextensible", "sealed"}:
            return "abrupt"
        if state.member_kinds.get(member, "data") == "accessor":
            setter = state.member_setters.get(member)
            if setter is None:
                return "abrupt"
            setter_status, _setter_value = self._catalog_accessor_result_once(
                execution_key,
                setter,
                receiver_state=state,
                states=states,
                aliases=aliases,
                incoming_value=value,
                report_dynamic_dependency=True,
            )
            return setter_status
        if exists and not state.member_writable.get(member, True):
            return "abrupt"
        state.members[member] = value
        if not exists:
            state.member_configurable[member] = True
            state.member_enumerable[member] = True
            state.member_getters[member] = None
            state.member_kinds[member] = "data"
            state.member_setters[member] = None
            state.member_writable[member] = True
        state.whole_state = "container"
        return "normal"

    def _catalog_owner_slot_state(
        self,
        owner: Any,
        member: str,
        states: dict[tuple[int, str], _RouteCatalogState],
    ) -> _RouteCatalogState | None:
        matches = self._static_catalog_owner_states(owner, states)
        exact = [state for state, path in matches if path == (member,)]
        if len(exact) == 1:
            return exact[0]
        raw_identity = self._raw_static_catalog_descriptor_identity(
            owner,
            member,
        )
        if raw_identity is None:
            return None
        binding = raw_identity[0]
        binding = self._catalog_path_aliases.get(
            binding,
            self._catalog_object_path_aliases.get(binding, binding),
        )
        return states.get(binding)

    def _catalog_parent_target_is_proven(
        self,
        owner: Any,
        evaluation_order: int,
    ) -> bool:
        transparent_target = self._catalog_transparent_proxy_target(
            owner,
            evaluation_order,
        )
        current = (
            transparent_target
            if transparent_target is not None
            else self._resolve_node(
                owner,
                set(),
                0,
                evaluation_order,
            )
        )
        if not isinstance(current, dict) or current.get("type") != "ObjectExpression":
            return False
        return (
            self._catalog_object_has_own_accessor(
                current,
                evaluation_order,
            )
            is False
        )

    def _replace_catalog_parent_slot(
        self,
        *,
        owner: Any,
        member: str,
        value_node: dict[str, Any],
        source_node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        state_order: list[_RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        mutation_kind: str,
    ) -> bool:
        semantic_object = bool(
            self._is_semantic_route_enum_name(member)
            and self._semantic_object_initializer_candidate(value_node)
        )
        if not self._is_route_catalog_name(member) and not semantic_object:
            return False
        identity = self._retarget_catalog_slot_replacement(
            owner,
            member,
            states,
            aliases,
        )
        if identity is None:
            return False
        binding, declaration_name, _catalog_name = identity
        state = states.get(binding)
        if state is None:
            state = _RouteCatalogState(
                binding,
                declaration_name,
                self._catalog_execution_owner(source_node),
            )
            state.atomic_inventory = True
            states[binding] = state
            state_order.append(state)
        if semantic_object:
            state.semantic_object = True
        self._detach_catalog_aliases(
            state.binding,
            aliases,
            identity_replaced=True,
        )
        self._replace_catalog_state(
            state,
            value_node,
            source_node,
            mutation_kind,
        )
        state.static_configurable = True
        state.static_enumerable = True
        state.static_present = True
        state.static_writable = True
        return True

    def _restore_catalog_budget_transaction(
        self,
        transaction: _RouteCatalogBudgetTransaction,
    ) -> None:
        transaction.restore(self)
        pending_state = self._catalog_pending_atomic_work_state
        if pending_state is not None and pending_state.binding == transaction.state_binding:
            self._catalog_pending_atomic_work_state = None
        self._catalog_rolled_back_bulk_calls.update(transaction.call_ids)
        self._catalog_rolled_back_state_bindings.add(
            transaction.state_binding,
        )
        self._catalog_budget_rollback_epoch += 1

    def _apply_catalog_bulk_call(
        self,
        call: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        state_order: list[_RouteCatalogState],
    ) -> bool:
        arguments = call.get("arguments") or []
        assign_call = bool(
            self._catalog_native_call(
                call,
                root="Object",
                operations={"assign"},
            )
            == "assign"
        )
        binding = (
            self._catalog_receiver_binding(arguments[0], states, aliases) if arguments else None
        )
        if assign_call and arguments and binding is None:
            binding = self._catalog_set_receiver_binding(
                arguments[0],
                states,
                aliases,
            )
        previous_state = self._active_catalog_work_state
        active_state = states.get(binding) if binding is not None else None
        self._active_catalog_work_state = active_state
        transactional_assign = bool(
            active_state is not None and not self._catalog_dependency_replay and assign_call
        )
        work_before = self._static_work
        failed_before = (
            id(active_state) in self._catalog_budget_failed_states
            if active_state is not None
            else False
        )
        state_id = id(active_state) if active_state is not None else 0
        transaction = (
            self._catalog_candidate_transactions.get(state_id)
            if transactional_assign and not failed_before
            else None
        )
        if transactional_assign and not failed_before and transaction is None:
            assert active_state is not None
            transaction = _RouteCatalogBudgetTransaction(
                self,
                active_state.binding,
            )
        if transaction is not None:
            transaction.capture_call_graph(states, aliases, state_order)
            transaction.call_ids.add(id(call))
        raised = False
        try:
            return self._apply_catalog_bulk_call_impl(
                call,
                states,
                aliases,
                state_order,
            )
        except BaseException:
            raised = True
            if transaction is not None:
                self._restore_catalog_budget_transaction(transaction)
            else:
                self._catalog_candidate_work.pop(state_id, None)
                self._catalog_candidate_transactions.pop(state_id, None)
                self._catalog_budget_failed_states.discard(state_id)
                if self._catalog_pending_atomic_work_state is active_state:
                    self._catalog_pending_atomic_work_state = None
                self._static_work = work_before
            raise
        finally:
            budget_failed = bool(
                not raised
                and transactional_assign
                and active_state is not None
                and not failed_before
                and id(active_state) in self._catalog_budget_failed_states
                and self._static_work > _MAX_ROUTE_STATIC_WORK
            )
            if budget_failed and active_state is not None:
                observed_work = self._static_work
                self._catalog_budget_observed_work = max(
                    self._catalog_budget_observed_work,
                    observed_work,
                )
                candidate_work = self._catalog_candidate_work.pop(
                    state_id,
                    0,
                )
                self._static_work = max(
                    0,
                    work_before - candidate_work,
                )
                self._catalog_candidate_transactions.pop(
                    state_id,
                    None,
                )
                if transaction is not None:
                    self._restore_catalog_budget_transaction(transaction)
                active_state.atomic_inventory = True
                active_state.atomic_inventory_valid = False
                self._catalog_budget_failed_states.add(id(active_state))
                self._catalog_budget_observed_work = max(
                    self._catalog_budget_observed_work,
                    observed_work,
                )
                self._publish_incomplete(
                    "route_static_resolution_budget_exhausted",
                    {
                        "work": observed_work,
                        "max_work": _MAX_ROUTE_STATIC_WORK,
                    },
                )
            elif not raised and (
                transactional_assign
                and active_state is not None
                and not failed_before
                and id(active_state) not in self._catalog_budget_failed_states
            ):
                spent = self._static_work - work_before
                if spent > 0:
                    self._catalog_candidate_work[state_id] = (
                        self._catalog_candidate_work.get(state_id, 0) + spent
                    )
                if id(call) in self._catalog_abrupt_marked_nodes:
                    self._catalog_candidate_transactions.pop(state_id, None)
                    if self._catalog_pending_atomic_work_state is active_state:
                        self._catalog_pending_atomic_work_state = None
                elif transaction is not None:
                    self._catalog_candidate_transactions.setdefault(
                        state_id,
                        transaction,
                    )
                    if (
                        self._catalog_candidate_work.get(state_id, 0) > 0
                        and self._catalog_pending_atomic_work_state is None
                    ):
                        self._catalog_pending_atomic_work_state = active_state
            self._active_catalog_work_state = previous_state

    def _apply_catalog_bulk_call_impl(
        self,
        call: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        state_order: list[_RouteCatalogState],
    ) -> bool:
        callee = call.get("callee") or {}
        if callee.get("type") not in {"Identifier", "MemberExpression"}:
            return False
        integrity_candidate = self._catalog_integrity_candidate_operation(call)
        operation: str | None = None
        native_root = "Object"
        if callee.get("type") == "MemberExpression":
            operation = self._catalog_native_call(
                call,
                root="Object",
                operations=_INTEGRITY_OPERATIONS
                | {
                    "assign",
                    "defineProperties",
                    "defineProperty",
                },
            )
            if operation is None:
                operation = self._catalog_native_call(
                    call,
                    root="Reflect",
                    operations={
                        "defineProperty",
                        "deleteProperty",
                        "preventExtensions",
                        "set",
                    },
                )
                native_root = "Reflect"
        if operation is None and integrity_candidate is not None:
            operation = self._catalog_native_integrity_operation(call)
            native_root = "Object"
        syntactic_operation = (
            self._static_member_name(callee)
            if callee.get("type") == "MemberExpression"
            else integrity_candidate
        )
        arguments = call.get("arguments") or []
        if not arguments:
            return False
        if (
            operation is not None
            and operation != "set"
            and self._apply_catalog_proxy_operation_call(
                call,
                operation,
                native_root,
                states=states,
                aliases=aliases,
            )
        ):
            return True
        binding = self._catalog_receiver_binding(arguments[0], states, aliases)
        if (
            operation == "assign" or native_root == "Reflect" and operation == "set"
        ) and binding is None:
            binding = self._catalog_set_receiver_binding(
                arguments[0],
                states,
                aliases,
            )
        if native_root == "Reflect" and operation == "set" and len(arguments) >= 3:
            reflected_member = self._resolve_static_string(arguments[1])
            reflected_value = arguments[2]
            if (
                reflected_member is not None
                and isinstance(reflected_value, dict)
                and self._catalog_value_is_exact(reflected_value)
            ):
                proxy_write = self._catalog_proxy_set_member(
                    arguments[0],
                    reflected_member,
                    reflected_value,
                    states=states,
                    aliases=aliases,
                    evaluation_order=self._read_order(call, None),
                    execution_key=(
                        "reflect_set",
                        id(call),
                        id(arguments[0]),
                        reflected_member,
                    ),
                    reflect_receiver=arguments[3] if len(arguments) >= 4 else None,
                )
                if proxy_write is not None:
                    self._catalog_finish_proxy_set(
                        proxy_write,
                        call,
                        "proxy_reflect_set",
                        abrupt_on_false=False,
                    )
                    return True
        if binding is None:
            if operation == "assign":
                evaluation_order = self._read_order(call, None)
                parent_target_proven = self._catalog_parent_target_is_proven(
                    arguments[0],
                    evaluation_order,
                )
                handled_parent_slot = False
                handled_assign_target = False
                for source in arguments[1:]:
                    proxy_context = self._catalog_proxy_assign_source_context(
                        source,
                        evaluation_order,
                        states=states,
                        aliases=aliases,
                    )
                    source_status = "normal"
                    if proxy_context is None:
                        ordinary_entries = self._catalog_assign_source_entries(
                            source,
                            evaluation_order,
                        )
                        if ordinary_entries is None:
                            continue
                        parent_assign_entries: Iterator[tuple[str, str, dict[str, Any]]] = iter(
                            ordinary_entries
                        )
                    else:
                        source_status, chain, target, members = proxy_context

                        def live_proxy_entries(
                            current_chain: list[_RouteProxyReference],
                            current_target: _RouteCapturedReference | None,
                            current_members: tuple[str, ...],
                            current_source: Any,
                        ) -> Iterator[tuple[str, str, dict[str, Any]]]:
                            nonlocal source_status
                            if source_status != "normal" or current_target is None:
                                return
                            for member in current_members:
                                entry_status, entry_kind, entry_node = (
                                    self._catalog_proxy_assign_source_entry(
                                        current_chain,
                                        current_target,
                                        member,
                                        evaluation_order,
                                        execution_id=id(call),
                                        source=current_source,
                                        execute_accessor=True,
                                        states=states,
                                        aliases=aliases,
                                    )
                                )
                                if entry_status == "skip":
                                    continue
                                if (
                                    entry_status != "normal"
                                    or entry_kind is None
                                    or entry_node is None
                                ):
                                    source_status = entry_status
                                    return
                                yield member, entry_kind, entry_node

                        parent_assign_entries = live_proxy_entries(chain, target, members, source)
                    for member, _entry_kind, _value in parent_assign_entries:
                        owner_state = self._catalog_owner_slot_state(
                            arguments[0],
                            member,
                            states,
                        )
                        if owner_state is not None and not owner_state.static_writable:
                            self._mark_catalog_abrupt(call)
                            return True
                        value_node = _value
                        if _entry_kind == "getter":
                            getter_status, getter_value = self._catalog_accessor_result_once(
                                (
                                    "object_assign_get",
                                    id(call),
                                    id(source),
                                    member,
                                ),
                                _value,
                                receiver_state=None,
                                states=states,
                                aliases=aliases,
                            )
                            if getter_status == "abrupt":
                                self._mark_catalog_abrupt(call)
                                return True
                            if getter_status != "normal" or getter_value is None:
                                continue
                            value_node = getter_value
                        execution_key = (
                            "object_assign_set",
                            id(call),
                            id(arguments[0]),
                            id(source),
                            member,
                        )
                        proxy_write = self._catalog_proxy_set_member(
                            arguments[0],
                            member,
                            value_node,
                            states=states,
                            aliases=aliases,
                            evaluation_order=evaluation_order,
                            execution_key=execution_key,
                        )
                        if proxy_write is not None:
                            handled_assign_target = True
                            write_status = self._catalog_finish_proxy_set(
                                proxy_write,
                                call,
                                "proxy_object_assign",
                                abrupt_on_false=True,
                            )
                            if write_status != "normal":
                                return True
                            continue
                        setter_status = self._catalog_plain_setter_result(
                            arguments[0],
                            member,
                            value_node,
                            states=states,
                            aliases=aliases,
                            evaluation_order=evaluation_order,
                            execution_key=execution_key,
                        )
                        if setter_status is not None:
                            handled_assign_target = True
                            if setter_status in {"abrupt", "false"}:
                                self._mark_catalog_abrupt(call)
                            if setter_status != "normal":
                                return True
                            continue
                        handled_parent_slot = (
                            parent_target_proven
                            and self._replace_catalog_parent_slot(
                                owner=arguments[0],
                                member=member,
                                value_node=value_node,
                                source_node=call,
                                states=states,
                                state_order=state_order,
                                aliases=aliases,
                                mutation_kind="object_assign_parent_slot",
                            )
                            or handled_parent_slot
                        )
                    if source_status == "budget":
                        return True
                    if source_status == "abrupt":
                        self._mark_catalog_abrupt(call)
                        return True
                    if source_status != "normal":
                        continue
                if handled_parent_slot or handled_assign_target:
                    return True
            if operation == "defineProperty" and len(arguments) == 3:
                define_member = self._resolve_static_string(arguments[1])
                owner_state = (
                    self._catalog_owner_slot_state(arguments[0], define_member, states)
                    if define_member is not None
                    else None
                )
                if owner_state is not None and not owner_state.static_configurable:
                    parsed_owner_descriptor = self._catalog_property_descriptor(
                        arguments[2],
                        self._read_order(call, None),
                        execution_key=("owner_define_property", id(call), define_member),
                        states=states,
                        aliases=aliases,
                    )
                    compatible = bool(
                        isinstance(parsed_owner_descriptor, _RoutePropertyDescriptor)
                        and parsed_owner_descriptor.kind == "data"
                        and not (
                            parsed_owner_descriptor.configurable is True
                            or parsed_owner_descriptor.enumerable is not None
                            and parsed_owner_descriptor.enumerable != owner_state.static_enumerable
                            or parsed_owner_descriptor.writable is True
                            and not owner_state.static_writable
                            or parsed_owner_descriptor.value_present
                        )
                    )
                    if not compatible:
                        self._mark_catalog_abrupt(call)
                        return True
            if operation == "defineProperties" and len(arguments) == 2:
                evaluation_order = self._read_order(call, None)
                descriptor_status, converted = self._catalog_define_properties_descriptors(
                    arguments[1],
                    evaluation_order,
                    execution_id=id(call),
                    states=states,
                    aliases=aliases,
                )
                if descriptor_status == "abrupt":
                    self._mark_catalog_abrupt(call)
                    return True
                if descriptor_status == "normal":
                    parent_target_proven = self._catalog_parent_target_is_proven(
                        arguments[0],
                        evaluation_order,
                    )
                    for member, parsed_descriptor in converted:
                        descriptor_value_node = (
                            parsed_descriptor.value
                            if parsed_descriptor.kind == "data" and parsed_descriptor.value_present
                            else None
                        )
                        if (
                            not parent_target_proven
                            or not isinstance(descriptor_value_node, dict)
                            or not self._catalog_value_is_exact(descriptor_value_node)
                        ):
                            continue
                        replaced = self._replace_catalog_parent_slot(
                            owner=arguments[0],
                            member=member,
                            value_node=descriptor_value_node,
                            source_node=call,
                            states=states,
                            state_order=state_order,
                            aliases=aliases,
                            mutation_kind="object_define_properties_parent_slot",
                        )
                        if not replaced:
                            continue
                        owner_state = self._catalog_owner_slot_state(
                            arguments[0],
                            member,
                            states,
                        )
                        if owner_state is not None:
                            owner_state.static_configurable = parsed_descriptor.configurable is True
                            owner_state.static_enumerable = parsed_descriptor.enumerable is True
                            owner_state.static_present = True
                            owner_state.static_writable = parsed_descriptor.writable is True
                    return True
            if native_root == "Reflect" and operation == "set" and len(arguments) >= 3:
                reflect_member = self._resolve_static_string(arguments[1])
                value_node = arguments[2]
                if (
                    reflect_member is not None
                    and isinstance(value_node, dict)
                    and self._catalog_parent_target_is_proven(
                        arguments[0],
                        self._read_order(call, None),
                    )
                ):
                    owner_state = self._catalog_owner_slot_state(
                        arguments[0],
                        reflect_member,
                        states,
                    )
                    if owner_state is not None and not owner_state.static_writable:
                        return True
                    if self._catalog_value_is_exact(value_node):
                        return self._replace_catalog_parent_slot(
                            owner=arguments[0],
                            member=reflect_member,
                            value_node=value_node,
                            source_node=call,
                            states=states,
                            state_order=state_order,
                            aliases=aliases,
                            mutation_kind="reflect_set_parent_slot",
                        )
            return False
        state = states[binding]
        modeled_operations = {
            "assign",
            "defineProperties",
            "defineProperty",
            "freeze",
            "preventExtensions",
            "seal",
            "deleteProperty",
            "set",
        }
        if operation is None:
            owner_root = (
                self._catalog_native_root(callee.get("object"))
                if callee.get("type") == "MemberExpression"
                else None
            )
            if integrity_candidate is not None or (
                owner_root in {"Object", "Reflect"} and syntactic_operation in modeled_operations
            ):
                self._invalidate_catalog_mutation(
                    state,
                    call,
                    "unverified_catalog_mutator",
                )
                return True
            return False
        if not self._catalog_mutation_is_direct(call, state):
            state.members.clear()
            state.whole_state = "unknown"
            self._note_catalog_dynamic(state, call, f"conditional_{operation}")
            return True
        if operation in _INTEGRITY_OPERATIONS:
            if operation == "freeze":
                state.integrity = "frozen"
            elif operation == "seal" and state.integrity != "frozen":
                state.integrity = "sealed"
            elif state.integrity == "mutable":
                state.integrity = "nonextensible"
            return True
        if operation == "assign":
            evaluation_order = self._read_order(call, None)
            destination_proxy_status, _destination_proxy = self._catalog_proxy_reference(
                arguments[0],
                evaluation_order,
            )
            destination_is_proxy = destination_proxy_status == "normal"
            for source in arguments[1:]:
                proxy_context = self._catalog_proxy_assign_source_context(
                    source,
                    evaluation_order,
                    states=states,
                    aliases=aliases,
                    report_dynamic_dependency=True,
                )
                source_status = "normal"
                if proxy_context is None:
                    ordinary_entries = self._catalog_assign_source_entries(
                        source,
                        evaluation_order,
                        report_dynamic_dependency=True,
                    )
                    if ordinary_entries is None:
                        self._invalidate_catalog_mutation(
                            state,
                            call,
                            "object_assign",
                        )
                        return True
                    catalog_assign_entries: Iterator[tuple[str, str, dict[str, Any]]] = iter(
                        ordinary_entries
                    )
                else:
                    source_status, chain, target, members = proxy_context

                    def live_proxy_entries(
                        current_chain: list[_RouteProxyReference],
                        current_target: _RouteCapturedReference | None,
                        current_members: tuple[str, ...],
                        current_source: Any,
                    ) -> Iterator[tuple[str, str, dict[str, Any]]]:
                        nonlocal source_status
                        if source_status != "normal" or current_target is None:
                            return
                        for member in current_members:
                            entry_status, entry_kind, entry_node = (
                                self._catalog_proxy_assign_source_entry(
                                    current_chain,
                                    current_target,
                                    member,
                                    evaluation_order,
                                    execution_id=id(call),
                                    source=current_source,
                                    execute_accessor=True,
                                    states=states,
                                    aliases=aliases,
                                    report_dynamic_dependency=True,
                                )
                            )
                            if entry_status == "skip":
                                continue
                            if entry_status != "normal" or entry_kind is None or entry_node is None:
                                source_status = entry_status
                                return
                            yield member, entry_kind, entry_node

                    catalog_assign_entries = live_proxy_entries(chain, target, members, source)
                for member, entry_kind, entry_node in catalog_assign_entries:
                    value_node = entry_node
                    if entry_kind == "getter":
                        getter_status, getter_value = self._catalog_accessor_result_once(
                            (
                                "object_assign_get",
                                id(call),
                                id(source),
                                member,
                            ),
                            entry_node,
                            receiver_state=None,
                            states=states,
                            aliases=aliases,
                            report_dynamic_dependency=True,
                        )
                        if getter_status == "abrupt":
                            self._mark_catalog_abrupt(call)
                            return True
                        if getter_status != "normal" or getter_value is None:
                            self._invalidate_catalog_mutation(
                                state,
                                call,
                                "object_assign",
                            )
                            return True
                        value_node = getter_value
                    execution_key = (
                        "object_assign_set",
                        id(call),
                        id(arguments[0]),
                        id(source),
                        member,
                    )
                    proxy_write = (
                        self._catalog_proxy_set_member(
                            arguments[0],
                            member,
                            value_node,
                            states=states,
                            aliases=aliases,
                            evaluation_order=evaluation_order,
                            execution_key=execution_key,
                        )
                        if destination_is_proxy
                        else None
                    )
                    if proxy_write is None:
                        write_status = self._catalog_assign_member(
                            state,
                            member,
                            value_node,
                            states=states,
                            aliases=aliases,
                            execution_key=execution_key,
                        )
                        if write_status == "abrupt":
                            self._mark_catalog_abrupt(call)
                            return True
                        if write_status != "normal":
                            self._invalidate_catalog_mutation(
                                state,
                                call,
                                "object_assign",
                            )
                            return True
                    else:
                        write_status = self._catalog_finish_proxy_set(
                            proxy_write,
                            call,
                            "proxy_object_assign",
                            abrupt_on_false=True,
                        )
                        if write_status != "normal":
                            return True
                if source_status == "budget":
                    return True
                if source_status == "abrupt":
                    self._mark_catalog_abrupt(call)
                    return True
                if source_status != "normal":
                    self._invalidate_catalog_mutation(
                        state,
                        call,
                        "object_assign",
                    )
                    return True
            if state.semantic_object:
                state.semantic_admitted = self._catalog_members_are_absolute_routes(
                    state,
                    minimum=1,
                    recursive=True,
                )
            return True
        if operation == "defineProperty":
            if len(arguments) != 3:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(state, call, "object_define_property")
                return True
            property_name = self._resolve_static_string(
                arguments[1],
                report_dynamic_dependency=True,
            )
            if property_name is None:
                self._invalidate_catalog_mutation(
                    state,
                    call,
                    "object_define_property",
                )
                return True
            parsed = self._catalog_property_descriptor(
                arguments[2],
                self._read_order(call, None),
                execution_key=("object_define_property", id(call), property_name),
                states=states,
                aliases=aliases,
                report_dynamic_dependency=True,
            )
            if parsed is _ABRUPT_DESCRIPTOR:
                self._mark_catalog_abrupt(call)
                return True
            if not isinstance(parsed, _RoutePropertyDescriptor):
                self._invalidate_catalog_mutation(
                    state,
                    call,
                    "object_define_property",
                )
                return True
            descriptor_status = self._apply_catalog_property_descriptor(
                state,
                property_name,
                parsed,
                states=states,
                aliases=aliases,
            )
            if descriptor_status == "abrupt":
                self._mark_catalog_abrupt(call)
            elif descriptor_status != "normal":
                self._invalidate_catalog_mutation(
                    state,
                    call,
                    "object_define_property",
                )
            return True
        if native_root == "Reflect" and operation == "set":
            if len(arguments) < 3:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(state, call, "reflect_set")
                return True
            reflected_member = self._resolve_static_string(
                arguments[1],
                report_dynamic_dependency=True,
            )
            reflected_value = arguments[2]
            if (
                reflected_member is None
                or not isinstance(reflected_value, dict)
                or not self._catalog_value_is_exact(
                    reflected_value,
                    report_dynamic_dependency=True,
                )
            ):
                self._invalidate_catalog_mutation(state, call, "reflect_set")
                return True
            if (
                state.integrity != "frozen"
                and (
                    state.integrity not in {"nonextensible", "sealed"}
                    or reflected_member in state.members
                )
                and state.member_writable.get(reflected_member, True)
            ):
                state.members[reflected_member] = reflected_value
            state.whole_state = "container"
            return True
        if native_root == "Reflect" and operation == "deleteProperty":
            if len(arguments) < 2:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(state, call, "reflect_delete_property")
                return True
            reflected_member = self._resolve_static_string(
                arguments[1],
                report_dynamic_dependency=True,
            )
            if reflected_member is None:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(state, call, "reflect_delete_property")
                return True
            if state.integrity not in {"frozen", "sealed"} and state.member_configurable.get(
                reflected_member, True
            ):
                state.members.pop(reflected_member, None)
                state.member_configurable.pop(reflected_member, None)
                state.member_writable.pop(reflected_member, None)
            state.whole_state = "container"
            return True
        if len(arguments) != 2:
            state.members.clear()
            state.whole_state = "unknown"
            self._note_catalog_dynamic(state, call, "object_define_properties")
            return True
        descriptor_status, converted = self._catalog_define_properties_descriptors(
            arguments[1],
            self._read_order(call, None),
            execution_id=id(call),
            states=states,
            aliases=aliases,
            report_dynamic_dependency=True,
        )
        if descriptor_status == "abrupt":
            self._mark_catalog_abrupt(call)
            return True
        if descriptor_status != "normal":
            self._invalidate_catalog_mutation(
                state,
                call,
                "object_define_properties",
            )
            return True
        for member, parsed_descriptor in converted:
            descriptor_status = self._apply_catalog_property_descriptor(
                state,
                member,
                parsed_descriptor,
                states=states,
                aliases=aliases,
            )
            if descriptor_status == "abrupt":
                self._mark_catalog_abrupt(call)
                return True
            if descriptor_status != "normal":
                self._invalidate_catalog_mutation(
                    state,
                    call,
                    "object_define_properties",
                )
                return True
        state.whole_state = "container"
        return True

    def _catalog_object_has_own_accessor(
        self,
        node: Any,
        evaluation_order: int,
        visiting: set[int] | None = None,
        depth: int = 0,
    ) -> bool | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        resolved = self._resolve_node(
            node,
            set(),
            depth + 1,
            evaluation_order,
        )
        if not isinstance(resolved, dict):
            return None
        if resolved.get("type") == "CallExpression":
            effective, _integrity, authoritative = self._catalog_integrity_initializer(resolved)
            if not authoritative:
                return None
            resolved = effective
        if resolved.get("type") != "ObjectExpression":
            return None
        visiting = set() if visiting is None else set(visiting)
        if id(resolved) in visiting:
            return None
        visiting.add(id(resolved))
        for prop in resolved.get("properties", []) or []:
            if not isinstance(prop, dict):
                return None
            if prop.get("type") == "SpreadElement":
                spread_status = self._catalog_object_has_own_accessor(
                    prop.get("argument"),
                    evaluation_order,
                    visiting,
                    depth + 1,
                )
                if spread_status is not False:
                    return spread_status
                continue
            if prop.get("type") != "Property":
                return None
            if prop.get("kind") in {"get", "set"} or prop.get("method") is True:
                return True
            if not self._static_property_name(
                prop,
                evaluation_order,
            ):
                return None
        return False

    def _catalog_escape_state(
        self,
        node: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> _RouteCatalogState | None:
        binding = self._catalog_receiver_binding(
            node,
            states,
            aliases,
        )
        if binding is not None:
            return states[binding]
        context = self._catalog_proxy_operation_context(
            node,
            self._read_order(node, None) if isinstance(node, dict) else 0,
            states,
            aliases,
        )
        if context is None or context[0] != "normal":
            return None
        return context[3]

    def _apply_catalog_call_escape(
        self,
        call: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> None:
        callee = call.get("callee") or {}
        safe_read = False
        safe_read_operation: str | None = None
        if callee.get("type") == "MemberExpression":
            safe_read_operation = self._catalog_native_call(
                call,
                root="Object",
                operations={
                    "assign",
                    "entries",
                    "getOwnPropertyDescriptor",
                    "getOwnPropertyDescriptors",
                    "getOwnPropertyNames",
                    "getOwnPropertySymbols",
                    "hasOwn",
                    "is",
                    "isExtensible",
                    "isFrozen",
                    "isSealed",
                    "keys",
                    "values",
                },
            )
            if safe_read_operation is None:
                safe_read_operation = self._catalog_native_call(
                    call,
                    root="Proxy",
                    operations={"revocable"},
                )
            safe_read = safe_read_operation is not None
            receiver_state = self._catalog_escape_state(
                callee.get("object"),
                states,
                aliases,
            )
            if receiver_state is not None:
                state = receiver_state
                if not self._catalog_state_is_frozen_scalar(state):
                    state.members.clear()
                    state.whole_state = "unknown"
                    if state.semantic_object:
                        state.semantic_admitted = False
                    self._note_catalog_dynamic(
                        state,
                        call,
                        "unknown_catalog_receiver_call",
                    )
        if safe_read:
            if safe_read_operation in {"assign", "entries", "values"}:
                arguments = call.get("arguments") or []
                inspected_arguments = (
                    arguments[1:] if safe_read_operation == "assign" else arguments
                )
                for argument in inspected_arguments:
                    if (
                        self._catalog_object_has_own_accessor(
                            argument,
                            self._read_order(call, None),
                        )
                        is False
                    ):
                        continue
                    for state, _path in self._static_catalog_owner_states(
                        argument,
                        states,
                    ):
                        self._invalidate_catalog_mutation(
                            state,
                            call,
                            "catalog_accessor_read",
                        )
            return
        for argument in call.get("arguments") or []:
            escaped_state = self._catalog_escape_state(
                argument,
                states,
                aliases,
            )
            if escaped_state is None:
                continue
            if self._catalog_state_is_frozen_scalar(escaped_state):
                continue
            escaped_state.members.clear()
            escaped_state.whole_state = "unknown"
            if escaped_state.semantic_object:
                escaped_state.semantic_admitted = False
            self._note_catalog_dynamic(
                escaped_state,
                call,
                "unknown_catalog_call_escape",
            )
        if callee.get("type") == "MemberExpression":
            self._invalidate_static_owner_mutation(
                callee.get("object"),
                "",
                call,
                states,
                aliases,
                "unknown_static_catalog_owner_call",
            )
        for argument in call.get("arguments") or []:
            self._invalidate_static_owner_mutation(
                argument,
                "",
                call,
                states,
                aliases,
                "unknown_static_catalog_owner_call",
            )

    def _apply_catalog_store_escape(
        self,
        node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
    ) -> None:
        state = self._catalog_escape_state(
            node.get("right"),
            states,
            aliases,
        )
        if state is None:
            return
        left = node.get("left") or {}
        if left.get("type") == "Identifier":
            left_name = left.get("name")
            if (
                isinstance(left_name, str)
                and self._route_scope_for(left).resolve(left_name) is not None
            ):
                return
            target_state = self._catalog_escape_state(
                left,
                states,
                aliases,
            )
        elif left.get("type") == "MemberExpression":
            target_state = self._catalog_escape_state(
                left.get("object"),
                states,
                aliases,
            )
        else:
            return
        if target_state is state:
            return
        if self._catalog_state_is_frozen_scalar(state):
            return
        state.members.clear()
        state.whole_state = "unknown"
        if state.semantic_object:
            state.semantic_admitted = False
        self._note_catalog_dynamic(
            state,
            node,
            "unknown_catalog_store_escape",
        )

    def _apply_whole_catalog_assignment(
        self,
        state: _RouteCatalogState,
        node: dict[str, Any],
    ) -> None:
        operator = node.get("operator")
        value_node = node.get("right")
        if not self._catalog_mutation_is_direct(node, state):
            state.members.clear()
            state.whole_state = "unknown"
            self._note_catalog_dynamic(state, node, "conditional_reassignment")
            return
        if operator == "=":
            effective_value, integrity, authoritative = self._catalog_integrity_initializer(
                value_node
            )
            if not authoritative:
                state.members.clear()
                state.whole_state = "unknown"
                state.integrity = "mutable"
                if state.semantic_object:
                    state.semantic_admitted = False
                self._note_catalog_dynamic(
                    state,
                    node,
                    "unverified_catalog_integrity_initializer",
                )
                return
            previous_members = dict(state.members)
            self._replace_catalog_state(
                state,
                effective_value,
                node,
                "whole_reassignment",
                integrity=integrity,
            )
            for member, previous_value in previous_members.items():
                current_value = state.members.get(member)
                previous_static = self._resolve_static_string(
                    previous_value,
                    report_dynamic_dependency=True,
                )
                if (
                    current_value is not None
                    and previous_static is not None
                    and previous_static
                    == self._resolve_static_string(
                        current_value,
                        report_dynamic_dependency=True,
                    )
                ):
                    state.members[member] = previous_value
            return
        if operator in {"??=", "||="}:
            if state.whole_state == "container":
                return
            if state.whole_state == "uninitialized":
                effective_value, integrity, authoritative = self._catalog_integrity_initializer(
                    value_node
                )
                if not authoritative:
                    state.members.clear()
                    state.whole_state = "unknown"
                    self._note_catalog_dynamic(
                        state,
                        node,
                        "unverified_catalog_integrity_initializer",
                    )
                    return
                self._replace_catalog_state(
                    state,
                    effective_value,
                    node,
                    "logical_initialization",
                    integrity=integrity,
                )
                return
        elif operator == "&&=" and state.whole_state == "container":
            effective_value, integrity, authoritative = self._catalog_integrity_initializer(
                value_node
            )
            if not authoritative:
                state.members.clear()
                state.whole_state = "unknown"
                self._note_catalog_dynamic(
                    state,
                    node,
                    "unverified_catalog_integrity_initializer",
                )
                return
            self._replace_catalog_state(
                state,
                effective_value,
                node,
                "logical_reassignment",
                integrity=integrity,
            )
            return
        state.members.clear()
        state.whole_state = "unknown"
        self._note_catalog_dynamic(state, node, "compound_reassignment")

    def _whole_catalog_assignment_replaces_identity(
        self,
        state: _RouteCatalogState,
        node: dict[str, Any],
    ) -> bool:
        if not self._catalog_mutation_is_direct(node, state):
            return True
        operator = node.get("operator")
        if operator in {"??=", "||="}:
            return state.whole_state != "container"
        if operator == "&&=":
            return state.whole_state != "uninitialized"
        return True

    def _apply_static_catalog_descriptor_call(
        self,
        call: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        state_order: list[_RouteCatalogState],
    ) -> bool:
        callee = call.get("callee") or {}
        if (
            callee.get("type") != "MemberExpression"
            or self._catalog_native_root(callee.get("object")) != "Object"
            or self._static_member_name(callee) != "defineProperty"
        ):
            return False
        arguments = call.get("arguments") or []
        if len(arguments) != 3:
            return False
        if self._catalog_receiver_binding(arguments[0], states, aliases) is not None:
            return False
        member_name = self._resolve_static_string(arguments[1])
        if member_name is None:
            return False
        identity = self._static_catalog_descriptor_identity(arguments[0], member_name)
        if identity is None:
            return False
        binding, declaration_name, catalog_name = identity
        route_catalog = self._is_route_catalog_name(catalog_name)
        parsed_descriptor = self._catalog_property_descriptor(
            arguments[2],
            self._read_order(call, None),
            execution_key=("static_catalog_define_property", id(call), member_name),
            states=states,
            aliases=aliases,
            report_dynamic_dependency=route_catalog,
        )
        parsed = (
            parsed_descriptor
            if isinstance(parsed_descriptor, _RoutePropertyDescriptor)
            and parsed_descriptor.kind == "data"
            else None
        )
        value_node = parsed.value if parsed is not None else None
        semantic_object = bool(
            self._is_semantic_route_enum_name(catalog_name)
            and self._semantic_object_initializer_candidate(value_node)
        )
        if not route_catalog and not semantic_object:
            return False
        state = states.get(binding)
        if state is None:
            aliased_binding = self._catalog_path_aliases.get(binding)
            if aliased_binding is None:
                aliased_binding = self._catalog_object_path_aliases.get(binding)
            if aliased_binding in states:
                binding = aliased_binding
                state = states[binding]
                declaration_name = state.declaration_name
        property_exists = bool(state is not None and state.static_present)
        if state is None:
            state = _RouteCatalogState(
                binding,
                declaration_name,
                self._catalog_execution_owner(call),
            )
            states[binding] = state
            state_order.append(state)
        if semantic_object:
            state.semantic_object = True
        operation = self._catalog_native_call(
            call,
            root="Object",
            operations={"defineProperty"},
        )
        if operation is None or parsed_descriptor is None:
            self._invalidate_catalog_mutation(
                state,
                call,
                "unverified_static_catalog_descriptor",
            )
            return True
        if parsed_descriptor is _ABRUPT_DESCRIPTOR or parsed is None:
            self._mark_catalog_abrupt(call)
            return True
        if not self._catalog_mutation_is_direct(call, state):
            self._invalidate_catalog_mutation(
                state,
                call,
                "conditional_static_catalog_descriptor",
            )
            return True
        writable = parsed.writable
        configurable = parsed.configurable
        enumerable = parsed.enumerable
        if property_exists and not state.static_configurable:
            invalid_redefinition = bool(
                configurable is True
                or (enumerable is not None and enumerable != state.static_enumerable)
                or (not state.static_writable and writable is True)
                or (
                    not state.static_writable
                    and parsed.value_present
                    and not self._catalog_same_value(
                        next(iter(state.members.values()), None),
                        value_node,
                        report_dynamic_dependency=True,
                    )
                )
            )
            if invalid_redefinition:
                self._mark_catalog_abrupt(call)
                return True
        if value_node is None:
            if not property_exists:
                state.static_present = True
                state.whole_state = "other"
        else:
            replacement_identity = self._retarget_catalog_slot_replacement(
                arguments[0],
                member_name,
                states,
                aliases,
            )
            if replacement_identity is not None and replacement_identity[0] != state.binding:
                binding, declaration_name, catalog_name = replacement_identity
                state = states.get(binding)
                if state is None:
                    state = _RouteCatalogState(
                        binding,
                        declaration_name,
                        self._catalog_execution_owner(call),
                    )
                    states[binding] = state
                    state_order.append(state)
                if self._is_semantic_route_enum_name(catalog_name):
                    state.semantic_object = semantic_object
            self._detach_catalog_aliases(
                binding,
                aliases,
                identity_replaced=True,
            )
            self._replace_catalog_state(
                state,
                value_node,
                call,
                "static_catalog_descriptor",
            )
            state.static_present = True
        if property_exists:
            if writable is not None:
                state.static_writable = writable
            if configurable is not None:
                state.static_configurable = configurable
            if enumerable is not None:
                state.static_enumerable = enumerable
        else:
            state.static_writable = writable is True
            state.static_configurable = configurable is True
            state.static_enumerable = enumerable is True
        return True

    def _inline_catalog_state(
        self,
        root: dict[str, Any],
        path: tuple[str, ...],
        source_node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        state_order: list[_RouteCatalogState],
    ) -> _RouteCatalogState | None:
        identity = self._static_catalog_path_identity(path, root)
        if identity is None:
            return None
        binding, declaration_name, _catalog_name = identity
        state = states.get(binding)
        if state is None:
            state = _RouteCatalogState(
                binding,
                declaration_name,
                self._catalog_execution_owner(source_node),
            )
            state.atomic_inventory = True
            states[binding] = state
            state_order.append(state)
        return state

    def _register_catalog_root_alias(
        self,
        ident: dict[str, Any],
        initializer: Any,
        declaration: dict[str, Any],
        reassigned_bindings: set[tuple[int, str]],
    ) -> None:
        if (
            declaration.get("type") != "VariableDeclaration"
            or ident.get("type") != "Identifier"
            or not isinstance(initializer, dict)
            or initializer.get("type") != "Identifier"
        ):
            return
        name = ident.get("name")
        source_name = initializer.get("name")
        if not isinstance(name, str) or not isinstance(source_name, str):
            return
        binding = self._route_binding(name, ident)
        source_binding = self._route_binding(source_name, initializer)
        source_authoritative = bool(
            self._is_route_catalog_name(source_name)
            or self._is_semantic_route_enum_name(source_name)
        )
        destination_authoritative = bool(
            self._is_route_catalog_name(name) or self._is_semantic_route_enum_name(name)
        )
        if (
            binding in self._ambiguous_bindings
            or source_binding in self._ambiguous_bindings
            or self._route_scope_for(initializer).resolve(source_name) is None
        ):
            return
        if source_authoritative:
            if not destination_authoritative:
                return
        elif declaration.get("kind") != "const" or binding in reassigned_bindings:
            return
        self._catalog_root_aliases[binding] = self._canonical_catalog_root_binding(source_binding)

    @staticmethod
    def _catalog_path_alias_is_live_after_rebind(
        alias_binding: tuple[int, str],
        target_binding: tuple[int, str],
        declaration_order: int,
        slot_rebind_orders: dict[tuple[int, str], list[int]],
        latest_member_orders: dict[tuple[int, str], int],
    ) -> bool:
        rebind_orders = slot_rebind_orders.get(target_binding, ())
        rebind_index = bisect_right(rebind_orders, declaration_order)
        if rebind_index >= len(rebind_orders):
            return False
        return latest_member_orders.get(alias_binding, -1) > rebind_orders[rebind_index]

    def _alias_shallow_catalog_children(
        self,
        *,
        destination_root: dict[str, Any],
        destination_path: tuple[str, ...],
        source: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
    ) -> bool:
        source_identity = self._static_catalog_owner_identity(source)
        if source_identity is None:
            return False
        source_scope, source_path = source_identity
        aliased = False
        copied_children: set[str] = set()
        for state in tuple(states.values()):
            state_path = self._static_catalog_state_path(state)
            if (
                state_path is None
                or not state.static_enumerable
                or state.binding[0] != source_scope
                or len(state_path) <= len(source_path)
                or state_path[: len(source_path)] != source_path
            ):
                continue
            relative_path = state_path[len(source_path) :]
            child_name = relative_path[0]
            if child_name in copied_children:
                continue
            copied_children.add(child_name)
            destination_binding = self._retire_catalog_destination_slot(
                destination_root=destination_root,
                destination_path=(*destination_path, child_name),
                states=states,
            )
            if destination_binding is None:
                continue
            source_child_binding = self._canonical_catalog_object_path_binding(
                (source_scope, "\0".join((*source_path, child_name)))
            )
            if len(relative_path) == 1:
                self._catalog_path_aliases[destination_binding] = state.binding
            else:
                self._catalog_object_path_aliases[destination_binding] = source_child_binding
            aliased = True
        return aliased

    def _alias_direct_catalog_object(
        self,
        *,
        destination_root: dict[str, Any],
        destination_path: tuple[str, ...],
        source: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
    ) -> bool:
        source_identity = self._static_catalog_owner_identity(source)
        if source_identity is None:
            return False
        source_scope, source_path = source_identity
        source_binding = self._canonical_catalog_object_path_binding(
            (source_scope, "\0".join(source_path))
        )
        if not self._catalog_bindings_with_prefix(states, source_binding):
            return False
        destination_binding = self._retire_catalog_destination_slot(
            destination_root=destination_root,
            destination_path=destination_path,
            states=states,
        )
        if destination_binding is None:
            return False
        self._catalog_object_path_aliases[destination_binding] = source_binding
        return True

    def _catalog_object_identity_binding(
        self,
        node: Any,
    ) -> tuple[int, str] | None:
        path = self._static_member_path(node)
        if path is None:
            return None
        root = node
        while isinstance(root, dict) and root.get("type") == "MemberExpression":
            root = root.get("object")
        identity = self._static_catalog_path_identity(path, root)
        return identity[0] if identity is not None else None

    def _catalog_assign_target_identity(
        self,
        initializer: Any,
    ) -> tuple[int, str] | None:
        if (
            not isinstance(initializer, dict)
            or initializer.get("type") != "CallExpression"
            or self._catalog_native_call(
                initializer,
                root="Object",
                operations={"assign"},
            )
            != "assign"
        ):
            return None
        arguments = initializer.get("arguments") or []
        return self._catalog_object_identity_binding(arguments[0]) if arguments else None

    def _catalog_pattern_value_is_undefined(
        self,
        value_node: Any,
    ) -> bool:
        current = value_node
        while isinstance(current, dict) and current.get("type") in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            current = current.get("expression")
        if not isinstance(current, dict):
            return False
        if current.get("type") == "UnaryExpression" and current.get("operator") == "void":
            return True
        return bool(
            current.get("type") == "Identifier"
            and current.get("name") == "undefined"
            and self._route_scope_for(current).resolve("undefined") is None
        )

    def _invalidate_inline_catalog_group(
        self,
        *,
        root: dict[str, Any],
        path: tuple[str, ...],
        source_node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
    ) -> None:
        parent_binding = self._raw_catalog_path_binding(path, root)
        if parent_binding is None:
            return
        matched_catalog = False
        for state_binding in self._catalog_bindings_with_prefix(
            states,
            parent_binding,
        ):
            state = states[state_binding]
            matched_catalog = True
            state.atomic_inventory = True
            state.atomic_inventory_valid = False
        if not matched_catalog:
            return
        for alias_binding in self._catalog_bindings_with_prefix(
            self._catalog_path_aliases,
            parent_binding,
        ):
            self._catalog_path_aliases.pop(alias_binding, None)
        for alias_binding in self._catalog_bindings_with_prefix(
            self._catalog_object_path_aliases,
            parent_binding,
        ):
            self._catalog_object_path_aliases.pop(alias_binding, None)
        location = (source_node.get("loc") or {}).get("start", {})
        self._note_incomplete(
            "route_catalog_dynamic_mutation",
            declaration_name=".".join(path),
            mutation_kind="unresolved_inline_catalog_parent",
            line=location.get("line", 0),
        )

    def _report_unresolved_inline_catalog_parent(
        self,
        *,
        value_node: dict[str, Any],
        path: tuple[str, ...],
        source_node: dict[str, Any],
    ) -> None:
        has_catalog_candidate = any(
            child.get("type") == "Property"
            and (
                self._is_route_catalog_name(self._static_property_name(child))
                or self._is_semantic_route_enum_name(self._static_property_name(child))
            )
            for child in self._iter_nodes(value_node)
        )
        if not has_catalog_candidate:
            return
        location = (source_node.get("loc") or {}).get("start", {})
        self._note_incomplete(
            "route_catalog_dynamic_mutation",
            declaration_name=".".join(path),
            mutation_kind="unresolved_inline_catalog_parent",
            line=location.get("line", 0),
        )

    def _replay_inline_catalog_object(
        self,
        object_node: dict[str, Any],
        *,
        root: dict[str, Any],
        path: tuple[str, ...],
        source_node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        state_order: list[_RouteCatalogState],
        parent_integrity: str,
        depth: int,
    ) -> bool:
        group_unknown = False
        for prop in object_node.get("properties", []) or []:
            if not isinstance(prop, dict):
                group_unknown = True
                continue
            if prop.get("type") == "SpreadElement":
                argument = prop.get("argument")
                if self._alias_shallow_catalog_children(
                    destination_root=root,
                    destination_path=path,
                    source=argument,
                    states=states,
                ):
                    continue
                spread_value = self._resolve_node(
                    argument,
                    set(),
                    depth + 1,
                    self._read_order(prop, None),
                )
                if (
                    not isinstance(spread_value, dict)
                    or spread_value.get("type") != "ObjectExpression"
                    or not self._spend_static_work()
                ):
                    group_unknown = True
                    continue
                group_unknown = (
                    self._replay_inline_catalog_object(
                        spread_value,
                        root=root,
                        path=path,
                        source_node=source_node,
                        states=states,
                        state_order=state_order,
                        parent_integrity=parent_integrity,
                        depth=depth + 1,
                    )
                    or group_unknown
                )
                continue
            if prop.get("type") != "Property":
                group_unknown = True
                continue
            member = self._static_property_name(prop)
            if not member or member == "__proto__":
                group_unknown = True
                continue
            if prop.get("kind") not in {None, "init"} or prop.get("method") is True:
                if self._is_route_catalog_name(member) or self._is_semantic_route_enum_name(member):
                    group_unknown = True
                continue
            property_value = prop.get("value")
            child_path = (*path, member)
            destination_binding = self._retire_catalog_destination_slot(
                destination_root=root,
                destination_path=child_path,
                states=states,
            )
            semantic_object = bool(
                self._is_semantic_route_enum_name(member)
                and self._semantic_object_initializer_candidate(property_value)
            )
            if self._is_route_catalog_name(member) or semantic_object:
                if not isinstance(property_value, dict):
                    group_unknown = True
                    continue
                effective_property, integrity, property_authoritative = (
                    self._catalog_integrity_initializer(property_value)
                )
                if not property_authoritative:
                    group_unknown = True
                    continue
                source_identity = self._catalog_object_identity_binding(effective_property)
                existing_source = (
                    source_identity
                    if source_identity in states
                    else self._catalog_path_aliases.get(source_identity)
                    if source_identity is not None
                    else None
                )
                if (
                    destination_binding is not None
                    and existing_source is not None
                    and existing_source in states
                ):
                    self._catalog_path_aliases[destination_binding] = existing_source
                    states[existing_source].atomic_inventory = True
                    continue
                state = self._inline_catalog_state(
                    root,
                    child_path,
                    source_node,
                    states,
                    state_order,
                )
                if state is None:
                    continue
                if semantic_object:
                    state.semantic_object = True
                state.static_present = True
                if parent_integrity == "frozen":
                    state.static_writable = False
                    state.static_configurable = False
                elif parent_integrity == "sealed":
                    state.static_writable = True
                    state.static_configurable = False
                else:
                    state.static_writable = True
                    state.static_configurable = True
                self._replace_catalog_state(
                    state,
                    effective_property,
                    prop,
                    "inline_catalog_initializer",
                    integrity=integrity,
                )
                if (
                    source_identity is not None
                    and source_identity != state.binding
                    and state.whole_state == "container"
                ):
                    self._catalog_path_aliases[source_identity] = state.binding
                    state.atomic_inventory = True
                continue
            if isinstance(property_value, dict):
                if self._alias_direct_catalog_object(
                    destination_root=root,
                    destination_path=child_path,
                    source=property_value,
                    states=states,
                ):
                    continue
                self._discover_inline_catalog_states(
                    property_value,
                    root=root,
                    path=child_path,
                    source_node=source_node,
                    states=states,
                    state_order=state_order,
                    depth=depth + 1,
                )
        return group_unknown

    def _discover_inline_catalog_states(
        self,
        value_node: Any,
        *,
        root: dict[str, Any],
        path: tuple[str, ...],
        source_node: dict[str, Any],
        states: dict[tuple[int, str], _RouteCatalogState],
        state_order: list[_RouteCatalogState],
        depth: int = 0,
    ) -> None:
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_catalog_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return
        if not self._spend_static_work() or not isinstance(value_node, dict):
            return
        effective_value, parent_integrity, authoritative = self._catalog_integrity_initializer(
            value_node
        )
        if not authoritative:
            return
        if (
            effective_value.get("type") == "CallExpression"
            and self._catalog_native_call(
                effective_value,
                root="Object",
                operations={"assign"},
            )
            == "assign"
        ):
            arguments = effective_value.get("arguments") or []
            if not arguments:
                return
            target = self._resolve_node(
                arguments[0],
                set(),
                depth,
                self._read_order(effective_value, None),
            )
            if not isinstance(target, dict) or target.get("type") != "ObjectExpression":
                self._report_unresolved_inline_catalog_parent(
                    value_node=effective_value,
                    path=path,
                    source_node=source_node,
                )
                return
            group_unknown = self._replay_inline_catalog_object(
                target,
                root=root,
                path=path,
                source_node=source_node,
                states=states,
                state_order=state_order,
                parent_integrity=parent_integrity,
                depth=depth,
            )
            for source in arguments[1:]:
                if self._alias_shallow_catalog_children(
                    destination_root=root,
                    destination_path=path,
                    source=source,
                    states=states,
                ):
                    continue
                resolved_source = self._resolve_node(
                    source,
                    set(),
                    depth + 1,
                    self._read_order(source, None),
                )
                if (
                    not isinstance(resolved_source, dict)
                    or resolved_source.get("type") != "ObjectExpression"
                    or not self._spend_static_work()
                ):
                    group_unknown = True
                    continue
                group_unknown = (
                    self._replay_inline_catalog_object(
                        resolved_source,
                        root=root,
                        path=path,
                        source_node=source_node,
                        states=states,
                        state_order=state_order,
                        parent_integrity=parent_integrity,
                        depth=depth + 1,
                    )
                    or group_unknown
                )
            if group_unknown:
                self._invalidate_inline_catalog_group(
                    root=root,
                    path=path,
                    source_node=source_node,
                    states=states,
                )
            return
        if (
            effective_value.get("type") == "CallExpression"
            and isinstance(effective_value.get("callee"), dict)
            and (effective_value.get("callee") or {}).get("type") == "MemberExpression"
            and self._static_member_name(effective_value.get("callee")) == "assign"
        ):
            self._report_unresolved_inline_catalog_parent(
                value_node=effective_value,
                path=path,
                source_node=source_node,
            )
            return
        resolved = self._resolve_node(effective_value, set(), depth)
        if not isinstance(resolved, dict) or resolved.get("type") != "ObjectExpression":
            return
        group_unknown = self._replay_inline_catalog_object(
            resolved,
            root=root,
            path=path,
            source_node=source_node,
            states=states,
            state_order=state_order,
            parent_integrity=parent_integrity,
            depth=depth,
        )
        if not group_unknown:
            return
        self._invalidate_inline_catalog_group(
            root=root,
            path=path,
            source_node=source_node,
            states=states,
        )

    def _bind_catalog_pattern(
        self,
        pattern: Any,
        value_node: dict[str, Any] | None,
        *,
        value_exact: bool,
        value_present: bool = True,
        source_node: dict[str, Any],
        evaluation_order: int,
        states: dict[tuple[int, str], _RouteCatalogState],
        state_order: list[_RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        source_identity: tuple[dict[str, Any], tuple[str, ...]] | None = None,
        depth: int = 0,
    ) -> None:
        if not isinstance(pattern, dict):
            return
        if depth > _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_catalog_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return
        pattern_type = pattern.get("type")
        if pattern_type == "Identifier":
            name = pattern.get("name")
            if not isinstance(name, str):
                return
            semantic_object = bool(
                self._is_semantic_route_enum_name(name)
                and isinstance(value_node, dict)
                and self._semantic_object_initializer_candidate(value_node)
            )
            if not self._is_route_catalog_name(name) and not semantic_object:
                return
            binding = self._route_binding(name, pattern)
            if source_identity is not None:
                source_root, source_path = source_identity
                source_catalog = self._static_catalog_path_identity(
                    source_path,
                    source_root,
                )
                if source_catalog is not None and source_catalog[0] in states:
                    aliases[binding] = source_catalog[0]
                    return
            if not value_present and value_exact:
                return
            state = states.get(binding)
            if state is None:
                state = _RouteCatalogState(
                    binding,
                    name,
                    self._catalog_execution_owner(source_node),
                )
                states[binding] = state
                state_order.append(state)
            if semantic_object:
                state.semantic_object = True
            if value_node is None or not value_exact:
                state.members.clear()
                state.whole_state = "unknown"
                if state.semantic_object:
                    state.semantic_admitted = False
                self._note_catalog_dynamic(
                    state,
                    source_node,
                    "dynamic_catalog_destructuring",
                )
                return
            self._replace_catalog_state(
                state,
                value_node,
                source_node,
                "catalog_destructuring",
            )
            if source_identity is not None:
                source_root, source_path = source_identity
                source_catalog = self._static_catalog_path_identity(
                    source_path,
                    source_root,
                )
                if source_catalog is not None:
                    self._catalog_path_aliases[source_catalog[0]] = state.binding
                    state.atomic_inventory = True
            return
        if pattern_type == "AssignmentPattern":
            use_default = bool(
                value_exact
                and (not value_present or self._catalog_pattern_value_is_undefined(value_node))
            )
            self._bind_catalog_pattern(
                pattern.get("left"),
                pattern.get("right") if use_default else value_node,
                value_exact=value_exact,
                value_present=True if use_default else value_present,
                source_node=source_node,
                evaluation_order=evaluation_order,
                states=states,
                state_order=state_order,
                aliases=aliases,
                source_identity=None if use_default else source_identity,
                depth=depth + 1,
            )
            return
        if pattern_type == "RestElement":
            self._bind_catalog_pattern(
                pattern.get("argument"),
                None,
                value_exact=False,
                source_node=source_node,
                evaluation_order=evaluation_order,
                states=states,
                state_order=state_order,
                aliases=aliases,
                depth=depth + 1,
            )
            return
        if pattern_type == "ObjectPattern":
            properties = (
                self._catalog_static_object_properties(
                    value_node,
                    evaluation_order,
                    depth=depth + 1,
                )
                if isinstance(value_node, dict) and value_exact
                else None
            )
            exact_properties = not isinstance(properties, _InvalidStaticComposition) and (
                properties is not None
            )
            property_values = (
                {member: value for member, _key, value in properties}
                if exact_properties and isinstance(properties, list)
                else {}
            )
            for prop in pattern.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "RestElement":
                    self._bind_catalog_pattern(
                        prop.get("argument"),
                        None,
                        value_exact=False,
                        source_node=source_node,
                        evaluation_order=evaluation_order,
                        states=states,
                        state_order=state_order,
                        aliases=aliases,
                        depth=depth + 1,
                    )
                    continue
                if prop.get("type") != "Property":
                    continue
                member = self._static_property_name(prop)
                selected = property_values.get(member) if member else None
                child_identity = (
                    (source_identity[0], (*source_identity[1], member))
                    if source_identity is not None and member
                    else None
                )
                self._bind_catalog_pattern(
                    prop.get("value"),
                    selected,
                    value_exact=exact_properties and bool(member),
                    value_present=bool(member and member in property_values),
                    source_node=source_node,
                    evaluation_order=evaluation_order,
                    states=states,
                    state_order=state_order,
                    aliases=aliases,
                    source_identity=child_identity,
                    depth=depth + 1,
                )
            return
        if pattern_type != "ArrayPattern":
            return
        iterator_authoritative = self._catalog_native_member_stable(
            source_node,
            "Array",
            "iterator",
        )
        elements = (
            self._catalog_static_array_elements(
                value_node,
                evaluation_order,
                depth=depth + 1,
            )
            if isinstance(value_node, dict) and value_exact and iterator_authoritative
            else None
        )
        exact_elements = not isinstance(elements, _InvalidStaticComposition) and (
            elements is not None
        )
        for index, element in enumerate(pattern.get("elements", []) or []):
            if not isinstance(element, dict):
                continue
            selected = (
                elements[index]
                if exact_elements and isinstance(elements, list) and index < len(elements)
                else None
            )
            child_identity = (
                (source_identity[0], (*source_identity[1], str(index)))
                if source_identity is not None
                else None
            )
            self._bind_catalog_pattern(
                element,
                selected,
                value_exact=exact_elements,
                value_present=bool(
                    exact_elements and isinstance(elements, list) and index < len(elements)
                ),
                source_node=source_node,
                evaluation_order=evaluation_order,
                states=states,
                state_order=state_order,
                aliases=aliases,
                source_identity=child_identity,
                depth=depth + 1,
            )

    def _catalog_callable_deterministically_throws(
        self,
        call: dict[str, Any],
    ) -> bool:
        callee = call.get("callee")
        if not isinstance(callee, dict):
            return False
        callable_node = self._route_callable_identity(
            callee,
            self._read_order(call, None),
        )
        if not isinstance(callable_node, dict):
            return False
        body = callable_node.get("body")
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return False
        statements = [
            statement for statement in body.get("body", []) or [] if isinstance(statement, dict)
        ]
        prefix_size = 0
        while (
            prefix_size < len(statements)
            and statements[prefix_size].get("type") == "ExpressionStatement"
        ):
            expression = statements[prefix_size].get("expression")
            if not (
                isinstance(expression, dict)
                and expression.get("type") == "Literal"
                and isinstance(expression.get("value"), str)
            ):
                break
            if not self._spend_static_work():
                return False
            prefix_size += 1
        return bool(
            prefix_size < len(statements)
            and statements[prefix_size].get("type") == "ThrowStatement"
        )

    def _catalog_object_literal_setter(
        self,
        node: Any,
        member: str,
        evaluation_order: int,
    ) -> dict[str, Any] | None:
        setters = self._catalog_object_literal_setters(
            node,
            evaluation_order,
        )
        return setters.get(member) if setters is not None else None

    def _catalog_object_literal_setters(
        self,
        node: Any,
        evaluation_order: int,
    ) -> dict[str, dict[str, Any]] | None:
        cache_key = (id(node), evaluation_order)
        if cache_key in self._catalog_object_setter_cache:
            return self._catalog_object_setter_cache[cache_key]
        property_status, final_properties = self._catalog_plain_object_properties(
            node,
            evaluation_order,
        )
        if property_status == "abrupt":
            self._catalog_object_setter_cache[cache_key] = None
            return None
        if property_status == "normal":
            final_setters = {
                member: descriptor.setter
                for member, descriptor in final_properties
                if descriptor.kind == "accessor" and descriptor.setter is not None
            }
            self._catalog_object_setter_cache[cache_key] = final_setters
            return final_setters
        current = self._resolve_node(
            node,
            set(),
            0,
            evaluation_order,
        )
        if (
            not isinstance(current, dict)
            or current.get("type") != "ObjectExpression"
            or not self._catalog_container_binding_stable(
                node,
                evaluation_order,
            )
        ):
            return None
        setters: dict[str, dict[str, Any]] = {}
        for prop in current.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return None
            member = self._static_property_name(
                prop,
                evaluation_order=evaluation_order,
            )
            if not member:
                return None
            kind = prop.get("kind")
            if kind == "set":
                setter = self._resolve_node(prop.get("value"))
                if not isinstance(setter, dict):
                    return None
                setters[member] = setter
            elif kind in {None, "init"}:
                setters.pop(member, None)
            elif kind != "get":
                return None
        self._catalog_object_setter_cache[cache_key] = setters
        return setters

    def _catalog_expression_deterministically_throws(
        self,
        node: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        depth: int = 0,
    ) -> bool:
        evidence = self._begin_catalog_local_evidence()
        try:
            result = self._catalog_expression_deterministically_throws_impl(
                node,
                states,
                aliases,
                depth,
            )
        except BaseException:
            self._finish_catalog_local_evidence(evidence, selected=False)
            raise
        self._finish_catalog_local_evidence(evidence, selected=not result)
        return result

    def _catalog_expression_deterministically_throws_impl(
        self,
        node: Any,
        states: dict[tuple[int, str], _RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        depth: int = 0,
    ) -> bool:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return False
        node_type = node.get("type")
        if node_type in {
            "ArrayExpression",
            "SequenceExpression",
        }:
            values = (
                node.get("elements") if node_type == "ArrayExpression" else node.get("expressions")
            )
            return any(
                self._catalog_expression_deterministically_throws(
                    child,
                    states,
                    aliases,
                    depth + 1,
                )
                for child in values or []
                if isinstance(child, dict)
            )
        if node_type == "ObjectExpression":
            for prop in node.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "SpreadElement":
                    child = prop.get("argument")
                elif prop.get("type") == "Property" and prop.get("kind") in {
                    None,
                    "init",
                }:
                    child = prop.get("value")
                else:
                    continue
                if self._catalog_expression_deterministically_throws(
                    child,
                    states,
                    aliases,
                    depth + 1,
                ):
                    return True
            return False
        if node_type == "NewExpression":
            arguments = [
                argument
                for argument in node.get("arguments", []) or []
                if isinstance(argument, dict)
            ]
            if any(
                self._catalog_expression_deterministically_throws(
                    argument,
                    states,
                    aliases,
                    depth + 1,
                )
                for argument in arguments
            ):
                return True
            if any(argument.get("type") == "SpreadElement" for argument in arguments):
                return False
            callee = node.get("callee")
            if not (
                isinstance(callee, dict)
                and callee.get("type") == "Identifier"
                and self._catalog_native_root(callee) == "Proxy"
                and self._catalog_native_member_stable(
                    node,
                    "Proxy",
                    "prototype",
                    include_binding=not self._catalog_native_owner_is_alias(callee),
                )
            ):
                return False
            if len(arguments) < 2:
                return True
            for argument in arguments[:2]:
                if self._catalog_value_is_static_undefined(argument):
                    return True
                resolved_argument = self._resolve_node(
                    argument,
                    set(),
                    0,
                    self._read_order(node, None),
                )
                if (
                    isinstance(resolved_argument, dict)
                    and resolved_argument.get("type") == "Literal"
                    and "regex" not in resolved_argument
                ):
                    return True
            return False
        if node_type == "MemberExpression":
            outcome = self._catalog_static_member_outcome(
                node,
                self._read_order(node, None),
            )
            self._observe_dependency_facts(outcome.facts, publish=False)
            return outcome.status == "abrupt"
        if node_type != "CallExpression":
            return False
        if self._catalog_callable_deterministically_throws(node):
            return True
        arguments = [
            argument for argument in node.get("arguments", []) or [] if isinstance(argument, dict)
        ]
        bulk_operation = self._catalog_native_call(
            node,
            root="Object",
            operations={"assign", "defineProperties"},
        )
        if bulk_operation is not None and arguments:
            projection = self._catalog_bulk_preflight_outcome(
                node,
                self._read_order(node, None),
                depth + 1,
            )
            self._observe_dependency_facts(projection.facts, publish=False)
            if projection.status == "abrupt":
                return True
        if any(
            self._catalog_expression_deterministically_throws(
                argument,
                states,
                aliases,
                depth + 1,
            )
            for argument in arguments
        ):
            return True
        object_value_operation = self._catalog_native_call(
            node,
            root="Object",
            operations={"entries", "values"},
        )
        if object_value_operation is not None and len(arguments) == 1:
            proxy_status, _target = self._catalog_proxy_target_status(
                arguments[0],
                self._read_order(node, None),
                required_traps=("ownKeys", "getOwnPropertyDescriptor", "get"),
            )
            if proxy_status == "abrupt":
                return True
        if (
            self._catalog_native_call(
                node,
                root="Object",
                operations={"defineProperties"},
            )
            == "defineProperties"
            and len(arguments) == 2
        ):
            descriptor_status, _converted = self._catalog_define_properties_descriptors(
                arguments[1],
                self._read_order(node, None),
                execution_id=id(node),
                states=states,
                aliases=aliases,
            )
            return descriptor_status == "abrupt"
        if (
            self._catalog_native_call(
                node,
                root="Object",
                operations={"assign"},
            )
            != "assign"
            or not arguments
        ):
            return False
        target = arguments[0]
        evaluation_order = self._read_order(node, None)
        target_proxy_status, _target_proxy = self._catalog_proxy_target_status(
            target,
            evaluation_order,
            required_traps=("set",),
        )
        if target_proxy_status == "abrupt":
            return True
        for source in arguments[1:]:
            if self._catalog_proxy_assign_source_definitely_abrupt(
                source,
                evaluation_order,
            ):
                return True
        if (
            target.get("type") == "ObjectExpression"
            and not (target.get("properties") or [])
            and all(
                source.get("type") == "ObjectExpression"
                and all(
                    isinstance(prop, dict)
                    and prop.get("type") == "Property"
                    and prop.get("kind") in {None, "init"}
                    and prop.get("method") is not True
                    for prop in source.get("properties", []) or []
                )
                for source in arguments[1:]
            )
        ):
            return False
        target_receiver = _RouteCatalogState(
            (-1, "<object-assign-target>"),
            "<object-assign-target>",
            self._catalog_execution_owner(node),
        )
        for source in arguments[1:]:
            if (
                self._catalog_proxy_reference(
                    source,
                    evaluation_order,
                )[0]
                != "not_proxy"
            ):
                continue
            entries = self._catalog_assign_source_entries(
                source,
                evaluation_order,
            )
            if entries is None:
                continue
            for member, entry_kind, entry_node in entries:
                effective_entry = entry_node
                if entry_kind == "getter":
                    getter_status, getter_value = self._catalog_accessor_result_once(
                        (
                            "object_assign_get",
                            id(node),
                            id(source),
                            member,
                        ),
                        entry_node,
                        receiver_state=None,
                        states=states,
                        aliases=aliases,
                    )
                    if getter_status == "abrupt":
                        return True
                    if getter_status != "normal" or getter_value is None:
                        continue
                    effective_entry = getter_value
                owner_state = self._catalog_owner_slot_state(
                    target,
                    member,
                    states,
                )
                if owner_state is not None and not owner_state.static_writable:
                    return True
                setter = self._catalog_object_literal_setter(
                    target,
                    member,
                    evaluation_order,
                )
                if setter is None:
                    continue
                setter_status, _setter_value = self._catalog_accessor_result_once(
                    (
                        "object_assign_set",
                        id(node),
                        id(target),
                        id(source),
                        member,
                    ),
                    setter,
                    receiver_state=target_receiver,
                    states=states,
                    aliases=aliases,
                    incoming_value=effective_entry,
                    cache_state_effects=False,
                )
                if setter_status == "abrupt":
                    return True
        return False

    def _collect_catalog_states(
        self,
        nodes: list[dict[str, Any]],
    ) -> tuple[
        list[_RouteCatalogState],
        set[int],
        list[_RouteCatalogState],
    ]:
        states: dict[tuple[int, str], _RouteCatalogState] = _CatalogBindingIndex()
        state_order: list[_RouteCatalogState] = []
        aliases: dict[tuple[int, str], tuple[int, str]] = _CatalogBindingIndex()
        latest_member_orders: dict[tuple[int, str], int] = {}
        for (indexed_member_binding, _member), versions in self._member_versions.items():
            exact_orders = [version.order for version in versions if version.exact]
            if exact_orders:
                latest_member_orders[indexed_member_binding] = max(
                    latest_member_orders.get(indexed_member_binding, -1),
                    max(exact_orders),
                )
        slot_rebind_orders: dict[tuple[int, str], list[int]] = {}
        for candidate in nodes:
            if (
                candidate.get("type") != "AssignmentExpression"
                or candidate.get("operator") != "="
                or not self._route_write_is_direct(
                    candidate,
                    self._catalog_execution_owner(candidate),
                )
            ):
                continue
            target = candidate.get("left")
            target_path = self._static_member_path(target)
            root = target
            while isinstance(root, dict) and root.get("type") == "MemberExpression":
                root = root.get("object")
            indexed_target_binding = (
                self._raw_catalog_path_binding(target_path, root)
                if target_path is not None and len(target_path) >= 2 and isinstance(root, dict)
                else None
            )
            if indexed_target_binding is not None:
                slot_rebind_orders.setdefault(indexed_target_binding, []).append(
                    self._node_order.get(id(candidate), 0)
                )
        reassigned_bindings = self._catalog_reassigned_bindings(nodes)
        self._index_catalog_native_authority(nodes, reassigned_bindings)
        handled_compiler_calls: set[int] = set()
        handled_catalog_initializer_calls: set[int] = set()
        compiler_setup_nodes: set[int] = set()
        class_states: dict[tuple[int, str], _RouteCatalogState] = {}
        class_state_order: list[_RouteCatalogState] = []
        class_compiler_states: dict[int, _RouteCatalogState] = {}

        for candidate in nodes:
            if candidate.get("type") != "CallExpression":
                continue
            outer_name, entries = self._compiled_enum_entries(candidate)
            invocation = (
                self._compiled_enum_invocation(candidate) if outer_name and entries else None
            )
            if invocation is None:
                continue
            compiler_setup_nodes.update(
                id(child) for setup_root in invocation for child in self._iter_nodes(setup_root)
            )

        for candidate in nodes:
            if candidate.get("type") == "TryStatement":
                handler = candidate.get("handler")
                if isinstance(handler, dict):
                    handler_id = id(handler)
                    for child in self._iter_nodes(handler):
                        self._catalog_catch_handler_by_node[id(child)] = handler_id
            if candidate.get("type") == "ClassDeclaration":
                ident = candidate.get("id")
                class_body = candidate.get("body")
                class_name = (
                    ident.get("name")
                    if isinstance(ident, dict) and ident.get("type") == "Identifier"
                    else None
                )
                if (
                    isinstance(class_name, str)
                    and isinstance(class_body, dict)
                    and class_body.get("type") == "ClassBody"
                ):
                    class_binding = self._route_binding(class_name, ident)
                    for definition in class_body.get("body", []) or []:
                        if (
                            not isinstance(definition, dict)
                            or definition.get("type") != "MethodDefinition"
                            or definition.get("static") is not True
                        ):
                            continue
                        member = self._static_property_name(definition)
                        value = definition.get("value")
                        if member and isinstance(value, dict):
                            self._catalog_static_method_callables[
                                (class_binding[0], class_name, member)
                            ] = value
            if candidate.get("type") == "Property" and candidate.get("kind") in {"get", "set"}:
                accessor = self._resolve_node(candidate.get("value"))
                if isinstance(accessor, dict):
                    self._catalog_interpreted_callable_owners.add(id(accessor))

        for node in nodes:
            if self._catalog_node_is_unreachable(node):
                continue
            node_type = node.get("type")
            if id(node) in compiler_setup_nodes:
                continue
            if node_type == "ThrowStatement":
                self._mark_catalog_abrupt(node)
                continue
            if node_type == "ExpressionStatement":
                expression = node.get("expression")
                deterministic_candidate = bool(
                    isinstance(expression, dict)
                    and (
                        expression.get("type") == "NewExpression"
                        or expression.get("type") == "CallExpression"
                        and self._catalog_native_call(
                            expression,
                            root="Object",
                            operations={"entries", "values"},
                        )
                        is not None
                    )
                )
                if (
                    deterministic_candidate
                    and isinstance(expression, dict)
                    and (
                        self._catalog_expression_deterministically_throws(
                            expression,
                            states,
                            aliases,
                        )
                    )
                ):
                    self._mark_catalog_abrupt(expression)
                continue
            if node_type == "FunctionDeclaration":
                ident = node.get("id") or {}
                name = ident.get("name") if isinstance(ident, dict) else None
                if not isinstance(name, str) or not self._is_route_catalog_name(name):
                    continue
                binding = self._route_binding(name, ident)
                parent = self._parent_node.get(id(node))
                execution_owner = (
                    self._catalog_execution_owner(parent) if isinstance(parent, dict) else 0
                )
                state = states.get(binding)
                if state is None:
                    state = _RouteCatalogState(
                        binding,
                        name,
                        execution_owner,
                    )
                    states[binding] = state
                    state_order.append(state)
                self._replace_catalog_state(
                    state,
                    node,
                    node,
                    "function_declaration",
                )
                continue
            if node_type == "VariableDeclarator":
                ident = node.get("id") or {}
                initializer = node.get("init")
                declaration = self._parent_node.get(id(node)) or {}
                if isinstance(initializer, dict) and (
                    self._catalog_expression_deterministically_throws(
                        initializer,
                        states,
                        aliases,
                    )
                ):
                    self._mark_catalog_abrupt(initializer)
                    continue
                if (
                    ident.get("type") == "Identifier"
                    and isinstance(initializer, dict)
                    and declaration.get("type") == "VariableDeclaration"
                ):
                    root_name = ident.get("name")
                    if isinstance(root_name, str):
                        binding = self._route_binding(root_name, ident)
                        assign_target = self._catalog_assign_target_identity(
                            initializer,
                        )
                        assign_arguments = (
                            initializer.get("arguments") or []
                            if initializer.get("type") == "CallExpression"
                            else []
                        )
                        assign_target_node = assign_arguments[0] if assign_arguments else None
                        assign_target_path = self._static_member_path(assign_target_node)
                        assign_target_binding = self._catalog_receiver_binding(
                            assign_target_node,
                            states,
                            aliases,
                        )
                        if (
                            assign_target is not None
                            and assign_target_path is not None
                            and len(assign_target_path) == 1
                            and isinstance(assign_target_node, dict)
                            and assign_target_node.get("type") == "Identifier"
                            and self._catalog_parent_target_is_proven(
                                assign_target_node,
                                self._read_order(initializer, None),
                            )
                        ):
                            self._catalog_root_aliases[binding] = assign_target
                            if assign_target_binding is None:
                                self._discover_inline_catalog_states(
                                    initializer,
                                    root=assign_target_node,
                                    path=assign_target_path,
                                    source_node=node,
                                    states=states,
                                    state_order=state_order,
                                )
                                handled_catalog_initializer_calls.add(id(initializer))
                        self._register_catalog_root_alias(
                            ident,
                            initializer,
                            declaration,
                            reassigned_bindings,
                        )
                        if binding not in self._catalog_root_aliases:
                            self._discover_inline_catalog_states(
                                initializer,
                                root=ident,
                                path=(root_name,),
                                source_node=node,
                                states=states,
                                state_order=state_order,
                            )
                            if (
                                initializer.get("type") == "CallExpression"
                                and self._catalog_native_call(
                                    initializer,
                                    root="Object",
                                    operations={"assign"},
                                )
                                == "assign"
                            ):
                                handled_catalog_initializer_calls.add(id(initializer))
                if ident.get("type") in {"ArrayPattern", "ObjectPattern"}:
                    root_identity: tuple[dict[str, Any], tuple[str, ...]] | None = None
                    initializer_path = self._static_member_path(initializer)
                    if initializer_path is not None and isinstance(initializer, dict):
                        root = initializer
                        while root.get("type") == "MemberExpression":
                            root = root.get("object") or {}
                        if root.get("type") == "Identifier":
                            root_identity = (root, initializer_path)
                    self._bind_catalog_pattern(
                        ident,
                        initializer if isinstance(initializer, dict) else None,
                        value_exact=isinstance(initializer, dict),
                        source_node=node,
                        evaluation_order=self._read_order(node, None),
                        states=states,
                        state_order=state_order,
                        aliases=aliases,
                        source_identity=root_identity,
                    )
                    continue
                name = ident.get("name") if ident.get("type") == "Identifier" else None
                if not isinstance(name, str):
                    continue
                binding = self._route_binding(name, ident)
                target_binding = (
                    self._catalog_receiver_binding(
                        initializer,
                        states,
                        aliases,
                    )
                    if isinstance(initializer, dict)
                    else None
                )
                if target_binding is not None and declaration.get("type") == "VariableDeclaration":
                    target_state = states[target_binding]
                    if self._catalog_execution_owner(node) == target_state.execution_owner:
                        authoritative_destination = self._catalog_binding_is_route_authoritative(
                            binding
                        )
                        if authoritative_destination and isinstance(initializer, dict):
                            aliases.pop(binding, None)
                            if (
                                initializer.get("type") == "Identifier"
                                and "\0" not in target_binding[1]
                            ):
                                self._catalog_path_aliases.pop(binding, None)
                                self._catalog_root_aliases[binding] = target_binding
                            else:
                                self._catalog_root_aliases.pop(binding, None)
                                self._catalog_path_aliases[binding] = target_binding
                        elif (
                            isinstance(initializer, dict)
                            and initializer.get("type") == "MemberExpression"
                            and self._catalog_path_alias_is_live_after_rebind(
                                binding,
                                target_binding,
                                self._node_order.get(id(node), 0),
                                slot_rebind_orders,
                                latest_member_orders,
                            )
                        ):
                            self._catalog_path_aliases[binding] = target_binding
                        elif binding not in self._catalog_root_aliases:
                            aliases[binding] = target_binding
                        continue
                semantic_object = bool(
                    self._is_semantic_route_enum_name(name)
                    and self._semantic_object_initializer_candidate(initializer)
                )
                if not self._is_route_catalog_name(name) and not semantic_object:
                    continue
                state = states.get(binding)
                if state is None:
                    state = _RouteCatalogState(
                        binding,
                        name,
                        self._catalog_execution_owner(node),
                    )
                    states[binding] = state
                    state_order.append(state)
                if semantic_object:
                    state.semantic_object = True
                if not isinstance(initializer, dict):
                    continue
                if initializer.get("type") == "CallExpression" and bool(
                    self._compiled_enum_entries(initializer)[0]
                ):
                    continue
                effective_initializer, integrity, authoritative = (
                    self._catalog_integrity_initializer(initializer)
                )
                if not authoritative:
                    state.members.clear()
                    state.whole_state = "unknown"
                    state.integrity = "mutable"
                    if state.semantic_object:
                        state.semantic_admitted = False
                    self._note_catalog_dynamic(
                        state,
                        node,
                        "unverified_catalog_integrity_initializer",
                    )
                    continue
                self._replace_catalog_state(
                    state,
                    effective_initializer,
                    node,
                    "declaration_initializer",
                    integrity=integrity,
                )
                object_identity = self._catalog_assign_target_identity(initializer)
                if object_identity is None and initializer.get("type") == "MemberExpression":
                    object_identity = self._catalog_object_identity_binding(initializer)
                if object_identity is not None:
                    self._catalog_path_aliases[object_identity] = state.binding
                    state.atomic_inventory = True
                    if (
                        initializer.get("type") == "CallExpression"
                        and self._catalog_native_call(
                            initializer,
                            root="Object",
                            operations={"assign"},
                        )
                        == "assign"
                    ):
                        handled_catalog_initializer_calls.add(id(initializer))
                continue

            if (
                node_type in {"FieldDefinition", "PropertyDefinition"}
                and node.get("static") is True
            ):
                name = self._static_property_name(node)
                value_node = node.get("value")
                semantic_object = bool(
                    self._is_semantic_route_enum_name(name)
                    and self._semantic_object_initializer_candidate(value_node)
                )
                if not self._is_route_catalog_name(name) and not semantic_object:
                    continue
                class_body = self._parent_node.get(id(node)) or {}
                class_binding = (id(class_body), name)
                state = class_states.get(class_binding)
                if state is None:
                    state = _RouteCatalogState(
                        class_binding,
                        name,
                        self._catalog_execution_owner(node),
                    )
                    class_states[class_binding] = state
                    class_state_order.append(state)
                if semantic_object:
                    state.semantic_object = True
                state.members.clear()
                state.framework = "static-catalog"
                state.kind = "route_catalog"
                if not isinstance(value_node, dict):
                    state.whole_state = "other"
                    continue
                if value_node.get("type") == "CallExpression" and bool(
                    self._compiled_enum_entries(value_node)[0]
                ):
                    state.whole_state = "uninitialized"
                    class_compiler_states[id(value_node)] = state
                    continue
                effective_value, integrity, authoritative = self._catalog_integrity_initializer(
                    value_node
                )
                if not authoritative:
                    state.whole_state = "unknown"
                    state.integrity = "mutable"
                    self._note_catalog_dynamic(
                        state,
                        node,
                        "unverified_catalog_integrity_initializer",
                    )
                    continue
                self._replace_catalog_state(
                    state,
                    effective_value,
                    node,
                    "class_static_initializer",
                    integrity=integrity,
                )
                continue

            if node_type == "CallExpression":
                if (
                    self._catalog_dependency_replay
                    and id(node) in self._catalog_rolled_back_bulk_calls
                ):
                    continue
                if id(node) in handled_catalog_initializer_calls:
                    continue
                invoked_callable = self._catalog_invoked_callable_identity(
                    node.get("callee"),
                    self._read_order(node, None),
                )
                if (
                    invoked_callable is not None
                    and id(invoked_callable) in self._catalog_abrupt_callable_owners
                ):
                    self._mark_catalog_abrupt(node)
                    continue
                outer_name, entries = self._compiled_enum_entries(node)
                class_state = class_compiler_states.get(id(node))
                if class_state is not None:
                    handled_compiler_calls.add(id(node))
                    if outer_name and entries:
                        class_state.members = {
                            member: value_node for _value, value_node, member in entries
                        }
                        class_state.whole_state = "container"
                        class_state.framework = "transpiled-enum"
                        class_state.kind = "route_enum"
                        if self._is_semantic_route_enum_name(class_state.declaration_name):
                            class_state.semantic_object = True
                            class_state.semantic_admitted = True
                    continue
                if (
                    outer_name
                    and entries
                    and (
                        self._is_route_catalog_name(outer_name)
                        or self._is_semantic_route_enum_name(outer_name)
                    )
                ):
                    compiler_binding = self._catalog_compiler_binding(node, outer_name)
                    if compiler_binding is not None:
                        state = states.get(compiler_binding)
                        if state is None and self._is_semantic_route_enum_name(outer_name):
                            state = _RouteCatalogState(
                                compiler_binding,
                                outer_name,
                                self._binding_execution_owners.get(
                                    compiler_binding,
                                    self._catalog_execution_owner(node),
                                ),
                                framework="transpiled-enum",
                                kind="route_enum",
                            )
                            states[compiler_binding] = state
                            state_order.append(state)
                    else:
                        state = None
                    if state is not None:
                        state.members = {
                            member: value_node for _value, value_node, member in entries
                        }
                        state.whole_state = "container"
                        state.framework = "transpiled-enum"
                        state.kind = "route_enum"
                        if self._is_semantic_route_enum_name(outer_name):
                            state.semantic_object = True
                            state.semantic_admitted = True
                        handled_compiler_calls.add(id(node))
                        invocation = self._compiled_enum_invocation(node)
                        if invocation is not None:
                            compiler_setup_nodes.update(
                                id(child) for child in self._iter_nodes(invocation[1])
                            )
                        continue
                if self._apply_static_catalog_descriptor_call(
                    node,
                    states,
                    aliases,
                    state_order,
                ):
                    continue
                if self._apply_catalog_bulk_call(
                    node,
                    states,
                    aliases,
                    state_order,
                ):
                    continue
                self._apply_catalog_call_escape(node, states, aliases)
                continue

            if node_type == "AssignmentExpression":
                left = node.get("left") or {}
                right = node.get("right")
                if left.get("type") == "Identifier":
                    name = left.get("name")
                    left_binding = (
                        self._route_binding(str(name), left) if isinstance(name, str) else None
                    )
                    left_was_catalog_state = bool(
                        left_binding is not None and left_binding in states
                    )
                    if left_binding is not None and node.get("operator") == "=":
                        self._retarget_catalog_rebound_source_identity(
                            left_binding,
                            aliases,
                        )
                    promoted_root = bool(
                        left_binding is not None
                        and node.get("operator") == "="
                        and self._promote_catalog_root_source(
                            left_binding,
                            states,
                            aliases,
                        )
                    )
                    promoted_children = bool(
                        not promoted_root
                        and left_binding is not None
                        and node.get("operator") == "="
                        and self._promote_catalog_root_child_slots(
                            left_binding,
                            states,
                            aliases,
                        )
                    )
                    if left_binding is not None and node.get("operator") == "=":
                        self._retire_catalog_rebound_source_aliases(
                            left_binding,
                            aliases,
                        )
                    promoted_route_root = bool(
                        (promoted_root or (promoted_children and left_was_catalog_state))
                        and left_binding is not None
                        and isinstance(name, str)
                        and (
                            self._is_route_catalog_name(name)
                            or self._is_semantic_route_enum_name(name)
                        )
                    )
                    if promoted_root or promoted_children:
                        if promoted_children and left_binding is not None:
                            for state_binding in self._catalog_bindings_with_prefix(
                                states,
                                left_binding,
                            ):
                                state = states[state_binding]
                                self._clear_static_catalog_state(state)
                                states.pop(state_binding, None)
                        if (
                            promoted_route_root
                            and left_binding is not None
                            and isinstance(name, str)
                        ):
                            fresh_state = _RouteCatalogState(
                                left_binding,
                                name,
                                self._catalog_execution_owner(node),
                            )
                            if self._is_semantic_route_enum_name(
                                name
                            ) and self._semantic_object_initializer_candidate(right):
                                fresh_state.semantic_object = True
                            states[left_binding] = fresh_state
                            state_order.append(fresh_state)
                        if isinstance(right, dict) and isinstance(name, str):
                            self._discover_inline_catalog_states(
                                right,
                                root=left,
                                path=(name,),
                                source_node=node,
                                states=states,
                                state_order=state_order,
                            )
                        if not promoted_route_root:
                            continue
                    if self._apply_static_owner_assignment(
                        node,
                        states,
                        aliases,
                    ):
                        continue
                    right_binding = self._catalog_receiver_binding(
                        node.get("right"),
                        states,
                        aliases,
                    )
                    old_alias = aliases.get(left_binding) if left_binding is not None else None
                    if old_alias is not None:
                        old_state = states[old_alias]
                        if not self._catalog_mutation_is_direct(node, old_state):
                            if not self._catalog_state_is_frozen_scalar(old_state):
                                old_state.members.clear()
                                old_state.whole_state = "unknown"
                                if old_state.semantic_object:
                                    old_state.semantic_admitted = False
                                self._note_catalog_dynamic(
                                    old_state,
                                    node,
                                    "conditional_catalog_alias_reassignment",
                                )
                        elif left_binding is not None and (
                            node.get("operator") != "=" or right_binding != old_alias
                        ):
                            aliases.pop(left_binding, None)
                    if (
                        left_binding is not None
                        and left_binding not in states
                        and right_binding is not None
                        and node.get("operator") == "="
                    ):
                        right_state = states[right_binding]
                        if self._catalog_mutation_is_direct(node, right_state):
                            aliases[left_binding] = right_binding
                        elif not self._catalog_state_is_frozen_scalar(right_state):
                            right_state.members.clear()
                            right_state.whole_state = "unknown"
                            if right_state.semantic_object:
                                right_state.semantic_admitted = False
                            self._note_catalog_dynamic(
                                right_state,
                                node,
                                "conditional_catalog_alias_assignment",
                            )
                        continue
                    self._apply_catalog_store_escape(node, states, aliases)
                    if left_binding is not None and left_binding in states:
                        whole_state = states[left_binding]
                        if self._whole_catalog_assignment_replaces_identity(
                            whole_state,
                            node,
                        ):
                            self._detach_catalog_aliases(
                                left_binding,
                                aliases,
                                identity_replaced=True,
                            )
                        self._apply_whole_catalog_assignment(whole_state, node)
                    continue
                if left.get("type") == "MemberExpression":
                    discovered_inline_bindings: set[tuple[int, str]] = set()
                    left_path = self._static_member_path(left)
                    root = left
                    while root.get("type") == "MemberExpression":
                        root = root.get("object") or {}
                    raw_binding = (
                        self._raw_catalog_path_binding(left_path, root)
                        if left_path is not None and root.get("type") == "Identifier"
                        else None
                    )
                    destination_alias = bool(
                        raw_binding is not None
                        and (
                            raw_binding in self._catalog_path_aliases
                            or raw_binding in self._catalog_object_path_aliases
                        )
                    )
                    identity = self._static_catalog_mutation_slot_identity(left)
                    if (
                        node.get("operator") == "="
                        and raw_binding is not None
                        and left_path is not None
                        and destination_alias
                    ):
                        self._retire_catalog_destination_slot(
                            destination_root=root,
                            destination_path=left_path,
                            states=states,
                        )
                        identity = self._static_catalog_mutation_slot_identity(left)
                    elif (
                        node.get("operator") == "="
                        and identity is not None
                        and (
                            identity[0] not in states
                            or not states[identity[0]].static_present
                            or states[identity[0]].static_writable
                        )
                        and any(
                            self._catalog_mutation_is_direct(
                                node,
                                states[state_binding],
                            )
                            for state_binding in self._catalog_bindings_with_prefix(
                                states,
                                identity[0],
                            )
                        )
                    ):
                        self._promote_catalog_source_slot(
                            identity[0],
                            states,
                            aliases,
                        )
                    if self._apply_static_owner_assignment(
                        node,
                        states,
                        aliases,
                    ):
                        continue
                    if (
                        node.get("operator") == "="
                        and isinstance(right, dict)
                        and left_path is not None
                        and root.get("type") == "Identifier"
                    ):
                        prior_inline_bindings = set(states)
                        self._discover_inline_catalog_states(
                            right,
                            root=root,
                            path=left_path,
                            source_node=node,
                            states=states,
                            state_order=state_order,
                        )
                        discovered_inline_bindings = set(states) - prior_inline_bindings
                    assignment_operator = str(node.get("operator") or "")
                    receiver_binding = (
                        self._catalog_set_receiver_binding(
                            left.get("object"),
                            states,
                            aliases,
                        )
                        if assignment_operator in {"=", "&&=", "??=", "||="}
                        else self._catalog_receiver_binding(
                            left.get("object"),
                            states,
                            aliases,
                        )
                    )
                    identity = identity if receiver_binding is None else None
                    if identity is not None:
                        binding, declaration_name, catalog_name = identity
                        captured_binding = self._catalog_path_aliases.pop(
                            binding,
                            None,
                        )
                        if captured_binding is not None and not all(
                            self._catalog_mutation_is_direct(node, states[target])
                            for target in {captured_binding}
                            if target in states
                        ):
                            captured_state = states.get(captured_binding)
                            if captured_state is not None:
                                self._invalidate_catalog_mutation(
                                    captured_state,
                                    node,
                                    "conditional_catalog_slot_replacement",
                                )
                            continue
                        semantic_object = bool(
                            self._is_semantic_route_enum_name(catalog_name)
                            and self._semantic_object_initializer_candidate(node.get("right"))
                        )
                        if self._is_route_catalog_name(catalog_name) or semantic_object:
                            state = states.get(binding)
                            property_exists = bool(state is not None and state.static_present)
                            if state is None:
                                state = _RouteCatalogState(
                                    binding,
                                    declaration_name,
                                    self._catalog_execution_owner(node),
                                )
                                states[binding] = state
                                state_order.append(state)
                            if semantic_object:
                                state.semantic_object = True
                            if property_exists and not state.static_writable:
                                if self._catalog_is_strict(node):
                                    self._mark_catalog_abrupt(node)
                                continue
                            if self._whole_catalog_assignment_replaces_identity(state, node):
                                self._detach_catalog_aliases(
                                    binding,
                                    aliases,
                                    identity_replaced=True,
                                )
                            self._apply_whole_catalog_assignment(state, node)
                            if self._catalog_mutation_is_direct(node, state) and node.get(
                                "operator"
                            ) in {"=", "??=", "||="}:
                                state.static_present = True
                                if not property_exists:
                                    state.static_configurable = True
                                    state.static_writable = True
                            continue
                    if discovered_inline_bindings:
                        continue
                    if self._invalidate_static_owner_mutation(
                        left.get("object"),
                        self._static_member_name(left),
                        node,
                        states,
                        aliases,
                        "static_catalog_owner_member_assignment",
                    ):
                        continue
                if left.get("type") != "MemberExpression":
                    self._apply_catalog_store_escape(node, states, aliases)
                    continue
                assignment_operator = str(node.get("operator") or "")
                member = self._static_member_name(left)
                if (
                    assignment_operator not in {"=", "&&=", "??=", "||="}
                    and member
                    and isinstance(right, dict)
                    and self._catalog_proxy_compound_member_assignment(
                        left.get("object"),
                        member,
                        assignment_operator,
                        right,
                        node,
                        states=states,
                        aliases=aliases,
                        evaluation_order=self._read_order(node, None),
                    )
                ):
                    continue
                if (
                    assignment_operator in {"=", "&&=", "??=", "||="}
                    and member
                    and isinstance(right, dict)
                ):
                    evaluation_order = self._read_order(node, None)
                    logical_result = (
                        self._catalog_proxy_logical_assignment_should_set(
                            left.get("object"),
                            member,
                            assignment_operator,
                            states=states,
                            aliases=aliases,
                            evaluation_order=evaluation_order,
                        )
                        if assignment_operator in {"&&=", "??=", "||="}
                        else None
                    )
                    if logical_result is not None:
                        logical_status, should_set, logical_state = logical_result
                        if logical_status != "normal":
                            self._catalog_finish_proxy_set(
                                (logical_status, logical_state),
                                node,
                                "proxy_logical_get",
                                abrupt_on_false=False,
                            )
                            continue
                        if should_set is False:
                            self._mark_catalog_subtree_unreachable(right)
                            continue
                    if self._catalog_value_is_exact(right):
                        proxy_write = self._catalog_proxy_set_member(
                            left.get("object"),
                            member,
                            right,
                            states=states,
                            aliases=aliases,
                            evaluation_order=evaluation_order,
                            execution_key=(
                                "direct_proxy_set",
                                id(node),
                                id(left.get("object")),
                                member,
                            ),
                        )
                        if proxy_write is not None:
                            proxy_status = self._catalog_finish_proxy_set(
                                proxy_write,
                                node,
                                "proxy_member_assignment",
                                abrupt_on_false=self._catalog_is_strict(node),
                            )
                            if proxy_status != "dynamic" or proxy_write[1] is not None:
                                continue
                self._apply_catalog_store_escape(node, states, aliases)
                member_binding = (
                    self._catalog_set_receiver_binding(
                        left.get("object"),
                        states,
                        aliases,
                    )
                    if assignment_operator in {"=", "&&=", "??=", "||="}
                    else self._catalog_receiver_binding(
                        left.get("object"),
                        states,
                        aliases,
                    )
                )
                if member_binding is None:
                    continue
                state = states[member_binding]
                if state.integrity == "frozen":
                    if self._catalog_is_strict(node):
                        self._mark_catalog_abrupt(node)
                    continue
                member_evaluation_order = self._read_order(node, None) if not member else None
                candidates = (
                    self._finite_static_member_candidates(
                        left,
                        evaluation_order=member_evaluation_order,
                    )
                    if not member
                    else None
                )
                literal_write = bool(
                    assignment_operator == "="
                    and isinstance(right, dict)
                    and right.get("type") == "Literal"
                )
                sealed_new_member = bool(
                    state.integrity in {"nonextensible", "sealed"}
                    and (
                        (member and member not in state.members)
                        or (
                            not member
                            and literal_write
                            and candidates is not None
                            and "__proto__" not in candidates
                            and candidates.isdisjoint(state.members)
                        )
                    )
                )
                if sealed_new_member:
                    if self._catalog_is_strict(node):
                        self._mark_catalog_abrupt(node)
                    continue
                if (
                    member
                    and member in state.members
                    and not state.member_writable.get(member, True)
                ):
                    if self._catalog_is_strict(node):
                        self._mark_catalog_abrupt(node)
                    continue
                if not self._catalog_mutation_is_direct(node, state):
                    if member:
                        state.members.pop(member, None)
                    else:
                        state.members.clear()
                    self._note_catalog_dynamic(
                        state,
                        node,
                        "conditional_member_assignment",
                    )
                    continue
                if not member:
                    self._static_member_name(
                        left,
                        evaluation_order=member_evaluation_order,
                        report_dynamic_dependency=True,
                    )
                    candidate_setter = bool(
                        candidates is not None
                        and any(
                            isinstance(state.member_setters.get(candidate), dict)
                            for candidate in candidates
                        )
                    )
                    if (
                        literal_write
                        and candidates is not None
                        and "__proto__" not in candidates
                        and not candidate_setter
                        and not state.sequence_like
                    ):
                        for candidate_name in candidates:
                            state.members.pop(candidate_name, None)
                            state.member_configurable.pop(candidate_name, None)
                            state.member_enumerable.pop(candidate_name, None)
                            state.member_getters.pop(candidate_name, None)
                            state.member_kinds.pop(candidate_name, None)
                            state.member_setters.pop(candidate_name, None)
                            state.member_writable.pop(candidate_name, None)
                        state.whole_state = "container"
                        self._note_catalog_dynamic(
                            state,
                            node,
                            "finite_computed_member_assignment",
                            invalidate_atomic=False,
                        )
                        continue
                    state.members.clear()
                    state.whole_state = "container"
                    self._note_catalog_dynamic(
                        state,
                        node,
                        "computed_member_assignment",
                    )
                    continue
                self._apply_catalog_member_assignment(
                    state,
                    member,
                    str(node.get("operator") or ""),
                    node.get("right"),
                    node,
                )
                continue

            if node_type == "UpdateExpression":
                target = node.get("argument") or {}
                target_identity = self._static_catalog_member_identity(target)
                if target_identity is not None and target_identity[0] in states:
                    state = states[target_identity[0]]
                    if state.static_present and not state.static_writable:
                        continue
                    self._invalidate_catalog_mutation(
                        state,
                        node,
                        "static_catalog_property_update",
                    )
                    self._detach_catalog_aliases(state.binding, aliases)
                    continue
                invalidated = False
                for state, _path in self._static_catalog_owner_states(target, states):
                    self._invalidate_catalog_mutation(
                        state,
                        node,
                        "static_catalog_owner_update",
                    )
                    self._detach_catalog_aliases(state.binding, aliases)
                    invalidated = True
                if invalidated:
                    continue
                if isinstance(target, dict) and target.get("type") == "MemberExpression":
                    if self._invalidate_static_owner_mutation(
                        target.get("object"),
                        self._static_member_name(target),
                        node,
                        states,
                        aliases,
                        "static_catalog_owner_update",
                    ):
                        continue
                    member = self._static_member_name(target)
                    if member and self._catalog_proxy_update_member(
                        target.get("object"),
                        member,
                        str(node.get("operator") or ""),
                        node,
                        states=states,
                        aliases=aliases,
                        evaluation_order=self._read_order(node, None),
                    ):
                        continue

            if node_type == "UnaryExpression" and node.get("operator") == "delete":
                target = node.get("argument") or {}
                if target.get("type") != "MemberExpression":
                    continue
                target_identity = self._static_catalog_member_identity(target)
                if target_identity is not None and target_identity[0] in states:
                    state = states[target_identity[0]]
                    if state.static_present and not state.static_configurable:
                        if self._catalog_is_strict(node):
                            self._mark_catalog_abrupt(node)
                        continue
                    if self._catalog_mutation_is_direct(node, state):
                        if not self._promote_catalog_source_slot(
                            state.binding,
                            states,
                            aliases,
                        ):
                            self._clear_static_catalog_state(state)
                    else:
                        self._invalidate_catalog_mutation(
                            state,
                            node,
                            "conditional_static_catalog_delete",
                        )
                    self._detach_catalog_aliases(state.binding, aliases)
                    continue
                owner_states = self._static_catalog_owner_states(target, states)
                if owner_states:
                    owner_identity = self._static_catalog_owner_identity(target)
                    owner_binding = (
                        (
                            owner_identity[0],
                            "\0".join(owner_identity[1]),
                        )
                        if owner_identity is not None
                        else None
                    )
                    if (
                        owner_binding is not None
                        and all(
                            self._catalog_mutation_is_direct(node, state)
                            for state, _path in owner_states
                        )
                        and self._promote_catalog_source_slot(
                            owner_binding,
                            states,
                            aliases,
                        )
                    ):
                        continue
                    for state, _path in owner_states:
                        if self._catalog_mutation_is_direct(node, state):
                            self._clear_static_catalog_state(state)
                        else:
                            self._invalidate_catalog_mutation(
                                state,
                                node,
                                "conditional_static_catalog_owner_delete",
                            )
                        self._detach_catalog_aliases(state.binding, aliases)
                    continue
                if self._invalidate_static_owner_mutation(
                    target.get("object"),
                    self._static_member_name(target),
                    node,
                    states,
                    aliases,
                    "static_catalog_owner_delete",
                ):
                    continue
                member = self._static_member_name(target)
                if member:
                    proxy_delete = self._catalog_proxy_delete_member(
                        target.get("object"),
                        member,
                        node,
                        states=states,
                        aliases=aliases,
                        evaluation_order=self._read_order(node, None),
                    )
                    if proxy_delete is not None:
                        self._catalog_finish_proxy_operation(
                            proxy_delete,
                            node,
                            "proxy_delete_property",
                            abrupt_on_false=self._catalog_is_strict(node),
                        )
                        continue
                delete_binding = self._catalog_receiver_binding(
                    target.get("object"),
                    states,
                    aliases,
                )
                if delete_binding is None:
                    continue
                state = states[delete_binding]
                if not member:
                    self._static_member_name(
                        target,
                        evaluation_order=self._read_order(node, None),
                        report_dynamic_dependency=True,
                    )
                if state.sequence_like:
                    sequence_index = self._javascript_array_index(member)
                    if sequence_index is not None and sequence_index < len(state.sequence_members):
                        member = state.sequence_members[sequence_index]
                if state.integrity in {"frozen", "sealed"}:
                    if self._catalog_is_strict(node):
                        self._mark_catalog_abrupt(node)
                    continue
                if (
                    member
                    and member in state.members
                    and not state.member_configurable.get(member, True)
                ):
                    if self._catalog_is_strict(node):
                        self._mark_catalog_abrupt(node)
                    continue
                if not self._catalog_mutation_is_direct(node, state) or not member:
                    state.members.clear()
                    self._note_catalog_dynamic(
                        state,
                        node,
                        "dynamic_delete",
                    )
                    continue
                state.members.pop(member, None)
                state.member_configurable.pop(member, None)
                state.member_enumerable.pop(member, None)
                state.member_getters.pop(member, None)
                state.member_kinds.pop(member, None)
                state.member_setters.pop(member, None)
                state.member_writable.pop(member, None)
                state.whole_state = "container"

        return state_order, handled_compiler_calls, class_state_order

    def _catalog_state_entries(
        self,
        state: _RouteCatalogState,
    ) -> list[tuple[str, dict[str, Any], str]]:
        previous_state = self._active_catalog_work_state
        self._active_catalog_work_state = state
        state_id = id(state)
        failed_before = state_id in self._catalog_budget_failed_states
        candidate_transaction = self._catalog_candidate_transactions.get(state_id)
        work_before = self._static_work
        item_count_before = self._catalog_items
        cache_snapshots: tuple[
            tuple[dict[Any, Any], dict[Any, Any]],
            ...,
        ] = tuple(
            (cache, dict(cache))
            for cache in (
                self._catalog_visible_member_versions_cache,
                self._catalog_proxy_handler_properties_cache,
                self._catalog_accessor_execution_cache,
                self._catalog_accessor_dependency_facts_cache,
                self._catalog_assign_source_entries_cache,
                self._catalog_assign_dependency_facts_cache,
                self._catalog_define_properties_cache,
                self._catalog_define_properties_dependency_facts_cache,
            )
        )
        try:
            entries = self._catalog_state_entries_impl(state)
        finally:
            self._active_catalog_work_state = previous_state
        budget_failed = bool(
            (not failed_before or candidate_transaction is not None)
            and state_id in self._catalog_budget_failed_states
            and self._static_work > _MAX_ROUTE_STATIC_WORK
        )
        if budget_failed:
            observed_work = self._static_work
            self._catalog_budget_observed_work = max(
                self._catalog_budget_observed_work,
                observed_work,
            )
            state_projection_work = self._static_work - work_before
            candidate_work = self._catalog_candidate_work.pop(state_id, 0)
            self._static_work = max(
                0,
                self._static_work - state_projection_work - candidate_work,
            )
            self._catalog_items = item_count_before
            transaction = self._catalog_candidate_transactions.pop(
                state_id,
                None,
            )
            if transaction is None:
                for cache, previous_values in cache_snapshots:
                    cache.clear()
                    cache.update(previous_values)
            else:
                self._restore_catalog_budget_transaction(transaction)
            state.atomic_inventory = True
            state.atomic_inventory_valid = False
            self._catalog_budget_failed_states.add(state_id)
            self._catalog_budget_observed_work = max(
                self._catalog_budget_observed_work,
                observed_work,
            )
            self._publish_incomplete(
                "route_static_resolution_budget_exhausted",
                {
                    "work": observed_work,
                    "max_work": _MAX_ROUTE_STATIC_WORK,
                },
            )
            return []
        self._catalog_candidate_work.pop(state_id, None)
        self._catalog_candidate_transactions.pop(state_id, None)
        if self._catalog_pending_atomic_work_state is state:
            self._catalog_pending_atomic_work_state = None
        return [] if state_id in self._catalog_budget_failed_states else entries

    def _catalog_state_entries_impl(
        self,
        state: _RouteCatalogState,
    ) -> list[tuple[str, dict[str, Any], str]]:
        if state.whole_state != "container":
            return []
        if state.atomic_inventory and not state.atomic_inventory_valid:
            return []
        if state.semantic_object and not state.semantic_admitted:
            return []
        if self._catalog_state_has_mixed_scalar_routes(state):
            return []
        item_count_before = self._catalog_items
        entries: list[tuple[str, dict[str, Any], str]] = []
        for member, value_node in state.members.items():
            self._catalog_items += 1
            if self._catalog_items > _MAX_ROUTE_CATALOG_ITEMS:
                self._note_incomplete(
                    "route_catalog_item_budget_exhausted",
                    processed=self._catalog_items,
                    limit=_MAX_ROUTE_CATALOG_ITEMS,
                )
                break
            for raw_path, source_node, nested_member in self._catalog_entries(
                value_node,
                report_dynamic_dependency=True,
            ):
                emitted_member = (
                    f"{member}.{nested_member}"
                    if member and nested_member
                    else member or nested_member
                )
                entries.append((raw_path, source_node, emitted_member))
        if self._catalog_items > _MAX_ROUTE_CATALOG_ITEMS:
            self._catalog_items = item_count_before
            return []
        return entries

    def _is_route_object(
        self,
        obj: Any,
        *,
        report_dynamic_dependency: bool = False,
    ) -> bool:
        path = self._string_prop(
            obj,
            "path",
            report_dynamic_dependency=report_dynamic_dependency,
        )
        return (
            path is not None
            and self._path_looks_route(path)
            and self._props_have_strong_key(
                obj,
                report_dynamic_dependency=report_dynamic_dependency,
            )
        )

    @staticmethod
    def _join(parent: str, seg: str, framework: str) -> str:
        seg = (seg or "").strip()
        if seg.startswith("#/"):
            return seg
        if seg == "":
            return parent or "/"
        suffix_index = min(
            (index for marker in ("?", "#") if (index := seg.find(marker)) >= 0),
            default=len(seg),
        )
        seg_path, suffix = seg[:suffix_index], seg[suffix_index:]
        parent_suffix_index = min(
            (index for marker in ("?", "#") if (index := parent.find(marker)) >= 0),
            default=len(parent),
        )
        parent_path = parent[:parent_suffix_index]
        if seg_path.startswith("/"):
            full_path = seg_path
        else:
            full_path = (
                (parent_path.rstrip("/") + "/" + seg_path) if parent_path else "/" + seg_path
            )
        full_path = re.sub(r"/{2,}", "/", full_path)
        if not full_path.startswith("/"):
            full_path = "/" + full_path
        return full_path + suffix

    def _extract_component_chunk(self, obj: Any) -> tuple[str | None, str | None]:
        comp = chunk = None
        for key in (
            "element",
            "component",
            "Component",
            "lazy",
            "loadComponent",
            "loadChildren",
            "templateUrl",
        ):
            node = self._prop_node(
                obj,
                key,
                report_dynamic_dependency=True,
            )
            if node is None:
                continue
            # Angular legacy 'path#Module'
            s = self._resolve_static_string(
                node,
                report_dynamic_dependency=True,
            )
            if s and "#" in s:
                chunk = s.split("#", 1)[0]
                comp = s.split("#", 1)[1]
                break
            for sub in self._iter_nodes(node):
                st = sub.get("type")
                if st == "ImportExpression":
                    src = self._resolve_static_string(
                        sub.get("source", {}),
                        report_dynamic_dependency=True,
                    )
                    if src:
                        chunk = src
                        break
                if st == "CallExpression" and (sub.get("callee") or {}).get("type") == "Import":
                    args = sub.get("arguments") or []
                    src = (
                        self._resolve_static_string(
                            args[0],
                            report_dynamic_dependency=True,
                        )
                        if args
                        else None
                    )
                    if src:
                        chunk = src
                        break
                if st == "Identifier" and comp is None:
                    comp = sub.get("name")
            if chunk:
                break
        return comp, chunk

    def _next_route_from_source(self, s: Any) -> str | None:
        if not isinstance(s, str):
            return None
        build_route = _next_build_output_page_route(s)
        if build_route is not _NOT_NEXT_BUILD_OUTPUT:
            # A build-output chunk name carries a content hash; only its hash-free page is a route.
            return cast("str | None", build_route)
        m = re.search(r"(?:/|^)(?:pages|app)/(.+?)(?:/page)?\.(?:t|j)sx?$", s)
        if not m:
            return None
        route = "/" + m.group(1)
        route = re.sub(r"/index$", "/", route)
        route = re.sub(r"/{2,}", "/", next_page_route_pattern(route))
        return None if route in NEXT_INTERNAL_PAGES else route

    # ---- emitters ----
    def _emit_route_object(
        self,
        obj: dict[str, Any],
        parent: str,
        framework: str,
        conf: Confidence,
        processed: set[int],
        seen: set[tuple[str, int]],
        ctx: AnalysisContext,
    ) -> Iterator[RuleResult]:
        processed.add(id(obj))
        path_raw = self._string_prop(
            obj,
            "path",
            report_dynamic_dependency=True,
        )
        is_index = (
            self._bool_prop(
                obj,
                "index",
                report_dynamic_dependency=True,
            )
            is True
        )
        redirect = self._string_prop(
            obj,
            "redirectTo",
            report_dynamic_dependency=True,
        ) or self._string_prop(
            obj,
            "redirect",
            report_dynamic_dependency=True,
        )
        if path_raw is None and not is_index and redirect is None:
            return
        if path_raw is not None and not self._path_looks_route(path_raw):
            return
        seg = "" if path_raw is None else path_raw
        full = self._join(parent, seg, framework)
        comp, chunk = self._extract_component_chunk(obj)
        loc = (obj.get("loc") or {}).get("start", {})
        line, col = loc.get("line", 0), loc.get("column", 0)
        if (full, line) not in seen:
            seen.add((full, line))
            sensitive = self._is_sensitive(full)
            sev = Severity.INFO
            tags = ["route", "client-route", framework]
            if sensitive:
                tags.extend(("sensitive-route", "sensitive"))
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=sev,
                confidence=conf,
                title=f"Client Route: {full[:60]}",
                description=f"{framework} client route {full}"
                + (f" -> chunk {chunk}" if chunk else ""),
                extracted_value=full,
                value_type="client_route",
                line=line,
                column=col,
                ast_node_type="ObjectExpression",
                tags=tags,
                metadata={
                    "framework": framework,
                    "raw_path": seg,
                    "parent_path": parent,
                    "component": comp,
                    "chunk": chunk,
                    "redirect_to": redirect,
                    "kind": "route",
                    "sensitive": sensitive,
                },
            )
        children = self._array_prop(
            obj,
            "children",
            report_dynamic_dependency=True,
        )
        if children:
            yield from self._emit_collection(children, full, framework, conf, processed, seen, ctx)

    def _emit_collection(
        self,
        node: Any,
        parent: str,
        framework: str,
        conf: Confidence,
        processed: set[int],
        seen: set[tuple[str, int]],
        ctx: AnalysisContext,
    ) -> Iterator[RuleResult]:
        node = self._resolve_node(
            node,
            report_dynamic_dependency=True,
        )
        if not isinstance(node, dict):
            return
        identity = id(node)
        if identity in self._active_collections:
            return
        if len(self._active_collections) >= _MAX_ROUTE_STATIC_DEPTH:
            self._note_incomplete(
                "route_collection_depth_exhausted",
                max_depth=_MAX_ROUTE_STATIC_DEPTH,
            )
            return
        self._active_collections.add(identity)
        try:
            if node.get("type") == "ArrayExpression":
                for el in node.get("elements", []):
                    if isinstance(el, dict) and el.get("type") == "SpreadElement":
                        yield from self._emit_collection(
                            el.get("argument"),
                            parent,
                            framework,
                            conf,
                            processed,
                            seen,
                            ctx,
                        )
                        continue
                    resolved = self._resolve_node(
                        el,
                        report_dynamic_dependency=True,
                    )
                    if isinstance(resolved, dict) and resolved.get("type") == "ObjectExpression":
                        yield from self._emit_route_object(
                            resolved,
                            parent,
                            framework,
                            conf,
                            processed,
                            seen,
                            ctx,
                        )
            elif node.get("type") == "ObjectExpression":
                rv = self._array_prop(
                    node,
                    "routes",
                    report_dynamic_dependency=True,
                )
                if rv is not None:
                    yield from self._emit_collection(
                        rv,
                        parent,
                        framework,
                        conf,
                        processed,
                        seen,
                        ctx,
                    )
        finally:
            self._active_collections.discard(identity)

    def _emit_jsx_route(
        self,
        node: dict[str, Any],
        path_raw: str | None,
        parent: str,
        processed: set[int],
        seen: set[tuple[str, int]],
        ctx: AnalysisContext,
    ) -> Iterator[RuleResult]:
        processed.add(id(node))
        full = self._join(parent, path_raw or "", "react")
        args = node.get("arguments") or []
        props = args[1] if len(args) > 1 else {}
        loc = (node.get("loc") or {}).get("start", {})
        line = loc.get("line", 0)
        comp, chunk = self._extract_component_chunk(props)
        if (full, line) not in seen:
            seen.add((full, line))
            sensitive = self._is_sensitive(full)
            sev = Severity.INFO
            tags = ["route", "client-route", "react"]
            if sensitive:
                tags.extend(("sensitive-route", "sensitive"))
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=sev,
                confidence=Confidence.HIGH,
                title=f"Client Route: {full[:60]}",
                description=f"react client route {full}",
                extracted_value=full,
                value_type="client_route",
                line=line,
                column=loc.get("column", 0),
                ast_node_type="CallExpression",
                tags=tags,
                metadata={
                    "framework": "react",
                    "raw_path": path_raw or "",
                    "parent_path": parent,
                    "component": comp,
                    "chunk": chunk,
                    "redirect_to": None,
                    "kind": "route",
                    "sensitive": sensitive,
                },
            )
        # recurse into child <Route> jsx calls (args 2..)
        children = self._prop_node(
            props,
            "children",
            report_dynamic_dependency=True,
        )
        child_nodes = []
        if isinstance(children, dict) and children.get("type") == "ArrayExpression":
            child_nodes = children.get("elements", [])
        elif isinstance(children, dict):
            child_nodes = [children]
        for child in child_nodes:
            if (
                isinstance(child, dict)
                and child.get("type") == "CallExpression"
                and self._callee_last_name(child.get("callee", {})).lower() in self.JSX_CALLEES
            ):
                cargs = child.get("arguments") or []
                cprops = cargs[1] if len(cargs) > 1 else {}
                cpath = self._string_prop(
                    cprops,
                    "path",
                    report_dynamic_dependency=True,
                )
                if (
                    cpath is not None
                    or self._bool_prop(
                        cprops,
                        "index",
                        report_dynamic_dependency=True,
                    )
                    is True
                ):
                    component = cargs[0] if cargs else {}
                    if self._is_jsx_route_component(component) and self._props_have_strong_key(
                        cprops,
                        report_dynamic_dependency=True,
                    ):
                        yield from self._emit_jsx_route(
                            child, cpath or "", full, processed, seen, ctx
                        )

    @staticmethod
    def _direct_literal_string(node: Any) -> str | None:
        """Return only a source-local string literal, without resolving aliases or expressions."""
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Literal":
            value = node.get("value")
            return value if isinstance(value, str) else None
        if node.get("type") != "TemplateLiteral" or node.get("expressions"):
            return None
        quasis = node.get("quasis") or []
        if len(quasis) != 1 or not isinstance(quasis[0], dict):
            return None
        value = quasis[0].get("value") or {}
        cooked = value.get("cooked")
        if isinstance(cooked, str):
            return cooked
        raw = value.get("raw")
        return raw if isinstance(raw, str) else None

    @staticmethod
    def _direct_property_name(prop: Any) -> str:
        if not isinstance(prop, dict) or prop.get("type") != "Property":
            return ""
        key = prop.get("key") or {}
        if prop.get("computed") and key.get("type") != "Literal":
            return ""
        name = key.get("name")
        if isinstance(name, str):
            return name
        value = key.get("value")
        return value if isinstance(value, str) else ""

    @classmethod
    def _direct_property(cls, obj: Any, name: str) -> dict[str, Any] | None:
        if not isinstance(obj, dict) or obj.get("type") != "ObjectExpression":
            return None
        for prop in obj.get("properties") or []:
            if cls._direct_property_name(prop).lower() == name.lower():
                value = prop.get("value")
                return value if isinstance(value, dict) else None
        return None

    @classmethod
    def _direct_bool_property(cls, obj: Any, name: str) -> bool | None:
        value = cls._direct_property(obj, name)
        if isinstance(value, dict) and value.get("type") == "Literal":
            literal = value.get("value")
            return literal if isinstance(literal, bool) else None
        return None

    @staticmethod
    def _direct_callee_name(callee: Any) -> str:
        if not isinstance(callee, dict):
            return ""
        if callee.get("type") == "Identifier":
            name = callee.get("name")
            return name if isinstance(name, str) else ""
        if callee.get("type") != "MemberExpression" or callee.get("computed"):
            return ""
        prop = callee.get("property") or {}
        name = prop.get("name")
        return name if isinstance(name, str) else ""

    def _emit_direct_framework_route(
        self,
        obj: dict[str, Any],
        *,
        parent: str,
        framework: str,
        confidence: Confidence,
        seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        path_node = self._direct_property(obj, "path")
        path_raw = self._direct_literal_string(path_node)
        is_index = self._direct_bool_property(obj, "index") is True
        if path_raw is None and not is_index:
            return
        if path_raw is not None and not self._path_looks_route(path_raw):
            return
        full = self._join(parent, path_raw or "", framework)
        location = (obj.get("loc") or {}).get("start", {})
        line = location.get("line", 0)
        column = location.get("column", 0)
        key = (full, line)
        if key not in seen:
            seen.add(key)
            self._catalog_paths_seen.add(full)
            sensitive = self._is_sensitive(full)
            tags = ["route", "client-route", framework]
            if sensitive:
                tags.extend(("sensitive-route", "sensitive"))
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.INFO,
                confidence=confidence,
                title=f"Client Route: {full[:60]}",
                description=f"{framework} source-literal client route {full}",
                extracted_value=full,
                value_type="client_route",
                line=line,
                column=column,
                ast_node_type="ObjectExpression",
                tags=tags,
                metadata={
                    "framework": framework,
                    "raw_path": path_raw or "",
                    "parent_path": parent,
                    "component": None,
                    "chunk": None,
                    "redirect_to": None,
                    "kind": "route",
                    "sensitive": sensitive,
                    "resolution_status": "direct_literal",
                },
            )
        children = self._direct_property(obj, "children")
        if isinstance(children, dict) and children.get("type") == "ArrayExpression":
            yield from self._emit_direct_framework_collection(
                children,
                parent=full,
                framework=framework,
                confidence=confidence,
                seen=seen,
                depth=1,
            )

    def _emit_direct_framework_collection(
        self,
        node: Any,
        *,
        parent: str,
        framework: str,
        confidence: Confidence,
        seen: set[tuple[str, int]],
        depth: int = 0,
    ) -> Iterator[RuleResult]:
        if depth > _MAX_ROUTE_STATIC_DEPTH or not isinstance(node, dict):
            return
        if node.get("type") == "ObjectExpression":
            routes = self._direct_property(node, "routes")
            if isinstance(routes, dict) and routes.get("type") == "ArrayExpression":
                yield from self._emit_direct_framework_collection(
                    routes,
                    parent=parent,
                    framework=framework,
                    confidence=confidence,
                    seen=seen,
                    depth=depth + 1,
                )
            return
        if node.get("type") != "ArrayExpression":
            return
        for element in node.get("elements") or []:
            if not isinstance(element, dict) or element.get("type") != "ObjectExpression":
                continue
            yield from self._emit_direct_framework_route(
                element,
                parent=parent,
                framework=framework,
                confidence=confidence,
                seen=seen,
            )

    def _direct_catalog_entries(
        self,
        node: Any,
    ) -> list[tuple[str, dict[str, Any], str]]:
        entries: list[tuple[str, dict[str, Any], str]] = []
        if not isinstance(node, dict):
            return entries
        if node.get("type") == "ObjectExpression":
            for prop in node.get("properties") or []:
                member_name = self._direct_property_name(prop)
                value_node = prop.get("value") if isinstance(prop, dict) else None
                value = self._direct_literal_string(value_node)
                if (
                    member_name
                    and value is not None
                    and isinstance(value_node, dict)
                    and self._catalog_path_looks_route(value)
                ):
                    entries.append((value, value_node, member_name))
        elif node.get("type") == "ArrayExpression":
            for index, value_node in enumerate(node.get("elements") or []):
                value = self._direct_literal_string(value_node)
                if (
                    value is not None
                    and isinstance(value_node, dict)
                    and self._catalog_path_looks_route(value)
                ):
                    entries.append((value, value_node, str(index)))
        return entries

    def _authenticated_inventory_graph_is_bounded(
        self,
        ast: dict[str, Any],
    ) -> bool:
        ignored_keys = {
            "_bundleinspector_ast_structural_sha256",
            "_bundleinspector_source_coordinates",
            "_bundleinspector_source_sha256",
            "errors",
            "loc",
            "parse_completeness",
            "parser_capability",
            "range",
            "raw",
            "sourceType",
            "source_language",
        }
        pending: list[Any] = [ast]
        seen: set[int] = set()
        while pending:
            current = pending.pop()
            if not isinstance(current, (dict, list)):
                continue
            identity = id(current)
            if identity in seen:
                return False
            seen.add(identity)
            if isinstance(current, list):
                pending.extend(reversed(current))
                continue
            node_type = current.get("type")
            if not isinstance(node_type, str) or not self._spend_static_work():
                return False
            children: list[Any] = []
            for key, value in current.items():
                if key in ignored_keys or (node_type == "TemplateElement" and key == "value"):
                    continue
                if isinstance(value, (dict, list)):
                    children.append(value)
            pending.extend(reversed(children))
        return True

    def _authenticated_catalog_value(
        self,
        node: Any,
        scalar_values: dict[str, tuple[str, bool]],
    ) -> tuple[bool, str | None]:
        direct = self._direct_literal_string(node)
        if direct is not None:
            return True, direct
        if not isinstance(node, dict) or node.get("type") != "BinaryExpression":
            return False, None
        if node.get("operator") != "+":
            return False, None
        left = node.get("left")
        right = node.get("right")
        if not isinstance(left, dict) or left.get("type") != "Identifier":
            return False, None
        name = left.get("name")
        suffix = self._direct_literal_string(right)
        scalar = scalar_values.get(name) if isinstance(name, str) else None
        if scalar is None or suffix is None:
            return False, None
        return True, f"{scalar[0]}{suffix}"

    def _authenticated_catalog_entries(
        self,
        node: Any,
        scalar_values: dict[str, tuple[str, bool]],
    ) -> tuple[tuple[str, dict[str, Any], str], ...] | None:
        if not isinstance(node, dict):
            return None
        entries: list[tuple[str, dict[str, Any], str]] = []
        if node.get("type") == "ObjectExpression":
            member_names: set[str] = set()
            for prop in node.get("properties") or []:
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                    or prop.get("computed") is True
                    or prop.get("method") is True
                    or prop.get("kind") not in {None, "init"}
                ):
                    return None
                member_name = self._direct_property_name(prop)
                value_node = prop.get("value")
                valid, value = self._authenticated_catalog_value(
                    value_node,
                    scalar_values,
                )
                if not member_name or member_name in member_names or not valid:
                    return None
                member_names.add(member_name)
                if (
                    value is not None
                    and isinstance(value_node, dict)
                    and self._catalog_path_looks_route(value)
                ):
                    entries.append((value, value_node, member_name))
            return tuple(entries)
        if node.get("type") != "ArrayExpression":
            return None
        for index, value_node in enumerate(node.get("elements") or []):
            if not isinstance(value_node, dict):
                return None
            valid, value = self._authenticated_catalog_value(
                value_node,
                scalar_values,
            )
            if not valid:
                return None
            if value is not None and self._catalog_path_looks_route(value):
                entries.append((value, value_node, str(index)))
        return tuple(entries)

    def _authenticated_direct_inventory(
        self,
        ast: dict[str, Any],
    ) -> _AuthenticatedDirectInventory:
        if not self._authenticated_inventory_graph_is_bounded(ast):
            return _AuthenticatedDirectInventory(False, True, {})
        body = ast.get("body")
        if ast.get("type") != "Program" or not isinstance(body, list):
            return _AuthenticatedDirectInventory(False, False, {})

        scalar_values: dict[str, tuple[str, bool]] = {}
        catalog_declarator: dict[str, Any] | None = None
        catalog_entries: tuple[tuple[str, dict[str, Any], str], ...] = ()
        for statement in body:
            if not isinstance(statement, dict):
                return _AuthenticatedDirectInventory(False, False, {})
            statement_type = statement.get("type")
            if statement_type == "EmptyStatement":
                continue
            if statement_type == "VariableDeclaration":
                declarations = statement.get("declarations")
                kind = statement.get("kind")
                if (
                    kind not in {"const", "let", "var"}
                    or not isinstance(declarations, list)
                    or len(declarations) != 1
                    or not isinstance(declarations[0], dict)
                ):
                    return _AuthenticatedDirectInventory(False, False, {})
                declarator = declarations[0]
                ident = declarator.get("id")
                initializer = declarator.get("init")
                name = (
                    ident.get("name")
                    if isinstance(ident, dict) and ident.get("type") == "Identifier"
                    else None
                )
                if not isinstance(name, str) or name in scalar_values:
                    return _AuthenticatedDirectInventory(False, False, {})
                direct = self._direct_literal_string(initializer)
                if direct is not None:
                    scalar_values[name] = (direct, kind != "const")
                    continue
                if (
                    catalog_declarator is not None
                    or kind != "const"
                    or not isinstance(initializer, dict)
                    or initializer.get("type") not in {"ArrayExpression", "ObjectExpression"}
                ):
                    return _AuthenticatedDirectInventory(False, False, {})
                entries = self._authenticated_catalog_entries(
                    initializer,
                    scalar_values,
                )
                if entries is None or not (
                    self._is_route_catalog_name(name)
                    or (self._is_semantic_route_enum_name(name) and len(entries) >= 2)
                ):
                    return _AuthenticatedDirectInventory(False, False, {})
                catalog_declarator = declarator
                catalog_entries = entries
                continue
            if statement_type != "ExpressionStatement":
                return _AuthenticatedDirectInventory(False, False, {})
            expression = statement.get("expression")
            if (
                not isinstance(expression, dict)
                or expression.get("type") != "AssignmentExpression"
                or expression.get("operator") != "="
            ):
                return _AuthenticatedDirectInventory(False, False, {})
            target = expression.get("left")
            name = (
                target.get("name")
                if isinstance(target, dict) and target.get("type") == "Identifier"
                else None
            )
            replacement = self._direct_literal_string(expression.get("right"))
            scalar = scalar_values.get(name) if isinstance(name, str) else None
            if not isinstance(name, str) or scalar is None or not scalar[1] or replacement is None:
                return _AuthenticatedDirectInventory(False, False, {})
            scalar_values[name] = (replacement, True)

        if catalog_declarator is None:
            return _AuthenticatedDirectInventory(False, False, {})
        item_count_before = self._catalog_items
        processed = item_count_before + len(catalog_entries)
        if processed > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            self._catalog_items = item_count_before
            self._catalog_findings = 0
            self._catalog_paths_seen.clear()
            return _AuthenticatedDirectInventory(False, True, {})
        self._catalog_items = processed
        return _AuthenticatedDirectInventory(
            True,
            False,
            {id(catalog_declarator): catalog_entries},
        )

    def _typescript_namespace_path(
        self,
        node: dict[str, Any],
    ) -> tuple[str, ...] | None:
        ident = node.get("id") or {}
        name = ident.get("name") if isinstance(ident, dict) else None
        if not isinstance(name, str) or not name:
            return None
        parts = [name]
        current = node
        while True:
            parent = self._parent_node.get(id(current))
            if (
                isinstance(parent, dict)
                and parent.get("type") == "ExportNamedDeclaration"
                and parent.get("declaration") is current
            ):
                current = parent
                parent = self._parent_node.get(id(current))
            if not isinstance(parent, dict) or parent.get("type") != "BlockStatement":
                break
            owner = self._parent_node.get(id(parent))
            if (
                not isinstance(owner, dict)
                or owner.get("type") != "TSModuleDeclaration"
                or owner.get("body") is not parent
            ):
                break
            owner_ident = owner.get("id") or {}
            owner_name = owner_ident.get("name") if isinstance(owner_ident, dict) else None
            if not isinstance(owner_name, str) or not owner_name:
                return None
            parts.insert(0, owner_name)
            current = owner
        return tuple(parts)

    def _namespace_static_entries(
        self,
        node: dict[str, Any],
        *,
        direct: bool,
    ) -> list[tuple[str, dict[str, Any], str]] | None:
        body = node.get("body")
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return None
        entries: dict[str, tuple[str, dict[str, Any], str]] = {}
        for statement in body.get("body", []) or []:
            if not self._spend_static_work():
                return None
            if not isinstance(statement, dict) or statement.get("type") != "ExportNamedDeclaration":
                return None
            declaration = statement.get("declaration")
            if (
                not isinstance(declaration, dict)
                or declaration.get("type") != "VariableDeclaration"
                or declaration.get("kind") != "const"
            ):
                return None
            declarators = declaration.get("declarations") or []
            if not declarators:
                return None
            for declarator in declarators:
                if not self._spend_static_work():
                    return None
                ident = declarator.get("id") if isinstance(declarator, dict) else None
                initializer = declarator.get("init") if isinstance(declarator, dict) else None
                member_name = (
                    ident.get("name")
                    if isinstance(ident, dict) and ident.get("type") == "Identifier"
                    else None
                )
                value = (
                    self._direct_literal_string(initializer)
                    if direct
                    else self._resolve_static_string(
                        initializer,
                        report_dynamic_dependency=True,
                    )
                )
                if (
                    not isinstance(member_name, str)
                    or not isinstance(initializer, dict)
                    or value is None
                    or not self._catalog_path_looks_route(value)
                ):
                    return None
                entries[member_name] = (value, initializer, member_name)
        return list(entries.values()) if entries else None

    def _node_is_within(
        self,
        node: dict[str, Any],
        ancestor: dict[str, Any],
    ) -> bool:
        current: dict[str, Any] | None = node
        while current is not None:
            if current is ancestor:
                return True
            current = self._parent_node.get(id(current))
        return False

    @staticmethod
    def _path_touches_namespace(
        candidate: tuple[str, ...] | None,
        namespace: tuple[str, ...],
    ) -> bool:
        return bool(
            candidate is not None
            and len(candidate) >= len(namespace)
            and candidate[: len(namespace)] == namespace
        )

    def _namespace_reference_path(
        self,
        node: Any,
        aliases: dict[tuple[int, str], tuple[str, ...]],
        depth: int = 0,
    ) -> tuple[str, ...] | None:
        if not isinstance(node, dict) or depth > _MAX_ROUTE_STATIC_DEPTH:
            return None
        node_type = node.get("type")
        if node_type in {
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
        }:
            return self._namespace_reference_path(
                node.get("expression"),
                aliases,
                depth + 1,
            )
        if node_type == "Identifier":
            name = node.get("name")
            if not isinstance(name, str) or not name:
                return None
            binding = self._route_binding(name, node)
            alias = aliases.get(binding)
            if alias is not None:
                return alias
            return (name,) if self._route_scope_for(node).resolve(name) is None else None
        if node_type != "MemberExpression":
            return None
        owner = self._namespace_reference_path(
            node.get("object"),
            aliases,
            depth + 1,
        )
        member = self._static_member_name(node)
        if owner is None or not member:
            return None
        return (*owner, member)

    @staticmethod
    def _matching_namespace_paths(
        path: tuple[str, ...] | None,
        candidates: set[tuple[str, ...]],
        descendants: dict[tuple[str, ...], set[tuple[str, ...]]],
        *,
        whole_reference_only: bool = False,
    ) -> Iterator[tuple[str, ...]]:
        if path is None:
            return
        matched = set(descendants.get(path, ()))
        if not whole_reference_only:
            matched.update(
                prefix
                for length in range(1, len(path) + 1)
                if (prefix := path[:length]) in candidates
            )
        yield from matched

    def _node_is_within_namespace_declaration(
        self,
        node: dict[str, Any],
        declaration_ids: set[int],
    ) -> bool:
        current: dict[str, Any] | None = node
        while current is not None:
            if id(current) in declaration_ids:
                return True
            current = self._parent_node.get(id(current))
        return False

    def _index_namespace_external_effects(
        self,
        declarations: dict[
            tuple[str, ...],
            list[
                tuple[
                    dict[str, Any],
                    list[tuple[str, dict[str, Any], str]] | None,
                ]
            ],
        ],
        nodes: list[dict[str, Any]],
    ) -> dict[tuple[str, ...], dict[str, Any]] | None:
        candidate_paths = set(declarations)
        descendant_namespaces: dict[tuple[str, ...], set[tuple[str, ...]]] = {}
        first_declaration_order: dict[tuple[str, ...], int] = {}
        for namespace, grouped_declarations in declarations.items():
            for length in range(1, len(namespace) + 1):
                descendant_namespaces.setdefault(namespace[:length], set()).add(namespace)
            first_declaration_order[namespace] = min(
                self._node_order.get(id(declaration), self._final_snapshot_order)
                for declaration, _entries in grouped_declarations
            )
        declaration_ids = {
            id(declaration)
            for grouped_declarations in declarations.values()
            for declaration, _entries in grouped_declarations
        }
        aliases: dict[tuple[int, str], tuple[str, ...]] = {}
        effects: dict[tuple[str, ...], dict[str, Any]] = {}

        def record_path(
            path: tuple[str, ...] | None,
            source_node: dict[str, Any],
            effective_order: tuple[int, int],
            *,
            whole_reference_only: bool = False,
        ) -> None:
            for namespace in self._matching_namespace_paths(
                path,
                candidate_paths,
                descendant_namespaces,
                whole_reference_only=whole_reference_only,
            ):
                if (
                    effective_order[0] < 0
                    or effective_order[0] >= first_declaration_order[namespace]
                ):
                    effects.setdefault(namespace, source_node)

        for node in sorted(nodes, key=lambda item: self._node_order.get(id(item), 0)):
            if not self._spend_static_work():
                return None
            if self._node_is_within_namespace_declaration(node, declaration_ids):
                continue
            effective_order = self._catalog_effective_order(node)
            if effective_order[0] >= self._final_snapshot_order:
                continue
            node_type = node.get("type")
            if node_type == "VariableDeclarator":
                ident = node.get("id")
                initializer_path = self._namespace_reference_path(
                    node.get("init"),
                    aliases,
                )
                if (
                    isinstance(ident, dict)
                    and ident.get("type") == "Identifier"
                    and initializer_path in candidate_paths
                    and (
                        effective_order[0] < 0
                        or effective_order[0] >= first_declaration_order[initializer_path]
                    )
                ):
                    name = ident.get("name")
                    if isinstance(name, str):
                        aliases[self._route_binding(name, ident)] = initializer_path
                continue

            target: Any = None
            if node_type == "AssignmentExpression":
                target = node.get("left")
                if isinstance(target, dict) and target.get("type") == "Identifier":
                    name = target.get("name")
                    if isinstance(name, str):
                        binding = self._route_binding(name, target)
                        replacement = self._namespace_reference_path(
                            node.get("right"),
                            aliases,
                        )
                        direct = self._route_write_is_direct(
                            node,
                            self._catalog_execution_owner(node),
                        )
                        if direct:
                            if replacement in candidate_paths:
                                aliases[binding] = replacement
                            else:
                                aliases.pop(binding, None)
                        elif replacement in candidate_paths:
                            aliases[binding] = replacement
            elif node_type == "UpdateExpression":
                target = node.get("argument")
            elif node_type == "UnaryExpression" and node.get("operator") == "delete":
                target = node.get("argument")
            if isinstance(target, dict):
                target_path = self._namespace_reference_path(target, aliases)
                record_path(target_path, node, effective_order)
                if target_path is None and target.get("type") == "MemberExpression":
                    record_path(
                        self._namespace_reference_path(
                            target.get("object"),
                            aliases,
                        ),
                        node,
                        effective_order,
                    )
            if node_type not in {"CallExpression", "NewExpression"}:
                continue
            callee = node.get("callee")
            record_path(
                self._namespace_reference_path(callee, aliases),
                node,
                effective_order,
            )
            for argument in node.get("arguments", []) or []:
                if not isinstance(argument, dict):
                    continue
                reference = (
                    argument.get("argument")
                    if argument.get("type") == "SpreadElement"
                    else argument
                )
                record_path(
                    self._namespace_reference_path(reference, aliases),
                    node,
                    effective_order,
                    whole_reference_only=True,
                )
        return effects

    def _emit_typescript_namespace_catalogs(
        self,
        nodes: list[dict[str, Any]],
        seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        candidates: dict[
            tuple[str, ...],
            list[
                tuple[
                    dict[str, Any],
                    list[tuple[str, dict[str, Any], str]] | None,
                ]
            ],
        ] = {}
        for node in nodes:
            if node.get("type") != "TSModuleDeclaration":
                continue
            namespace = self._typescript_namespace_path(node)
            if namespace is None:
                continue
            leaf = namespace[-1]
            if not (self._is_route_catalog_name(leaf) or self._is_semantic_route_enum_name(leaf)):
                continue
            entries = self._namespace_static_entries(node, direct=False)
            candidates.setdefault(namespace, []).append((node, entries))

        if not candidates:
            return
        if "route_static_resolution_budget_exhausted" in self._reported_incomplete:
            return
        external_effects = self._index_namespace_external_effects(candidates, nodes)
        if (
            external_effects is None
            or "route_static_resolution_budget_exhausted" in self._reported_incomplete
        ):
            return

        prepared: list[
            tuple[
                str,
                list[tuple[str, dict[str, Any], str]],
            ]
        ] = []
        for namespace, declarations in candidates.items():
            declaration_name = ".".join(namespace)
            invalid_declaration = next(
                (node for node, entries in declarations if entries is None),
                None,
            )
            if invalid_declaration is not None:
                location = (invalid_declaration.get("loc") or {}).get("start", {})
                self._note_incomplete(
                    "route_catalog_dynamic_mutation",
                    declaration_name=declaration_name,
                    mutation_kind="dynamic_namespace_declaration",
                    line=location.get("line", 0),
                )
                continue
            external_effect = external_effects.get(namespace)
            if external_effect is not None:
                location = (external_effect.get("loc") or {}).get("start", {})
                self._note_incomplete(
                    "route_catalog_dynamic_mutation",
                    declaration_name=declaration_name,
                    mutation_kind="namespace_external_effect",
                    line=location.get("line", 0),
                )
                continue
            merged: dict[str, tuple[str, dict[str, Any], str]] = {}
            for _node, entries in declarations:
                if entries is None:
                    continue
                for entry in entries:
                    merged[entry[2]] = entry
            entries = list(merged.values())
            if not self._is_route_catalog_name(namespace[-1]) and len(entries) < 2:
                continue
            prepared.append((declaration_name, entries))

        prepared_items = sum(len(entries) for _name, entries in prepared)
        if self._catalog_items + prepared_items > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return
        self._catalog_items += prepared_items
        for declaration_name, entries in prepared:
            for value, source_node, member_name in entries:
                yield from self._emit_catalog_route(
                    value,
                    source_node,
                    declaration_name=declaration_name,
                    member_name=member_name,
                    framework="typescript-namespace",
                    kind="route_catalog",
                    confidence=Confidence.MEDIUM,
                    catalog_size=len(entries),
                    seen=seen,
                )

    @staticmethod
    def _direct_static_member_path(node: Any) -> tuple[str, ...] | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Identifier":
            name = node.get("name")
            return (name,) if isinstance(name, str) and name else None
        if node.get("type") != "MemberExpression":
            return None
        owner = RouteDetector._direct_static_member_path(node.get("object"))
        prop = node.get("property")
        member: str | None = None
        if not node.get("computed") and isinstance(prop, dict):
            name = prop.get("name")
            member = name if isinstance(name, str) else None
        elif isinstance(prop, dict) and prop.get("type") == "Literal":
            value = prop.get("value")
            if isinstance(value, str):
                member = value
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                member = str(value)
        if owner is None or not member:
            return None
        return (*owner, member)

    def _emit_direct_typescript_modules(
        self,
        nodes: list[dict[str, Any]],
        seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        candidates: dict[
            str,
            list[
                tuple[
                    dict[str, Any],
                    list[tuple[str, dict[str, Any], str]] | None,
                ]
            ],
        ] = {}
        for node in nodes:
            if node.get("type") != "TreeSitterUnknownNode" or node.get("originalType") != "module":
                continue
            children = node.get("children") or []
            if (
                len(children) != 2
                or not isinstance(children[0], dict)
                or children[0].get("type") != "Identifier"
                or not isinstance(children[1], dict)
                or children[1].get("type") != "BlockStatement"
            ):
                continue
            declaration_name = children[0].get("name")
            if not isinstance(declaration_name, str):
                continue
            if not (
                self._is_route_catalog_name(declaration_name)
                or self._is_semantic_route_enum_name(declaration_name)
            ):
                continue
            structured_module = {
                "type": "TSModuleDeclaration",
                "id": children[0],
                "body": children[1],
            }
            entries = self._namespace_static_entries(
                structured_module,
                direct=True,
            )
            candidates.setdefault(declaration_name, []).append((node, entries))

        if not candidates:
            return
        if "route_static_resolution_budget_exhausted" in self._reported_incomplete:
            return

        candidate_names = set(candidates)
        first_declaration_start = {
            declaration_name: min(
                (
                    source_range[0]
                    for declaration, _entries in declarations
                    if (
                        isinstance((source_range := declaration.get("range")), list)
                        and len(source_range) == 2
                        and all(isinstance(item, int) for item in source_range)
                    )
                ),
                default=0,
            )
            for declaration_name, declarations in candidates.items()
        }
        declaration_ranges = [
            tuple(source_range)
            for declarations in candidates.values()
            for declaration, _entries in declarations
            if (
                isinstance((source_range := declaration.get("range")), list)
                and len(source_range) == 2
                and all(isinstance(item, int) for item in source_range)
            )
        ]
        external_effects: dict[str, dict[str, Any]] = {}

        def inside_candidate_module(node: dict[str, Any]) -> bool:
            source_range = node.get("range")
            return bool(
                isinstance(source_range, list)
                and len(source_range) == 2
                and all(isinstance(item, int) for item in source_range)
                and any(
                    start <= source_range[0] and source_range[1] <= end
                    for start, end in declaration_ranges
                )
            )

        def record_direct_path(
            path: tuple[str, ...] | None,
            source_node: dict[str, Any],
            *,
            whole_reference_only: bool = False,
        ) -> None:
            if (
                not path
                or path[0] not in candidate_names
                or (whole_reference_only and len(path) != 1)
            ):
                return
            source_range = source_node.get("range")
            source_start = (
                source_range[0]
                if isinstance(source_range, list)
                and len(source_range) == 2
                and isinstance(source_range[0], int)
                else 0
            )
            if source_start >= first_declaration_start[path[0]]:
                external_effects.setdefault(path[0], source_node)

        for node in nodes:
            if not self._spend_static_work():
                return
            if inside_candidate_module(node):
                continue
            node_type = node.get("type")
            target: Any = None
            if node_type == "AssignmentExpression":
                target = node.get("left")
            elif node_type == "UpdateExpression":
                target = node.get("argument")
            elif node_type == "UnaryExpression" and node.get("operator") == "delete":
                target = node.get("argument")
            if isinstance(target, dict):
                target_path = self._direct_static_member_path(target)
                record_direct_path(target_path, node)
                if target_path is None and target.get("type") == "MemberExpression":
                    record_direct_path(
                        self._direct_static_member_path(target.get("object")),
                        node,
                    )
            if node_type not in {"CallExpression", "NewExpression"}:
                continue
            record_direct_path(
                self._direct_static_member_path(node.get("callee")),
                node,
            )
            for argument in node.get("arguments", []) or []:
                if isinstance(argument, dict):
                    record_direct_path(
                        self._direct_static_member_path(
                            argument.get("argument")
                            if argument.get("type") == "SpreadElement"
                            else argument
                        ),
                        node,
                        whole_reference_only=True,
                    )

        prepared: list[
            tuple[
                str,
                list[tuple[str, dict[str, Any], str]],
            ]
        ] = []
        for declaration_name, declarations in candidates.items():
            invalid_declaration = next(
                (node for node, entries in declarations if entries is None),
                None,
            )
            if invalid_declaration is not None:
                location = (invalid_declaration.get("loc") or {}).get("start", {})
                self._note_incomplete(
                    "route_catalog_dynamic_mutation",
                    declaration_name=declaration_name,
                    mutation_kind="dynamic_namespace_declaration",
                    line=location.get("line", 0),
                )
                continue
            external_effect = external_effects.get(declaration_name)
            if external_effect is not None:
                location = (external_effect.get("loc") or {}).get("start", {})
                self._note_incomplete(
                    "route_catalog_dynamic_mutation",
                    declaration_name=declaration_name,
                    mutation_kind="namespace_external_effect",
                    line=location.get("line", 0),
                )
                continue
            merged: dict[str, tuple[str, dict[str, Any], str]] = {}
            for _node, entries in declarations:
                if entries is not None:
                    for entry in entries:
                        merged[entry[2]] = entry
            entries = list(merged.values())
            if not self._is_route_catalog_name(declaration_name) and len(entries) < 2:
                continue
            prepared.append((declaration_name, entries))

        prepared_items = sum(len(entries) for _name, entries in prepared)
        if self._catalog_items + prepared_items > _MAX_ROUTE_CATALOG_ITEMS:
            self._note_incomplete(
                "route_catalog_item_budget_exhausted",
                processed=_MAX_ROUTE_CATALOG_ITEMS + 1,
                limit=_MAX_ROUTE_CATALOG_ITEMS,
            )
            return
        self._catalog_items += prepared_items
        for declaration_name, entries in prepared:
            for value, source_node, member_name in entries:
                yield from self._emit_catalog_route(
                    value,
                    source_node,
                    declaration_name=declaration_name,
                    member_name=member_name,
                    framework="typescript-namespace",
                    kind="route_catalog",
                    confidence=Confidence.MEDIUM,
                    catalog_size=len(entries),
                    seen=seen,
                )

    def _match_direct_source_inventory(
        self,
        ast: dict[str, Any],
        *,
        require_authenticated_program: bool = False,
    ) -> Iterator[RuleResult]:
        """Emit only direct source literals when semantic reconstruction is not authoritative."""
        item_count_before = self._catalog_items
        finding_count_before = self._catalog_findings
        paths_before = set(self._catalog_paths_seen)
        authenticated_inventory = self._authenticated_direct_inventory(ast)
        if authenticated_inventory.terminal or (
            require_authenticated_program and not authenticated_inventory.valid
        ):
            return
        if require_authenticated_program:
            projected_paths = set(paths_before)
            for authenticated_entries in authenticated_inventory.entries_by_declarator.values():
                for raw_path, _source_node, _member_name in authenticated_entries:
                    if not self._catalog_path_looks_route(raw_path):
                        continue
                    full = (
                        raw_path
                        if raw_path.startswith("#/")
                        else self._join("", raw_path, "static-catalog")
                    )
                    projected_paths.add(full)
            pending_findings = len(projected_paths) - len(paths_before)
            if finding_count_before + pending_findings > _MAX_ROUTE_FINDINGS:
                self._catalog_items = item_count_before
                self._catalog_findings = finding_count_before
                self._catalog_paths_seen.clear()
                self._catalog_paths_seen.update(paths_before)
                self._note_incomplete(
                    "route_finding_budget_exhausted",
                    produced=_MAX_ROUTE_FINDINGS,
                    limit=_MAX_ROUTE_FINDINGS,
                )
                return
        nodes = list(self._iter_nodes(ast))
        seen: set[tuple[str, int]] = set()
        yield from self._emit_direct_typescript_modules(nodes, seen)

        for node in nodes:
            node_type = node.get("type")
            if node_type == "CallExpression":
                name = self._direct_callee_name(node.get("callee")).lower()
                args = node.get("arguments") or []
                if name in self.ROUTER_FACTORIES and args:
                    framework = "vue" if name == "createrouter" else "react"
                    yield from self._emit_direct_framework_collection(
                        args[0],
                        parent="",
                        framework=framework,
                        confidence=Confidence.HIGH,
                        seen=seen,
                    )
                elif name in self.NG_MEMBERS and args:
                    callee = node.get("callee") or {}
                    owner = callee.get("object") if isinstance(callee, dict) else None
                    if (
                        isinstance(owner, dict)
                        and owner.get("type") == "Identifier"
                        and str(owner.get("name") or "").lower() == "routermodule"
                    ):
                        yield from self._emit_direct_framework_collection(
                            args[0],
                            parent="",
                            framework="angular",
                            confidence=Confidence.HIGH,
                            seen=seen,
                        )
            elif node_type == "NewExpression":
                name = self._direct_callee_name(node.get("callee")).lower()
                args = node.get("arguments") or []
                if name in self.VUE_CTORS and args:
                    yield from self._emit_direct_framework_collection(
                        args[0],
                        parent="",
                        framework="vue",
                        confidence=Confidence.HIGH,
                        seen=seen,
                    )

        for node in nodes:
            if node.get("type") != "ObjectExpression":
                continue
            routes = self._direct_property(node, "routes")
            if isinstance(routes, dict) and routes.get("type") == "ArrayExpression":
                yield from self._emit_direct_framework_collection(
                    routes,
                    parent="",
                    framework="generic",
                    confidence=Confidence.MEDIUM,
                    seen=seen,
                )

        for node in nodes:
            if node.get("type") == "TSEnumDeclaration":
                ident = node.get("id") or {}
                enum_name = ident.get("name") if isinstance(ident, dict) else None
                if not isinstance(enum_name, str):
                    continue
                entries: list[tuple[str, dict[str, Any], str]] = []
                for member in node.get("members") or []:
                    if not isinstance(member, dict):
                        continue
                    initializer = member.get("initializer")
                    value = self._direct_literal_string(initializer)
                    member_name = self._extract_property_name(member.get("id") or {})
                    if (
                        value is not None
                        and isinstance(initializer, dict)
                        and self._catalog_path_looks_route(value)
                    ):
                        entries.append((value, initializer, member_name))
                admitted = self._is_route_catalog_name(enum_name) or (
                    self._is_semantic_route_enum_name(enum_name) and len(entries) >= 2
                )
                if not admitted:
                    continue
                for value, source_node, member_name in entries:
                    yield from self._emit_catalog_route(
                        value,
                        source_node,
                        declaration_name=enum_name,
                        member_name=member_name,
                        framework="typescript-enum",
                        kind="route_enum",
                        confidence=Confidence.MEDIUM,
                        catalog_size=len(entries),
                        seen=seen,
                    )
                continue

            declaration_name = ""
            catalog_initializer: Any = None
            if node.get("type") == "VariableDeclarator":
                ident = node.get("id") or {}
                if isinstance(ident, dict) and ident.get("type") == "Identifier":
                    declaration_name = str(ident.get("name") or "")
                    catalog_initializer = node.get("init")
            elif node.get("type") in {
                "ClassProperty",
                "FieldDefinition",
                "PropertyDefinition",
            } and node.get("static"):
                declaration_name = self._extract_property_name(node.get("key") or {})
                catalog_initializer = node.get("value")
            if not declaration_name:
                continue
            staged_entries = authenticated_inventory.entries_by_declarator.get(id(node))
            entries = (
                list(staged_entries)
                if staged_entries is not None
                else self._direct_catalog_entries(catalog_initializer)
            )
            admitted = self._is_route_catalog_name(declaration_name) or (
                self._is_semantic_route_enum_name(declaration_name) and len(entries) >= 2
            )
            if not admitted:
                continue
            for value, source_node, member_name in entries:
                yield from self._emit_catalog_route(
                    value,
                    source_node,
                    declaration_name=declaration_name,
                    member_name=member_name,
                    framework="static-catalog",
                    kind="route_catalog",
                    confidence=Confidence.MEDIUM,
                    catalog_size=len(entries),
                    seen=seen,
                )

    def _manifest_properties(self, node: Any) -> dict[str, dict[str, Any]] | None:
        """Read exact own data properties; spreads/accessors/duplicates stay unresolved."""
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            return None
        result: dict[str, dict[str, Any]] = {}
        for prop in node.get("properties") or []:
            if not self._spend_static_work():
                return None
            if (
                not isinstance(prop, dict) or prop.get("type") != "Property"
                or prop.get("kind", "init") != "init" or prop.get("method")
                or prop.get("computed")
            ):
                return None
            name = self._direct_property_name(prop)
            value = prop.get("value")
            if not name or name in result or name == "__proto__" or not isinstance(value, dict):
                return None
            result[name] = value
        return result

    def _emit_framework_manifests(
        self, nodes: list[dict[str, Any]], seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        """Recover literal React Router/Remix declarations, never live availability.

        Manifest routes form a graph keyed by id/parentId, not a URL guessed from
        a module filename. Parent paths retain optional parameter markers.
        """
        for node in nodes:
            if node.get("type") != "AssignmentExpression" or node.get("operator") != "=":
                continue
            left = node.get("left") or {}
            if not isinstance(left, dict) or left.get("type") != "MemberExpression":
                continue
            owner = left.get("object") or {}
            member = left.get("property") or {}
            if not isinstance(owner, dict) or not isinstance(member, dict):
                continue
            owner_name = owner.get("name")
            name = member.get("value") if left.get("computed") else member.get("name")
            if (
                owner.get("type") != "Identifier" or owner_name not in {"window", "globalThis", "self"}
                or name not in {"__reactRouterManifest", "__remixManifest"}
                or self._route_scope_for(node).resolve(owner_name) is not None
            ):
                continue
            manifest = self._manifest_properties(node.get("right"))
            catalog = self._manifest_properties(manifest.get("routes")) if manifest else None
            if catalog is None:
                self._note_incomplete("route_manifest_unresolved")
                continue
            records: dict[str, tuple[str | None, str, dict[str, Any], str]] = {}
            for route_id, entry in catalog.items():
                props = self._manifest_properties(entry)
                if props is None:
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                ident = self._direct_literal_string(props.get("id"))
                module = self._direct_literal_string(props.get("module"))
                parent = self._direct_literal_string(props.get("parentId"))
                path = self._direct_literal_string(props.get("path")) if "path" in props else ""
                if (
                    ident != route_id or module is None or path is None
                    or ("parentId" in props and parent is None)
                    or len(path) > _MAX_ROUTE_VALUE_LENGTH
                ):
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                records[route_id] = (parent, path, props.get("path", entry), module)
            resolved: dict[str, str] = {}
            for route_id in records:
                chain: list[str] = []
                active: set[str] = set()
                cursor: str | None = route_id
                valid = True
                while cursor is not None and cursor not in resolved:
                    if (
                        not self._spend_static_work() or cursor in active
                        or cursor not in records or len(chain) >= _MAX_ROUTE_STATIC_DEPTH
                    ):
                        valid = False
                        break
                    active.add(cursor)
                    chain.append(cursor)
                    cursor = records[cursor][0]
                if not valid:
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                full = resolved.get(cursor, "") if cursor is not None else ""
                staged: dict[str, str] = {}
                for ident in reversed(chain):
                    path = records[ident][1]
                    if path.startswith("/"):
                        if full and full != "/" and not (path == full or path.startswith(full.rstrip("/") + "/")):
                            valid = False
                            break
                        full = path
                    elif path:
                        full = full.rstrip("/") + "/" + path
                    else:
                        full = full or "/"
                    if len(full) > _MAX_ROUTE_VALUE_LENGTH:
                        valid = False
                        break
                    staged[ident] = full
                if not valid:
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                resolved.update(staged)
            for route_id, full in resolved.items():
                parent, raw_path, source_node, module = records[route_id]
                if not raw_path:
                    continue
                for result in self._emit_catalog_route(
                    full, source_node, declaration_name=name, member_name=route_id,
                    framework="react-router-manifest", kind="framework_manifest_definition",
                    confidence=Confidence.HIGH, catalog_size=len(records), seen=seen,
                ):
                    result.metadata["manifest_path"] = raw_path
                    result.metadata["manifest_parent_path"] = resolved.get(parent, "") if parent is not None else ""
                    result.metadata["chunk"] = module
                    yield result

    @staticmethod
    def _unwrap_parenthesized(node: Any) -> Any:
        depth = 0
        while (
            isinstance(node, dict)
            and node.get("type") == "ParenthesizedExpression"
            and depth < _MAX_ROUTE_STATIC_DEPTH
        ):
            node = node.get("expression")
            depth += 1
        return node

    def _next_manifest_global_name(self, node: dict[str, Any]) -> str | None:
        """Name assigned by an unshadowed `self|window|globalThis.<name> = ...` statement."""
        if node.get("type") != "AssignmentExpression" or node.get("operator") != "=":
            return None
        left = node.get("left")
        if not isinstance(left, dict) or left.get("type") != "MemberExpression":
            return None
        owner = left.get("object")
        member = left.get("property")
        if (
            not isinstance(owner, dict)
            or owner.get("type") != "Identifier"
            or not isinstance(member, dict)
        ):
            return None
        if left.get("computed"):
            name = member.get("value") if member.get("type") == "Literal" else None
        else:
            name = member.get("name") if member.get("type") == "Identifier" else None
        owner_name = owner.get("name")
        if (
            name not in {_NEXT_BUILD_MANIFEST, _NEXT_SSG_MANIFEST}
            or owner_name not in _NEXT_MANIFEST_OWNERS
            or self._route_scope_for(node).resolve(owner_name) is not None
        ):
            return None
        return cast(str, name)

    def _next_manifest_entries(
        self, node: Any,
    ) -> list[tuple[str, dict[str, Any], dict[str, Any]]] | None:
        """Exact own data properties as (name, key node, value node); anything else is unresolved."""
        node = self._unwrap_parenthesized(node)
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            return None
        entries: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        names: set[str] = set()
        for prop in node.get("properties") or []:
            if not self._spend_static_work():
                return None
            if (
                not isinstance(prop, dict) or prop.get("type") != "Property"
                or prop.get("kind", "init") != "init" or prop.get("method")
                or prop.get("computed")
            ):
                return None
            name = self._direct_property_name(prop)
            key = prop.get("key")
            value = prop.get("value")
            if (
                not name or name in names or name == "__proto__"
                or not isinstance(key, dict) or not isinstance(value, dict)
            ):
                return None
            names.add(name)
            entries.append((name, key, value))
        return entries

    def _next_build_manifest_body(
        self, node: Any,
    ) -> tuple[dict[str, Any], dict[str, dict[str, Any]]] | None:
        """Return (manifest object, IIFE parameter -> argument node) for a literal or IIFE body."""
        node = self._unwrap_parenthesized(node)
        if not isinstance(node, dict):
            return None
        if node.get("type") == "ObjectExpression":
            return node, {}
        if node.get("type") != "CallExpression":
            return None
        callee = self._unwrap_parenthesized(node.get("callee"))
        if (
            not isinstance(callee, dict)
            or callee.get("type") not in {"FunctionExpression", "ArrowFunctionExpression"}
            or callee.get("async")
            or callee.get("generator")
        ):
            return None
        names: list[str] = []
        for param in callee.get("params") or []:
            name = param.get("name") if isinstance(param, dict) else None
            if not isinstance(param, dict) or param.get("type") != "Identifier" or not isinstance(name, str):
                return None
            names.append(name)
        if len(set(names)) != len(names):
            return None
        body = callee.get("body")
        returned: Any = None
        if isinstance(body, dict) and body.get("type") == "BlockStatement":
            statements = body.get("body") or []
            if len(statements) != 1 or not isinstance(statements[0], dict):
                return None
            if statements[0].get("type") != "ReturnStatement":
                return None
            returned = self._unwrap_parenthesized(statements[0].get("argument"))
        elif callee.get("type") == "ArrowFunctionExpression":
            returned = self._unwrap_parenthesized(body)
        if not isinstance(returned, dict) or returned.get("type") != "ObjectExpression":
            return None
        arguments = node.get("arguments") or []
        if any(
            not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
            for argument in arguments
        ):
            return None
        bindings = {name: arguments[index] for index, name in enumerate(names) if index < len(arguments)}
        return returned, bindings

    def _next_manifest_string(
        self, node: Any, bindings: dict[str, dict[str, Any]],
    ) -> str | None:
        """A direct string literal, or an IIFE parameter bound to one (minifier string pooling)."""
        node = self._unwrap_parenthesized(node)
        value = self._direct_literal_string(node)
        if value is None and isinstance(node, dict) and node.get("type") == "Identifier":
            bound = bindings.get(str(node.get("name") or ""))
            value = self._direct_literal_string(self._unwrap_parenthesized(bound))
        if value is not None and len(value) > _MAX_ROUTE_VALUE_LENGTH:
            self._note_incomplete(
                "route_static_value_length_exhausted",
                value_length=len(value),
                max_value_length=_MAX_ROUTE_VALUE_LENGTH,
            )
            return None
        return value

    def _emit_next_page_routes(
        self,
        pages: list[tuple[str, dict[str, Any], str | None]],
        *,
        declaration_name: str,
        kind: str,
        seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        """Emit one client route per distinct Next.js page; internal page modules are not routes."""
        emitted: set[str] = set()
        for page, source_node, chunk in pages:
            if not page.startswith("/") or page in NEXT_INTERNAL_PAGES:
                continue
            route = next_page_route_pattern(page)
            if route in emitted or route in NEXT_INTERNAL_PAGES:
                continue
            emitted.add(route)
            self._next_manifest_routes.add(route)
            for result in self._emit_catalog_route(
                route,
                source_node,
                declaration_name=declaration_name,
                member_name=page,
                framework="next",
                kind=kind,
                confidence=Confidence.HIGH,
                catalog_size=len(pages),
                seen=seen,
            ):
                result.metadata["manifest_path"] = page
                result.metadata["chunk"] = chunk
                yield result

    def _next_rewrite_rules(
        self, node: Any, bindings: dict[str, dict[str, Any]],
    ) -> list[tuple[str, str, str, dict[str, Any]]]:
        """(phase, source, destination, destination node) for every literal rewrite rule."""
        node = self._unwrap_parenthesized(node)
        groups: list[tuple[str, Any]] = []
        if isinstance(node, dict) and node.get("type") == "ArrayExpression":
            groups.append(("", node))
        else:
            entries = self._next_manifest_entries(node)
            if entries is None:
                self._note_incomplete("route_manifest_unresolved")
                return []
            phases = {name: value for name, _key, value in entries}
            groups.extend(
                (phase, phases[phase]) for phase in _NEXT_REWRITE_PHASES if phase in phases
            )
        rules: list[tuple[str, str, str, dict[str, Any]]] = []
        for phase, group in groups:
            group = self._unwrap_parenthesized(group)
            if not isinstance(group, dict) or group.get("type") != "ArrayExpression":
                self._note_incomplete("route_manifest_unresolved")
                continue
            for element in group.get("elements") or []:
                if not self._spend_static_work():
                    return rules
                rule_entries = self._next_manifest_entries(element)
                if rule_entries is None:
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                fields = {name: value for name, _key, value in rule_entries}
                source = self._next_manifest_string(fields.get("source"), bindings)
                destination_node = fields.get("destination")
                destination = self._next_manifest_string(destination_node, bindings)
                if source is None or destination is None or destination_node is None:
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                rules.append((phase, source, destination, destination_node))
        return rules

    def _emit_next_rewrites(
        self, node: Any, bindings: dict[str, dict[str, Any]],
    ) -> Iterator[RuleResult]:
        """Report rewrites whose destination is an absolute URL (a server-side proxy target)."""
        emitted: set[tuple[str, str]] = set()
        for phase, source, destination, destination_node in self._next_rewrite_rules(node, bindings):
            parsed = safe_urlsplit(destination)
            if (
                parsed.scheme.lower() not in {"http", "https", "ws", "wss"}
                or not parsed.netloc
                or (source, destination) in emitted
            ):
                continue
            emitted.add((source, destination))
            location = (destination_node.get("loc") or {}).get("start", {})
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                title=f"Next.js Rewrite: {source[:40]} -> {destination[:60]}",
                description=(
                    f"Next.js build manifest rewrite proxies {source} to {destination}. The "
                    "destination is requested server-side and may be an internal service; "
                    "reachability is unverified."
                ),
                extracted_value=destination,
                value_type="full_url",
                line=location.get("line", 0),
                column=location.get("column", 0),
                ast_node_type=destination_node.get("type", "Literal"),
                tags=["next", "rewrite", "proxy-destination"],
                metadata={
                    "framework": "next",
                    "kind": "next_rewrite",
                    "rewrite_source": source,
                    "rewrite_destination": destination,
                    "rewrite_phase": phase,
                    "evidence_basis": "next_build_manifest",
                    "execution": "unverified",
                },
            )

    def _emit_next_build_manifest(
        self, node: dict[str, Any], seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        body = self._next_build_manifest_body(node.get("right"))
        entries = self._next_manifest_entries(body[0]) if body is not None else None
        if body is None or entries is None:
            self._note_incomplete("route_manifest_unresolved")
            return
        bindings = body[1]
        keyed: list[tuple[str, dict[str, Any], str | None]] = []
        listed: list[tuple[str, dict[str, Any], str | None]] = []
        rewrites: dict[str, Any] | None = None
        for name, key, value in entries:
            if name.startswith("/"):
                chunk: str | None = None
                chunks = self._unwrap_parenthesized(value)
                if isinstance(chunks, dict) and chunks.get("type") == "ArrayExpression":
                    for element in reversed(chunks.get("elements") or []):
                        candidate = self._next_manifest_string(element, bindings)
                        if candidate is not None:
                            chunk = candidate
                            break
                keyed.append((name, key, chunk))
            elif name == "sortedPages":
                pages = self._unwrap_parenthesized(value)
                if not isinstance(pages, dict) or pages.get("type") != "ArrayExpression":
                    self._note_incomplete("route_manifest_unresolved")
                    continue
                for element in pages.get("elements") or []:
                    page = self._next_manifest_string(element, bindings)
                    if page is not None and isinstance(element, dict):
                        listed.append((page, element, None))
            elif name == "__rewrites":
                rewrites = value
        yield from self._emit_next_page_routes(
            keyed + listed,
            declaration_name=_NEXT_BUILD_MANIFEST,
            kind="next_build_manifest",
            seen=seen,
        )
        if rewrites is not None:
            yield from self._emit_next_rewrites(rewrites, bindings)

    def _emit_next_ssg_manifest(
        self, node: dict[str, Any], seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        created = self._unwrap_parenthesized(node.get("right"))
        callee = created.get("callee") if isinstance(created, dict) else None
        if (
            not isinstance(created, dict)
            or created.get("type") != "NewExpression"
            or not isinstance(callee, dict)
            or callee.get("type") != "Identifier"
            or callee.get("name") != "Set"
            or self._route_scope_for(callee).resolve("Set") is not None
        ):
            self._note_incomplete("route_manifest_unresolved")
            return
        arguments = created.get("arguments") or []
        if not arguments:
            return
        pages_node = self._unwrap_parenthesized(arguments[0])
        if (
            len(arguments) != 1
            or not isinstance(pages_node, dict)
            or pages_node.get("type") != "ArrayExpression"
        ):
            self._note_incomplete("route_manifest_unresolved")
            return
        pages: list[tuple[str, dict[str, Any], str | None]] = []
        for element in pages_node.get("elements") or []:
            if not self._spend_static_work():
                break
            page = self._next_manifest_string(element, {})
            if page is not None and isinstance(element, dict):
                pages.append((page, element, None))
        yield from self._emit_next_page_routes(
            pages,
            declaration_name=_NEXT_SSG_MANIFEST,
            kind="next_ssg_manifest",
            seen=seen,
        )

    def _emit_next_manifests(
        self, nodes: list[dict[str, Any]], seen: set[tuple[str, int]],
    ) -> Iterator[RuleResult]:
        """Recover Next.js build/SSG manifest pages (and rewrite proxy targets) from their keys."""
        for node in nodes:
            if node.get("type") != "AssignmentExpression":
                continue
            name = self._next_manifest_global_name(node)
            if name == _NEXT_BUILD_MANIFEST:
                yield from self._emit_next_build_manifest(node, seen)
            elif name == _NEXT_SSG_MANIFEST:
                yield from self._emit_next_ssg_manifest(node, seen)

    def match(
        self, ir: IntermediateRepresentation, context: AnalysisContext
    ) -> Iterator[RuleResult]:
        RouteDetector._forget_previous_file(self)
        ast = ir.raw_ast
        if not isinstance(ast, dict) or not ast:
            return
        self._context = context
        self._static_work = 0
        self._catalog_items = 0
        self._catalog_findings = 0
        self._catalog_paths_seen = set()
        self._next_manifest_routes = set()
        self._compiled_enum_cache = {}
        self._reported_incomplete = set()
        self._active_collections = set()
        analysis = public_static_analysis(ir, context)
        if not analysis.source_binding_valid:
            projection = _authenticated_source_reparse_projection(ir, context)
            if projection is None:
                return
            yield from self._match_direct_source_inventory(
                projection,
                require_authenticated_program=True,
            )
            return
        source_view = source_bound_ir_view(ir, context, analysis=analysis)
        if source_view is None:
            return
        detector_semantic_authority = bool(
            context.file_hash == ir.file_hash
            and not ast.get("partial")
            and not ast.get("regex_fallback")
        )
        if not detector_semantic_authority:
            yield from self._match_direct_source_inventory(ast)
            return
        processed: set = set()
        seen: set = set()
        nodes = self._build_route_scopes(ast)
        named_nodes: dict[str, dict] = {}
        ambiguous_names: set[str] = set()
        for node in nodes:
            node_type = node.get("type")
            if node_type == "VariableDeclarator":
                ident = node.get("id") or {}
                init = node.get("init")
                name = ident.get("name") if isinstance(ident, dict) else None
                if not isinstance(name, str) or not isinstance(init, dict):
                    continue
                if name in named_nodes:
                    ambiguous_names.add(name)
                else:
                    named_nodes[name] = init
        self._named_nodes = {
            name: node for name, node in named_nodes.items() if name not in ambiguous_names
        }
        self._route_component_names = {"route"}
        for node in nodes:
            if node.get("type") != "ImportDeclaration":
                continue
            source = self._resolve_static_string(node.get("source"))
            if not source or "react-router" not in source.lower():
                continue
            for specifier in node.get("specifiers") or []:
                if not isinstance(specifier, dict):
                    continue
                imported = specifier.get("imported") or {}
                local = specifier.get("local") or {}
                if (
                    isinstance(imported, dict)
                    and str(imported.get("name") or "").lower() == "route"
                    and isinstance(local, dict)
                    and local.get("name")
                ):
                    self._route_component_names.add(str(local["name"]).lower())

        yield from self._emit_framework_manifests(nodes, seen)
        yield from self._emit_next_manifests(nodes, seen)

        # PASS 1 - router factory / constructor calls
        for n in nodes:
            t = n.get("type")
            if t == "CallExpression":
                cname = self._callee_last_name(n.get("callee", {})).lower()
                args = n.get("arguments") or []
                if cname in self.ROUTER_FACTORIES and args:
                    framework = "vue" if cname == "createrouter" else "react"
                    yield from self._emit_collection(
                        args[0], "", framework, Confidence.HIGH, processed, seen, context
                    )
                elif (
                    cname in self.NG_MEMBERS
                    and self._object_name(n.get("callee", {})).lower().endswith("routermodule")
                    and args
                ):
                    yield from self._emit_collection(
                        args[0], "", "angular", Confidence.HIGH, processed, seen, context
                    )
            elif (
                t == "NewExpression"
                and self._callee_last_name(n.get("callee", {})).lower() in self.VUE_CTORS
                and (n.get("arguments") or [])
            ):
                yield from self._emit_collection(
                    n["arguments"][0], "", "vue", Confidence.HIGH, processed, seen, context
                )

        # PASS 2 - compiled JSX <Route>
        for n in nodes:
            if id(n) in processed or n.get("type") != "CallExpression":
                continue
            if self._callee_last_name(n.get("callee", {})).lower() not in self.JSX_CALLEES:
                continue
            args = n.get("arguments") or []
            if (
                len(args) < 2
                or not isinstance(args[1], dict)
                or args[1].get("type") != "ObjectExpression"
            ):
                continue
            component = args[0] if args else {}
            if not self._is_jsx_route_component(component):
                continue
            props = args[1]
            path_raw = self._string_prop(
                props,
                "path",
                report_dynamic_dependency=True,
            )
            if (
                path_raw is None
                and self._bool_prop(
                    props,
                    "index",
                    report_dynamic_dependency=True,
                )
                is not True
            ):
                continue
            if not self._props_have_strong_key(
                props,
                report_dynamic_dependency=True,
            ):
                continue
            yield from self._emit_jsx_route(n, path_raw or "", "", processed, seen, context)

        # PASS 3 - objects carrying a `routes:` array
        for n in nodes:
            if id(n) in processed or n.get("type") != "ObjectExpression":
                continue
            rv = self._array_prop(n, "routes")
            if rv is None:
                continue
            framework = (
                "vue"
                if (
                    self._object_has_key(
                        n,
                        "history",
                        report_dynamic_dependency=True,
                    )
                    or self._object_has_key(
                        n,
                        "mode",
                        report_dynamic_dependency=True,
                    )
                )
                else "generic"
            )
            yield from self._emit_collection(
                rv, "", framework, Confidence.MEDIUM, processed, seen, context
            )

        catalog_states, handled_compiler_calls, class_catalog_states = self._collect_catalog_states(
            nodes
        )
        catalog_state_names = {state.declaration_name for state in catalog_states}

        # PASS 4 - named route tables. Restrict the safety net to route-provenance binding names;
        # arbitrary application data frequently has `{path, component}` records too.
        for name, bound in sorted(self._named_nodes.items()):
            if not (self._ROUTE_BINDING.match(name) or self._is_route_catalog_name(name)):
                continue
            if name in catalog_state_names:
                continue
            n = self._resolve_node(
                bound,
                report_dynamic_dependency=True,
            )
            if not isinstance(n, dict) or n.get("type") != "ArrayExpression":
                continue
            objs = [
                self._resolve_node(
                    e,
                    report_dynamic_dependency=True,
                )
                for e in n.get("elements", [])
                if isinstance(e, dict) and e.get("type") != "SpreadElement"
            ]
            objs = [e for e in objs if isinstance(e, dict) and e.get("type") == "ObjectExpression"]
            route_objs = [
                e
                for e in objs
                if id(e) not in processed
                and self._is_route_object(
                    e,
                    report_dynamic_dependency=True,
                )
            ]
            if not route_objs:
                continue
            conf = (
                Confidence.MEDIUM
                if (len(route_objs) >= 2 or (objs and len(route_objs) == len(objs)))
                else Confidence.LOW
            )
            for e in route_objs:
                yield from self._emit_route_object(e, "", "generic", conf, processed, seen, context)

        for state in catalog_states:
            resolved_values = [
                self._resolve_node(
                    value_node,
                    report_dynamic_dependency=True,
                )
                for value_node in state.members.values()
            ]
            route_objects = [
                value_node
                for value_node in resolved_values
                if isinstance(value_node, dict)
                and value_node.get("type") == "ObjectExpression"
                and id(value_node) not in processed
                and self._is_route_object(
                    value_node,
                    report_dynamic_dependency=True,
                )
            ]
            if not route_objects:
                continue
            confidence = (
                Confidence.MEDIUM
                if (
                    len(route_objects) >= 2
                    or (resolved_values and len(route_objects) == len(resolved_values))
                )
                else Confidence.LOW
            )
            for route_object in route_objects:
                yield from self._emit_route_object(
                    route_object,
                    "",
                    "generic",
                    confidence,
                    processed,
                    seen,
                    context,
                )

        # PASS 5 - statically declared route catalogs, including unused/dead declarations.
        # Framework evidence wins when both passes prove the same path.
        self._catalog_paths_seen.update(path for path, _line in seen)
        for node in nodes:
            if node.get("type") != "TSEnumDeclaration":
                continue
            ident = node.get("id") or {}
            name = ident.get("name") if isinstance(ident, dict) else None
            enum_binding = self._route_binding(name, ident) if isinstance(name, str) else None
            if (
                not isinstance(name, str)
                or not self._is_semantic_route_enum(node, name)
                or enum_binding in self._ambiguous_bindings
            ):
                continue
            yield from self._emit_catalog(
                node,
                declaration_name=name,
                framework="typescript-enum",
                kind="route_enum",
                confidence=Confidence.MEDIUM,
                seen=seen,
            )

        yield from self._emit_typescript_namespace_catalogs(nodes, seen)

        staged_catalog_entries: dict[
            int,
            list[tuple[str, dict[str, Any], str]],
        ] = {}
        rollback_epoch = self._catalog_budget_rollback_epoch
        items_before_staging = self._catalog_items
        charged_projection_work = 0
        rollback_during_staging = False
        for state in sorted(
            [*catalog_states, *class_catalog_states],
            key=lambda candidate: (
                candidate is self._catalog_pending_atomic_work_state,
                len(candidate.members),
                candidate.declaration_name,
                candidate.binding,
            ),
        ):
            work_before_state = self._static_work
            staged_catalog_entries[id(state)] = (
                []
                if id(state) in self._catalog_budget_failed_states
                and id(state) not in self._catalog_candidate_transactions
                else self._catalog_state_entries(state)
            )
            if self._catalog_budget_rollback_epoch == rollback_epoch:
                charged_projection_work += self._static_work - work_before_state
                continue
            rollback_during_staging = True
            break

        if rollback_during_staging:
            work_after_rollback = self._static_work
            previous_dependency_replay = self._catalog_dependency_replay
            previous_restage = self._catalog_restage_without_work
            previous_pending_state = self._catalog_pending_atomic_work_state
            self._catalog_dependency_replay = True
            self._catalog_restage_without_work = True
            try:
                replayed_states, replayed_compiler_calls, replayed_class_states = (
                    self._collect_catalog_states(nodes)
                )
                catalog_states = replayed_states
                class_catalog_states = replayed_class_states
                handled_compiler_calls = replayed_compiler_calls
                for replayed_state in [
                    *catalog_states,
                    *class_catalog_states,
                ]:
                    if replayed_state.binding not in self._catalog_rolled_back_state_bindings:
                        continue
                    replayed_state.atomic_inventory = True
                    replayed_state.atomic_inventory_valid = False
                    self._catalog_budget_failed_states.add(id(replayed_state))

                self._catalog_items = items_before_staging
                self._catalog_restage_work = 0
                staged_catalog_entries = {}
                for replayed_state in sorted(
                    [*catalog_states, *class_catalog_states],
                    key=lambda candidate: (
                        candidate.binding in self._catalog_rolled_back_state_bindings,
                        len(candidate.members),
                        candidate.declaration_name,
                        candidate.binding,
                    ),
                ):
                    staged_catalog_entries[id(replayed_state)] = (
                        []
                        if id(replayed_state) in self._catalog_budget_failed_states
                        else self._catalog_state_entries(replayed_state)
                    )
                self._static_work = max(
                    0,
                    work_after_rollback - charged_projection_work + self._catalog_restage_work,
                )
            finally:
                self._catalog_dependency_replay = previous_dependency_replay
                self._catalog_restage_without_work = previous_restage
                self._catalog_pending_atomic_work_state = previous_pending_state
                self._catalog_restage_work = 0

        for state in catalog_states:
            entries = staged_catalog_entries[id(state)]
            for raw_path, source_node, member_name in entries:
                yield from self._emit_catalog_route(
                    raw_path,
                    source_node,
                    declaration_name=state.declaration_name,
                    member_name=member_name,
                    framework=state.framework,
                    kind=state.kind,
                    confidence=state.confidence,
                    catalog_size=len(entries),
                    seen=seen,
                )

        for state in class_catalog_states:
            entries = staged_catalog_entries[id(state)]
            for raw_path, source_node, member_name in entries:
                yield from self._emit_catalog_route(
                    raw_path,
                    source_node,
                    declaration_name=state.declaration_name,
                    member_name=member_name,
                    framework=state.framework,
                    kind=state.kind,
                    confidence=state.confidence,
                    catalog_size=len(entries),
                    seen=seen,
                )

        for node in nodes:
            if node.get("type") != "CallExpression" or id(node) in handled_compiler_calls:
                continue
            declaration_name, entries = self._compiled_enum_entries(node)
            if not declaration_name or not entries:
                continue
            confidence = (
                Confidence.MEDIUM
                if self._is_route_catalog_name(declaration_name)
                or self._is_semantic_route_enum_name(declaration_name)
                else Confidence.LOW
            )
            for raw_path, source_node, member_name in entries:
                yield from self._emit_catalog_route(
                    raw_path,
                    source_node,
                    declaration_name=declaration_name,
                    member_name=member_name,
                    framework="transpiled-enum",
                    kind="route_enum",
                    confidence=confidence,
                    catalog_size=len(entries),
                    seen=seen,
                )

        # PASS 6 - Next.js file-based route hints (LOW)
        sources = [
            imp.source
            for imp in source_view.imports
            if getattr(imp, "is_dynamic", False) and imp.source
        ]
        sources += [
            s.value
            for s in source_view.direct_string_literals
            if isinstance(getattr(s, "value", None), str)
        ]
        for s in sources:
            route = self._next_route_from_source(s)
            # A page already recovered from a Next build/SSG manifest key is not re-derived from
            # the chunk file name that the same manifest maps it to.
            if route and route not in self._next_manifest_routes and (route, -1) not in seen:
                seen.add((route, -1))
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.INFO,
                    confidence=Confidence.LOW,
                    title=f"Client Route (Next): {route[:60]}",
                    description=f"next file route {route} ({s})",
                    extracted_value=route,
                    value_type="client_route",
                    line=0,
                    column=0,
                    ast_node_type="Literal",
                    tags=["route", "client-route", "next"],
                    metadata={
                        "framework": "next",
                        "raw_path": route,
                        "parent_path": "",
                        "component": None,
                        "chunk": s,
                        "redirect_to": None,
                        "kind": "next_file_route",
                    },
                )
        self._static_work = max(
            self._static_work,
            self._catalog_budget_observed_work,
        )


# ---- route-record occurrence projection shared with the text-level ChunkAnalyzer ----
#
# The RuleEngine prefers this detector's structural `client_route` over ChunkAnalyzer's generic
# `path:` regex clue at the same occurrence (file, line, value). ChunkAnalyzer reports a `path:`
# literal that belongs to a route record at the record's start line and, when the nesting is
# syntactically conclusive, with the same joined path this detector emits for that record, so the
# two detectors name the same occurrence. Anything not conclusive keeps the raw literal: a
# duplicate may remain, but no clue is ever dropped.

RouteAstLink = tuple[dict[str, Any], str, int | None]


class RouteRecordOccurrence(NamedTuple):
    """Occurrence identity of a `path` literal that belongs to a route record."""

    value: str
    line: int


_PROPERTY_AMBIGUOUS = object()


def _route_effective_property(obj: dict[str, Any], name: str) -> object:
    """Last-wins own property `name` (as `RouteDetector._prop_node` reads it), or None.

    A spread after the last direct occurrence (or with no direct occurrence) may supply the key,
    so the effective property is then `_PROPERTY_AMBIGUOUS`.
    """
    for prop in reversed(obj.get("properties") or []):
        if not isinstance(prop, dict):
            continue
        if prop.get("type") == "SpreadElement":
            return _PROPERTY_AMBIGUOUS
        if RouteDetector._extract_property_name(prop.get("key")) == name:
            return prop
    return None


def _route_has_direct_strong_key(obj: dict[str, Any]) -> bool | None:
    """True/False for a spread-free object; None when a spread may contribute a strong key."""
    found = False
    for prop in obj.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        if prop.get("type") == "SpreadElement":
            return None
        if RouteDetector._extract_property_name(prop.get("key")) in RouteDetector.STRONG_KEYS:
            found = True
    return found


def _route_link(chain: list[RouteAstLink], index: int) -> RouteAstLink | None:
    return chain[index] if 0 <= index < len(chain) else None


def _route_literal_true(prop: object) -> bool:
    value = prop.get("value") if isinstance(prop, dict) else None
    return isinstance(value, dict) and value.get("type") == "Literal" and value.get("value") is True


def _route_is_jsx_route_call(call: Any) -> bool:
    if not isinstance(call, dict) or call.get("type") != "CallExpression":
        return False
    if RouteDetector._callee_last_name(call.get("callee")).lower() not in RouteDetector.JSX_CALLEES:
        return False
    arguments = call.get("arguments") or []
    name = RouteDetector._callee_last_name(arguments[0]).lower() if arguments else ""
    return bool(name and (name == "route" or name.endswith("route")))


def _route_root_container(
    record: dict[str, Any], chain: list[RouteAstLink], array_index: int,
) -> str | None:
    """'' when the record's array is a top-level route collection the detector walks, else None."""
    holder = _route_link(chain, array_index + 1)
    if holder is None:
        return None
    node, field, position = holder
    node_type = node.get("type")
    if node_type == "Property" and field == "value":
        owner = _route_link(chain, array_index + 2)
        if (
            RouteDetector._extract_property_name(node.get("key")) == "routes"
            and owner is not None
            and owner[0].get("type") == "ObjectExpression"
            and _route_effective_property(owner[0], "routes") is node
        ):
            return ""
        return None
    if node_type == "CallExpression" and field == "arguments" and position == 0:
        callee = node.get("callee")
        name = RouteDetector._callee_last_name(callee).lower()
        if name in RouteDetector.ROUTER_FACTORIES:
            return ""
        if name in RouteDetector.NG_MEMBERS and RouteDetector._object_name(callee).lower().endswith(
            "routermodule"
        ):
            return ""
        return None
    if node_type == "NewExpression" and field == "arguments" and position == 0:
        name = RouteDetector._callee_last_name(node.get("callee")).lower()
        return "" if name in RouteDetector.VUE_CTORS else None
    if node_type == "VariableDeclarator" and field == "init":
        ident = node.get("id")
        binding = (
            ident.get("name")
            if isinstance(ident, dict) and ident.get("type") == "Identifier"
            else None
        )
        if (
            isinstance(binding, str)
            and (
                RouteDetector._ROUTE_BINDING.match(binding)
                or RouteDetector._is_route_catalog_name(binding)
            )
            and _route_has_direct_strong_key(record) is True
        ):
            return ""
    return None


def _route_object_record_full(
    record: dict[str, Any],
    chain: list[RouteAstLink],
    record_index: int,
    depth: int,
    memo: dict[int, str | None],
) -> str | None:
    """Full path the detector emits for an object route record used as a parent, else None.

    Sibling records share their parents, so each parent is projected once per AST (`memo`).
    """
    key = id(record)
    if key not in memo:
        memo[key] = _route_object_record_full_uncached(record, chain, record_index, depth, memo)
    return memo[key]


def _route_object_record_full_uncached(
    record: dict[str, Any],
    chain: list[RouteAstLink],
    record_index: int,
    depth: int,
    memo: dict[int, str | None],
) -> str | None:
    if depth > _MAX_ROUTE_STATIC_DEPTH:
        return None
    path_prop = _route_effective_property(record, "path")
    if path_prop is _PROPERTY_AMBIGUOUS:
        return None
    if isinstance(path_prop, dict):
        segment = RouteDetector._direct_literal_string(path_prop.get("value"))
        if segment is None or not RouteDetector._path_looks_route(segment):
            return None
    else:
        index_prop = _route_effective_property(record, "index")
        redirect_props = [
            _route_effective_property(record, key) for key in ("redirectTo", "redirect")
        ]
        if _PROPERTY_AMBIGUOUS in (index_prop, *redirect_props):
            return None
        transparent = _route_literal_true(index_prop) or any(
            isinstance(prop, dict)
            and RouteDetector._direct_literal_string(prop.get("value")) is not None
            for prop in redirect_props
        )
        if not transparent:
            # The detector does not descend into a record without path, index or redirect.
            return None
        segment = ""
    parent = _route_object_parent_full(record, chain, record_index, depth + 1, memo)
    if parent is None:
        if segment.startswith(("/", "#/")):
            return RouteDetector._join("", segment, "")
        return None
    return RouteDetector._join(parent, segment, "")


def _route_object_parent_full(
    record: dict[str, Any],
    chain: list[RouteAstLink],
    record_index: int,
    depth: int,
    memo: dict[int, str | None],
) -> str | None:
    """Parent full path of an object record: '' at a recognized root, None when inconclusive."""
    container = _route_link(chain, record_index + 1)
    if container is None or container[0].get("type") != "ArrayExpression" or container[1] != "elements":
        return None
    holder = _route_link(chain, record_index + 2)
    owner = _route_link(chain, record_index + 3)
    if (
        holder is not None
        and holder[0].get("type") == "Property"
        and holder[1] == "value"
        and RouteDetector._extract_property_name(holder[0].get("key")) == "children"
    ):
        if (
            owner is None
            or owner[0].get("type") != "ObjectExpression"
            or _route_effective_property(owner[0], "children") is not holder[0]
        ):
            return None
        return _route_object_record_full(owner[0], chain, record_index + 3, depth, memo)
    return _route_root_container(record, chain, record_index + 1)


def _route_jsx_record_full(
    call: dict[str, Any],
    chain: list[RouteAstLink],
    call_index: int,
    depth: int,
    memo: dict[int, str | None],
) -> str | None:
    """Full path the detector emits for a processed JSX route call used as a parent, else None."""
    key = id(call)
    if key not in memo:
        memo[key] = _route_jsx_record_full_uncached(call, chain, call_index, depth, memo)
    return memo[key]


def _route_jsx_record_full_uncached(
    call: dict[str, Any],
    chain: list[RouteAstLink],
    call_index: int,
    depth: int,
    memo: dict[int, str | None],
) -> str | None:
    if depth > _MAX_ROUTE_STATIC_DEPTH:
        return None
    arguments = call.get("arguments") or []
    props = arguments[1] if len(arguments) > 1 else None
    if not isinstance(props, dict) or props.get("type") != "ObjectExpression":
        return None
    path_prop = _route_effective_property(props, "path")
    if path_prop is _PROPERTY_AMBIGUOUS:
        return None
    segment = (
        RouteDetector._direct_literal_string(path_prop.get("value"))
        if isinstance(path_prop, dict)
        else None
    )
    if isinstance(path_prop, dict) and segment is None:
        return None
    parent = _route_jsx_parent_full(call, chain, call_index, depth + 1, memo)
    if parent is None:
        if segment is not None and segment.startswith(("/", "#/")):
            return RouteDetector._join("", segment, "react")
        return None
    return RouteDetector._join(parent, segment or "", "react")


def _route_jsx_parent_full(
    call: dict[str, Any],
    chain: list[RouteAstLink],
    call_index: int,
    depth: int,
    memo: dict[int, str | None],
) -> str | None:
    """Parent full path of a JSX route call; '' when it is processed as a top-level route."""
    offset = call_index + 1
    link = _route_link(chain, offset)
    if link is not None and link[0].get("type") == "ArrayExpression" and link[1] == "elements":
        offset += 1
        link = _route_link(chain, offset)
    if (
        link is None
        or link[0].get("type") != "Property"
        or link[1] != "value"
        or RouteDetector._extract_property_name(link[0].get("key")) != "children"
    ):
        return ""
    parent_props = _route_link(chain, offset + 1)
    parent_call = _route_link(chain, offset + 2)
    if (
        parent_props is None
        or parent_call is None
        or parent_props[0].get("type") != "ObjectExpression"
        or parent_call[0].get("type") != "CallExpression"
        or parent_call[1] != "arguments"
        or parent_call[2] != 1
    ):
        return ""
    props = parent_props[0]
    if _route_effective_property(props, "children") is not link[0]:
        return None
    path_prop = _route_effective_property(props, "path")
    index_prop = _route_effective_property(props, "index")
    strong = _route_has_direct_strong_key(props)
    if _PROPERTY_AMBIGUOUS in (path_prop, index_prop) or strong is None:
        return None
    if (path_prop is None and not _route_literal_true(index_prop)) or not strong:
        # The enclosing element is not a processed route: the detector visits this call as a
        # top-level route of its own.
        return ""
    if not _route_is_jsx_route_call(parent_call[0]):
        # A route-shaped parent whose component is not recognizable by name may be an imported
        # Route alias the detector resolves; the join is then unknown here.
        return None
    return _route_jsx_record_full(parent_call[0], chain, offset + 2, depth, memo)


def route_record_occurrence(
    literal: dict[str, Any],
    chain: list[RouteAstLink],
    memo: dict[int, str | None] | None = None,
) -> RouteRecordOccurrence | None:
    """Occurrence identity of a `path` string literal inside a route record.

    `chain` lists the literal's ancestors nearest-first as (node, field, index) links. Returns
    None when the literal is not the effective `path` of a route record (array element, JSX
    route props, or an object carrying a route key); otherwise the record's start line and the
    joined path this detector emits for it, or the raw literal when the join is not conclusive.
    `memo` (per AST) shares parent projections between sibling records.
    """
    if memo is None:
        memo = {}
    value = literal.get("value")
    prop_link = _route_link(chain, 0)
    object_link = _route_link(chain, 1)
    if (
        not isinstance(value, str)
        or prop_link is None
        or object_link is None
        or prop_link[0].get("type") != "Property"
        or prop_link[1] != "value"
        or prop_link[0].get("kind", "init") != "init"
        or prop_link[0].get("computed")
        or prop_link[0].get("method")
        or prop_link[0].get("shorthand")
        or object_link[0].get("type") != "ObjectExpression"
        or object_link[1] != "properties"
    ):
        return None
    record = object_link[0]
    if _route_effective_property(record, "path") is not prop_link[0]:
        return None
    container = _route_link(chain, 2)
    if (
        container is not None
        and container[1] == "arguments"
        and container[2] == 1
        and _route_is_jsx_route_call(container[0])
    ):
        line = int(((container[0].get("loc") or {}).get("start") or {}).get("line") or 0)
        parent = (
            _route_jsx_parent_full(container[0], chain, 2, 0, memo)
            if _route_has_direct_strong_key(record) is True
            else None
        )
        if parent is not None:
            return RouteRecordOccurrence(RouteDetector._join(parent, value, "react"), line)
        if value.startswith(("/", "#/")):
            return RouteRecordOccurrence(RouteDetector._join("", value, "react"), line)
        return RouteRecordOccurrence(value, line)
    in_array = (
        container is not None
        and container[0].get("type") == "ArrayExpression"
        and container[1] == "elements"
    )
    if not in_array and _route_has_direct_strong_key(record) is not True:
        return None
    if not RouteDetector._path_looks_route(value):
        # The detector never emits an object route for this path, so there is nothing to align.
        return None
    line = int(((record.get("loc") or {}).get("start") or {}).get("line") or 0)
    parent = _route_object_parent_full(record, chain, 1, 0, memo) if in_array else None
    if parent is not None:
        return RouteRecordOccurrence(RouteDetector._join(parent, value, ""), line)
    if value.startswith(("/", "#/")):
        return RouteRecordOccurrence(RouteDetector._join("", value, ""), line)
    return RouteRecordOccurrence(value, line)
