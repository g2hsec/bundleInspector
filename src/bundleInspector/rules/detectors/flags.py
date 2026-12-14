"""
Feature flag detector.

Detects feature flags, A/B tests, and hidden functionality.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.rules.access_control import (
    RoleCheckAtom,
    RoleCheckCondition,
    in_boolean_context,
    render_expression,
    role_check_atom,
    role_check_condition,
    static_member_path,
    terminal_name,
)
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.public_config import (
    decoded_source_provenance_payload,
    public_static_analysis,
    qualified_static_atob_projections,
    source_bound_ir_view,
)
from bundleInspector.rules.eval_projection import EvalAtobProjectionV1
from bundleInspector.rules.semantic_evidence import (
    LAUNCHDARKLY_CLIENT_SIDE_ID,
    VerifiedSDKFlagRead,
    launchdarkly_initialize_client_side_id,
    verified_flag_static_evidence,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    FunctionCall,
    GuardCondition,
    Identifier,
    IntermediateRepresentation,
    Severity,
    StringLiteral,
)

if TYPE_CHECKING:
    from bundleInspector.rules.source_syntax import SourceSyntax, SyntaxScope

_FLAG_KEYWORDS = (
    "feature_flag",
    "feature-flag",
    "featureflag",
    "feature_toggle",
    "feature-toggle",
    "toggle",
    "experiment",
    "variant",
    "ab_test",
    "abtest",
    "a_b_test",
    "rollout",
    "canary",
    "beta_feature",
    "alpha_feature",
    "preview_feature",
    "hidden_feature",
    "internal_only",
    "admin_only",
    "debug_mode",
    "dev_mode",
    "dev_only",
)
_FLAG_KEY_SHAPE = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$", re.IGNORECASE)


def _flag_key_tokens(value: str) -> tuple[str, ...]:
    expanded = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value or "")
    return tuple(part.lower() for part in re.split(r"[._-]+", expanded) if part)


_FLAG_KEYWORD_TOKENS = tuple((keyword, _flag_key_tokens(keyword)) for keyword in _FLAG_KEYWORDS)


def match_feature_flag_key(value: str) -> str | None:
    """Return the canonical matched keyword when value has feature-flag key semantics."""
    if len(value) < 3 or _FLAG_KEY_SHAPE.fullmatch(value) is None:
        return None

    value_tokens = _flag_key_tokens(value)
    if len(value_tokens) == 1 and value_tokens[0] in {"toggle", "variant"}:
        return None
    for keyword, keyword_tokens in _FLAG_KEYWORD_TOKENS:
        width = len(keyword_tokens)
        if any(
            value_tokens[index : index + width] == keyword_tokens
            for index in range(len(value_tokens) - width + 1)
        ):
            return keyword
    return None


# Structural (AST) flag evidence: FLG-01 role checks, FLG-02 LaunchDarkly reads, FLG-03 flag-object
# property reads. One bounded walk of the parser-owned AST per file.
_MAX_STRUCTURAL_FLAG_NODES = 1_000_000
_STRUCTURAL_ROLE_KINDS = frozenset(
    {"BinaryExpression", "SwitchCase", "Identifier", "MemberExpression", "CallExpression"}
)
# Generic `variation` is honored only on a tracked LaunchDarkly client; these names are LD-distinct.
_LD_VENDOR_READ_METHODS = frozenset(
    {
        "variationdetail",
        "boolvariation",
        "boolvariationdetail",
        "stringvariation",
        "stringvariationdetail",
        "numbervariation",
        "numbervariationdetail",
        "jsonvariation",
        "jsonvariationdetail",
    }
)
_LD_GENERIC_READ_METHOD = "variation"
_LD_ALL_FLAGS_METHOD = "allflags"
_LD_CLIENT_HOOK = "useldclient"
_LD_FLAGS_HOOK = "useflags"
_LD_CLIENT_NAMES = frozenset({"ldclient", "launchdarklyclient"})
_LD_MAX_READ_ARGUMENTS = 4
# `useFlags()` / `x.allFlags()` are generic names: they are attributed to LaunchDarkly only when the
# file carries vendor provenance (S-6): an import / require of the vendor package, a vendor provider
# or client call (`withLDProvider`, `useLDClient`, `LDClient.initialize`, a vendor-only read
# method, a call on an `ldClient` receiver) or the vendor-only option key `clientSideID`.
_LD_VENDOR = "launchdarkly"
_LD_PACKAGE_MARKER = "launchdarkly"
_LD_LEGACY_PACKAGES = frozenset({"ldclient-js"})
_LD_VENDOR_CALLS = frozenset(
    {"asyncwithldprovider", "ldprovider", "useldclient", "useldclienterror", "withldprovider"}
)
_LD_VENDOR_ROOTS = frozenset({"launchdarkly", "ldclient"})
_LD_VENDOR_OPTION_KEYS = frozenset({"clientsideid"})
# `featureFlags.x` / `featureToggles.x` are flag tables wherever they live. The generic names
# (`flags`, `features`, `toggles`, `experiments`) are also UI state (`this.flags.dragging`), CLI
# options (`argv.flags.help`), product features (`plan.features.sso`), capability tables
# (`support.features.flexbox`) and compiler settings (`config.experiments.topLevelAwait`), so they
# count only as a bare / global binding (`flags.x`, `window.flags.x`) or under an owner whose name
# carries flag vocabulary (`featureService.flags.x`, `growthbook.features.x`) (R1-16).
_UNAMBIGUOUS_FLAG_OBJECT_NAMES = frozenset({"featureflags", "featuretoggles"})
_GENERIC_FLAG_OBJECT_NAMES = frozenset({"flags", "features", "toggles", "experiments"})
_FLAG_OBJECT_NAMES = _UNAMBIGUOUS_FLAG_OBJECT_NAMES | _GENERIC_FLAG_OBJECT_NAMES
_FLAG_OBJECT_GLOBAL_OWNERS = frozenset({"window", "self", "globalthis", "global"})
_FLAG_OWNER_TOKENS = (
    "feature",
    "flag",
    "toggle",
    "experiment",
    "launchdarkly",
    "optimizely",
    "splitio",
    "configcat",
    "unleash",
    "flipper",
    "growthbook",
    "flagsmith",
    "statsig",
)
# Runtime capability objects named like flag tables (`process.features.inspector`).
_FLAG_OBJECT_EXCLUDED_ROOTS = frozenset({"process", "navigator", "modernizr"})
# Container / lifecycle members of a flag object that are not flag keys.
_FLAG_PROPERTY_STOPWORDS = frozenset(
    {
        "active",
        "add",
        "all",
        "apply",
        "available",
        "bind",
        "call",
        "catch",
        "clear",
        "concat",
        "config",
        "constructor",
        "count",
        "current",
        "data",
        "default",
        "defaults",
        "delete",
        "disabled",
        "emit",
        "enabled",
        "entries",
        "error",
        "errors",
        "every",
        "filter",
        "finally",
        "find",
        "foreach",
        "get",
        "has",
        "hasownproperty",
        "id",
        "includes",
        "indexof",
        "initialized",
        "isenabled",
        "isloading",
        "isready",
        "items",
        "join",
        "keys",
        "length",
        "list",
        "loaded",
        "loading",
        "map",
        "name",
        "off",
        "on",
        "options",
        "pop",
        "prototype",
        "push",
        "ready",
        "reduce",
        "set",
        "settings",
        "shift",
        "size",
        "slice",
        "some",
        "sort",
        "source",
        "splice",
        "state",
        "status",
        "subscribe",
        "supported",
        "then",
        "tostring",
        "total",
        "type",
        "unshift",
        "update",
        "url",
        "value",
        "valueof",
        "values",
        "version",
    }
)
# `flags.newBilling.enabled` reads the state of the `newBilling` flag.
_FLAG_STATE_MEMBERS = frozenset({"enabled", "value", "on", "active", "isenabled"})
_EQUALITY_OPERATORS = frozenset({"===", "!==", "==", "!="})
_WRITE_PARENT_KINDS = frozenset({"AssignmentExpression", "UpdateExpression"})


@dataclass(slots=True)
class _FlagMatchState:
    """Facts computed by the established flag paths and reused by the structural paths."""

    structural_eligible: bool = False
    verified_sdk_locations: frozenset[tuple[int, int]] = frozenset()


@dataclass(slots=True)
class _StructuralFlagIndex:
    """Pre-order node list and parent links of one parser-owned AST."""

    nodes: list[dict[str, Any]] = field(default_factory=list)
    parents: dict[int, dict[str, Any]] = field(default_factory=dict)

    def parent_of(self, node: Mapping[str, Any]) -> dict[str, Any] | None:
        return self.parents.get(id(node))


def _structural_flag_index(root: Any) -> _StructuralFlagIndex | None:
    """Index the AST in source order; None when the node bound is exceeded."""
    index = _StructuralFlagIndex()
    if not isinstance(root, dict):
        return index
    seen: set[int] = set()
    stack: list[tuple[dict[str, Any], dict[str, Any] | None]] = [(root, None)]
    while stack:
        node, parent = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if len(index.nodes) >= _MAX_STRUCTURAL_FLAG_NODES:
            return None
        index.nodes.append(node)
        if parent is not None:
            index.parents[id(node)] = parent
        kind = node.get("type")
        children: list[dict[str, Any]] = []
        for key, value in node.items():
            if key in {"loc", "range", "raw"} or (kind == "JSXElement" and key == "securityProjections"):
                continue
            if isinstance(value, dict):
                if "type" in value:
                    children.append(value)
            elif isinstance(value, list):
                children.extend(item for item in value if isinstance(item, dict) and "type" in item)
        stack.extend((child, node) for child in reversed(children))
    return index


_PROPERTY_NAME_KEY_NODES = frozenset({"Property", "MethodDefinition", "PropertyDefinition"})


def _property_name_occurrences(root: Any, names: frozenset[str]) -> dict[str, list[Identifier]]:
    """Source positions of the static property names in ``names`` (F02 §6.2).

    The IR counts non-computed member properties and object / class keys without locating
    them. This walk locates the requested names, at most ``MAX_OCCURRENCES_PER_IDENTIFIER``
    each (the IR's own per-name sample), in source order.
    """
    located: dict[str, list[Identifier]] = {}
    if not names or not isinstance(root, dict):
        return located
    limit = IRBuilder.MAX_OCCURRENCES_PER_IDENTIFIER
    seen: set[int] = set()
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict) or id(node) in seen:
            continue
        seen.add(id(node))
        kind = node.get("type")
        named = (
            node.get("property") if kind == "MemberExpression"
            else node.get("key") if kind in _PROPERTY_NAME_KEY_NODES
            else None
        )
        if (
            isinstance(named, dict)
            and not node.get("computed")
            and named.get("type") == "Identifier"
            and named.get("name") in names
        ):
            position = _node_start(named)
            occurrences = located.setdefault(named["name"], [])
            if position is not None and len(occurrences) < limit:
                occurrences.append(Identifier(
                    name=named["name"], scope="property", line=position[0], column=position[1],
                ))
        children: list[Any] = []
        for key, value in node.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                children.append(value)
            elif isinstance(value, list):
                children.extend(item for item in value if isinstance(item, dict))
        # Reversed onto the stack, so the walk visits the tree in source order.
        stack.extend(reversed(children))
    return {
        name: sorted(occurrences, key=lambda identifier: (identifier.line, identifier.column))
        for name, occurrences in located.items()
        if occurrences
    }


def _unwrapped(node: Any) -> Any:
    """Strip parentheses / optional-chain / non-null wrappers and `(0, fn)` sequences."""
    for _ in range(64):
        if not isinstance(node, dict):
            return node
        kind = node.get("type")
        if kind in {"ChainExpression", "ParenthesizedExpression", "TSNonNullExpression", "TSAsExpression"}:
            node = node.get("expression")
        elif kind == "SequenceExpression":
            expressions = node.get("expressions") or []
            node = expressions[-1] if expressions else None
        else:
            return node
    return node


def _node_start(node: Mapping[str, Any]) -> tuple[int, int] | None:
    start = (node.get("loc") or {}).get("start") or {}
    line, column = start.get("line"), start.get("column")
    if type(line) is int and type(column) is int and line > 0:
        return line, column
    return None


def _literal_string(node: Any) -> str | None:
    node = _unwrapped(node)
    if not isinstance(node, dict):
        return None
    if node.get("type") == "Literal" and isinstance(node.get("value"), str):
        return str(node["value"])
    if node.get("type") == "TemplateLiteral" and not node.get("expressions"):
        return "".join(
            str((quasi.get("value") or {}).get("cooked") or "")
            for quasi in node.get("quasis") or []
            if isinstance(quasi, dict)
        )
    return None


def _member_key(member: Mapping[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Static property key of a member read and the node that carries its location."""
    prop = member.get("property")
    if not isinstance(prop, dict):
        return None
    if not member.get("computed") and prop.get("type") == "Identifier" and isinstance(prop.get("name"), str):
        return str(prop["name"]), prop
    if member.get("computed"):
        value = _literal_string(prop)
        if value is not None:
            return value, prop
    return None


def _is_flag_key(value: str) -> bool:
    return 2 <= len(value) <= 128 and _FLAG_KEY_SHAPE.fullmatch(value) is not None


def _generic_flag_object_has_owner_evidence(path: list[str] | None) -> bool:
    """`flags` / `features` / `toggles` / `experiments` read as a flag table (R1-16).

    Accepted: a bare or global binding (`flags.x`, `window.flags.x`) or an owner chain that names a
    flag service (`featureService.flags.x`). Rejected: any other owner (`this.flags`,
    `argv.flags`, `plan.features`) and computed / call-rooted chains.
    """
    if not path:
        return False
    owners = [re.sub(r"[^a-z0-9]", "", owner.lower()) for owner in path[:-1]]
    if all(owner in _FLAG_OBJECT_GLOBAL_OWNERS for owner in owners):
        return True
    return any(token in owner for owner in owners for token in _FLAG_OWNER_TOKENS)


def _is_launchdarkly_module_specifier(node: Any) -> bool:
    value = _literal_string(node)
    if value is None:
        return False
    lowered = value.lower()
    return _LD_PACKAGE_MARKER in lowered or lowered in _LD_LEGACY_PACKAGES


def _launchdarkly_option_client_side_id(node: Mapping[str, Any]) -> dict[str, Any] | None:
    """The string literal of a `clientSideID: "<24 hex>"` option (the LD-only option key)."""
    if node.get("type") != "Property" or node.get("computed"):
        return None
    key = node.get("key")
    if not isinstance(key, dict):
        return None
    name = key.get("name") if key.get("type") == "Identifier" else _literal_string(key)
    value = node.get("value")
    if (
        not isinstance(name, str)
        or name.lower() not in _LD_VENDOR_OPTION_KEYS
        or not isinstance(value, dict)
        or value.get("type") != "Literal"
    ):
        return None
    return value


def _is_launchdarkly_require(node: Any) -> bool:
    """`require("<LD package>")` with an Identifier `require` callee."""
    call = _unwrapped(node)
    if not isinstance(call, dict) or call.get("type") != "CallExpression":
        return False
    callee = call.get("callee")
    arguments = call.get("arguments") or []
    return (
        isinstance(callee, dict)
        and callee.get("type") == "Identifier"
        and callee.get("name") == "require"
        and len(arguments) == 1
        and _is_launchdarkly_module_specifier(arguments[0])
    )


def _is_launchdarkly_provenance_node(node: Mapping[str, Any]) -> bool:
    """File-level LaunchDarkly provenance (S-6): package import, provider/client call, option key."""
    kind = node.get("type")
    if kind in {"ImportDeclaration", "ExportAllDeclaration", "ExportNamedDeclaration", "ImportExpression"}:
        return _is_launchdarkly_module_specifier(node.get("source"))
    if kind == "CallExpression":
        if launchdarkly_initialize_client_side_id(node) is not None:
            return True  # `<x>.initialize("<client-side ID>", {key: ...})` (R3-03)
        callee = _unwrapped(node.get("callee"))
        name = terminal_name(callee)
        if name is None:
            return False
        lowered = name.lower()
        arguments = node.get("arguments") or []
        if lowered == "require" and isinstance(callee, dict) and callee.get("type") == "Identifier":
            return bool(arguments) and _is_launchdarkly_module_specifier(arguments[0])
        if lowered in _LD_VENDOR_CALLS or lowered in _LD_VENDOR_READ_METHODS:
            return True
        if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
            receiver = re.sub(r"[^a-z0-9]", "", (terminal_name(callee.get("object")) or "").lower())
            return receiver in _LD_CLIENT_NAMES or (
                lowered == "initialize" and receiver in _LD_VENDOR_ROOTS
            )
        return False
    if kind == "Property" and not node.get("computed"):
        key = node.get("key")
        if isinstance(key, dict):
            name = key.get("name") if key.get("type") == "Identifier" else _literal_string(key)
            return isinstance(name, str) and name.lower() in _LD_VENDOR_OPTION_KEYS
        return False
    if kind == "JSXIdentifier":
        name = node.get("name")
        return isinstance(name, str) and name.lower() in _LD_VENDOR_CALLS
    return False


class FlagDetector(BaseRule):
    """
    Detect feature flags and hidden functionality.

    Looks for:
    - Feature flag patterns
    - A/B test configurations
    - Remote config fetches
    - Conditional feature enablement
    """

    id = "flag-detector"
    name = "Feature Flag Detector"
    description = "Detects feature flags and hidden functionality"
    category = Category.FLAG
    severity = Severity.LOW

    # Flag-related keywords in variable/function names
    FLAG_KEYWORDS = _FLAG_KEYWORDS

    # Common feature flag SDKs
    FLAG_SDKS = [
        "launchdarkly",
        "optimizely",
        "splitio",
        "configcat",
        "unleash",
        "flipper",
        "growthbook",
        "flagsmith",
        "featureflag",
    ]

    # DQ-D05: a flag key is a single token (identifier / snake / kebab / dotted), never prose. This
    # shape gate drops sentences like "This experiment shows..." that merely contain a keyword.
    _FLAG_KEY_SHAPE = _FLAG_KEY_SHAPE
    _AMBIGUOUS_FLAG_KEYWORDS = frozenset({"toggle", "variant"})
    _CONDITIONAL_GUARD_KINDS = frozenset({"if", "ternary", "logical", "early_return"})
    _MAX_CONDITIONAL_GUARDS = 2_048
    _MAX_CONDITIONAL_GUARD_TOKENS = 16_384
    _FLAG_FUNCTIONS = frozenset(
        {
            "isfeatureenabled",
            "isflagon",
            "hasfeature",
            "getvariant",
            "getexperiment",
        }
    )

    @staticmethod
    def _tokens(value: str) -> list[str]:
        return list(_flag_key_tokens(value))

    @classmethod
    def _bounded_conditional_guards(
        cls,
        ir: IntermediateRepresentation,
    ) -> tuple[GuardCondition, ...]:
        """Return existing parser-owned guard witnesses within explicit work bounds."""
        if len(ir.guard_conditions) > cls._MAX_CONDITIONAL_GUARDS:
            return ()
        token_work = 0
        guards: list[GuardCondition] = []
        for guard in ir.guard_conditions:
            token_work += len(guard.tokens)
            if token_work > cls._MAX_CONDITIONAL_GUARD_TOKENS:
                return ()
            if (
                guard.node_kind in cls._CONDITIONAL_GUARD_KINDS
                and guard.test_start > 0
                and guard.test_end >= guard.test_start
                and guard.tokens
            ):
                guards.append(guard)
        return tuple(guards)

    @staticmethod
    def _guard_references_name(guard: GuardCondition, name: str) -> bool:
        normalized = name.casefold()
        return any(
            isinstance(token, str)
            and (
                token.casefold() == normalized
                or token.casefold().endswith(f".{normalized}")
            )
            for token in guard.tokens
        )

    @staticmethod
    def _range_has_conditional_witness(
        *,
        source_start: int | None,
        source_end: int | None,
        line: int,
        guards: tuple[GuardCondition, ...],
    ) -> bool:
        for guard in guards:
            if (
                source_start is not None
                and source_end is not None
                and guard.test_start_off >= 0
                and guard.test_end_off > guard.test_start_off
            ):
                if guard.test_start_off <= source_start and source_end <= guard.test_end_off:
                    return True
                continue
            if guard.test_start <= line <= guard.test_end:
                return True
        return False

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Match feature flags in IR."""
        state = _FlagMatchState()
        emitted: set[tuple[str, str, int, int]] = set()
        admin_flag_names: set[str] = set()
        for result in self._match_established(ir, context, state):
            emitted.add((result.value_type, result.extracted_value, result.line, result.column))
            if result.value_type == "admin_flag":
                admin_flag_names.add(result.extracted_value)
            yield result
        if state.structural_eligible:
            yield from self._structural_results(
                ir, context, state.verified_sdk_locations, emitted, frozenset(admin_flag_names),
            )

    def _match_established(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        state: _FlagMatchState,
    ) -> Iterator[RuleResult]:
        """Literal, encoded, SDK-provenance, call-name and identifier flag evidence."""
        static_analysis = public_static_analysis(ir, context)
        if not static_analysis.source_binding_valid:
            return
        source_view = source_bound_ir_view(ir, context, analysis=static_analysis)
        if source_view is None:
            return
        conditional_guards = (
            self._bounded_conditional_guards(ir)
            if static_analysis.authority_valid and not source_view.partial
            else ()
        )
        property_names = frozenset(
            name
            for names in (source_view.identifiers, source_view.property_names)
            for name in names
            if match_feature_flag_key(name) is not None
        )
        lexical_call_names = frozenset(
            call.name.lower()
            for call in source_view.function_calls
            if isinstance(call.name, str) and self._looks_like_flag_call_name(call.name)
        )
        flag_evidence = (
            verified_flag_static_evidence(
                ir=ir,
                source_content=context.source_content,
                analysis_file_hash=context.file_hash,
                analysis_metadata=context.metadata,
                analysis_context=context,
                property_names=property_names,
                lexical_call_names=lexical_call_names,
            )
            if static_analysis.authority_valid
            else None
        )
        verified_sdk_reads: dict[tuple[int, int], list[VerifiedSDKFlagRead]] = {}
        if flag_evidence is not None:
            for read in flag_evidence.sdk_reads:
                verified_sdk_reads.setdefault((read.line, read.column), []).append(read)

        # A composed candidate is the authoritative value for its expression. Its direct literal
        # pieces must not independently emit partial or duplicate findings.
        for literal in source_view.direct_string_literals:
            literal_key = (literal.line, literal.column, literal.value)
            yield from self._check_literal(
                literal,
                include_feature_flag=(
                    literal_key not in static_analysis.composed_direct_literal_keys
                ),
                conditional_witness=self._range_has_conditional_witness(
                    source_start=literal.source_start,
                    source_end=literal.source_end,
                    line=literal.line,
                    guards=conditional_guards,
                ),
            )

        seen_composed: set[tuple[int, int, str]] = set()
        for candidate in static_analysis.candidates:
            if not candidate.composed:
                continue
            candidate_key = (candidate.source_start, candidate.source_end, candidate.value)
            if candidate_key in seen_composed:
                continue
            seen_composed.add(candidate_key)
            result = self._feature_flag_result(
                candidate.value,
                line=candidate.line,
                column=candidate.column,
                ast_node_type=candidate.ast_node_type,
                static_composed=True,
                conditional_witness=self._range_has_conditional_witness(
                    source_start=candidate.source_start,
                    source_end=candidate.source_end,
                    line=candidate.line,
                    guards=conditional_guards,
                ),
            )
            if result is not None:
                yield result

        # The structural paths read the parser-owned AST directly: they need it source-bound
        # (checked above) and complete, but none of the static-atob authority facts. A degraded
        # analysis that keeps the binding valid (authority / work caps on large bundles) and a
        # capped IR view therefore do not silence them.
        root = ir.raw_ast
        state.structural_eligible = (
            isinstance(root, dict)
            and not ir.partial
            and not root.get("partial")
            and not root.get("regex_fallback")
        )
        state.verified_sdk_locations = frozenset(verified_sdk_reads)

        if not static_analysis.authority_valid or source_view.partial:
            return

        for atob_candidate in qualified_static_atob_projections(ir, context):
            keyword = match_feature_flag_key(atob_candidate.decoded_value)
            if keyword is None:
                continue
            nested_projection = type(atob_candidate) is EvalAtobProjectionV1
            conditional_witness = (
                False
                if nested_projection
                else self._range_has_conditional_witness(
                    source_start=atob_candidate.source_start,
                    source_end=atob_candidate.source_end,
                    line=atob_candidate.line,
                    guards=conditional_guards,
                )
            )
            if keyword in self._AMBIGUOUS_FLAG_KEYWORDS and not conditional_witness:
                continue
            encoded_value = atob_candidate.encoded_value
            decoded_value = atob_candidate.decoded_value
            transform_metadata: dict[str, object] = {
                "static_transform": "atob",
                "decoded_value_length": len(decoded_value),
                "decoded_value_sha256": hashlib.sha256(decoded_value.encode("latin-1")).hexdigest(),
            }
            if nested_projection:
                provenance = decoded_source_provenance_payload(
                    source_spans=atob_candidate.decoded_source_spans,
                    value_start=0,
                    value_end=len(encoded_value),
                    file_hash=atob_candidate.source_file_hash,
                )
                if provenance is not None:
                    transform_metadata["decoded_source_provenance"] = provenance
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title=f"Feature Flag: {encoded_value[:50]}",
                description=f"Found potential encoded feature flag reference: {encoded_value}",
                extracted_value=encoded_value,
                value_type="feature_flag",
                line=atob_candidate.line,
                column=atob_candidate.column,
                ast_node_type="CallExpression",
                tags=["flag", keyword, "encoded-source", "static-transform-atob"],
                metadata=transform_metadata,
            )

        if flag_evidence is not None:
            for property_key in flag_evidence.property_keys:
                result = self._feature_flag_result(
                    property_key.value,
                    line=property_key.line,
                    column=property_key.column,
                    ast_node_type="Property",
                    conditional_witness=any(
                        self._guard_references_name(guard, property_key.value)
                        for guard in conditional_guards
                    ),
                )
                if result is not None:
                    yield result

        # Generic call and identifier heuristics require a complete AST-rebuilt view.
        for call in source_view.function_calls:
            yield from self._check_call(
                call,
                verified_sdk_reads,
                (flag_evidence.lexically_bound_calls if flag_evidence is not None else frozenset()),
            )

        occurrences: dict[str, list[Identifier]] = {
            name: list(identifiers) for name, identifiers in source_view.identifiers.items()
        }
        if conditional_guards:
            # Static property names (`u.isAdmin`, `{adminMode: 1}`) are counted, not located, by
            # the IR: the few guard-referenced admin-shaped ones are located in the bound AST.
            located = _property_name_occurrences(
                ir.raw_ast,
                frozenset(
                    name
                    for name in source_view.property_names
                    if self._is_admin_flag_name(name)
                    and any(self._guard_references_name(guard, name) for guard in conditional_guards)
                ),
            )
            for name, property_occurrences in located.items():
                occurrences[name] = sorted(
                    [*occurrences.get(name, ()), *property_occurrences],
                    key=lambda identifier: (identifier.line, identifier.column),
                )[:IRBuilder.MAX_OCCURRENCES_PER_IDENTIFIER]
        for name, identifiers in occurrences.items():
            yield from self._check_identifier(name, identifiers, conditional_guards)

    def _check_literal(
        self,
        literal: StringLiteral,
        *,
        include_feature_flag: bool = True,
        conditional_witness: bool = False,
    ) -> Iterator[RuleResult]:
        """Check string literals for flag patterns."""
        # Skip short strings
        if len(literal.value) < 3:
            return

        if include_feature_flag:
            result = self._feature_flag_result(
                literal.value,
                line=literal.line,
                column=literal.column,
                ast_node_type="Literal",
                conditional_witness=conditional_witness,
            )
            if result is not None:
                yield result

    def _feature_flag_result(
        self,
        value: str,
        *,
        line: int,
        column: int,
        ast_node_type: str,
        static_composed: bool = False,
        conditional_witness: bool = False,
    ) -> RuleResult | None:
        keyword = match_feature_flag_key(value)
        if keyword is None:
            return None
        if keyword in self._AMBIGUOUS_FLAG_KEYWORDS and not conditional_witness:
            return None
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            title=f"Feature Flag: {value[:50]}",
            description=f"Found potential feature flag reference: {value}",
            extracted_value=value,
            value_type="feature_flag",
            line=line,
            column=column,
            ast_node_type=ast_node_type,
            tags=["flag", keyword],
            metadata={"static_composed": True} if static_composed else {},
        )

    def _check_call(
        self,
        call: FunctionCall,
        verified_sdk_reads: Mapping[tuple[int, int], list[VerifiedSDKFlagRead]],
        lexically_bound_calls: frozenset[tuple[int, int, str]],
    ) -> Iterator[RuleResult]:
        """Check function calls for flag SDKs."""
        full_name = call.full_name.lower()
        name = call.name.lower()

        # Common function names that contain flag keywords but aren't flags
        EXCLUDE_NAMES = {"invariant", "environment", "development", "navigator"}
        if name in EXCLUDE_NAMES:
            return
        # Exclude calls on browser APIs (e.g., window.navigator.vibrate)
        # Only check the caller object names, not the entire chain, to avoid
        # false exclusions like "config.environment.getFlag()"
        EXCLUDE_OBJECTS = {"navigator"}
        parts = full_name.split(".")
        if any(part in EXCLUDE_OBJECTS for part in parts[:-1]):
            return

        argument_range = self._first_argument_range(call.arguments)
        for verified_read in verified_sdk_reads.get((call.line, call.column), ()):
            if argument_range != verified_read.argument_range or (
                name != verified_read.method and name != "[computed]"
            ):
                continue
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title=f"Feature Flag SDK: {verified_read.sdk.title()}",
                description=(
                    f"Found {verified_read.sdk} flag read via {call.name} "
                    f"for flag: {verified_read.flag_value}"
                ),
                extracted_value=verified_read.flag_value,
                value_type="flag_sdk",
                line=call.line,
                column=call.column,
                ast_node_type="CallExpression",
                tags=["flag", "sdk", verified_read.sdk],
                metadata={
                    "sdk": verified_read.sdk,
                    "flag": verified_read.flag_value,
                },
            )
            return

        if (call.line, call.column, name) in lexically_bound_calls:
            return

        # Check for common flag function patterns
        if self._looks_like_flag_call_name(name):
            flag_name = self._extract_flag_from_args(call.arguments)
            if not flag_name:
                return

            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title=f"Feature Flag Check: {call.name}",
                description=f"Found feature flag check for: {flag_name}",
                extracted_value=flag_name,
                value_type="flag_check",
                line=call.line,
                column=call.column,
                ast_node_type="CallExpression",
                tags=["flag"],
                metadata={"flag": flag_name},
            )

    @classmethod
    def _looks_like_flag_call_name(cls, name: str) -> bool:
        normalized = name.lower()
        return normalized in cls._FLAG_FUNCTIONS or any(
            re.search(rf"(?<![a-z]){keyword}(?![a-z])", normalized)
            for keyword in ("flag", "feature", "variant")
        )

    @staticmethod
    def _first_argument_range(arguments: list) -> tuple[int, int] | None:
        if not arguments or not isinstance(arguments[0], dict):
            return None
        raw_range = arguments[0].get("range")
        if (
            not isinstance(raw_range, (list, tuple))
            or len(raw_range) != 2
            or type(raw_range[0]) is not int
            or type(raw_range[1]) is not int
            or raw_range[1] <= raw_range[0]
        ):
            return None
        return raw_range[0], raw_range[1]

    _ADMIN_FLAG_TOKEN_SEQUENCES = (
        ("is", "admin"),
        ("admin", "mode"),
        ("admin", "only"),
        ("internal", "only"),
        ("dev", "mode"),
        ("debug", "mode"),
    )

    @classmethod
    def _admin_flag_pattern(cls, name: str) -> tuple[str, ...] | None:
        """The admin/internal token sequence a name of five or more characters contains."""
        if len(name) < 5:
            return None
        tokens = cls._tokens(name)
        for pattern in cls._ADMIN_FLAG_TOKEN_SEQUENCES:
            width = len(pattern)
            if any(tuple(tokens[i : i + width]) == pattern for i in range(len(tokens) - width + 1)):
                return pattern
        return None

    @classmethod
    def _is_admin_flag_name(cls, name: str) -> bool:
        return cls._admin_flag_pattern(name) is not None

    def _check_identifier(
        self,
        name: str,
        identifiers: list[Identifier],
        conditional_guards: tuple[GuardCondition, ...],
    ) -> Iterator[RuleResult]:
        """Check identifier names for flag patterns."""
        # Skip common names; check for admin/internal patterns.
        if self._admin_flag_pattern(name) is None:
            return
        witness = next(
            (
                (guard, identifier)
                for guard in conditional_guards
                if self._guard_references_name(guard, name)
                for identifier in identifiers
                if guard.test_start <= identifier.line <= guard.test_end
            ),
            None,
        )
        if witness is None:
            return
        guard, identifier = witness
        yield RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            title=f"Admin/Debug Flag: {name}",
            description=f"Found potential admin/debug flag: {name}",
            extracted_value=name,
            value_type="admin_flag",
            line=identifier.line,
            column=identifier.column,
            ast_node_type="Identifier",
            tags=["flag", "admin"],
            metadata={
                "gating_witness": True,
                "guard_source": guard.node_kind,
                "guard_polarity": guard.polarity,
            },
        )

    def _extract_flag_from_args(self, arguments: list) -> str:
        """Extract flag name from function arguments."""
        if not arguments:
            return ""

        first_arg = arguments[0]

        if first_arg.get("type") == "Literal":
            return str(first_arg.get("value", ""))

        return ""

    # ------------------------------------------------------------------ structural evidence

    def _structural_results(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        verified_sdk_locations: frozenset[tuple[int, int]],
        emitted: set[tuple[str, str, int, int]],
        admin_flag_names: frozenset[str],
    ) -> Iterator[RuleResult]:
        """FLG-01 role checks, FLG-02 LaunchDarkly reads and FLG-03 flag-object reads."""
        index = _structural_flag_index(ir.raw_ast)
        if index is None:
            self._record_structural_cap(context)
            return
        resolver = _HookBindingResolver(ir, context, index)
        vendor_attributed = any(_is_launchdarkly_provenance_node(node) for node in index.nodes)
        role_groups: dict[int, tuple[RoleCheckCondition, list[RoleCheckAtom]]] = {}
        results: list[RuleResult] = []
        for node in index.nodes:
            kind = node.get("type")
            if kind in _STRUCTURAL_ROLE_KINDS:
                atom = role_check_atom(node, index.parent_of)
                if atom is not None:
                    condition = role_check_condition(node, index.parent_of)
                    role_groups.setdefault(id(condition.anchor), (condition, []))[1].append(atom)
            if kind == "CallExpression":
                client_id = self._launchdarkly_client_side_id_result(
                    launchdarkly_initialize_client_side_id(node), provenance="initialize_shape",
                )
                if client_id is not None:
                    results.append(client_id)
                result = self._launchdarkly_call_result(
                    node, resolver, verified_sdk_locations, vendor_attributed=vendor_attributed,
                )
                if result is not None:
                    results.append(result)
            elif kind == "Property":
                client_id = self._launchdarkly_client_side_id_result(
                    _launchdarkly_option_client_side_id(node), provenance="client_side_id_option",
                )
                if client_id is not None:
                    results.append(client_id)
            elif kind == "MemberExpression":
                result = self._flag_member_result(
                    node, index, resolver, vendor_attributed=vendor_attributed,
                )
                if result is not None:
                    results.append(result)
            elif kind == "VariableDeclarator":
                results.extend(
                    self._launchdarkly_destructured_results(
                        node, resolver, vendor_attributed=vendor_attributed,
                    )
                )
        for condition, atoms in role_groups.values():
            result = self._role_check_result(condition, atoms, admin_flag_names)
            if result is not None:
                results.append(result)
        # Flag-key inventory lists a key once: a property read adds a key that no other path
        # (literal, defined property key, earlier read) has already inventoried in this file.
        inventoried_keys = {value for value_type, value, _, _ in emitted if value_type == "feature_flag"}
        for result in results:
            key = (result.value_type, result.extracted_value, result.line, result.column)
            if key in emitted:
                continue
            if (result.metadata or {}).get("flag_source") == "object_property_read":
                if result.extracted_value in inventoried_keys:
                    continue
                inventoried_keys.add(result.extracted_value)
            emitted.add(key)
            yield result

    @staticmethod
    def _record_structural_cap(context: AnalysisContext) -> None:
        event = {
            "component": "flag_detector",
            "phase": "structural_flag_index",
            "reason": "flag_ast_node_cap",
            "partial_results": True,
            "limit": _MAX_STRUCTURAL_FLAG_NODES,
        }
        events = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(events, list) and event not in events:
            events.append(event)

    def _role_check_result(
        self,
        condition: RoleCheckCondition,
        atoms: list[RoleCheckAtom],
        admin_flag_names: frozenset[str],
    ) -> RuleResult | None:
        """One `client_role_check` per boolean condition (FLG-01).

        A condition made only of privileged booleans already reported as `admin_flag` (same
        meaning, e.g. `if(user.isAdmin)`) is not reported twice.
        """
        if all(
            atom.kind == "privileged_flag" and atom.boolean_name in admin_flag_names for atom in atoms
        ):
            return None
        position = _node_start(condition.anchor)
        if position is None:
            return None
        kinds = sorted({atom.kind for atom in atoms})
        values = sorted({atom.value for atom in atoms if atom.value})
        subjects = sorted({atom.subject for atom in atoms})
        gating = condition.guard_source != "expression"
        detail = f" against {', '.join(values)}" if values else ""
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.MEDIUM if gating else Severity.LOW,
            confidence=Confidence.MEDIUM,
            title=f"Client-Side Role Check: {condition.expression[:60]}",
            description=(
                f"Client-side authorization check of {', '.join(subjects)}{detail}"
                f"{' gates UI/code' if gating else ''}; the server must enforce the same rule"
            ),
            extracted_value=condition.expression,
            value_type="client_role_check",
            line=position[0],
            column=position[1],
            ast_node_type=str(condition.anchor.get("type") or ""),
            tags=["flag", "access-control", "client-role-check"],
            metadata={
                "check_kinds": kinds,
                "privileged_values": values,
                "role_subjects": subjects,
                "guard_source": condition.guard_source,
            },
        )

    def _launchdarkly_client_side_id_result(
        self,
        literal: dict[str, Any] | None,
        *,
        provenance: str,
    ) -> RuleResult | None:
        """The LaunchDarkly client-side ID as what it is: a public SDK identifier (R3-03).

        LaunchDarkly issues client-side IDs to be embedded in browser code (the secret credentials
        are the server `sdk-` key and the `mob-` key), so it is not reported as a secret; it does
        tell a reviewer that this environment's client-side flags can be evaluated by anyone.
        """
        if literal is None:
            return None
        value = _literal_string(literal)
        position = _node_start(literal)
        if value is None or position is None or LAUNCHDARKLY_CLIENT_SIDE_ID.fullmatch(value) is None:
            return None
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            title="LaunchDarkly Client-Side ID",
            description=(
                "LaunchDarkly client-side ID (public by design, not a secret credential): anyone "
                "can evaluate this environment's client-side flags with it"
            ),
            extracted_value=value,
            value_type="launchdarkly_client_side_id",
            line=position[0],
            column=position[1],
            ast_node_type="Literal",
            tags=["flag", "sdk", _LD_VENDOR, "public-identifier"],
            metadata={"sdk": _LD_VENDOR, "sdk_provenance": provenance, "public_identifier": True},
        )

    def _launchdarkly_result(
        self,
        flag: str,
        *,
        position: tuple[int, int],
        method: str,
        provenance: str,
        ast_node_type: str,
        vendor_attributed: bool,
    ) -> RuleResult:
        # `flag_key`, not `flag`: the semantic layer treats {"sdk", "flag"} flag_sdk findings as
        # verified-provenance producers (secret-suppression authority); these reads are syntactic
        # and must not acquire that authority.
        if vendor_attributed:
            return RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                title="Feature Flag SDK: Launchdarkly",
                description=f"Found launchdarkly flag read via {method} for flag: {flag}",
                extracted_value=flag,
                value_type="flag_sdk",
                line=position[0],
                column=position[1],
                ast_node_type=ast_node_type,
                tags=["flag", "sdk", _LD_VENDOR],
                metadata={"sdk": _LD_VENDOR, "flag_key": flag, "sdk_provenance": provenance},
            )
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            title="Feature Flag SDK Read",
            description=(
                f"Found flag-SDK style read via {method} for flag: {flag} (vendor not attributed: "
                "no SDK import, provider/client call or vendor option in this file)"
            ),
            extracted_value=flag,
            value_type="flag_sdk",
            line=position[0],
            column=position[1],
            ast_node_type=ast_node_type,
            tags=["flag", "sdk"],
            metadata={
                "flag_key": flag,
                "sdk_provenance": provenance,
                "sdk_vendor_attribution": "unattributed",
            },
        )

    def _launchdarkly_call_result(
        self,
        call: dict[str, Any],
        resolver: _HookBindingResolver,
        verified_sdk_locations: frozenset[tuple[int, int]],
        *,
        vendor_attributed: bool,
    ) -> RuleResult | None:
        """FLG-02: an LD read not already proven by the semantic SDK provenance.

        Vendor-distinct methods are accepted on any receiver; the generic `variation` only on a
        tracked client (an `ldClient`-named receiver or a `useLDClient()` binding). The generic
        `allFlags()` is attributed to LaunchDarkly only on a tracked client or with file-level
        vendor provenance (S-6).
        """
        callee = _unwrapped(call.get("callee"))
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
            return None
        method = terminal_name(callee)
        if method is None:
            return None
        lowered = method.lower()
        position = _node_start(call)
        if position is None or position in verified_sdk_locations:
            return None
        arguments = call.get("arguments") or []
        if lowered == _LD_ALL_FLAGS_METHOD:
            if arguments:
                return None
            attributed = vendor_attributed or resolver.tracked_client(callee.get("object")) is not None
            metadata: dict[str, object] = {
                "method": method,
                "all_flags": True,
                # `allFlags` is a generic name: only an attributed call is a vendor method read.
                "sdk_provenance": "vendor_method" if attributed else "generic_method",
            }
            if attributed:
                metadata["sdk"] = _LD_VENDOR
            else:
                metadata["sdk_vendor_attribution"] = "unattributed"
            return RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                title="Feature Flag SDK: Launchdarkly" if attributed else "Feature Flag SDK Read",
                description=(
                    "Found launchdarkly allFlags(): every flag key and value is readable by the client"
                    if attributed
                    else (
                        "Found allFlags(): every flag key and value is readable by the client "
                        "(vendor not attributed: no SDK import, provider/client call or vendor "
                        "option in this file)"
                    )
                ),
                extracted_value="allFlags()",
                value_type="flag_sdk",
                line=position[0],
                column=position[1],
                ast_node_type="CallExpression",
                tags=["flag", "sdk", _LD_VENDOR] if attributed else ["flag", "sdk"],
                metadata=metadata,
            )
        if lowered in _LD_VENDOR_READ_METHODS:
            provenance: str | None = "vendor_method"
        elif lowered == _LD_GENERIC_READ_METHOD:
            provenance = resolver.tracked_client(callee.get("object"))
        else:
            return None
        if provenance is None or not 1 <= len(arguments) <= _LD_MAX_READ_ARGUMENTS:
            return None
        flag = _literal_string(arguments[0])
        if flag is None or not _is_flag_key(flag):
            return None
        # LD-only read methods and tracked LD clients identify the vendor themselves.
        return self._launchdarkly_result(
            flag,
            position=position,
            method=method,
            provenance=provenance,
            ast_node_type="CallExpression",
            vendor_attributed=True,
        )

    def _launchdarkly_destructured_results(
        self,
        declarator: dict[str, Any],
        resolver: _HookBindingResolver,
        *,
        vendor_attributed: bool,
    ) -> list[RuleResult]:
        """`const {newBilling} = useFlags()` -- each destructured key is a flag key.

        `useFlags` / `allFlags` are generic names, so the vendor is attributed only with file-level
        LaunchDarkly provenance; otherwise the read is a vendor-neutral flag-SDK signal (S-6).
        """
        pattern = declarator.get("id")
        if not isinstance(pattern, dict) or pattern.get("type") != "ObjectPattern":
            return []
        provenance = resolver.flags_source(declarator.get("init"))
        if provenance is None:
            return []
        results = []
        for prop in pattern.get("properties") or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed"):
                continue
            key = prop.get("key")
            if not isinstance(key, dict):
                continue
            flag = key.get("name") if key.get("type") == "Identifier" else _literal_string(key)
            position = _node_start(key)
            if not isinstance(flag, str) or position is None or not _is_flag_key(flag):
                continue
            results.append(self._launchdarkly_result(
                flag,
                position=position,
                method="useFlags",
                provenance=provenance,
                ast_node_type="Property",
                vendor_attributed=vendor_attributed,
            ))
        return results

    def _flag_member_result(
        self,
        member: dict[str, Any],
        index: _StructuralFlagIndex,
        resolver: _HookBindingResolver,
        *,
        vendor_attributed: bool,
    ) -> RuleResult | None:
        """FLG-02 reads of LD flag sets and FLG-03 flag-object reads used in conditions."""
        key_info = _member_key(member)
        if key_info is None:
            return None
        flag, key_node = key_info
        parent = index.parent_of(member) or {}
        parent_kind = parent.get("type")
        if (
            (parent_kind in {"CallExpression", "NewExpression"} and parent.get("callee") is member)
            or (
                parent_kind in _WRITE_PARENT_KINDS
                and parent.get("left", parent.get("argument")) is member
            )
            or (parent_kind == "UnaryExpression" and parent.get("operator") == "delete")
        ):
            return None
        position = _node_start(key_node)
        if position is None or not _is_flag_key(flag) or flag.lower() in _FLAG_PROPERTY_STOPWORDS:
            return None
        flag_set = _unwrapped(member.get("object"))
        provenance = resolver.flags_source(flag_set)
        if provenance is not None:
            return self._launchdarkly_result(
                flag,
                position=position,
                method="useFlags" if provenance == "react_hook_flags" else "allFlags",
                provenance=provenance,
                ast_node_type="MemberExpression",
                vendor_attributed=vendor_attributed,
            )
        object_name = terminal_name(flag_set)
        normalized_object = (
            re.sub(r"[^a-z0-9]", "", object_name.lower()) if object_name is not None else None
        )
        if normalized_object is None or normalized_object not in _FLAG_OBJECT_NAMES:
            return None
        path = static_member_path(flag_set)
        if path is not None and path[0].lower() in _FLAG_OBJECT_EXCLUDED_ROOTS:
            return None
        if normalized_object in _GENERIC_FLAG_OBJECT_NAMES and not _generic_flag_object_has_owner_evidence(path):
            return None
        if not self._read_in_condition(member, index):
            return None
        object_path = render_expression(flag_set)
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            title=f"Feature Flag: {flag[:50]}",
            description=f"Found feature flag read in a condition: {object_path}.{flag}",
            extracted_value=flag,
            value_type="feature_flag",
            line=position[0],
            column=position[1],
            ast_node_type="MemberExpression",
            tags=["flag", "flag-object-property"],
            metadata={"flag_object": object_path, "flag_source": "object_property_read"},
        )

    @staticmethod
    def _read_in_condition(member: dict[str, Any], index: _StructuralFlagIndex) -> bool:
        """`flags.x`, `!flags.x`, `flags.x.enabled`, `flags.x === "on"` consumed as a condition."""
        current: dict[str, Any] = member
        parent = index.parent_of(current)
        if parent is not None and parent.get("type") == "MemberExpression" and parent.get("object") is current:
            state = _member_key(parent)
            if state is None or state[0].lower() not in _FLAG_STATE_MEMBERS:
                return False
            current = parent
            parent = index.parent_of(current)
        if (
            parent is not None
            and parent.get("type") == "BinaryExpression"
            and parent.get("operator") in _EQUALITY_OPERATORS
        ):
            other = parent.get("right") if parent.get("left") is current else parent.get("left")
            other = _unwrapped(other)
            if isinstance(other, dict) and (
                _literal_string(other) is not None
                or (
                    other.get("type") == "Literal"
                    and "regex" not in other
                    and (other.get("value") is None or isinstance(other.get("value"), (bool, int, float)))
                )
            ):
                current = parent
        return in_boolean_context(current, index.parent_of)


class _HookBindingResolver:
    """Resolve LaunchDarkly hook / client bindings (`useLDClient()`, `useFlags()`,
    `client.allFlags()`, `initialize(...)` clients and aliased LD imports).

    Binding lookups use the cached source-authenticated syntax index only for identifiers whose
    name is declared from such a call or imported / required from an LD package, and never spend
    its shared work budget (later detectors reuse the same cached index).
    """

    def __init__(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        index: _StructuralFlagIndex,
    ) -> None:
        self._ir = ir
        self._context = context
        self._syntax: SourceSyntax | None = None
        self._loaded = False
        # Local names bound by an import / require of an LD package (a syntactic prefilter only:
        # every use is proven against its scope binding in `_ld_import_name`) (R3-03).
        self._ld_import_locals: frozenset[str] = frozenset(
            name for node in index.nodes for name in self._ld_import_local_names(node)
        )
        # Names declared from a hook / allFlags() / client call: the only identifiers worth resolving.
        self._hook_names: frozenset[str] = frozenset(
            node["id"]["name"]
            for node in index.nodes
            if node.get("type") == "VariableDeclarator"
            and isinstance(node.get("id"), dict)
            and node["id"].get("type") == "Identifier"
            and isinstance(node["id"].get("name"), str)
            and self._hook_kind(node.get("init")) is not None
        )

    @staticmethod
    def _ld_import_local_names(node: dict[str, Any]) -> tuple[str, ...]:
        """Local names an LD `import` declaration or `require(...)` declarator binds."""
        kind = node.get("type")
        if kind == "ImportDeclaration" and _is_launchdarkly_module_specifier(node.get("source")):
            return tuple(
                spec["local"]["name"]
                for spec in node.get("specifiers") or ()
                if isinstance(spec, dict)
                and isinstance(spec.get("local"), dict)
                and isinstance(spec["local"].get("name"), str)
            )
        if kind != "VariableDeclarator" or not _is_launchdarkly_require(node.get("init")):
            return ()
        target = node.get("id")
        if not isinstance(target, dict):
            return ()
        if target.get("type") == "Identifier" and isinstance(target.get("name"), str):
            return (target["name"],)
        if target.get("type") != "ObjectPattern":
            return ()
        return tuple(
            prop["value"]["name"]
            for prop in target.get("properties") or ()
            if isinstance(prop, dict)
            and prop.get("type") == "Property"
            and not prop.get("computed")
            and isinstance(prop.get("value"), dict)
            and prop["value"].get("type") == "Identifier"
            and isinstance(prop["value"].get("name"), str)
        )

    def _hook_kind(self, node: Any) -> str | None:
        """`client` for useLDClient(), `initialize_client` for an LD-shaped `initialize(...)` call,
        and `react_hook_flags` / `all_flags` for flag-set producers.

        An `initialize` reached through an LD import is not a syntactic client here: the semantic
        layer verifies those reads (`verified_sdk_locations`) and also proves that the client is
        never mutated or escaped, which a syntactic duplicate would bypass.
        """
        call = _unwrapped(node)
        if not isinstance(call, dict) or call.get("type") != "CallExpression":
            return None
        if launchdarkly_initialize_client_side_id(call) is not None:
            return "initialize_client"
        if call.get("arguments"):
            return None
        callee = _unwrapped(call.get("callee"))
        name = terminal_name(callee)
        if name is None:
            return None
        lowered = name.lower()
        imported = self._ld_import_name(callee)
        if lowered == _LD_CLIENT_HOOK or imported == _LD_CLIENT_HOOK:
            return "client"
        if lowered == _LD_FLAGS_HOOK or imported == _LD_FLAGS_HOOK:
            return "react_hook_flags"
        if lowered == _LD_ALL_FLAGS_METHOD and isinstance(callee, dict) and callee.get("type") == "MemberExpression":
            return "all_flags"
        return None

    def _resolve_binding(
        self,
        identifier: dict[str, Any],
    ) -> tuple[SourceSyntax, SyntaxScope, str] | None:
        """The syntax view, binding scope and name of an identifier bound once and never written."""
        name = identifier.get("name")
        if not isinstance(name, str):
            return None
        if not self._loaded:
            self._loaded = True
            from bundleInspector.rules.source_syntax import source_syntax

            self._syntax = source_syntax(self._ir, self._context)
        syntax = self._syntax
        if syntax is None or syntax.dynamic_scope or id(identifier) not in syntax.scopes:
            return None
        from bundleInspector.rules.source_syntax import SyntaxBudgetExceeded

        try:
            owner = syntax.scopes[id(identifier)].owner(name)
        except SyntaxBudgetExceeded:
            return None
        definitions = owner.bindings.get(name) or [] if owner is not None else []
        if owner is None or len(definitions) != 1 or (id(owner), name) in syntax.writes:
            return None
        return syntax, owner, name

    def _ld_import_name(self, identifier: Any) -> str | None:
        """The lowercased export an identifier is bound to from an LD package, else None.

        `*` stands for a namespace import or a whole `require(...)`, `default` for a default
        import. Proven on the identifier's own scope binding, so a shadowing parameter with the
        same minified name is never an LD import.
        """
        if (
            not isinstance(identifier, dict)
            or identifier.get("type") != "Identifier"
            or identifier.get("name") not in self._ld_import_locals
        ):
            return None
        resolved = self._resolve_binding(identifier)
        if resolved is None:
            return None
        syntax, owner, name = resolved
        imported = syntax.import_sources.get((id(owner), name))
        if imported is not None:
            module, export = imported
            if not _is_launchdarkly_module_specifier({"type": "Literal", "value": module}):
                return None
            return export.lower()
        source = syntax.pattern_sources.get((id(owner), name))
        if source is not None:
            key = syntax.destructured_keys.get((id(owner), name))
            return key.lower() if isinstance(key, str) and _is_launchdarkly_require(source) else None
        definitions = owner.bindings.get(name) or []
        return "*" if definitions and _is_launchdarkly_require(definitions[0]) else None

    def _initializer(self, identifier: dict[str, Any]) -> Any:
        name = identifier.get("name")
        if not isinstance(name, str) or name not in self._hook_names:
            return None
        resolved = self._resolve_binding(identifier)
        if resolved is None:
            return None
        _syntax, owner, name = resolved
        value = (owner.bindings.get(name) or [None])[0]
        value_range, use_range = (value or {}).get("range"), identifier.get("range")
        if (
            isinstance(value_range, (list, tuple))
            and isinstance(use_range, (list, tuple))
            and value_range
            and use_range
            and value_range[0] > use_range[0]
        ):
            return None  # no forward reference
        return value

    _CLIENT_PROVENANCE = {
        "client": "react_hook_client",
        "initialize_client": "initialize_shape_client",
    }

    def tracked_client(self, receiver: Any) -> str | None:
        """Provenance when the receiver of `variation` is a LaunchDarkly client."""
        receiver = _unwrapped(receiver)
        name = terminal_name(receiver)
        if name is not None and re.sub(r"[^a-z0-9]", "", name.lower()) in _LD_CLIENT_NAMES:
            return "client_name"
        provenance = self._CLIENT_PROVENANCE.get(self._hook_kind(receiver) or "")
        if provenance is not None:
            return provenance
        if isinstance(receiver, dict) and receiver.get("type") == "Identifier":
            return self._CLIENT_PROVENANCE.get(self._hook_kind(self._initializer(receiver)) or "")
        return None

    def flags_source(self, node: Any) -> str | None:
        """Provenance when `node` evaluates to a LaunchDarkly flag set."""
        node = _unwrapped(node)
        kind = self._hook_kind(node)
        if kind in {"react_hook_flags", "all_flags"}:
            return kind
        if isinstance(node, dict) and node.get("type") == "Identifier":
            bound = self._hook_kind(self._initializer(node))
            if bound in {"react_hook_flags", "all_flags"}:
                return bound
        return None
