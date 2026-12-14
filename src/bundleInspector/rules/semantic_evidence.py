"""Bounded, occurrence-scoped semantic evidence for cross-rule precision.

The public evidence objects retain only coordinates and one-way digests. Raw literals and decoded
values exist only while this module proves one occurrence and are never attached to findings or
analysis metadata.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import parse_qsl

from bundleInspector.core.semantic_sarg import (
    AnalyzerAuthoritySnapshot,
    AnalyzerCompletionState,
    SargMaterialization,
    materialize_analyzer_evidence,
)
from bundleInspector.core.url_utils import safe_urlsplit as urlsplit
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_SOURCE_SHA256_METADATA_KEY,
    authoritative_ast_source_coordinate_space,
    slice_decoded_source_spans,
)
from bundleInspector.parser.static_intrinsics import decode_browser_atob
from bundleInspector.reporter.redaction import (
    credential_slot_for_name,
    redact_text,
    redact_url_query_values,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.eval_consumption import qualified_eval_consumptions
from bundleInspector.rules.eval_projection import (
    EvalAtobProjectionV1,
    EvalProjectionSnapshot,
    OuterLiteralSliceV1,
    _registered_eval_snapshot,
)
from bundleInspector.rules.string_ops import js_array_index
from bundleInspector.storage.models import (
    Category,
    DecodedSourceSpan,
    Evidence,
    Finding,
    FindingSourceProtectionInterval,
    IntermediateRepresentation,
)

if TYPE_CHECKING:
    from bundleInspector.rules.source_syntax import SourceSyntax

MAX_SEMANTIC_AST_NODES = 100_000
MAX_SEMANTIC_EVAL_SOURCE_LENGTH = 100_000
MAX_SEMANTIC_RESOLVE_DEPTH = 48
MAX_SEMANTIC_CALL_DEPTH = 16
MAX_SEMANTIC_PARAMETER_CONTEXTS = 4_096
MAX_SEMANTIC_WRITES_PER_TARGET = 4_096
MAX_SEMANTIC_EVIDENCE = 4_096
MAX_SEMANTIC_PUBLIC_FACTS = 4_096
MAX_SEMANTIC_SUBJECT_LENGTH = 16_384
MAX_SEMANTIC_RELATION_WORK = 2_000_000


class SafeStringRole(str, Enum):
    """AST-proven public roles that cannot own a secret value at that occurrence."""

    HTTP_TARGET_PATH = "http_target_path"
    QUERY_PARAMETER_NAME = "query_parameter_name"
    ENUM_OR_STATUS_VALUE = "enum_or_status_value"
    CRYPTO_ALPHABET = "crypto_alphabet"
    BABEL_INSTANCE_FIELD_NAME = "babel_instance_field_name"
    BROWSER_API_NAME = "browser_api_name"
    MODULE_SPECIFIER = "module_specifier"
    SDK_CLIENT_SIDE_ID = "sdk_client_side_id"


_SAFE_HTTP_METHODS = frozenset({"delete", "get", "head", "options", "patch", "post", "put"})
_SAFE_HTTP_FUNCTIONS = frozenset({"ajax", "axios", "fetch", "request"})
_SAFE_HTTP_RECEIVER_NAMES = frozenset(
    {
        "api",
        "client",
        "http",
        "httpclient",
        "https",
        "network",
        "request",
        "requester",
        "rest",
        "restclient",
        "transport",
    }
)
_SAFE_QUERY_PARAMETER_METHODS = frozenset(
    {
        "addqueryparam",
        "addqueryparameter",
        "queryparam",
        "queryparameter",
        "setqueryparam",
        "setqueryparameter",
        "withqueryparam",
        "withqueryparameter",
    }
)
_SAFE_STATUS_WORDS = frozenset(
    {
        "action",
        "enum",
        "event",
        "filter",
        "kind",
        "mode",
        "phase",
        "reason",
        "result",
        "stage",
        "state",
        "status",
        "type",
    }
)
_SAFE_HEX_ALPHABETS = frozenset({"0123456789ABCDEF", "0123456789abcdef"})
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_SAFE_ENUM_CONSTANT = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_SAFE_SEPARATED_STATUS = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9]*)(?:[_:.-][A-Za-z0-9]+)+$"
)


def _safe_literal_key(node: Any) -> tuple[int, int, str] | None:
    if not isinstance(node, dict) or node.get("type") != "Literal":
        return None
    value = node.get("value")
    start = (node.get("loc") or {}).get("start")
    if not isinstance(value, str) or not isinstance(start, dict):
        return None
    line = start.get("line")
    column = start.get("column")
    if type(line) is not int or line <= 0 or type(column) is not int or column < 0:
        return None
    return line, column, value


def _safe_static_path(node: Any) -> tuple[str, ...]:
    if not isinstance(node, dict):
        return ()
    node_type = node.get("type")
    if node_type == "Identifier":
        name = node.get("name")
        return (name,) if isinstance(name, str) and name else ()
    if node_type == "ThisExpression":
        return ("this",)
    if node_type in {"ChainExpression", "TSNonNullExpression"}:
        return _safe_static_path(node.get("expression"))
    if node_type == "SequenceExpression":
        expressions = node.get("expressions")
        return _safe_static_path(expressions[-1]) if isinstance(expressions, list) and expressions else ()
    if node_type != "MemberExpression":
        return ()
    owner = _safe_static_path(node.get("object"))
    prop = node.get("property")
    if not owner or not isinstance(prop, dict):
        return ()
    if not node.get("computed") and prop.get("type") == "Identifier":
        name = prop.get("name")
    elif prop.get("type") == "Literal" and isinstance(prop.get("value"), str):
        name = prop.get("value")
    else:
        return ()
    return (*owner, name) if isinstance(name, str) and name else ()


def _safe_name_words(name: str) -> tuple[str, ...]:
    separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return tuple(word.casefold() for word in re.split(r"[^A-Za-z0-9]+", separated) if word)


def _safe_is_credential_name(name: str | None) -> bool:
    return bool(
        isinstance(name, str)
        and name
        and credential_slot_for_name(name, location="property") is not None
    )


def _safe_is_status_name(name: str | None) -> bool:
    if not isinstance(name, str) or not name or _safe_is_credential_name(name):
        return False
    return bool(set(_safe_name_words(name)) & _SAFE_STATUS_WORDS)


def _safe_property_name(node: Any) -> str | None:
    if not isinstance(node, dict):
        return None
    if node.get("type") == "Identifier":
        name = node.get("name")
        return name if isinstance(name, str) else None
    value = node.get("value")
    if node.get("type") == "Literal" and isinstance(value, str):
        return value
    return None


def _safe_is_http_target(value: str) -> bool:
    if re.match(r"^https?://[^\s]+$", value, re.IGNORECASE):
        return True
    if not value or any(character.isspace() for character in value):
        return False
    if value.startswith(("javascript:", "data:")):
        return False
    return "/" in value and not value.startswith(("./../", "../"))


def _safe_is_http_base_expression(node: Any) -> bool:
    path = _safe_static_path(node)
    if not path:
        return False
    words = set(_safe_name_words(path[-1]))
    compact = "".join(_safe_name_words(path[-1]))
    return bool(
        words & {"api", "base", "endpoint", "host", "origin", "url"}
        or compact.endswith(("apiurl", "baseurl", "endpointurl", "serviceurl"))
    )


def _safe_http_target_argument(call: dict[str, Any]) -> dict[str, Any] | None:
    arguments = call.get("arguments")
    path = _safe_static_path(call.get("callee"))
    if not isinstance(arguments, list) or not arguments or not path:
        return None
    terminal = path[-1].casefold()
    receiver_words = {
        word
        for component in path[:-1]
        for word in _safe_name_words(component)
    }
    candidate: Any = None
    if terminal in _SAFE_HTTP_FUNCTIONS:
        candidate = arguments[0]
    elif terminal in _SAFE_HTTP_METHODS and len(path) > 1 and (
        receiver_words & _SAFE_HTTP_RECEIVER_NAMES
        or any(component.casefold().endswith(("apiclient", "httpclient", "restclient")) for component in path[:-1])
    ):
        candidate = arguments[0]
    elif (
        terminal in _SAFE_HTTP_METHODS
        and len(path) == 1
        and len(arguments) >= 2
        and _safe_is_http_base_expression(arguments[0])
    ):
        candidate = arguments[1]
    key = _safe_literal_key(candidate)
    return candidate if key is not None and _safe_is_http_target(key[2]) else None


def _safe_is_void_zero(node: Any) -> bool:
    return bool(
        isinstance(node, dict)
        and node.get("type") == "UnaryExpression"
        and node.get("operator") == "void"
        and isinstance(node.get("argument"), dict)
        and node["argument"].get("type") == "Literal"
        and node["argument"].get("value") == 0
    )


def _safe_looks_like_enum_table(properties: list[Any]) -> bool:
    if len(properties) < 2:
        return False
    for prop in properties:
        if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed"):
            return False
        key_name = _safe_property_name(prop.get("key"))
        literal_key = _safe_literal_key(prop.get("value"))
        if (
            not key_name
            or _SAFE_ENUM_CONSTANT.fullmatch(key_name) is None
            or literal_key is None
            or (
                _SAFE_ENUM_CONSTANT.fullmatch(literal_key[2]) is None
                and _SAFE_SEPARATED_STATUS.fullmatch(literal_key[2]) is None
            )
        ):
            return False
    return True


_BROWSER_HOSTS = ("window", "self", "globalThis")
_BROWSER_NAME = re.compile(r"[\w$.:-]+", re.ASCII)
# Accept structural selectors and HTML names. Selectors comparing arbitrary values can carry secrets.
_BROWSER_SELECTOR = re.compile(r"[\w.#:\-\[\], >+~]+", re.ASCII)
_NAMED_ELEMENT_SELECTOR = re.compile(
    r"""[\w.-]*\[(?:name|id|class)=(?P<quote>["'])(?:[A-Za-z][\w-]{0,127})(?P=quote)\]""",
    re.ASCII,
)
# CommonJS module loader: its first argument names a module (`node:stream/promises`,
# `@scope/pkg/sub`, `./util.js`), never credential material. Query strings (`?`, `=`, `&`) and
# scheme URLs (`//`) are not accepted, so a URL that may carry a token never gets this role.
_MODULE_SPECIFIER_CALLEES = frozenset({("require",), ("require", "resolve")})
_MODULE_SPECIFIER = re.compile(r"[\w$.@:/~+-]{1,512}", re.ASCII)


def _is_module_specifier(value: str) -> bool:
    return _MODULE_SPECIFIER.fullmatch(value) is not None and "//" not in value


# LaunchDarkly client-side SDK: `initialize(<client-side ID>, <context>[, <options>])`. The
# client-side ID (24 lowercase hex) is public by design (it is embedded in every browser app that
# uses the SDK; the secret credentials are the `sdk-` SDK key and the `mob-` mobile key). The
# second argument is an LD evaluation context / user object (`key`, `kind` or `anonymous`), which
# keeps a bundler-renamed receiver (`a.initialize`, `(0,a.initialize)`) identifiable (R3-03).
LAUNCHDARKLY_CLIENT_SIDE_ID = re.compile(r"[0-9a-f]{24}", re.ASCII)
_LAUNCHDARKLY_CONTEXT_KEYS = frozenset({"key", "kind", "anonymous"})


def _call_terminal_name(callee: Any) -> str | None:
    for _ in range(8):
        if not isinstance(callee, dict):
            return None
        kind = callee.get("type")
        if kind in {"ChainExpression", "ParenthesizedExpression"}:
            callee = callee.get("expression")
        elif kind == "SequenceExpression":
            expressions = callee.get("expressions") or []
            callee = expressions[-1] if expressions else None
        elif kind == "Identifier":
            name = callee.get("name")
            return name if isinstance(name, str) else None
        elif kind == "MemberExpression":
            prop = callee.get("property")
            if not callee.get("computed"):
                name = prop.get("name") if isinstance(prop, dict) else None
                return name if isinstance(name, str) else None
            key = _safe_literal_key(prop)
            return key[2] if key is not None else None
        else:
            return None
    return None


def launchdarkly_initialize_client_side_id(call: Any) -> dict[str, Any] | None:
    """The client-side ID literal of an LD-shaped ``initialize`` call, else None (R3-03).

    Shape: callee named ``initialize``; two or three arguments; the first a string literal of 24
    lowercase hex characters; the second an object literal with a non-computed ``key``, ``kind``
    or ``anonymous`` property (an LD context). Every other ``initialize`` call is not recognised.
    """
    if not isinstance(call, dict) or call.get("type") != "CallExpression":
        return None
    if _call_terminal_name(call.get("callee")) != "initialize":
        return None
    arguments = call.get("arguments") or []
    if not 2 <= len(arguments) <= 3:
        return None
    identifier, context = arguments[0], arguments[1]
    if not isinstance(identifier, dict):
        return None
    key = _safe_literal_key(identifier)
    if key is None or LAUNCHDARKLY_CLIENT_SIDE_ID.fullmatch(key[2]) is None:
        return None
    if not isinstance(context, dict) or context.get("type") != "ObjectExpression":
        return None
    for prop in context.get("properties") or ():
        if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed"):
            continue
        prop_key = prop.get("key")
        name = (
            prop_key.get("name")
            if isinstance(prop_key, dict) and prop_key.get("type") == "Identifier"
            else (_safe_literal_key(prop_key) or (0, 0, ""))[2]
        )
        if name in _LAUNCHDARKLY_CONTEXT_KEYS:
            return identifier
    return None


def _unhosted_browser_path(path: tuple[str, ...]) -> tuple[str, ...]:
    return path[1:] if path and path[0] in _BROWSER_HOSTS else path


def _browser_name_argument(node: dict[str, Any], path: tuple[str, ...]) -> dict | None:
    arguments = node.get("arguments") or []
    argument = arguments[0] if arguments else None
    if not path or not isinstance(argument, dict) or (key := _safe_literal_key(argument)) is None:
        return None
    path = _unhosted_browser_path(path)
    if node["type"] == "NewExpression":
        supported = path in {("Event",), ("CustomEvent",)}
    elif path in {("document", "querySelector"), ("document", "querySelectorAll")}:
        selector = key[2]
        if _BROWSER_SELECTOR.fullmatch(selector) or _NAMED_ELEMENT_SELECTOR.fullmatch(selector):
            return argument
        return None
    elif path in _MODULE_SPECIFIER_CALLEES:
        return argument if _is_module_specifier(key[2]) else None
    else:
        # `Symbol(description)` labels a symbol exactly like `Symbol.for(key)` names a registry
        # entry; both are debugging names, not credential material (FIX-C2).
        supported = path in {
            ("Symbol",), ("Symbol", "for"), ("document", "getElementById"),
            ("addEventListener",), ("removeEventListener",),
            ("document", "addEventListener"), ("document", "removeEventListener"),
        }
    return argument if supported and _BROWSER_NAME.fullmatch(key[2]) else None


def _possibly_replaced_browser_names(facts: SourceSyntax) -> set[str]:
    # A write through a local alias or a prototype can replace the same API. Include writes in
    # other functions as their runtime order relative to the candidate may be unknown.
    replaced = {
        path[-1] for owner, path in facts.reference_writes if path and (len(path) > 1 or owner == 0)
    }
    for call in facts.nodes_by_type.get("CallExpression", ()):
        callee = _safe_static_path(call.get("callee"))
        arguments = call.get("arguments") or []
        if len(arguments) < 2:
            continue
        if callee in {
            ("Object", "defineProperty"), ("Reflect", "defineProperty"),
            ("Reflect", "set"), ("Reflect", "deleteProperty"),
        }:
            key = _safe_literal_key(arguments[1])
            if key is not None:
                replaced.add(key[2])
        elif callee in {("Object", "defineProperties"), ("Object", "assign")}:
            for bag in arguments[1:]:
                if bag.get("type") == "ObjectExpression":
                    for prop in bag.get("properties") or []:
                        key_name = _safe_property_name(prop.get("key"))
                        if key_name:
                            replaced.add(key_name)
    return replaced


def collect_safe_string_roles(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    *,
    browser_name_candidate: Callable[[str], bool] | None = None,
) -> dict[tuple[int, int, str], SafeStringRole]:
    """Return fail-closed, occurrence-scoped safe roles for one source-bound AST.

    Returned values are ephemeral detector evidence. Callers must retain only aggregate counters,
    never the literal-bearing mapping itself.
    """

    root = ir.raw_ast
    source = context.source_content
    if (
        not isinstance(root, dict)
        or not source
        or context.file_hash != ir.file_hash
        or authoritative_ast_source_coordinate_space(root) is None
        or root.get(AST_SOURCE_SHA256_METADATA_KEY)
        != hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()
    ):
        return {}

    nodes: list[dict[str, Any]] = []
    seen: set[int] = set()
    pending: list[dict[str, Any]] = [root]
    while pending:
        node = pending.pop()
        node_id = id(node)
        if node_id in seen:
            continue
        seen.add(node_id)
        nodes.append(node)
        if len(nodes) > MAX_SEMANTIC_AST_NODES:
            return {}
        for field_name, value in node.items():
            if _is_parser_owned_non_source_child(node, field_name):
                continue
            if isinstance(value, dict) and isinstance(value.get("type"), str):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(
                    item for item in value if isinstance(item, dict) and isinstance(item.get("type"), str)
                )

    roles: dict[tuple[int, int, str], SafeStringRole] = {}
    browser_names: list[tuple[dict, dict, tuple[str, ...]]] = []

    def mark(node: Any, role: SafeStringRole) -> None:
        key = _safe_literal_key(node)
        if key is not None:
            roles.setdefault(key, role)

    indexed_identifiers = {
        path[0]
        for node in nodes
        if node.get("type") == "MemberExpression" and node.get("computed")
        for path in (_safe_static_path(node.get("object")),)
        if len(path) == 1
    }

    for node in nodes:
        node_type = node.get("type")

        if node_type in {"CallExpression", "NewExpression"}:
            arguments = node.get("arguments")
            callee = node.get("callee")
            callee_path = _safe_static_path(callee)
            browser_name = _browser_name_argument(node, callee_path)
            if browser_name is not None and (
                browser_name_candidate is None or browser_name_candidate(browser_name["value"])
            ):
                browser_names.append((node, browser_name, callee_path))
            if node_type == "NewExpression":
                continue
            # The public client-side ID of an LD-shaped `initialize(...)` call (R3-03): the
            # argument shape is the proof, so no receiver binding needs to be proven stable.
            mark(launchdarkly_initialize_client_side_id(node), SafeStringRole.SDK_CLIENT_SIDE_ID)
            terminal = callee_path[-1] if callee_path else ""
            if not terminal and isinstance(callee, dict) and callee.get("type") == "MemberExpression":
                terminal = _safe_property_name(callee.get("property")) or ""

            http_target = _safe_http_target_argument(node)
            if http_target is not None:
                mark(http_target, SafeStringRole.HTTP_TARGET_PATH)

            normalized_terminal = re.sub(r"[^a-z]", "", terminal.casefold())
            if (
                normalized_terminal in _SAFE_QUERY_PARAMETER_METHODS
                and isinstance(arguments, list)
                and arguments
            ):
                mark(arguments[0], SafeStringRole.QUERY_PARAMETER_NAME)

            if (
                terminal.casefold() == "split"
                and isinstance(arguments, list)
                and len(arguments) == 1
                and (separator_key := _safe_literal_key(arguments[0])) is not None
                and separator_key[2] == ""
                and isinstance(callee, dict)
            ):
                alphabet_node = callee.get("object")
                alphabet_key = _safe_literal_key(alphabet_node)
                if alphabet_key is not None and alphabet_key[2] in _SAFE_HEX_ALPHABETS:
                    mark(alphabet_node, SafeStringRole.CRYPTO_ALPHABET)

            if isinstance(arguments, list) and len(arguments) == 3:
                receiver, field_name, initial_value = arguments
                field_key = _safe_literal_key(field_name)
                helper_name = terminal.lstrip("_").casefold()
                is_babel_shape = bool(
                    isinstance(receiver, dict)
                    and receiver.get("type") == "ThisExpression"
                    and field_key is not None
                    and _SAFE_IDENTIFIER.fullmatch(field_key[2]) is not None
                    and _safe_is_void_zero(initial_value)
                    and (
                        helper_name == "defineproperty"
                        or (
                            field_key[2].startswith(("_", "$"))
                            and bool(callee_path)
                        )
                    )
                )
                if is_babel_shape:
                    mark(field_name, SafeStringRole.BABEL_INSTANCE_FIELD_NAME)

        elif node_type == "VariableDeclarator":
            identifier = node.get("id")
            name = identifier.get("name") if isinstance(identifier, dict) else None
            init = node.get("init")
            literal_key = _safe_literal_key(init)
            if (
                isinstance(name, str)
                and literal_key is not None
                and literal_key[2] in _SAFE_HEX_ALPHABETS
                and not _safe_is_credential_name(name)
                and (
                    name in indexed_identifiers
                    or bool(set(_safe_name_words(name)) & {"alphabet", "char", "digit", "hex", "radix", "table"})
                )
            ):
                mark(init, SafeStringRole.CRYPTO_ALPHABET)

            if isinstance(init, dict) and init.get("type") == "ObjectExpression":
                properties = init.get("properties")
                if not isinstance(properties, list) or _safe_is_credential_name(name):
                    continue
                table_is_enum = _safe_is_status_name(name) or _safe_looks_like_enum_table(properties)
                for prop in properties:
                    if not isinstance(prop, dict) or prop.get("type") != "Property":
                        continue
                    property_name = _safe_property_name(prop.get("key"))
                    if _safe_is_credential_name(property_name):
                        continue
                    if table_is_enum or _safe_is_status_name(property_name):
                        mark(prop.get("value"), SafeStringRole.ENUM_OR_STATUS_VALUE)

        elif node_type == "BinaryExpression" and node.get("operator") in {"==", "===", "!=", "!=="}:
            left = node.get("left")
            right = node.get("right")
            left_path = _safe_static_path(left)
            right_path = _safe_static_path(right)
            if _safe_literal_key(left) is not None and right_path and _safe_is_status_name(right_path[-1]):
                mark(left, SafeStringRole.ENUM_OR_STATUS_VALUE)
            if _safe_literal_key(right) is not None and left_path and _safe_is_status_name(left_path[-1]):
                mark(right, SafeStringRole.ENUM_OR_STATUS_VALUE)

        elif node_type == "SwitchStatement":
            discriminant_path = _safe_static_path(node.get("discriminant"))
            if discriminant_path and _safe_is_status_name(discriminant_path[-1]):
                for case in node.get("cases") or []:
                    if isinstance(case, dict):
                        mark(case.get("test"), SafeStringRole.ENUM_OR_STATUS_VALUE)

        elif node_type == "AssignmentExpression":
            left = node.get("left")
            left_path = _safe_static_path(left)
            if (
                len(left_path) >= 2
                and _safe_is_status_name(left_path[-2])
                and not _safe_is_credential_name(left_path[-1])
            ):
                mark(node.get("right"), SafeStringRole.ENUM_OR_STATUS_VALUE)

        elif node_type == "MemberExpression" and node.get("computed"):
            owner_path = _safe_static_path(node.get("object"))
            property_key = _safe_literal_key(node.get("property"))
            if (
                owner_path
                and _safe_is_status_name(owner_path[-1])
                and property_key is not None
                and not _safe_is_credential_name(property_key[2])
            ):
                mark(node.get("property"), SafeStringRole.ENUM_OR_STATUS_VALUE)

        elif node_type == "TSEnumDeclaration":
            enum_id = node.get("id")
            enum_name = enum_id.get("name") if isinstance(enum_id, dict) else None
            if _safe_is_credential_name(enum_name):
                continue
            for member in node.get("members") or []:
                if not isinstance(member, dict):
                    continue
                member_name = _safe_property_name(member.get("id"))
                if not _safe_is_credential_name(member_name):
                    mark(member.get("initializer"), SafeStringRole.ENUM_OR_STATUS_VALUE)

    if browser_names:
        from bundleInspector.rules.source_syntax import SyntaxBudgetExceeded, source_syntax

        facts = source_syntax(ir, context)
        if facts is None or facts.root is not root or facts.dynamic_scope:
            return roles
        replaced = _possibly_replaced_browser_names(facts)
        analyzer = _SemanticEvidenceAnalyzer(
            findings=[], ir=ir, source_content=source,
            analysis_file_hash=context.file_hash, analysis_metadata=None,
        )
        if analyzer.prepare():
            for call, literal, path in browser_names:
                callee = call["callee"]
                try:
                    scope = facts.scopes.get(id(callee))
                    if (
                        scope is None or scope.owner(path[0]) is not None
                        or replaced.intersection(path) or facts.has_direct_write(callee)
                    ):
                        continue
                except SyntaxBudgetExceeded:
                    break
                if analyzer.stable_browser_name_call(call, path):
                    mark(
                        literal,
                        SafeStringRole.MODULE_SPECIFIER
                        if _unhosted_browser_path(path) in _MODULE_SPECIFIER_CALLEES
                        else SafeStringRole.BROWSER_API_NAME,
                    )
    return roles

_DecodedSourceSpanProjection = tuple[int, int, int, int, str, str]
_AtobSourceOriginKey = tuple[
    str,
    str,
    frozenset[tuple[int, int, str]],
    tuple[_DecodedSourceSpanProjection, ...],
]
_AtobTransformedOriginKey = tuple[_AtobSourceOriginKey, str]


def _exact_literal_key_collection(
    candidate: Any,
    *,
    attribute: str,
    allow_empty: bool,
    spend: Callable[[], bool],
) -> frozenset[tuple[int, int, str]] | None:
    raw_keys = getattr(candidate, attribute, None)
    if (
        type(raw_keys) is not frozenset
        or (not allow_empty and not raw_keys)
        or len(raw_keys) > MAX_SEMANTIC_EVIDENCE
    ):
        return None
    keys: set[tuple[int, int, str]] = set()
    for key in raw_keys:
        if not spend():
            return None
        if (
            type(key) is not tuple
            or len(key) != 3
            or type(key[0]) is not int
            or key[0] <= 0
            or type(key[1]) is not int
            or key[1] < 0
            or type(key[2]) is not str
            or len(key[2]) > MAX_SEMANTIC_SUBJECT_LENGTH
        ):
            return None
        keys.add(key)
    return frozenset(keys) if len(keys) == len(raw_keys) else None


def _exact_literal_keys(
    candidate: Any,
    *,
    spend: Callable[[], bool],
) -> frozenset[tuple[int, int, str]] | None:
    return _exact_literal_key_collection(
        candidate,
        attribute="literal_keys",
        allow_empty=False,
        spend=spend,
    )


def _exact_decoded_source_span_projection(
    candidate: Any,
    *,
    value_length: int,
    source_length: int,
    spend: Callable[[], bool],
) -> (
    tuple[
        tuple[_DecodedSourceSpanProjection, ...],
        tuple[tuple[int, int], ...],
    ]
    | None
):
    spans = getattr(candidate, "decoded_source_spans", None)
    return _exact_source_span_projection(
        spans, value_length=value_length, source_length=source_length, spend=spend,
    )


def _exact_source_span_projection(
    spans: Any, *, value_length: int, source_length: int, spend: Callable[[], bool],
) -> tuple[tuple[_DecodedSourceSpanProjection, ...], tuple[tuple[int, int], ...]] | None:
    """Validate source correspondence independently of execution/candidate authority."""
    if type(spans) is not tuple or not spans or len(spans) > MAX_SEMANTIC_EVIDENCE:
        return None
    cursor = 0
    projections: list[_DecodedSourceSpanProjection] = []
    source_ranges: set[tuple[int, int]] = set()
    for span in spans:
        if not spend():
            return None
        if (
            type(span) is not DecodedSourceSpan
            or type(span.value_start) is not int
            or type(span.value_end) is not int
            or type(span.source_start) is not int
            or type(span.source_end) is not int
            or type(span.kind) is not str
            or type(span.mode) is not str
            or span.value_start != cursor
            or not (cursor < span.value_end <= value_length)
            or not (0 <= span.source_start < span.source_end <= source_length)
            or span.kind not in {"identity", "escape"}
            or span.mode not in {"string", "template"}
        ):
            return None
        projection = (
            span.value_start,
            span.value_end,
            span.source_start,
            span.source_end,
            span.kind,
            span.mode,
        )
        projections.append(projection)
        source_ranges.add((span.source_start, span.source_end))
        cursor = span.value_end
    if cursor != value_length or not source_ranges:
        return None
    return tuple(projections), tuple(sorted(source_ranges))


def _exact_atob_origin(
    candidate: Any,
    *,
    expected_file_hash: str,
    source_length: int,
    spend: Callable[[], bool],
) -> (
    tuple[
        frozenset[tuple[int, int, str]],
        tuple[tuple[int, int], ...],
        _AtobTransformedOriginKey,
    ]
    | None
):
    from bundleInspector.rules.detectors.public_config import StaticAtobCandidate

    encoded_value = getattr(candidate, "encoded_value", None)
    decoded_value = getattr(candidate, "decoded_value", None)
    source_file_hash = getattr(candidate, "source_file_hash", None)
    if (
        type(candidate) is not StaticAtobCandidate
        or type(encoded_value) is not str
        or not encoded_value
        or len(encoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        or type(decoded_value) is not str
        or len(decoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        or type(source_file_hash) is not str
        or source_file_hash != expected_file_hash
    ):
        return None
    literal_keys = _exact_literal_keys(candidate, spend=spend)
    span_projection = _exact_decoded_source_span_projection(
        candidate,
        value_length=len(encoded_value),
        source_length=source_length,
        spend=spend,
    )
    if literal_keys is None or span_projection is None:
        return None
    decoded_spans, source_ranges = span_projection
    source_origin: _AtobSourceOriginKey = (
        expected_file_hash,
        encoded_value,
        literal_keys,
        decoded_spans,
    )
    return literal_keys, source_ranges, (source_origin, decoded_value)


def _exact_decoded_provenance_matches(
    finding: Finding,
    candidate: Any,
    *,
    expected_file_hash: str,
    source_length: int,
    spend: Callable[[], bool],
) -> bool:
    from bundleInspector.rules.detectors.public_config import (
        StaticAtobCandidate,
        StaticStringCandidate,
    )

    if (
        type(finding) is not Finding
        or type(finding.evidence) is not Evidence
        or type(finding.metadata) is not dict
        or type(finding.extracted_value) is not str
        or not finding.extracted_value
        or len(finding.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        or type(finding.evidence.file_hash) is not str
        or finding.evidence.file_hash != expected_file_hash
        or type(candidate) not in {StaticAtobCandidate, StaticStringCandidate}
        or type(getattr(candidate, "source_file_hash", None)) is not str
        or getattr(candidate, "source_file_hash", None) != expected_file_hash
    ):
        return False
    return _exact_decoded_provenance_payload_matches(
        finding, getattr(candidate, "decoded_source_spans", None),
        expected_file_hash=expected_file_hash, source_length=source_length, spend=spend,
    )


def _exact_decoded_provenance_payload_matches(
    finding: Finding, expected_spans: Any, *, expected_file_hash: str,
    source_length: int, spend: Callable[[], bool],
) -> bool:
    """Check a finding's payload after the caller authenticates its private origin."""
    if (
        type(finding) is not Finding or type(finding.evidence) is not Evidence
        or type(finding.metadata) is not dict or type(finding.extracted_value) is not str
        or not finding.extracted_value or len(finding.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        or finding.evidence.file_hash != expected_file_hash
    ):
        return False
    metadata = finding.metadata
    provenance = metadata.get("decoded_source_provenance")
    if (
        type(provenance) is not dict
        or set(provenance)
        != {
            "version",
            "coordinate_space",
            "file_hash",
            "value_start",
            "value_end",
            "source_spans",
        }
        or type(provenance.get("version")) is not int
        or provenance.get("version") != 1
        or type(provenance.get("coordinate_space")) is not str
        or provenance.get("coordinate_space") != "unicode_code_point"
        or type(provenance.get("file_hash")) is not str
        or provenance.get("file_hash") != expected_file_hash
        or type(provenance.get("value_start")) is not int
        or provenance.get("value_start") != 0
        or type(provenance.get("value_end")) is not int
        or provenance.get("value_end") != len(finding.extracted_value)
        or type(expected_spans) is not tuple
    ):
        return False
    raw_spans = provenance.get("source_spans")
    if type(raw_spans) is not list or not raw_spans or len(raw_spans) != len(expected_spans):
        return False
    cursor = 0
    for raw_span, expected_span in zip(raw_spans, expected_spans, strict=True):
        if not spend():
            return False
        if (
            type(raw_span) is not dict
            or type(expected_span) is not DecodedSourceSpan
            or set(raw_span)
            != {
                "value_start",
                "value_end",
                "source_start",
                "source_end",
                "kind",
                "mode",
            }
            or type(expected_span.value_start) is not int
            or type(expected_span.value_end) is not int
            or type(expected_span.source_start) is not int
            or type(expected_span.source_end) is not int
            or type(expected_span.kind) is not str
            or type(expected_span.mode) is not str
            or type(raw_span.get("value_start")) is not int
            or type(raw_span.get("value_end")) is not int
            or type(raw_span.get("source_start")) is not int
            or type(raw_span.get("source_end")) is not int
            or type(raw_span.get("kind")) is not str
            or type(raw_span.get("mode")) is not str
        ):
            return False
        expected_projection = {
            "value_start": expected_span.value_start,
            "value_end": expected_span.value_end,
            "source_start": expected_span.source_start,
            "source_end": expected_span.source_end,
            "kind": expected_span.kind,
            "mode": expected_span.mode,
        }
        if (
            raw_span != expected_projection
            or raw_span["value_start"] != cursor
            or not (cursor < raw_span["value_end"] <= len(finding.extracted_value))
            or not (0 <= raw_span["source_start"] < raw_span["source_end"] <= source_length)
            or raw_span["kind"] not in {"identity", "escape"}
            or raw_span["mode"] not in {"string", "template"}
        ):
            return False
        cursor = raw_span["value_end"]
    supplied_digest = metadata.get("subject_sha256")
    digest = hashlib.sha256(
        finding.extracted_value.encode("utf-8", "surrogatepass")
    ).hexdigest()
    return bool(
        cursor == len(finding.extracted_value)
        and type(metadata.get("resolved_match_start")) is int
        and metadata.get("resolved_match_start") == 0
        and type(metadata.get("resolved_match_end")) is int
        and metadata.get("resolved_match_end") == len(finding.extracted_value)
        and (
            supplied_digest is None or (type(supplied_digest) is str and supplied_digest == digest)
        )
    )


_SCOPE_TYPES = frozenset(
    {
        "Program",
        "BlockStatement",
        "CatchClause",
        "StaticBlock",
        "FunctionDeclaration",
        "FunctionExpression",
        "ArrowFunctionExpression",
    }
)
_FUNCTION_TYPES = frozenset(
    {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
)
_CONDITIONAL_PARENT_TYPES = frozenset(
    {
        "IfStatement",
        "ConditionalExpression",
        "LogicalExpression",
        "SwitchStatement",
        "SwitchCase",
        "ForStatement",
        "ForInStatement",
        "ForOfStatement",
        "WhileStatement",
        "DoWhileStatement",
        "TryStatement",
        "CatchClause",
    }
)
_ENDPOINT_TYPES = frozenset({"api_endpoint", "websocket_url"})
# EndpointDetector's tag for a lane-A request whose network global is only assumed to be
# preserved by external code (metadata `provenance_assumptions`).
_ASSUMED_PROVENANCE_TAG = "provenance-assumed"
_CONFIG_ENDPOINT_AST_TYPES = frozenset(
    {"BinaryExpression", "Literal", "StringLiteral", "TemplateLiteral"}
)
_HTTP_FIRST_ARGUMENTS = frozenset(
    {
        "fetch",
        "axios",
        "request",
        "ajax",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
    }
)
_SDK_MODULE_HINTS = {
    "launchdarkly": "launchdarkly",
    "optimizely": "optimizely",
    "@splitsoftware/splitio": "splitio",
    "splitio": "splitio",
    "configcat": "configcat",
    "unleash": "unleash",
    "flagsmith": "flagsmith",
    "growthbook": "growthbook",
}
_SDK_READ_METHODS = {
    "launchdarkly": frozenset(
        {
            "variation",
            "variationdetail",
            "boolvariation",
            "jsonvariation",
            "numbervariation",
            "stringvariation",
        }
    ),
    "splitio": frozenset({"gettreatment", "gettreatments"}),
    "configcat": frozenset({"getvalue", "getvalueasync"}),
    "optimizely": frozenset({"isfeatureenabled", "getfeatureflag", "getvariation"}),
    "unleash": frozenset({"isenabled", "getvariant"}),
    "flagsmith": frozenset({"hasfeature", "getvalue", "getflag"}),
    "growthbook": frozenset({"isfeatureenabled", "getfeaturevalue", "getfeatureflag"}),
}
_SDK_READ_METHOD_NAMES = frozenset(
    method for methods in _SDK_READ_METHODS.values() for method in methods
)
_SDK_FACTORY_METHODS = frozenset(
    {
        "initialize",
        "init",
        "getinstance",
        "createinstance",
        "setup",
        "getclient",
        "newclient",
        "createclient",
        "makeclient",
        "buildclient",
        "initclient",
        "client",
    }
)
_SDK_CALLABLE_FACTORY_NAMES = {
    "splitio": frozenset({"splitfactory"}),
}
_SDK_CHAIN_FACTORY_METHODS = {
    "splitio": frozenset({"client"}),
}
_SDK_GLOBAL_ROOTS = {
    "launchdarkly": frozenset({"launchdarkly", "ldclient"}),
    "splitio": frozenset({"splitio", "splitfactory"}),
    "configcat": frozenset({"configcat", "configcatclient"}),
    "optimizely": frozenset({"optimizely", "optimizelyclient"}),
    "unleash": frozenset({"unleash", "unleashclient"}),
    "flagsmith": frozenset({"flagsmith"}),
    "growthbook": frozenset({"growthbook"}),
}
_EXPLICIT_SECRET_TOKENS = frozenset(
    {
        "apikey",
        "api_key",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "genericsecret",
        "password",
        "passwd",
        "privatekey",
        "secret",
        "secretkey",
        "token",
        "accesskey",
        "accesstoken",
    }
)
_TOKEN_SPLIT_RE = re.compile(r"[_\-.]|(?<=[a-z0-9])(?=[A-Z])")
_UNKNOWN = object()


def _sdk_for_package_module(module: str) -> str | None:
    lowered = module.lower()
    parts = lowered.split("/")
    package_name = "/".join(parts[:2]) if lowered.startswith("@") else parts[0]
    package_scope = parts[0][1:] if lowered.startswith("@") else ""
    for hint, sdk in _SDK_MODULE_HINTS.items():
        if hint.startswith("@"):
            if package_name == hint or package_name.startswith(f"{hint}-"):
                return sdk
            continue
        if package_name == hint or package_name.startswith(f"{hint}-") or package_scope == hint:
            return sdk
    return None


def _is_parser_owned_non_source_child(parent: Mapping[str, Any], key: str) -> bool:
    return parent.get("type") == "JSXElement" and key == "securityProjections"


@dataclass(frozen=True, slots=True)
class SemanticOccurrenceIdentity:
    """Raw-free identity for one exact source occurrence."""

    file_hash: str
    source_start: int
    source_end: int
    subject_sha256: str


@dataclass(frozen=True, slots=True)
class SemanticOccurrenceEvidence:
    """One proven non-secret semantic classification."""

    semantic_class: Literal["decoded_endpoint", "credential_endpoint", "flag_sdk_key"]
    identity: SemanticOccurrenceIdentity


@dataclass(frozen=True, slots=True)
class VerifiedSDKFlagRead:
    """One ephemeral, source-authenticated SDK read used by FlagDetector."""

    line: int
    column: int
    sdk: str
    method: str
    flag_value: str
    argument_range: tuple[int, int]


@dataclass(frozen=True, slots=True)
class VerifiedFlagPropertyKey:
    """One authenticated unquoted object-property key."""

    value: str
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class VerifiedFlagStaticEvidence:
    """Atomic flag facts from one bounded semantic analysis."""

    sdk_reads: tuple[VerifiedSDKFlagRead, ...]
    lexically_bound_calls: frozenset[tuple[int, int, str]]
    property_keys: tuple[VerifiedFlagPropertyKey, ...]


@dataclass(frozen=True, slots=True)
class SemanticSecretOccurrenceDecisions:
    """Raw-free exact identities that are suppressed or protected."""

    suppressions: frozenset[SemanticOccurrenceIdentity]
    protections: frozenset[SemanticOccurrenceIdentity]
    suppressed_finding_ids: frozenset[str] = frozenset()
    protected_finding_ids: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class SemanticContextFilterDecisions:
    """One atomic, aggregate semantic decision for the context-filter query."""

    route_component_config_finding_ids: frozenset[str]
    secret_occurrence_decisions: SemanticSecretOccurrenceDecisions


@dataclass(frozen=True, slots=True)
class TrustedRouteFindingAuthority:
    """Ephemeral immutable snapshot of one actual RouteDetector catalog result."""

    finding_id: str
    rule_id: str
    category: Category
    value_type: str
    extracted_value: str
    evidence_file_url: str
    evidence_file_hash: str
    evidence_line: int
    evidence_column: int
    evidence_ast_node_type: str
    metadata_kind: str
    metadata_resolution_status: str
    metadata_raw_path: str

    def matches(self, finding: Finding) -> bool:
        metadata = finding.metadata
        return bool(
            type(metadata) is dict
            and finding.id == self.finding_id
            and finding.rule_id == self.rule_id
            and finding.category is self.category
            and finding.value_type == self.value_type
            and finding.extracted_value == self.extracted_value
            and finding.evidence.file_url == self.evidence_file_url
            and finding.evidence.file_hash == self.evidence_file_hash
            and finding.evidence.line == self.evidence_line
            and finding.evidence.column == self.evidence_column
            and finding.evidence.ast_node_type == self.evidence_ast_node_type
            and metadata.get("kind") == self.metadata_kind
            and metadata.get("resolution_status") == self.metadata_resolution_status
            and metadata.get("raw_path") == self.metadata_raw_path
        )


def capture_trusted_route_finding_authority(
    finding: Finding,
) -> TrustedRouteFindingAuthority | None:
    """Capture an eligible catalog result immediately after the real detector emits it."""

    metadata = finding.metadata
    if (
        type(metadata) is not dict
        or finding.rule_id != "route-detector"
        or finding.category is not Category.ENDPOINT
        or finding.value_type != "client_route"
        or metadata.get("kind") not in {"route_catalog", "route_enum"}
        or metadata.get("resolution_status") != "static"
        or metadata.get("raw_path") != finding.extracted_value
        or not finding.evidence.ast_node_type
    ):
        return None
    kind = metadata["kind"]
    resolution_status = metadata["resolution_status"]
    raw_path = metadata["raw_path"]
    if not all(isinstance(value, str) for value in (kind, resolution_status, raw_path)):
        return None
    return TrustedRouteFindingAuthority(
        finding_id=finding.id,
        rule_id=finding.rule_id,
        category=finding.category,
        value_type=finding.value_type,
        extracted_value=finding.extracted_value,
        evidence_file_url=finding.evidence.file_url,
        evidence_file_hash=finding.evidence.file_hash,
        evidence_line=finding.evidence.line,
        evidence_column=finding.evidence.column,
        evidence_ast_node_type=finding.evidence.ast_node_type,
        metadata_kind=kind,
        metadata_resolution_status=resolution_status,
        metadata_raw_path=raw_path,
    )


_TrustedEndpointInterval = tuple[int, str, str, int, int]
_TrustedEndpointArgumentSource = tuple[int, int, int, int]
_TrustedEndpointProjection = tuple[
    str,
    str,
    Category,
    str,
    str,
    str,
    str,
    int,
    int,
    str,
    str,
    tuple[tuple[int, int], ...],
    tuple[_TrustedEndpointInterval, ...],
    tuple[_TrustedEndpointArgumentSource, ...],
]


def _trusted_endpoint_argument_sources(value: Any) -> tuple[_TrustedEndpointArgumentSource, ...] | None:
    if type(value) not in {list, tuple} or len(value) > MAX_SEMANTIC_EVIDENCE:
        return None
    sources: list[_TrustedEndpointArgumentSource] = []
    for row in value:
        if (
            type(row) not in {list, tuple} or len(row) != 4
            or any(type(part) is not int for part in row)
            or row[0] <= 0 or row[1] < 0 or not 0 <= row[2] < row[3]
        ):
            return None
        sources.append((row[0], row[1], row[2], row[3]))
    canonical = tuple(sources)
    return canonical if canonical == tuple(sorted(set(canonical))) else None


def _trusted_endpoint_call_sites(finding: Finding) -> tuple[tuple[int, int], ...] | None:
    metadata = finding.metadata
    if type(metadata) is not dict:
        return None
    if finding.value_type == "websocket_url":
        return () if "call_sites" not in metadata else None
    raw_sites = metadata.get("call_sites")
    if type(raw_sites) is not list or not raw_sites or len(raw_sites) > MAX_SEMANTIC_EVIDENCE:
        return None
    sites: list[tuple[int, int]] = []
    for raw_site in raw_sites:
        if (
            type(raw_site) is not tuple
            or len(raw_site) != 2
            or type(raw_site[0]) is not int
            or type(raw_site[1]) is not int
            or raw_site[0] <= 0
            or raw_site[1] < 0
        ):
            return None
        sites.append(raw_site)
    canonical = tuple(sites)
    primary = (finding.evidence.line, finding.evidence.column)
    if canonical != tuple(sorted(set(canonical))) or primary not in canonical:
        return None
    return canonical


def _trusted_endpoint_source_intervals(
    finding: Finding,
) -> tuple[_TrustedEndpointInterval, ...] | None:
    raw_intervals = finding.source_protection_intervals
    if type(raw_intervals) is not tuple or len(raw_intervals) > MAX_SEMANTIC_EVIDENCE:
        return None
    intervals: list[_TrustedEndpointInterval] = []
    for interval in tuple.__iter__(raw_intervals):
        if (
            type(interval) is not FindingSourceProtectionInterval
            or type(interval.version) is not int
            or interval.version != 1
            or type(interval.coordinate_space) is not str
            or interval.coordinate_space != "unicode_code_point"
            or type(interval.file_hash) is not str
            or interval.file_hash != finding.evidence.file_hash
            or type(interval.codepoint_start) is not int
            or type(interval.codepoint_end) is not int
            or not (0 <= interval.codepoint_start < interval.codepoint_end)
        ):
            return None
        intervals.append(
            (
                interval.version,
                interval.coordinate_space,
                interval.file_hash,
                interval.codepoint_start,
                interval.codepoint_end,
            )
        )
    canonical = tuple(intervals)
    return canonical if canonical == tuple(sorted(set(canonical))) else None


def _trusted_endpoint_finding_projection(finding: Finding) -> _TrustedEndpointProjection | None:
    if type(finding) is not Finding or type(finding.evidence) is not Evidence:
        return None
    metadata = finding.metadata
    evidence = finding.evidence
    expected_node_type = {
        "api_endpoint": "CallExpression",
        "websocket_url": "NewExpression",
    }.get(finding.value_type)
    if (
        type(metadata) is not dict
        or type(finding.id) is not str
        or not finding.id
        or type(finding.rule_id) is not str
        or finding.rule_id != "endpoint-detector"
        or finding.category is not Category.ENDPOINT
        or type(finding.value_type) is not str
        or expected_node_type is None
        or type(finding.extracted_value) is not str
        or not finding.extracted_value
        or len(finding.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        or type(evidence.file_url) is not str
        or type(evidence.file_hash) is not str
        or not evidence.file_hash
        or type(evidence.line) is not int
        or evidence.line <= 0
        or type(evidence.column) is not int
        or evidence.column < 0
        or type(evidence.ast_node_type) is not str
        or evidence.ast_node_type != expected_node_type
    ):
        return None
    function = metadata.get("function")
    call_sites = _trusted_endpoint_call_sites(finding)
    source_intervals = _trusted_endpoint_source_intervals(finding)
    argument_sources = _trusted_endpoint_argument_sources(metadata.get("url_argument_sources", ()))
    if (
        type(function) is not str
        or not function
        or len(function) > MAX_SEMANTIC_SUBJECT_LENGTH
        or call_sites is None
        or source_intervals is None
        or argument_sources is None
        or (finding.value_type == "websocket_url" and source_intervals)
        or (finding.value_type == "websocket_url" and argument_sources)
    ):
        return None
    return (
        finding.id,
        finding.rule_id,
        finding.category,
        finding.value_type,
        finding.extracted_value,
        evidence.file_url,
        evidence.file_hash,
        evidence.line,
        evidence.column,
        evidence.ast_node_type,
        function,
        call_sites,
        source_intervals,
        argument_sources,
    )


@dataclass(frozen=True, slots=True)
class TrustedEndpointFindingAuthority:
    """Ephemeral immutable snapshot of one actual built-in EndpointDetector result."""

    finding_ref: Finding = field(repr=False, compare=False)
    finding_id: str
    rule_id: str
    category: Category
    value_type: str
    extracted_value: str
    evidence_file_url: str
    evidence_file_hash: str
    evidence_line: int
    evidence_column: int
    evidence_ast_node_type: str
    metadata_function: str
    metadata_call_sites: tuple[tuple[int, int], ...]
    source_protection_intervals: tuple[_TrustedEndpointInterval, ...]
    url_argument_sources: tuple[_TrustedEndpointArgumentSource, ...]

    def matches(self, finding: Finding) -> bool:
        current = _trusted_endpoint_finding_projection(finding)
        captured = _trusted_endpoint_authority_projection(self)
        return finding is self.finding_ref and current is not None and current == captured


def _trusted_endpoint_authority_projection(
    authority: TrustedEndpointFindingAuthority,
) -> _TrustedEndpointProjection | None:
    expected_node_type = {
        "api_endpoint": "CallExpression",
        "websocket_url": "NewExpression",
    }.get(authority.value_type)
    if (
        type(authority) is not TrustedEndpointFindingAuthority
        or type(authority.finding_ref) is not Finding
        or type(authority.finding_id) is not str
        or not authority.finding_id
        or type(authority.rule_id) is not str
        or authority.rule_id != "endpoint-detector"
        or authority.category is not Category.ENDPOINT
        or type(authority.value_type) is not str
        or expected_node_type is None
        or type(authority.extracted_value) is not str
        or not authority.extracted_value
        or len(authority.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        or type(authority.evidence_file_url) is not str
        or type(authority.evidence_file_hash) is not str
        or not authority.evidence_file_hash
        or type(authority.evidence_line) is not int
        or authority.evidence_line <= 0
        or type(authority.evidence_column) is not int
        or authority.evidence_column < 0
        or type(authority.evidence_ast_node_type) is not str
        or authority.evidence_ast_node_type != expected_node_type
        or type(authority.metadata_function) is not str
        or not authority.metadata_function
        or len(authority.metadata_function) > MAX_SEMANTIC_SUBJECT_LENGTH
        or type(authority.metadata_call_sites) is not tuple
        or len(authority.metadata_call_sites) > MAX_SEMANTIC_EVIDENCE
        or type(authority.source_protection_intervals) is not tuple
        or len(authority.source_protection_intervals) > MAX_SEMANTIC_EVIDENCE
        or type(authority.url_argument_sources) is not tuple
        or _trusted_endpoint_argument_sources(authority.url_argument_sources) != authority.url_argument_sources
        or (authority.value_type == "websocket_url" and authority.url_argument_sources)
    ):
        return None
    call_sites: list[tuple[int, int]] = []
    for site in authority.metadata_call_sites:
        if (
            type(site) is not tuple
            or len(site) != 2
            or type(site[0]) is not int
            or site[0] <= 0
            or type(site[1]) is not int
            or site[1] < 0
        ):
            return None
        call_sites.append(site)
    canonical_sites = tuple(call_sites)
    primary = (authority.evidence_line, authority.evidence_column)
    if authority.value_type == "websocket_url":
        if canonical_sites:
            return None
    elif (
        not canonical_sites
        or canonical_sites != tuple(sorted(set(canonical_sites)))
        or primary not in canonical_sites
    ):
        return None
    intervals: list[_TrustedEndpointInterval] = []
    for interval in authority.source_protection_intervals:
        if (
            type(interval) is not tuple
            or len(interval) != 5
            or type(interval[0]) is not int
            or interval[0] != 1
            or type(interval[1]) is not str
            or interval[1] != "unicode_code_point"
            or type(interval[2]) is not str
            or interval[2] != authority.evidence_file_hash
            or type(interval[3]) is not int
            or type(interval[4]) is not int
            or not (0 <= interval[3] < interval[4])
        ):
            return None
        intervals.append(interval)
    canonical_intervals = tuple(intervals)
    if canonical_intervals != tuple(sorted(set(canonical_intervals))) or (
        authority.value_type == "websocket_url" and canonical_intervals
    ):
        return None
    return (
        authority.finding_id,
        authority.rule_id,
        authority.category,
        authority.value_type,
        authority.extracted_value,
        authority.evidence_file_url,
        authority.evidence_file_hash,
        authority.evidence_line,
        authority.evidence_column,
        authority.evidence_ast_node_type,
        authority.metadata_function,
        canonical_sites,
        canonical_intervals,
        authority.url_argument_sources,
    )


def capture_trusted_endpoint_finding_authority(
    finding: Finding,
) -> TrustedEndpointFindingAuthority | None:
    """Capture an eligible endpoint immediately after the built-in detector emits it."""

    projection = _trusted_endpoint_finding_projection(finding)
    if projection is None:
        return None
    (
        finding_id,
        rule_id,
        category,
        value_type,
        extracted_value,
        evidence_file_url,
        evidence_file_hash,
        evidence_line,
        evidence_column,
        evidence_ast_node_type,
        metadata_function,
        metadata_call_sites,
        source_protection_intervals,
        url_argument_sources,
    ) = projection
    return TrustedEndpointFindingAuthority(
        finding_ref=finding,
        finding_id=finding_id,
        rule_id=rule_id,
        category=category,
        value_type=value_type,
        extracted_value=extracted_value,
        evidence_file_url=evidence_file_url,
        evidence_file_hash=evidence_file_hash,
        evidence_line=evidence_line,
        evidence_column=evidence_column,
        evidence_ast_node_type=evidence_ast_node_type,
        metadata_function=metadata_function,
        metadata_call_sites=metadata_call_sites,
        source_protection_intervals=source_protection_intervals,
        url_argument_sources=url_argument_sources,
    )


@dataclass(frozen=True, slots=True)
class _LiteralOrigin:
    value: str
    node: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _DecodedOrigin:
    decoded_value: str
    origin: _LiteralOrigin


@dataclass(frozen=True, slots=True)
class _AuthenticatedEndpointOperand:
    call: dict[str, Any]
    operand: dict[str, Any]
    evidence: tuple[
        tuple[int, Literal["decoded_endpoint", "credential_endpoint"]],
        ...,
    ]


@dataclass(frozen=True, slots=True)
class _Binding:
    name: str
    scope_id: int
    position: int
    kind: Literal["import", "parameter", "variable", "function", "class"]
    node: dict[str, Any]
    value: dict[str, Any] | None = None
    sdk: str | None = None
    declaration_kind: str = ""


@dataclass(frozen=True, slots=True)
class _IdentifierWrite:
    name: str
    owner_id: int
    position: int
    value: dict[str, Any] | None
    conditional: bool
    node: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _MemberWrite:
    root: str
    path: tuple[str, ...] | None
    owner_id: int
    position: int
    value: dict[str, Any] | None
    conditional: bool
    node: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _ParameterValue:
    expression: dict[str, Any]
    use_node: dict[str, Any]
    caller_parameters: Mapping[str, _ParameterValue]


_ProofState = Literal["transform_only", "raw_use", "unknown"]
_TRANSFORM_ONLY: _ProofState = "transform_only"
_RAW_USE: _ProofState = "raw_use"
_PROOF_UNKNOWN: _ProofState = "unknown"


@dataclass(frozen=True, slots=True)
class _AstParentEdge:
    parent: dict[str, Any]
    field: str
    index: int | None


@dataclass(frozen=True, slots=True)
class _CarrierSlot:
    node: dict[str, Any]
    member_path: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _ExactCallableTarget:
    function: dict[str, Any]
    bound_arguments: tuple[dict[str, Any], ...]
    callable: bool
    constructable: bool
    returned_from: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class _PotentialAuthority:
    finding: Finding
    identity: SemanticOccurrenceIdentity
    candidate_ordinal: int
    candidate: Any
    source_node: dict[str, Any]
    literal_keys: frozenset[tuple[int, int, str]]


class _SemanticEvidenceAnalyzer:
    def __init__(
        self,
        *,
        findings: list[Finding],
        ir: IntermediateRepresentation,
        source_content: str,
        analysis_file_hash: str | None,
        analysis_metadata: dict[str, Any] | None,
        static_atob_values: Mapping[tuple[int, int], str] | None = None,
        public_static_analysis: Any | None = None,
        eval_authority_context: AnalysisContext | None = None,
        trusted_endpoint_finding_authorities: Mapping[int, TrustedEndpointFindingAuthority] | None = None,
    ) -> None:
        self.findings = findings
        self.ir = ir
        self.source_content = source_content
        self.analysis_file_hash = analysis_file_hash
        self.analysis_metadata = analysis_metadata
        self.static_atob_values = static_atob_values or {}
        self.public_static_analysis = public_static_analysis
        self._eval_authority_context = eval_authority_context
        self._trusted_endpoint_finding_authorities = trusted_endpoint_finding_authorities
        self.root = ir.raw_ast if isinstance(ir.raw_ast, dict) else None
        self.nodes: list[dict[str, Any]] = []
        self.nodes_by_id: dict[int, dict[str, Any]] = {}
        self.parents: dict[int, dict[str, Any]] = {}
        self.parent_edges: dict[int, _AstParentEdge] = {}
        self.nodes_by_coordinate_range: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(
            list
        )
        self.nodes_by_source_range: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
        self.source_ranges: dict[int, tuple[int, int]] = {}
        self.literal_nodes_by_key: dict[tuple[int, int, str], list[dict[str, Any]]] = defaultdict(
            list
        )
        self.calls_by_location: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
        self.literals_by_range: dict[tuple[int, int], dict[str, Any]] = {}
        self.bindings: dict[tuple[int, str], list[_Binding]] = defaultdict(list)
        self.bindings_by_declaration: dict[int, _Binding] = {}
        self.binding_by_reference: dict[int, _Binding] = {}
        self.references_by_binding: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.writes_by_binding: dict[int, list[_IdentifierWrite]] = defaultdict(list)
        self.invocations_by_function: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.callable_by_call: dict[int, dict[str, Any]] = {}
        self.callable_target_by_invocation: dict[int, _ExactCallableTarget] = {}
        self.bound_invocations_by_argument: dict[
            int,
            list[tuple[dict[str, Any], int]],
        ] = defaultdict(list)
        self.dynamic_scope_hazard_owners: set[int] = set()
        self.arguments_hazard_functions: set[int] = set()
        self.identifier_writes: dict[str, list[_IdentifierWrite]] = defaultdict(list)
        self.member_writes: dict[str, list[_MemberWrite]] = defaultdict(list)
        self.effect_nodes_by_owner: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.direct_eval_calls_by_owner: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.coordinate_space = ""
        self.coordinate_length = 0
        self._coordinate_to_source_index: dict[int, int] = {}
        self.program_range: tuple[int, int] | None = None
        self.authoritative = True
        self._events: set[tuple[str, int | None]] = set()
        self._evidence: set[SemanticOccurrenceEvidence] = set()
        self._active_functions: set[int] = set()
        self._relation_work = 0
        self._work_exhausted = False
        self._scope_chain_cache: dict[int, tuple[int, ...]] = {}
        self._nearest_scope_cache: dict[tuple[int, bool], int] = {}
        self._execution_owner_cache: dict[int, int] = {}
        self._conditional_cache: dict[int, bool] = {}
        self._enclosing_function_cache: dict[int, dict[str, Any] | None] = {}
        self._symbol_stability_cache: dict[
            tuple[str, int, tuple[str, ...] | None],
            bool,
        ] = {}
        self._public_string_candidates_by_key: dict[
            tuple[str, int, int, str, int, int, bool], list[tuple[int, Any]]
        ] = defaultdict(list)
        self._public_atob_candidates_by_expression_range: dict[
            tuple[int, int], list[tuple[int, Any]]
        ] = defaultdict(list)
        self._public_atob_candidates_by_result_range: dict[
            tuple[int, int], list[tuple[int, Any]]
        ] = defaultdict(list)
        self._public_atob_candidates_by_source_key: dict[
            tuple[str, int, int, int, int, bool], list[tuple[int, Any]]
        ] = defaultdict(list)
        self._potential_authority_cache: dict[str, _PotentialAuthority | None] = {}
        self._endpoint_parameter_contexts_cache: dict[
            int,
            tuple[dict[str, _ParameterValue], ...],
        ] = {}
        self._authenticated_endpoint_operands_cache: dict[
            int,
            tuple[_AuthenticatedEndpointOperand, ...] | None,
        ] = {}
        self._endpoint_operands_cache: dict[str, tuple[dict[str, Any], ...]] | None = None
        self._endpoint_value_projection_cache: dict[str, str] = {}
        self._authenticated_endpoint_atob_ordinals_cache: frozenset[int] | None = None
        self._public_atob_origin_cache: dict[int, _AtobTransformedOriginKey | None] = {}
        self._authenticated_endpoint_atob_ordinals_by_origin_cache: (
            dict[_AtobTransformedOriginKey, frozenset[int]] | None
        ) = None
        self._carrier_proof_cache: dict[
            tuple[int, tuple[str, ...], tuple[int, int, str], tuple[int, ...]], _ProofState
        ] = {}
        self._native_atob_call_ids_by_origin: dict[tuple[int, int, str], set[int]] = defaultdict(
            set
        )

    def analyze(self) -> frozenset[SemanticOccurrenceEvidence]:
        if not self.prepare():
            return frozenset()
        return self.analyze_prepared()

    def analyze_prepared(self) -> frozenset[SemanticOccurrenceEvidence]:
        """Collect evidence after one caller-owned authoritative preparation."""

        if not self.authoritative or self._work_exhausted:
            self._evidence.clear()
            return frozenset()
        self._collect_endpoint_evidence()
        if self._work_exhausted:
            self._evidence.clear()
            return frozenset()
        self._collect_flag_evidence()
        if self._work_exhausted:
            self._evidence.clear()
            return frozenset()
        return frozenset(self._evidence)

    def prepare(self) -> bool:
        """Validate and index the source once for an exact semantic query."""

        if not self._validate_authority():
            return False
        self._index_ast()
        if not self.authoritative:
            return False
        self._index_bindings_and_writes()
        if self._work_exhausted:
            return False
        self._index_occurrence_bindings()
        if self._work_exhausted:
            return False
        self._index_public_candidates()
        return self.authoritative and not self._work_exhausted

    @property
    def relation_work(self) -> int:
        return self._relation_work

    @property
    def work_exhausted(self) -> bool:
        return self._work_exhausted

    def _spend_relation_work(self, units: int = 1) -> bool:
        if units < 0:
            raise ValueError("semantic relation work units must be non-negative")
        if self._work_exhausted:
            return False
        if units > MAX_SEMANTIC_RELATION_WORK - self._relation_work:
            self._work_exhausted = True
            self._record_incomplete(
                "semantic_relation_work_cap",
                limit=MAX_SEMANTIC_RELATION_WORK,
            )
            return False
        self._relation_work += units
        return True

    def _record_incomplete(self, reason: str, *, limit: int | None = None) -> None:
        event_key = (reason, limit)
        if event_key in self._events:
            return
        self._events.add(event_key)
        if self.analysis_metadata is None:
            return
        events = self.analysis_metadata.setdefault("analysis_incomplete", [])
        if not isinstance(events, list):
            return
        event: dict[str, object] = {
            "component": "semantic_evidence",
            "phase": "occurrence_classification",
            "reason": reason,
            "partial_results": True,
        }
        if limit is not None:
            event["limit"] = limit
        if event not in events:
            events.append(event)

    def _validate_authority(self) -> bool:
        if self.root is None:
            return False
        if self.root.get("type") != "Program":
            self._record_incomplete("coordinate_ast_structure_invalid")
            return False
        if self.ir.partial or any(
            marker in self.root and self.root.get(marker) is not False
            for marker in ("partial", "regex_fallback")
        ):
            self._record_incomplete("partial_ast_authority")
            return False
        if (
            not isinstance(self.analysis_file_hash, str)
            or not self.analysis_file_hash
            or self.analysis_file_hash != self.ir.file_hash
        ):
            self._record_incomplete("file_hash_mismatch")
            return False
        coordinates = self.root.get(AST_SOURCE_COORDINATE_METADATA_KEY)
        if not isinstance(coordinates, dict):
            self._record_incomplete("coordinate_contract_missing")
            return False
        coordinate_space = authoritative_ast_source_coordinate_space(self.root)
        if coordinate_space is None:
            self._record_incomplete("coordinate_program_range_invalid")
            return False
        codepoint_length = len(self.source_content)
        utf16_length = len(self.source_content.encode("utf-16-le", "surrogatepass")) // 2
        coordinate_length = (
            codepoint_length if coordinate_space == "unicode_code_point" else utf16_length
        )
        if (
            coordinates.get("unicode_code_point_length") != codepoint_length
            or coordinates.get("utf16_code_unit_length") != utf16_length
            or coordinates.get("coordinate_unit_length") != coordinate_length
        ):
            self._record_incomplete("coordinate_length_mismatch")
            return False
        coordinate_to_source_index: dict[int, int] = {0: 0}
        units = 0
        for index, character in enumerate(self.source_content):
            if not self._spend_relation_work():
                return False
            units += 2 if coordinate_space == "utf16_code_unit" and ord(character) > 0xFFFF else 1
            coordinate_to_source_index[units] = index + 1
        if units != coordinate_length:
            self._record_incomplete("coordinate_length_mismatch")
            return False
        self._coordinate_to_source_index = coordinate_to_source_index
        program_range = self.root.get("range")
        if (
            not isinstance(program_range, list)
            or len(program_range) != 2
            or type(program_range[0]) is not int
            or type(program_range[1]) is not int
        ):
            self._record_incomplete("coordinate_program_range_invalid")
            return False
        boundaries = self._coordinate_boundaries_to_indices(
            program_range[0],
            program_range[1],
            coordinate_space=coordinate_space,
        )
        if boundaries is None:
            if not self._work_exhausted:
                self._record_incomplete("coordinate_program_range_invalid")
            return False
        start_index, end_index = boundaries
        if not self._source_segment_is_trivia(
            self.source_content[:start_index],
            initial_line_start=True,
        ) or not self._source_segment_is_trivia(
            self.source_content[end_index:],
            initial_line_start=(
                end_index == 0 or self.source_content[end_index - 1] in "\n\r\u2028\u2029"
            ),
        ):
            if not self._work_exhausted:
                self._record_incomplete("coordinate_program_range_invalid")
            return False
        self.coordinate_space = coordinate_space
        self.coordinate_length = coordinate_length
        self.program_range = (program_range[0], program_range[1])
        return True

    def _coordinate_boundaries_to_indices(
        self,
        start: int,
        end: int,
        *,
        coordinate_space: Literal["unicode_code_point", "utf16_code_unit"],
    ) -> tuple[int, int] | None:
        if self._coordinate_to_source_index:
            start_index = self._coordinate_to_source_index.get(start)
            end_index = self._coordinate_to_source_index.get(end)
            if start_index is None or end_index is None or start_index > end_index:
                return None
            return start_index, end_index
        if coordinate_space == "unicode_code_point":
            if 0 <= start <= end <= len(self.source_content):
                return start, end
            return None
        start_index = 0 if start == 0 else None
        end_index = 0 if end == 0 else None
        units = 0
        for index, character in enumerate(self.source_content):
            if not self._spend_relation_work():
                return None
            units += 2 if ord(character) > 0xFFFF else 1
            if units == start:
                start_index = index + 1
            if units == end:
                end_index = index + 1
            if units > end:
                break
        if start_index is None or end_index is None:
            return None
        return start_index, end_index

    @staticmethod
    def _is_ecmascript_whitespace(character: str) -> bool:
        return (
            character in "\t\v\f \n\r\u2028\u2029\ufeff" or unicodedata.category(character) == "Zs"
        )

    def _source_segment_is_trivia(
        self,
        value: str,
        *,
        initial_line_start: bool,
    ) -> bool:
        index = 0
        line_start = initial_line_start
        while index < len(value):
            if not self._spend_relation_work():
                return False
            character = value[index]
            if self._is_ecmascript_whitespace(character):
                if character in "\n\r\u2028\u2029":
                    line_start = True
                index += 1
                continue
            if value.startswith("//", index) or value.startswith("<!--", index):
                index += 4 if value.startswith("<!--", index) else 2
                line_start = False
                while index < len(value) and value[index] not in "\r\n\u2028\u2029":
                    if not self._spend_relation_work():
                        return False
                    index += 1
                continue
            if line_start and value.startswith("-->", index):
                index += 3
                line_start = False
                while index < len(value) and value[index] not in "\r\n\u2028\u2029":
                    if not self._spend_relation_work():
                        return False
                    index += 1
                continue
            if value.startswith("/*", index):
                index += 2
                while index + 1 < len(value) and value[index : index + 2] != "*/":
                    if not self._spend_relation_work():
                        return False
                    if value[index] in "\r\n\u2028\u2029":
                        line_start = True
                    index += 1
                if index + 1 >= len(value):
                    return False
                index += 2
                continue
            return False
        return True

    @staticmethod
    def _node_range(node: dict[str, Any]) -> tuple[int, int] | None:
        value = node.get("range")
        if (
            not isinstance(value, list)
            or len(value) != 2
            or type(value[0]) is not int
            or type(value[1]) is not int
            or value[0] < 0
            or value[1] <= value[0]
        ):
            return None
        return value[0], value[1]

    @classmethod
    def _node_position(cls, node: dict[str, Any]) -> int:
        node_range = cls._node_range(node)
        return node_range[0] if node_range is not None else -1

    @staticmethod
    def _node_location(node: dict[str, Any]) -> tuple[int, int] | None:
        start = (node.get("loc") or {}).get("start") if isinstance(node.get("loc"), dict) else None
        if not isinstance(start, dict):
            return None
        line = start.get("line")
        column = start.get("column")
        if type(line) is not int or type(column) is not int or line <= 0 or column < 0:
            return None
        return line, column

    def _index_ast(self) -> None:
        if self.root is None or self.program_range is None:
            return
        program_range = self.program_range
        pending: list[tuple[dict[str, Any], dict[str, Any] | None, str, int | None]] = [
            (self.root, None, "", None)
        ]
        seen_node_ids: set[int] = set()
        validated_ranges: dict[int, tuple[int, int]] = {}
        while pending:
            node, parent, parent_field, parent_index = pending.pop()
            if not isinstance(node.get("type"), str):
                continue
            node_id = id(node)
            if node_id in seen_node_ids:
                self.authoritative = False
                self._record_incomplete("coordinate_ast_structure_invalid")
                return
            seen_node_ids.add(node_id)
            if len(self.nodes) >= MAX_SEMANTIC_AST_NODES:
                self.authoritative = False
                self._record_incomplete(
                    "ast_node_cap",
                    limit=MAX_SEMANTIC_AST_NODES,
                )
                return
            if node is self.root:
                node_range = program_range
            else:
                candidate_range = self._node_range(node)
                parent_range = validated_ranges.get(id(parent)) if parent is not None else None
                if (
                    candidate_range is None
                    or parent_range is None
                    or not (
                        program_range[0]
                        <= candidate_range[0]
                        < candidate_range[1]
                        <= program_range[1]
                    )
                    or not (
                        parent_range[0]
                        <= candidate_range[0]
                        < candidate_range[1]
                        <= parent_range[1]
                    )
                ):
                    self.authoritative = False
                    self._record_incomplete("coordinate_ast_structure_invalid")
                    return
                node_range = candidate_range
            validated_ranges[node_id] = node_range
            self.nodes.append(node)
            self.nodes_by_id[node_id] = node
            self.nodes_by_coordinate_range[node_range].append(node)
            if parent is not None:
                self.parents[node_id] = parent
                self.parent_edges[node_id] = _AstParentEdge(
                    parent,
                    parent_field,
                    parent_index,
                )
            source_range = self._coordinate_boundaries_to_indices(
                node_range[0],
                node_range[1],
                coordinate_space=(
                    "utf16_code_unit"
                    if self.coordinate_space == "utf16_code_unit"
                    else "unicode_code_point"
                ),
            )
            if source_range is None or (
                source_range[0] >= source_range[1] and node is not self.root
            ):
                self.authoritative = False
                self._record_incomplete("coordinate_ast_structure_invalid")
                return
            self.source_ranges[node_id] = source_range
            self.nodes_by_source_range[source_range].append(node)
            if node_range[1] > self.coordinate_length:
                self.authoritative = False
                self._record_incomplete("coordinate_ast_structure_invalid")
                return
            node_type = node.get("type")
            if node_type in {"CallExpression", "NewExpression"}:
                location = self._node_location(node)
                if location is not None:
                    self.calls_by_location[location].append(node)
            elif (
                node_type in {"Literal", "StringLiteral"}
                and isinstance(node.get("value"), str)
                and node_range is not None
            ):
                self.literals_by_range[node_range] = node
            literal_value = node.get("value")
            if node_type == "TemplateElement" and isinstance(literal_value, dict):
                literal_value = literal_value.get("cooked")
            if node_type in {"Literal", "StringLiteral", "TemplateElement"} and isinstance(
                literal_value, str
            ):
                literal_location = self._node_location(node)
                if literal_location is not None:
                    self.literal_nodes_by_key[
                        (literal_location[0], literal_location[1], literal_value)
                    ].append(node)
            children: list[tuple[dict[str, Any], str, int | None]] = []
            for key, value in node.items():
                if key in {"loc", "range", "_bundleinspector_source_coordinates"}:
                    continue
                if _is_parser_owned_non_source_child(node, key):
                    continue
                if isinstance(value, dict) and isinstance(value.get("type"), str):
                    children.append((value, key, None))
                elif isinstance(value, list):
                    children.extend(
                        (item, key, index)
                        for index, item in enumerate(value)
                        if isinstance(item, dict) and isinstance(item.get("type"), str)
                    )
            pending.extend(
                (child, node, field, index) for child, field, index in reversed(children)
            )
        self.nodes.sort(key=lambda node: (self._node_position(node), str(node.get("type") or "")))

    def _parent(self, node: dict[str, Any]) -> dict[str, Any] | None:
        return self.parents.get(id(node))

    def _parent_edge(self, node: dict[str, Any]) -> _AstParentEdge | None:
        return self.parent_edges.get(id(node))

    def _node_source_range(self, node: dict[str, Any]) -> tuple[int, int] | None:
        return self.source_ranges.get(id(node))

    def _scope_chain(self, node: dict[str, Any]) -> list[int]:
        cached = self._scope_chain_cache.get(id(node))
        if cached is not None:
            return list(cached)
        scopes: list[int] = []
        current: dict[str, Any] | None = node
        while current is not None:
            if not self._spend_relation_work():
                return []
            if current.get("type") in _SCOPE_TYPES:
                scopes.append(id(current))
            current = self._parent(current)
        self._scope_chain_cache[id(node)] = tuple(scopes)
        return scopes

    def _nearest_scope(
        self,
        node: dict[str, Any],
        *,
        function_scope: bool = False,
    ) -> int:
        cache_key = (id(node), function_scope)
        cached = self._nearest_scope_cache.get(cache_key)
        if cached is not None:
            return cached
        current = self._parent(node)
        while current is not None:
            if not self._spend_relation_work():
                return id(self.root)
            node_type = current.get("type")
            if (
                node_type == "Program"
                or (function_scope and node_type in _FUNCTION_TYPES)
                or (not function_scope and node_type in _SCOPE_TYPES)
            ):
                scope_id = id(current)
                self._nearest_scope_cache[cache_key] = scope_id
                return scope_id
            current = self._parent(current)
        scope_id = id(self.root)
        if not self._work_exhausted:
            self._nearest_scope_cache[cache_key] = scope_id
        return scope_id

    def _execution_owner(self, node: dict[str, Any]) -> int:
        cached = self._execution_owner_cache.get(id(node))
        if cached is not None:
            return cached
        traversed: list[dict[str, Any]] = []
        current: dict[str, Any] | None = node
        owner_id = id(self.root)
        while current is not None:
            cached = self._execution_owner_cache.get(id(current))
            if cached is not None:
                owner_id = cached
                break
            if not self._spend_relation_work():
                return id(self.root)
            traversed.append(current)
            if current.get("type") in _FUNCTION_TYPES or current.get("type") == "Program":
                owner_id = id(current)
                break
            current = self._parent(current)
        for traversed_node in traversed:
            self._execution_owner_cache[id(traversed_node)] = owner_id
        return owner_id

    def _is_conditional(self, node: dict[str, Any]) -> bool:
        node_id = id(node)
        if node_id in self._conditional_cache:
            return self._conditional_cache[node_id]
        owner = self._execution_owner(node)
        if self._work_exhausted:
            return True
        current = self._parent(node)
        while current is not None and id(current) != owner:
            if not self._spend_relation_work():
                return True
            if current.get("type") in _CONDITIONAL_PARENT_TYPES:
                self._conditional_cache[node_id] = True
                return True
            current = self._parent(current)
        self._conditional_cache[node_id] = False
        return False

    @staticmethod
    def _sdk_for_module(module: str) -> str | None:
        return _sdk_for_package_module(module)

    @staticmethod
    def _sdk_for_commonjs_module(module: str) -> str | None:
        return _sdk_for_package_module(module)

    def _commonjs_sdk_binding(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
    ) -> str | None:
        initializer = binding.value
        if (
            binding.kind != "variable"
            or binding.declaration_kind != "const"
            or not isinstance(initializer, dict)
            or initializer.get("type") != "CallExpression"
            or initializer.get("optional")
        ):
            return None
        callee = initializer.get("callee")
        arguments = initializer.get("arguments") or []
        if (
            not isinstance(callee, dict)
            or callee.get("type") != "Identifier"
            or callee.get("name") != "require"
            or len(arguments) != 1
            or not isinstance(arguments[0], dict)
            or arguments[0].get("type") not in {"Literal", "StringLiteral"}
            or not isinstance(arguments[0].get("value"), str)
            or self._binding_at("require", initializer) is not None
            or not self._symbol_is_stable("require", initializer, member_path=None)
            or not self._symbol_is_stable(binding.name, use_node, member_path=None)
        ):
            return None
        return self._sdk_for_commonjs_module(arguments[0]["value"])

    def _parameter_binding_identifier_nodes(
        self,
        pattern: dict[str, Any],
    ) -> tuple[dict[str, Any], ...]:
        identifiers: list[dict[str, Any]] = []
        stack: list[tuple[dict[str, Any], int]] = [(pattern, 0)]
        seen: set[int] = set()
        while stack:
            current, depth = stack.pop()
            if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return ()
            if id(current) in seen or not self._spend_relation_work():
                return ()
            seen.add(id(current))
            current_type = current.get("type")
            if current_type == "Identifier":
                identifiers.append(current)
            elif current_type == "AssignmentPattern":
                left = current.get("left")
                if isinstance(left, dict):
                    stack.append((left, depth + 1))
            elif current_type == "RestElement":
                argument = current.get("argument")
                if isinstance(argument, dict):
                    stack.append((argument, depth + 1))
            elif current_type == "ArrayPattern":
                for element in reversed(current.get("elements") or []):
                    if isinstance(element, dict):
                        stack.append((element, depth + 1))
            elif current_type == "ObjectPattern":
                for property_node in reversed(current.get("properties") or []):
                    if not isinstance(property_node, dict):
                        continue
                    target = (
                        property_node.get("argument")
                        if property_node.get("type") == "RestElement"
                        else property_node.get("value")
                    )
                    if isinstance(target, dict):
                        stack.append((target, depth + 1))
        return tuple(identifiers)

    def _index_bindings_and_writes(self) -> None:
        for node in self.nodes:
            if self._work_exhausted:
                return
            node_type = node.get("type")
            position = self._node_position(node)
            if node_type in {"AssignmentExpression", "CallExpression"}:
                owner_id = self._execution_owner(node)
                if self._work_exhausted:
                    return
                self.effect_nodes_by_owner[owner_id].append(node)
            if node_type == "ImportDeclaration":
                source = node.get("source")
                module = source.get("value") if isinstance(source, dict) else None
                sdk = self._sdk_for_module(module) if isinstance(module, str) else None
                for specifier in node.get("specifiers") or []:
                    local = specifier.get("local") if isinstance(specifier, dict) else None
                    name = local.get("name") if isinstance(local, dict) else None
                    if isinstance(name, str) and name:
                        binding = _Binding(
                            name=name,
                            scope_id=id(self.root),
                            position=position,
                            kind="import",
                            node=node,
                            sdk=sdk,
                        )
                        self.bindings[(binding.scope_id, name)].append(binding)
                continue
            if node_type == "ClassDeclaration":
                class_id = node.get("id")
                name = class_id.get("name") if isinstance(class_id, dict) else None
                if isinstance(name, str) and name:
                    scope_id = self._nearest_scope(node)
                    self.bindings[(scope_id, name)].append(
                        _Binding(
                            name=name,
                            scope_id=scope_id,
                            position=position,
                            kind="class",
                            node=node,
                            value=node,
                            declaration_kind="let",
                        )
                    )
                continue
            if node_type in _FUNCTION_TYPES:
                function_id = node.get("id")
                name = function_id.get("name") if isinstance(function_id, dict) else None
                if node_type == "FunctionDeclaration" and isinstance(name, str) and name:
                    scope_id = self._nearest_scope(node)
                    self.bindings[(scope_id, name)].append(
                        _Binding(
                            name=name,
                            scope_id=scope_id,
                            position=position,
                            kind="function",
                            node=node,
                            value=node,
                        )
                    )
                for parameter in node.get("params") or []:
                    if not isinstance(parameter, dict):
                        continue
                    parameter_identifiers = (
                        (parameter,)
                        if parameter.get("type") == "Identifier"
                        else self._parameter_binding_identifier_nodes(parameter)
                    )
                    for parameter_identifier in parameter_identifiers:
                        parameter_name = parameter_identifier.get("name")
                        if isinstance(parameter_name, str) and parameter_name:
                            self.bindings[(id(node), parameter_name)].append(
                                _Binding(
                                    name=parameter_name,
                                    scope_id=id(node),
                                    position=position,
                                    kind="parameter",
                                    node=parameter_identifier,
                                )
                            )
                continue
            if node_type == "VariableDeclarator":
                identifier = node.get("id")
                name = identifier.get("name") if isinstance(identifier, dict) else None
                if not isinstance(name, str) or not name:
                    continue
                declaration = self._parent(node)
                declaration_kind = (
                    str(declaration.get("kind") or "") if isinstance(declaration, dict) else ""
                )
                scope_id = self._nearest_scope(
                    node,
                    function_scope=declaration_kind == "var",
                )
                value = node.get("init")
                self.bindings[(scope_id, name)].append(
                    _Binding(
                        name=name,
                        scope_id=scope_id,
                        position=position,
                        kind="variable",
                        node=node,
                        value=value if isinstance(value, dict) else None,
                        declaration_kind=declaration_kind,
                    )
                )
                continue
            if node_type == "AssignmentExpression":
                self._index_assignment(node)
            elif node_type == "UpdateExpression":
                argument = node.get("argument")
                if isinstance(argument, dict):
                    self._index_unknown_write(argument, node)
            elif node_type == "UnaryExpression" and node.get("operator") == "delete":
                argument = node.get("argument")
                if isinstance(argument, dict):
                    self._index_unknown_write(argument, node)
            elif node_type == "CallExpression":
                self._index_object_mutator_call(node)
        for binding_records in self.bindings.values():
            binding_records.sort(key=lambda record: record.position)
            for record in binding_records:
                self.bindings_by_declaration[id(record.node)] = record
        for identifier_records in self.identifier_writes.values():
            identifier_records.sort(key=lambda record: record.position)
        for member_records in self.member_writes.values():
            member_records.sort(key=lambda record: record.position)

    def _identifier_is_binding_pattern(self, node: dict[str, Any]) -> bool:
        current = node
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            edge = self._parent_edge(current)
            if edge is None:
                return False
            parent = edge.parent
            parent_type = parent.get("type")
            if parent_type in _FUNCTION_TYPES and edge.field == "params":
                return True
            if parent_type == "VariableDeclarator" and edge.field == "id":
                return True
            if parent_type == "CatchClause" and edge.field == "param":
                return True
            if (
                (parent_type == "Property" and edge.field == "value")
                or (parent_type == "ObjectPattern" and edge.field == "properties")
                or (parent_type == "ArrayPattern" and edge.field == "elements")
                or (parent_type == "AssignmentPattern" and edge.field == "left")
                or (parent_type == "RestElement" and edge.field == "argument")
            ):
                current = parent
                continue
            return False
        self._record_incomplete(
            "resolve_depth_cap",
            limit=MAX_SEMANTIC_RESOLVE_DEPTH,
        )
        return True

    def _identifier_is_reference(self, node: dict[str, Any]) -> bool:
        edge = self._parent_edge(node)
        if edge is None:
            return False
        if self._identifier_is_binding_pattern(node):
            return False
        parent = edge.parent
        parent_type = parent.get("type")
        if parent_type == "VariableDeclarator" and edge.field == "id":
            return False
        if parent_type in _FUNCTION_TYPES and edge.field in {"id", "params"}:
            return False
        if parent_type in {
            "ClassDeclaration",
            "ClassExpression",
            "CatchClause",
        } and edge.field in {"id", "param"}:
            return False
        if parent_type in {
            "ImportDefaultSpecifier",
            "ImportNamespaceSpecifier",
            "ImportSpecifier",
        }:
            return False
        if (
            parent_type == "MemberExpression"
            and edge.field == "property"
            and not parent.get("computed")
        ):
            return False
        if (
            parent_type in {"Property", "MethodDefinition", "PropertyDefinition"}
            and edge.field == ("key")
            and not parent.get("computed")
        ):
            return False
        if (
            parent_type
            in {
                "LabeledStatement",
                "BreakStatement",
                "ContinueStatement",
            }
            and edge.field == "label"
        ):
            return False
        if parent_type == "AssignmentExpression" and edge.field == "left":
            return False
        return True

    def _index_occurrence_bindings(self) -> None:
        for node in self.nodes:
            if not self._spend_relation_work():
                return
            if (
                node.get("type") != "Identifier"
                or not isinstance(node.get("name"), str)
                or not self._identifier_is_reference(node)
            ):
                continue
            binding = self._binding_at(node["name"], node)
            if binding is _UNKNOWN:
                continue
            if isinstance(binding, _Binding):
                self.binding_by_reference[id(node)] = binding
                self.references_by_binding[id(binding)].append(node)
        for writes in self.identifier_writes.values():
            for write in writes:
                if not self._spend_relation_work():
                    return
                binding = self._binding_at(write.name, write.node)
                if isinstance(binding, _Binding):
                    self.writes_by_binding[id(binding)].append(write)
        for references in self.references_by_binding.values():
            references.sort(key=self._node_position)
        for binding_writes in self.writes_by_binding.values():
            binding_writes.sort(key=lambda write: write.position)
        for node in self.nodes:
            if not self._spend_relation_work():
                return
            node_type = node.get("type")
            if node_type not in {"CallExpression", "NewExpression"}:
                if node.get("type") == "WithStatement":
                    self.dynamic_scope_hazard_owners.add(self._execution_owner(node))
                continue
            callee = node.get("callee")
            if not isinstance(callee, dict):
                continue
            if (
                node_type == "CallExpression"
                and
                callee.get("type") == "Identifier"
                and callee.get("name") == "eval"
                and self._binding_at("eval", node) is None
            ):
                owner_id = self._execution_owner(node)
                self.direct_eval_calls_by_owner[owner_id].append(node)
                self.dynamic_scope_hazard_owners.add(owner_id)
            target = self._exact_invoked_callable_target(node)
            function = target.function if target is not None else None
            if function is None and node_type == "CallExpression":
                function = self._callable_node(callee, node)
            if function is not None:
                self.callable_by_call[id(node)] = function
                self.invocations_by_function[id(function)].append(node)
            if target is None:
                continue
            self.callable_target_by_invocation[id(node)] = target
            for formal_index, argument in enumerate(target.bound_arguments):
                if not self._spend_relation_work():
                    return
                uses = self.bound_invocations_by_argument[id(argument)]
                if len(uses) >= MAX_SEMANTIC_EVIDENCE:
                    self._record_incomplete(
                        "write_candidate_cap",
                        limit=MAX_SEMANTIC_EVIDENCE,
                    )
                    return
                uses.append((node, formal_index))
        for node in self.nodes:
            if (
                node.get("type") != "Identifier"
                or node.get("name") != "arguments"
                or not self._identifier_is_reference(node)
                or self._binding_at("arguments", node) is not None
            ):
                continue
            function = self._enclosing_function(node)
            if function is not None and function.get("type") != "ArrowFunctionExpression":
                self.arguments_hazard_functions.add(id(function))

    def _index_public_candidates(self) -> None:
        from bundleInspector.rules.detectors.public_config import (
            PublicStaticAnalysis,
            StaticAtobCandidate,
            StaticStringCandidate,
        )

        analysis = self.public_static_analysis
        if analysis is None:
            return
        expected_utf16 = self.coordinate_space == "utf16_code_unit"
        raw_string_candidates = getattr(analysis, "candidates", None)
        raw_atob_candidates = getattr(analysis, "atob_candidates", None)
        if (
            type(analysis) is not PublicStaticAnalysis
            or analysis.source_binding_valid is not True
            or analysis.authority_valid is not True
            or type(analysis.source_offsets_are_utf16) is not bool
            or analysis.source_offsets_are_utf16 is not expected_utf16
            or type(raw_string_candidates) is not tuple
            or type(raw_atob_candidates) is not tuple
            or len(raw_string_candidates) > MAX_SEMANTIC_PUBLIC_FACTS
            or len(raw_atob_candidates) > MAX_SEMANTIC_PUBLIC_FACTS
        ):
            self.authoritative = False
            return
        for ordinal, candidate in enumerate(raw_string_candidates):
            if not self._spend_relation_work():
                return
            value = getattr(candidate, "value", None)
            line = getattr(candidate, "line", None)
            column = getattr(candidate, "column", None)
            ast_node_type = getattr(candidate, "ast_node_type", None)
            source_start = getattr(candidate, "source_start", None)
            source_end = getattr(candidate, "source_end", None)
            composed = getattr(candidate, "composed", None)
            source_file_hash = getattr(candidate, "source_file_hash", None)
            decoded_source_spans = getattr(candidate, "decoded_source_spans", None)
            if (
                type(candidate) is not StaticStringCandidate
                or type(value) is not str
                or type(line) is not int
                or line <= 0
                or type(column) is not int
                or column < 0
                or type(ast_node_type) is not str
                or not ast_node_type
                or type(source_start) is not int
                or type(source_end) is not int
                or not (0 <= source_start < source_end <= len(self.source_content))
                or type(composed) is not bool
            ):
                self.authoritative = False
                continue
            if source_file_hash is None and decoded_source_spans is None:
                literal_keys = _exact_literal_key_collection(
                    candidate,
                    attribute="literal_keys",
                    allow_empty=True,
                    spend=self._spend_relation_work,
                )
                direct_literal_keys = _exact_literal_key_collection(
                    candidate,
                    attribute="direct_literal_keys",
                    allow_empty=True,
                    spend=self._spend_relation_work,
                )
                property_name = getattr(candidate, "property_name", None)
                if (
                    literal_keys is None
                    or direct_literal_keys is None
                    or not direct_literal_keys.issubset(literal_keys)
                    or (property_name is not None and type(property_name) is not str)
                ):
                    self.authoritative = False
                continue
            if (
                type(source_file_hash) is not str
                or source_file_hash != self.ir.file_hash
                or decoded_source_spans is None
            ):
                self.authoritative = False
                continue
            if value == "":
                literal_keys = _exact_literal_key_collection(
                    candidate,
                    attribute="literal_keys",
                    allow_empty=True,
                    spend=self._spend_relation_work,
                )
                direct_literal_keys = _exact_literal_key_collection(
                    candidate,
                    attribute="direct_literal_keys",
                    allow_empty=True,
                    spend=self._spend_relation_work,
                )
                if (
                    literal_keys is None
                    or direct_literal_keys is None
                    or not direct_literal_keys.issubset(literal_keys)
                    or type(decoded_source_spans) is not tuple
                    or decoded_source_spans
                ):
                    self.authoritative = False
                continue
            key = (
                value,
                line,
                column,
                ast_node_type,
                source_start,
                source_end,
                composed,
            )
            self._public_string_candidates_by_key[key].append((ordinal, candidate))
        for ordinal, candidate in enumerate(raw_atob_candidates):
            if not self._spend_relation_work():
                return
            encoded_value = getattr(candidate, "encoded_value", None)
            decoded_value = getattr(candidate, "decoded_value", None)
            line = getattr(candidate, "line", None)
            column = getattr(candidate, "column", None)
            source_start = getattr(candidate, "source_start", None)
            source_end = getattr(candidate, "source_end", None)
            composed = getattr(candidate, "composed", None)
            source_file_hash = getattr(candidate, "source_file_hash", None)
            decoded_source_spans = getattr(candidate, "decoded_source_spans", None)
            if (
                type(candidate) is not StaticAtobCandidate
                or type(encoded_value) is not str
                or len(encoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
                or type(decoded_value) is not str
                or len(decoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
                or type(line) is not int
                or line <= 0
                or type(column) is not int
                or column < 0
                or type(source_start) is not int
                or type(source_end) is not int
                or not (0 <= source_start < source_end <= len(self.source_content))
                or type(composed) is not bool
            ):
                self.authoritative = False
                continue
            provenance_unavailable = source_file_hash is None and decoded_source_spans is None
            if not provenance_unavailable and (
                type(source_file_hash) is not str
                or source_file_hash != self.ir.file_hash
                or decoded_source_spans is None
            ):
                self.authoritative = False
                continue
            source_key = (
                encoded_value,
                line,
                column,
                source_start,
                source_end,
                composed,
            )
            self._public_atob_candidates_by_source_key[source_key].append((ordinal, candidate))
            expression_range = getattr(candidate, "expression_range", None)
            if (
                type(expression_range) is tuple
                and len(expression_range) == 2
                and all(type(offset) is int for offset in expression_range)
                and self.program_range is not None
                and self.program_range[0] <= expression_range[0] < expression_range[1]
                and expression_range[1] <= self.program_range[1]
            ):
                self._public_atob_candidates_by_expression_range[expression_range].append(
                    (ordinal, candidate)
                )
            else:
                self.authoritative = False
                continue
            result_ranges = getattr(candidate, "result_expression_ranges", None)
            if type(result_ranges) is not tuple or len(result_ranges) > MAX_SEMANTIC_EVIDENCE:
                self.authoritative = False
                continue
            for result_range in result_ranges:
                if (
                    type(result_range) is tuple
                    and len(result_range) == 2
                    and all(type(offset) is int for offset in result_range)
                    and self.program_range is not None
                    and self.program_range[0] <= result_range[0] < result_range[1]
                    and result_range[1] <= self.program_range[1]
                ):
                    self._public_atob_candidates_by_result_range[result_range].append(
                        (ordinal, candidate)
                    )
                else:
                    self.authoritative = False
                    break
            if not self.authoritative:
                continue
            if provenance_unavailable or encoded_value == "":
                literal_keys = _exact_literal_key_collection(
                    candidate,
                    attribute="literal_keys",
                    allow_empty=True,
                    spend=self._spend_relation_work,
                )
                if literal_keys is None or (
                    encoded_value == ""
                    and not provenance_unavailable
                    and (
                        decoded_value != ""
                        or type(decoded_source_spans) is not tuple
                        or decoded_source_spans
                    )
                ):
                    self.authoritative = False
                    continue
                self._public_atob_candidates_by_source_key[source_key].pop()
                self._public_atob_candidates_by_expression_range[expression_range].pop()
                for result_range in result_ranges:
                    self._public_atob_candidates_by_result_range[result_range].pop()

    def _index_assignment(self, node: dict[str, Any]) -> None:
        left = node.get("left")
        right = node.get("right")
        if not isinstance(left, dict):
            return
        value = right if isinstance(right, dict) else None
        owner_id = self._execution_owner(node)
        position = self._node_position(node)
        conditional = self._is_conditional(node) or node.get("operator") != "="
        if left.get("type") == "Identifier":
            name = left.get("name")
            if isinstance(name, str) and name:
                self.identifier_writes[name].append(
                    _IdentifierWrite(name, owner_id, position, value, conditional, left)
                )
            return
        static_path = self._static_member_path(left)
        if static_path is not None:
            root, path = static_path
            for indexed_root, alias_conditional in self._member_write_targets(root, node):
                self.member_writes[indexed_root].append(
                    _MemberWrite(
                        indexed_root,
                        path,
                        owner_id,
                        position,
                        value,
                        conditional or alias_conditional,
                        left,
                    )
                )
            return
        root = self._member_root_name(left)
        if root:
            for indexed_root, _alias_conditional in self._member_write_targets(root, node):
                self.member_writes[indexed_root].append(
                    _MemberWrite(indexed_root, None, owner_id, position, value, True, left)
                )

    def _index_unknown_write(
        self,
        target: dict[str, Any],
        node: dict[str, Any],
    ) -> None:
        owner_id = self._execution_owner(node)
        position = self._node_position(node)
        if target.get("type") == "Identifier":
            name = target.get("name")
            if isinstance(name, str) and name:
                self.identifier_writes[name].append(
                    _IdentifierWrite(name, owner_id, position, None, True, target)
                )
            return
        static_path = self._static_member_path(target)
        if static_path is not None:
            root, path = static_path
            for indexed_root, _alias_conditional in self._member_write_targets(root, node):
                self.member_writes[indexed_root].append(
                    _MemberWrite(indexed_root, path, owner_id, position, None, True, target)
                )
            return
        root = self._member_root_name(target)
        if root:
            for indexed_root, _alias_conditional in self._member_write_targets(root, node):
                self.member_writes[indexed_root].append(
                    _MemberWrite(indexed_root, None, owner_id, position, None, True, target)
                )

    def _index_object_mutator_call(self, node: dict[str, Any]) -> None:
        callee = node.get("callee")
        if not isinstance(callee, dict):
            return
        static_path = self._static_member_path(callee)
        if static_path not in {
            ("Object", ("defineProperty",)),
            ("Object", ("defineProperties",)),
            ("Object", ("assign",)),
            ("Reflect", ("defineProperty",)),
            ("Reflect", ("set",)),
        }:
            return
        arguments = node.get("arguments") or []
        if not arguments or not isinstance(arguments[0], dict):
            return
        target = arguments[0]
        target_path = self._static_member_path(target)
        target_root = target_path[0] if target_path is not None else self._member_root_name(target)
        if not target_root:
            return
        property_path: tuple[str, ...] | None = target_path[1] if target_path is not None else None
        method = static_path[1][0]
        if method in {"defineProperty", "set"} and len(arguments) > 1:
            property_node = arguments[1]
            if isinstance(property_node, dict):
                property_value = property_node.get("value")
                if isinstance(property_value, (str, int)) and not isinstance(property_value, bool):
                    property_path = (*(property_path or ()), str(property_value))
        elif method in {"defineProperties", "assign"}:
            property_path = None
        for indexed_root, _alias_conditional in self._member_write_targets(target_root, node):
            self.member_writes[indexed_root].append(
                _MemberWrite(
                    indexed_root,
                    property_path,
                    self._execution_owner(node),
                    self._node_position(node),
                    None,
                    True,
                    target,
                )
            )

    @staticmethod
    def _static_property_name(node: dict[str, Any]) -> str | None:
        if node.get("type") != "MemberExpression":
            return None
        prop = node.get("property")
        if not isinstance(prop, dict):
            return None
        if not node.get("computed") and prop.get("type") == "Identifier":
            name = prop.get("name")
            return name if isinstance(name, str) and name else None
        value = prop.get("value")
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            return str(value)
        return None

    def _static_member_path(
        self,
        node: dict[str, Any],
    ) -> tuple[str, tuple[str, ...]] | None:
        path: list[str] = []
        current = node
        for _ in range(16):
            if current.get("type") == "Identifier":
                name = current.get("name")
                if isinstance(name, str) and name:
                    return name, tuple(reversed(path))
                return None
            if current.get("type") != "MemberExpression":
                return None
            property_name = self._static_property_name(current)
            if property_name is None:
                return None
            path.append(property_name)
            child = current.get("object")
            if not isinstance(child, dict):
                return None
            current = child
        return None

    def _member_root_name(self, node: dict[str, Any]) -> str:
        current = node
        for _ in range(16):
            if current.get("type") == "Identifier":
                name = current.get("name")
                return name if isinstance(name, str) else ""
            child = current.get("object")
            if not isinstance(child, dict):
                return ""
            current = child
        return ""

    def _member_write_targets(
        self,
        root: str,
        use_node: dict[str, Any],
    ) -> tuple[tuple[str, bool], ...]:
        hosts, exact = self._global_host_alias_state(
            root,
            use_node,
            depth=0,
            resolving=frozenset(),
        )
        targets: dict[str, bool] = {root: False}
        if exact and len(hosts) == 1:
            targets[next(iter(hosts))] = False
        else:
            for host in hosts:
                targets[host] = True
        return tuple(sorted(targets.items()))

    def _global_host_alias_state(
        self,
        name: str,
        use_node: dict[str, Any],
        *,
        depth: int,
        resolving: frozenset[str],
    ) -> tuple[frozenset[str], bool]:
        if depth > 16 or name in resolving:
            return frozenset({"window", "self", "globalThis"}), False
        binding = self._binding_at(name, use_node)
        if name in {"window", "self", "globalThis"} and binding is None:
            return frozenset({name}), True
        if not isinstance(binding, _Binding) or binding.kind != "variable":
            return frozenset({"window", "self", "globalThis"}), False

        resolved = self._identifier_expression(name, use_node)
        next_resolving = resolving | {name}
        if isinstance(resolved, dict):
            return self._global_host_expression_state(
                resolved,
                use_node,
                depth=depth + 1,
                resolving=next_resolving,
            )
        if resolved is not _UNKNOWN:
            return frozenset(), True

        hosts: set[str] = set()
        exact = True
        expressions: list[dict[str, Any] | None] = [binding.value]
        owner_id = self._execution_owner(use_node)
        use_position = self._node_position(use_node)
        for write in self.identifier_writes.get(name, ()):
            if not self._spend_relation_work():
                return frozenset({"window", "self", "globalThis"}), False
            if write.owner_id == owner_id and binding.position < write.position < use_position:
                expressions.append(write.value)
                exact = exact and not write.conditional
        for expression in expressions:
            if not isinstance(expression, dict):
                hosts.update({"window", "self", "globalThis"})
                exact = False
                continue
            expression_hosts, expression_exact = self._global_host_expression_state(
                expression,
                use_node,
                depth=depth + 1,
                resolving=next_resolving,
            )
            hosts.update(expression_hosts)
            exact = exact and expression_exact
        return frozenset(hosts), exact and len(hosts) <= 1

    def _global_host_expression_state(
        self,
        expression: dict[str, Any],
        use_node: dict[str, Any],
        *,
        depth: int,
        resolving: frozenset[str],
    ) -> tuple[frozenset[str], bool]:
        if depth > 16:
            return frozenset({"window", "self", "globalThis"}), False
        expression_type = expression.get("type")
        if expression_type == "Identifier":
            name = expression.get("name")
            if not isinstance(name, str) or not name:
                return frozenset({"window", "self", "globalThis"}), False
            return self._global_host_alias_state(
                name,
                use_node,
                depth=depth + 1,
                resolving=resolving,
            )
        if expression_type in {"ChainExpression", "ParenthesizedExpression"}:
            inner = expression.get("expression")
            if not isinstance(inner, dict):
                return frozenset({"window", "self", "globalThis"}), False
            return self._global_host_expression_state(
                inner,
                use_node,
                depth=depth + 1,
                resolving=resolving,
            )
        if expression_type == "SequenceExpression":
            expressions = expression.get("expressions") or []
            if not expressions or not isinstance(expressions[-1], dict):
                return frozenset({"window", "self", "globalThis"}), False
            return self._global_host_expression_state(
                expressions[-1],
                use_node,
                depth=depth + 1,
                resolving=resolving,
            )
        if expression_type == "ConditionalExpression":
            branch_states = [
                self._global_host_expression_state(
                    branch,
                    use_node,
                    depth=depth + 1,
                    resolving=resolving,
                )
                for branch in (expression.get("consequent"), expression.get("alternate"))
                if isinstance(branch, dict)
            ]
            if len(branch_states) != 2:
                return frozenset({"window", "self", "globalThis"}), False
            hosts = branch_states[0][0] | branch_states[1][0]
            exact = (
                branch_states[0][1]
                and branch_states[1][1]
                and branch_states[0][0] == branch_states[1][0]
            )
            return hosts, exact
        if expression_type in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return frozenset(), True
        return frozenset({"window", "self", "globalThis"}), False

    def _binding_at(self, name: str, use_node: dict[str, Any]) -> _Binding | object | None:
        use_position = self._node_position(use_node)
        for scope_id in self._scope_chain(use_node):
            records = self.bindings.get((scope_id, name), [])
            if not records:
                continue
            latest: _Binding | None = None
            for record in records:
                if not self._spend_relation_work():
                    return _UNKNOWN
                if (
                    (
                        record.kind == "variable"
                        and record.declaration_kind in {"let", "const"}
                    )
                    or record.kind == "class"
                ) and record.position > use_position:
                    return _UNKNOWN
                if (
                    record.kind in {"import", "parameter", "function"}
                    or record.position <= use_position
                ) and (latest is None or record.position > latest.position):
                    latest = record
            if latest is None:
                return _UNKNOWN
            return latest
        if self._work_exhausted:
            return _UNKNOWN
        return None

    def _identifier_expression(
        self,
        name: str,
        use_node: dict[str, Any],
    ) -> dict[str, Any] | object | None:
        binding = self._binding_at(name, use_node)
        if binding is None or binding is _UNKNOWN:
            return binding
        if not isinstance(binding, _Binding) or binding.kind in {"import", "parameter"}:
            return _UNKNOWN
        value = binding.value
        owner_id = self._execution_owner(use_node)
        use_position = self._node_position(use_node)
        if self._work_exhausted:
            return _UNKNOWN
        writes: list[_IdentifierWrite] = []
        for write in self.identifier_writes.get(name, []):
            if not self._spend_relation_work():
                return _UNKNOWN
            if write.owner_id == owner_id and binding.position < write.position < use_position:
                writes.append(write)
        if len(writes) > MAX_SEMANTIC_WRITES_PER_TARGET:
            self._record_incomplete(
                "write_candidate_cap",
                limit=MAX_SEMANTIC_WRITES_PER_TARGET,
            )
            return _UNKNOWN
        if writes:
            latest = writes[-1]
            if latest.conditional or latest.value is None:
                return _UNKNOWN
            value = latest.value
        return value

    def _latest_member_value(
        self,
        node: dict[str, Any],
        use_node: dict[str, Any],
        parameters: dict[str, _ParameterValue],
        *,
        depth: int,
    ) -> dict[str, Any] | object | None:
        static_path = self._static_member_path(node)
        if static_path is None:
            return _UNKNOWN
        root, path = static_path
        if root in parameters:
            root_value = parameters[root]
            base: dict[str, Any] | object | None = root_value.expression
            base_use = root_value.use_node
        else:
            base = self._identifier_expression(root, use_node)
            base_use = use_node
        if not isinstance(base, dict):
            return _UNKNOWN
        owner_id = self._execution_owner(use_node)
        use_position = self._node_position(use_node)
        if self._work_exhausted:
            return _UNKNOWN
        writes: list[_MemberWrite] = []
        for write in self.member_writes.get(root, []):
            if not self._spend_relation_work():
                return _UNKNOWN
            if (
                write.owner_id == owner_id
                and write.position < use_position
                and (write.path is None or write.path == path)
            ):
                writes.append(write)
        if len(writes) > MAX_SEMANTIC_WRITES_PER_TARGET:
            self._record_incomplete(
                "write_candidate_cap",
                limit=MAX_SEMANTIC_WRITES_PER_TARGET,
            )
            return _UNKNOWN
        if writes:
            latest = writes[-1]
            if latest.conditional or latest.value is None or latest.path is None:
                return _UNKNOWN
            return latest.value
        return self._member_from_initializer(
            base,
            path,
            base_use,
            parameters,
            depth=depth + 1,
        )

    def _member_from_initializer(
        self,
        value: dict[str, Any],
        path: tuple[str, ...],
        use_node: dict[str, Any],
        parameters: dict[str, _ParameterValue],
        *,
        depth: int,
    ) -> dict[str, Any] | object | None:
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return _UNKNOWN
        current: dict[str, Any] | object | None = value
        for part in path:
            if not isinstance(current, dict):
                return _UNKNOWN
            if current.get("type") == "Identifier":
                name = current.get("name")
                if not isinstance(name, str):
                    return _UNKNOWN
                if name in parameters:
                    current = parameters[name].expression
                else:
                    current = self._identifier_expression(name, use_node)
                if not isinstance(current, dict):
                    return _UNKNOWN
            if current.get("type") == "ArrayExpression":
                try:
                    index = int(part)
                except ValueError:
                    return _UNKNOWN
                elements = current.get("elements") or []
                if index < 0 or index >= len(elements) or not isinstance(elements[index], dict):
                    return _UNKNOWN
                current = elements[index]
                continue
            if current.get("type") == "ObjectExpression":
                matched: dict[str, Any] | None = None
                for prop in current.get("properties") or []:
                    if not self._spend_relation_work():
                        return _UNKNOWN
                    if not isinstance(prop, dict) or prop.get("type") != "Property":
                        return _UNKNOWN
                    key = prop.get("key")
                    if not isinstance(key, dict):
                        return _UNKNOWN
                    key_name = (
                        key.get("name") if key.get("type") == "Identifier" else key.get("value")
                    )
                    if str(key_name) == part and isinstance(prop.get("value"), dict):
                        matched = prop["value"]
                        break
                if matched is None:
                    return _UNKNOWN
                current = matched
                continue
            return _UNKNOWN
        return current

    def _literal_origins(
        self,
        expression: dict[str, Any],
        use_node: dict[str, Any],
        parameters: dict[str, _ParameterValue],
        *,
        depth: int,
        call_depth: int = 0,
    ) -> tuple[_LiteralOrigin, ...]:
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return ()
        expression_type = expression.get("type")
        if expression_type in {"Literal", "StringLiteral"} and isinstance(
            expression.get("value"), str
        ):
            value = expression["value"]
            if len(value) > MAX_SEMANTIC_SUBJECT_LENGTH:
                self._record_incomplete(
                    "subject_value_limit",
                    limit=MAX_SEMANTIC_SUBJECT_LENGTH,
                )
                return ()
            node_range = self._node_range(expression)
            if (
                node_range is None
                or node_range[1] > self.coordinate_length
                or self.literals_by_range.get(node_range) is not expression
            ):
                self._record_incomplete("source_span_out_of_bounds")
                return ()
            return (_LiteralOrigin(value, expression),)
        if expression_type == "Identifier":
            name = expression.get("name")
            if not isinstance(name, str):
                return ()
            parameter = parameters.get(name)
            if parameter is not None:
                return self._literal_origins(
                    parameter.expression,
                    parameter.use_node,
                    parameters=dict(parameter.caller_parameters),
                    depth=depth + 1,
                    call_depth=call_depth,
                )
            resolved = self._identifier_expression(name, use_node)
            if isinstance(resolved, dict):
                return self._literal_origins(
                    resolved,
                    use_node,
                    parameters,
                    depth=depth + 1,
                    call_depth=call_depth,
                )
            binding = self._binding_at(name, use_node)
            if isinstance(binding, _Binding) and binding.kind == "parameter":
                outer_contexts = self._endpoint_parameter_contexts(use_node)
                if self._work_exhausted or not outer_contexts:
                    return ()
                outer_parameters = tuple(
                    context[name] for context in outer_contexts if name in context
                )
                if outer_parameters:
                    if call_depth >= MAX_SEMANTIC_CALL_DEPTH:
                        self._record_incomplete(
                            "direct_call_depth_cap",
                            limit=MAX_SEMANTIC_CALL_DEPTH,
                        )
                        return ()
                    origins: list[_LiteralOrigin] = []
                    seen_origin_ids: set[int] = set()
                    for outer_parameter in outer_parameters:
                        for origin in self._literal_origins(
                            outer_parameter.expression,
                            outer_parameter.use_node,
                            parameters={},
                            depth=depth + 1,
                            call_depth=call_depth + 1,
                        ):
                            if not self._spend_relation_work():
                                return ()
                            origin_id = id(origin.node)
                            if origin_id in seen_origin_ids:
                                continue
                            seen_origin_ids.add(origin_id)
                            origins.append(origin)
                    return tuple(origins)
            return ()
        if expression_type == "MemberExpression":
            resolved_member = self._latest_member_value(
                expression,
                use_node,
                parameters,
                depth=depth + 1,
            )
            if isinstance(resolved_member, dict):
                return self._literal_origins(
                    resolved_member,
                    use_node,
                    parameters,
                    depth=depth + 1,
                    call_depth=call_depth,
                )
        return ()

    @staticmethod
    def _callee_terminal_name(callee: dict[str, Any]) -> str:
        if callee.get("type") == "Identifier":
            name = callee.get("name")
            return name.lower() if isinstance(name, str) else ""
        if callee.get("type") == "MemberExpression":
            prop = callee.get("property")
            if not isinstance(prop, dict):
                return ""
            value = prop.get("name") if prop.get("type") == "Identifier" else prop.get("value")
            return str(value).lower() if isinstance(value, (str, int)) else ""
        return ""

    def _callee_is_atob(
        self,
        callee: dict[str, Any],
        use_node: dict[str, Any],
    ) -> bool:
        if callee.get("type") == "Identifier" and callee.get("name") == "atob":
            binding = self._binding_at("atob", use_node)
            owner_id = self._execution_owner(use_node)
            use_position = self._node_position(use_node)
            if self._work_exhausted:
                return False
            for write in self.identifier_writes.get("atob", []):
                if not self._spend_relation_work():
                    return False
                if write.owner_id == owner_id and write.position < use_position:
                    return False
            return binding is None
        static_path = self._static_member_path(callee)
        if static_path is None:
            return False
        root, path = static_path
        if root not in {"window", "self", "globalThis"} or path != ("atob",):
            return False
        if self._binding_at(root, use_node) is not None:
            return False
        use_position = self._node_position(use_node)
        for member_write in self.member_writes.get(root, []):
            if not self._spend_relation_work():
                return False
            if member_write.position < use_position and (
                member_write.path is None or member_write.path == ("atob",)
            ):
                return False
        return True

    def _resolved_callee_is_atob(
        self,
        callee: dict[str, Any],
        use_node: dict[str, Any],
    ) -> bool:
        if self._callee_is_atob(callee, use_node):
            return True
        if callee.get("type") != "Identifier":
            return False
        name = callee.get("name")
        if not isinstance(name, str):
            return False
        resolved = self._identifier_expression(name, use_node)
        return isinstance(resolved, dict) and self._callee_is_atob(resolved, use_node)

    def _callable_node(
        self,
        callee: dict[str, Any],
        use_node: dict[str, Any],
        *,
        depth: int = 0,
        seen: frozenset[tuple[int, str]] = frozenset(),
    ) -> dict[str, Any] | None:
        if depth > MAX_SEMANTIC_CALL_DEPTH:
            self._record_incomplete(
                "direct_call_depth_cap",
                limit=MAX_SEMANTIC_CALL_DEPTH,
            )
            return None
        if callee.get("type") in {"FunctionExpression", "ArrowFunctionExpression"}:
            return callee
        if callee.get("type") != "Identifier":
            return None
        name = callee.get("name")
        if not isinstance(name, str):
            return None
        binding = self._binding_at(name, use_node)
        if isinstance(binding, _Binding):
            if binding.kind == "function":
                return binding.node
            binding_key = (binding.scope_id, binding.name)
            if (
                binding.kind != "variable"
                or binding.declaration_kind != "const"
                or binding_key in seen
                or self._identifier_writes_before(
                    name,
                    binding.position,
                    use_node,
                )
            ):
                return None
            resolved = self._identifier_expression(name, use_node)
            if isinstance(resolved, dict):
                if resolved.get("type") in _FUNCTION_TYPES:
                    return resolved
                if resolved.get("type") == "Identifier":
                    return self._callable_node(
                        resolved,
                        binding.node,
                        depth=depth + 1,
                        seen=seen | {binding_key},
                    )
                target = self._exact_callable_target(
                    resolved,
                    binding.node,
                    depth=depth + 1,
                    resolving=frozenset({id(binding)}),
                )
                if target is not None and target.callable:
                    return target.function
        return None

    def _ordinary_function_is_constructable(self, function: dict[str, Any]) -> bool:
        if (
            function.get("type") not in {"FunctionDeclaration", "FunctionExpression"}
            or function.get("async")
            or function.get("generator")
        ):
            return False
        edge = self._parent_edge(function)
        if edge is None or function.get("type") == "FunctionDeclaration":
            return True
        parent = edge.parent
        return not (
            (parent.get("type") == "Property" and bool(parent.get("method")))
            or (parent.get("type") == "MethodDefinition" and edge.field == "value")
        )

    def _exact_class_constructor_target(
        self,
        class_node: dict[str, Any],
    ) -> _ExactCallableTarget | None:
        body = class_node.get("body")
        elements = body.get("body") if isinstance(body, dict) else None
        if (
            class_node.get("type") not in {"ClassDeclaration", "ClassExpression"}
            or class_node.get("superClass") is not None
            or not isinstance(elements, list)
            or len(elements) != 1
            or not self._spend_relation_work()
        ):
            return None
        constructor = elements[0]
        function = constructor.get("value") if isinstance(constructor, dict) else None
        if (
            not isinstance(constructor, dict)
            or constructor.get("type") != "MethodDefinition"
            or constructor.get("kind") != "constructor"
            or constructor.get("computed")
            or constructor.get("static")
            or not isinstance(function, dict)
            or function.get("type") != "FunctionExpression"
            or function.get("async")
            or function.get("generator")
        ):
            return None
        return _ExactCallableTarget(function, (), False, True)

    def _exact_unique_returned_callable_target(
        self,
        target: _ExactCallableTarget,
    ) -> _ExactCallableTarget | None:
        function = target.function
        if function.get("async") or function.get("generator"):
            return None
        body = function.get("body")
        if not isinstance(body, dict):
            return None
        result: dict[str, Any] | None = None
        if body.get("type") != "BlockStatement":
            result = body
        else:
            statements = body.get("body")
            if not isinstance(statements, list) or not statements:
                return None
            for index, statement in enumerate(statements):
                if not isinstance(statement, dict) or not self._spend_relation_work():
                    return None
                if statement.get("type") == "ReturnStatement":
                    argument = statement.get("argument")
                    if (
                        result is not None
                        or index != len(statements) - 1
                        or not isinstance(argument, dict)
                    ):
                        return None
                    result = argument
                    continue
                expression = statement.get("expression")
                if (
                    result is not None
                    or statement.get("type") != "ExpressionStatement"
                    or not isinstance(expression, dict)
                    or expression.get("type") not in {"Literal", "StringLiteral"}
                    or not isinstance(expression.get("value"), str)
                ):
                    return None
        if result is None:
            return None
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if result.get("type") not in {
                "ChainExpression",
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
                "TSTypeAssertion",
            }:
                break
            expression = result.get("expression")
            if not isinstance(expression, dict) or not self._spend_relation_work():
                return None
            result = expression
        else:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return None
        if (
            result.get("type") not in {"FunctionExpression", "ArrowFunctionExpression"}
            or result.get("async")
            or result.get("generator")
        ):
            return None
        return _ExactCallableTarget(
            result,
            (),
            True,
            self._ordinary_function_is_constructable(result),
        )

    def _exact_callable_target(
        self,
        expression: dict[str, Any],
        use_node: dict[str, Any],
        *,
        depth: int = 0,
        resolving: frozenset[int] = frozenset(),
    ) -> _ExactCallableTarget | None:
        if depth > MAX_SEMANTIC_CALL_DEPTH:
            self._record_incomplete(
                "direct_call_depth_cap",
                limit=MAX_SEMANTIC_CALL_DEPTH,
            )
            return None
        expression_id = id(expression)
        if expression_id in resolving or not self._spend_relation_work():
            return None
        nested_resolving = resolving | {expression_id}
        expression_type = expression.get("type")
        if expression_type in {"FunctionDeclaration", "FunctionExpression"}:
            return _ExactCallableTarget(
                expression,
                (),
                True,
                self._ordinary_function_is_constructable(expression),
            )
        if expression_type == "ArrowFunctionExpression":
            return _ExactCallableTarget(expression, (), True, False)
        if expression_type in {"ClassDeclaration", "ClassExpression"}:
            return self._exact_class_constructor_target(expression)
        if expression_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
            "TSTypeAssertion",
        }:
            inner = expression.get("expression")
            return (
                self._exact_callable_target(
                    inner,
                    use_node,
                    depth=depth + 1,
                    resolving=nested_resolving,
                )
                if isinstance(inner, dict)
                else None
            )
        if expression_type == "Identifier":
            name = expression.get("name")
            if not isinstance(name, str):
                return None
            binding = self._binding_at(name, use_node)
            if not isinstance(binding, _Binding) or id(binding) in resolving:
                return None
            if binding.kind == "function":
                return _ExactCallableTarget(
                    binding.node,
                    (),
                    True,
                    self._ordinary_function_is_constructable(binding.node),
                )
            if binding.kind == "class":
                if self._identifier_writes_before(name, binding.position, use_node):
                    return None
                return self._exact_class_constructor_target(binding.node)
            if (
                binding.kind != "variable"
                or binding.declaration_kind != "const"
                or self._identifier_writes_before(name, binding.position, use_node)
            ):
                return None
            resolved = self._identifier_expression(name, use_node)
            return (
                self._exact_callable_target(
                    resolved,
                    binding.node,
                    depth=depth + 1,
                    resolving=nested_resolving | {id(binding)},
                )
                if isinstance(resolved, dict)
                else None
            )
        if expression_type not in {"CallExpression", "NewExpression"}:
            return None
        callee = expression.get("callee")
        arguments = expression.get("arguments")
        if not isinstance(callee, dict) or not isinstance(arguments, list):
            return None
        if (
            expression_type == "CallExpression"
            and callee.get("type") == "MemberExpression"
            and self._static_property_name(callee) == "bind"
        ):
            bind_target = callee.get("object")
            if (
                expression.get("optional")
                or not isinstance(bind_target, dict)
                or any(
                    not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
                    for argument in arguments
                )
                or not self._spend_relation_work(len(arguments))
            ):
                return None
            if bind_target.get("type") == "Identifier":
                bind_name = bind_target.get("name")
                if not isinstance(bind_name, str) or not self._symbol_is_stable(
                    bind_name,
                    expression,
                    member_path=("bind",),
                ):
                    return None
            target = self._exact_callable_target(
                bind_target,
                expression,
                depth=depth + 1,
                resolving=nested_resolving,
            )
            if target is None:
                return None
            return _ExactCallableTarget(
                target.function,
                (*target.bound_arguments, *arguments[1:]),
                target.callable,
                target.constructable,
                target.returned_from,
            )
        invoked = self._exact_invoked_callable_target(
            expression,
            depth=depth + 1,
            resolving=nested_resolving,
        )
        if invoked is None:
            return None
        returned = self._exact_unique_returned_callable_target(invoked)
        if returned is None:
            return None
        return _ExactCallableTarget(
            returned.function,
            returned.bound_arguments,
            returned.callable,
            returned.constructable,
            expression,
        )

    def _exact_invoked_callable_target(
        self,
        invocation: dict[str, Any],
        *,
        depth: int = 0,
        resolving: frozenset[int] = frozenset(),
    ) -> _ExactCallableTarget | None:
        invocation_type = invocation.get("type")
        callee = invocation.get("callee")
        if invocation_type not in {"CallExpression", "NewExpression"} or not isinstance(
            callee,
            dict,
        ):
            return None
        target = self._exact_callable_target(
            callee,
            invocation,
            depth=depth + 1,
            resolving=resolving,
        )
        if target is None or (
            invocation_type == "NewExpression"
            and not target.constructable
            or invocation_type == "CallExpression"
            and not target.callable
        ):
            return None
        return target

    @staticmethod
    def _single_function_result(function: dict[str, Any]) -> dict[str, Any] | None:
        body = function.get("body")
        if not isinstance(body, dict):
            return None
        if body.get("type") != "BlockStatement":
            return body
        statements = body.get("body") or []
        if len(statements) != 1 or not isinstance(statements[0], dict):
            return None
        statement = statements[0]
        if statement.get("type") != "ReturnStatement":
            return None
        argument = statement.get("argument")
        return argument if isinstance(argument, dict) else None

    def _trace_atob(
        self,
        expression: dict[str, Any],
        use_node: dict[str, Any],
        parameters: dict[str, _ParameterValue],
        *,
        depth: int,
        call_depth: int,
    ) -> tuple[_DecodedOrigin, ...]:
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return ()
        if expression.get("type") == "Identifier":
            name = expression.get("name")
            if isinstance(name, str):
                parameter = parameters.get(name)
                if parameter is not None:
                    return self._trace_atob(
                        parameter.expression,
                        parameter.use_node,
                        dict(parameter.caller_parameters),
                        depth=depth + 1,
                        call_depth=call_depth,
                    )
                resolved = self._identifier_expression(name, use_node)
                if isinstance(resolved, dict):
                    return self._trace_atob(
                        resolved,
                        use_node,
                        parameters,
                        depth=depth + 1,
                        call_depth=call_depth,
                    )
                binding = self._binding_at(name, use_node)
                if isinstance(binding, _Binding) and binding.kind == "parameter":
                    outer_contexts = self._endpoint_parameter_contexts(use_node)
                    if self._work_exhausted or not outer_contexts:
                        return ()
                    outer_parameters = tuple(
                        context[name] for context in outer_contexts if name in context
                    )
                    if outer_parameters:
                        if call_depth >= MAX_SEMANTIC_CALL_DEPTH:
                            self._record_incomplete(
                                "direct_call_depth_cap",
                                limit=MAX_SEMANTIC_CALL_DEPTH,
                            )
                            return ()
                        decoded_origins: list[_DecodedOrigin] = []
                        seen_decoded_origins: set[tuple[str, int]] = set()
                        for outer_parameter in outer_parameters:
                            for decoded_origin in self._trace_atob(
                                outer_parameter.expression,
                                outer_parameter.use_node,
                                {},
                                depth=depth + 1,
                                call_depth=call_depth + 1,
                            ):
                                if not self._spend_relation_work():
                                    return ()
                                identity = (
                                    decoded_origin.decoded_value,
                                    id(decoded_origin.origin.node),
                                )
                                if identity in seen_decoded_origins:
                                    continue
                                seen_decoded_origins.add(identity)
                                decoded_origins.append(decoded_origin)
                        return tuple(decoded_origins)
            return ()
        if expression.get("type") != "CallExpression":
            return ()
        callee = expression.get("callee")
        arguments = expression.get("arguments") or []
        if not isinstance(callee, dict):
            return ()
        if self._resolved_callee_is_atob(callee, expression):
            if not arguments or not isinstance(arguments[0], dict):
                return ()
            expression_range = self._node_range(expression)
            origins = self._literal_origins(
                arguments[0],
                expression,
                parameters,
                depth=depth + 1,
                call_depth=call_depth,
            )
            if self._work_exhausted:
                return ()
            decoded_value = (
                self.static_atob_values.get(expression_range)
                if expression_range is not None
                else None
            )
            decoded: list[_DecodedOrigin] = []
            if isinstance(decoded_value, str):
                for origin in origins:
                    if not self._spend_relation_work():
                        return ()
                    decoded.append(_DecodedOrigin(decoded_value, origin))
                return tuple(decoded)
            if expression_range is None:
                return ()
            candidates = self._public_atob_candidates_by_expression_range.get(
                expression_range,
                (),
            )
            seen_candidate_decoded_origins: set[tuple[str, int]] = set()
            for origin in origins:
                location = self._node_location(origin.node)
                if location is None:
                    continue
                origin_key = (location[0], location[1], origin.value)
                origin_nodes = self.literal_nodes_by_key.get(origin_key, ())
                if len(origin_nodes) != 1 or origin_nodes[0] is not origin.node:
                    continue
                for _ordinal, candidate in candidates:
                    if not self._spend_relation_work():
                        return ()
                    exact_origin = _exact_atob_origin(
                        candidate,
                        expected_file_hash=self.ir.file_hash,
                        source_length=len(self.source_content),
                        spend=self._spend_relation_work,
                    )
                    if self._work_exhausted:
                        return ()
                    if exact_origin is None:
                        continue
                    literal_keys, _source_ranges, transformed_origin = exact_origin
                    source_origin, candidate_decoded_value = transformed_origin
                    if source_origin[1] != origin.value or origin_key not in literal_keys:
                        continue
                    identity = (candidate_decoded_value, id(origin.node))
                    if identity in seen_candidate_decoded_origins:
                        continue
                    seen_candidate_decoded_origins.add(identity)
                    decoded.append(_DecodedOrigin(candidate_decoded_value, origin))
            return tuple(decoded)
        if call_depth >= MAX_SEMANTIC_CALL_DEPTH:
            self._record_incomplete(
                "direct_call_depth_cap",
                limit=MAX_SEMANTIC_CALL_DEPTH,
            )
            return ()
        function = self._callable_node(callee, expression)
        if function is None or id(function) in self._active_functions:
            return ()
        result_expression = self._single_function_result(function)
        if result_expression is None:
            return ()
        parameter_values: dict[str, _ParameterValue] = {}
        for index, parameter in enumerate(function.get("params") or []):
            if not self._spend_relation_work():
                return ()
            if (
                index >= len(arguments)
                or not isinstance(parameter, dict)
                or parameter.get("type") != "Identifier"
                or not isinstance(arguments[index], dict)
            ):
                continue
            name = parameter.get("name")
            if isinstance(name, str):
                parameter_values[name] = _ParameterValue(
                    arguments[index],
                    expression,
                    parameters,
                )
        self._active_functions.add(id(function))
        try:
            return self._trace_atob(
                result_expression,
                result_expression,
                parameter_values,
                depth=depth + 1,
                call_depth=call_depth + 1,
            )
        finally:
            self._active_functions.discard(id(function))

    def _endpoint_operand(
        self,
        call: dict[str, Any],
        function_name: str,
    ) -> dict[str, Any] | None:
        arguments = call.get("arguments") or []
        terminal = self._callee_terminal_name(call.get("callee") or {})
        normalized = function_name.lower()
        if call.get("type") == "NewExpression":
            if normalized != "websocket" and terminal != "websocket":
                return None
            return arguments[0] if arguments and isinstance(arguments[0], dict) else None
        if normalized == "open" or terminal == "open":
            return arguments[1] if len(arguments) > 1 and isinstance(arguments[1], dict) else None
        if normalized not in _HTTP_FIRST_ARGUMENTS and terminal not in _HTTP_FIRST_ARGUMENTS:
            return None
        if not arguments or not isinstance(arguments[0], dict):
            return None
        first = arguments[0]
        if first.get("type") == "ObjectExpression":
            for prop in first.get("properties") or []:
                if not self._spend_relation_work():
                    return None
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    continue
                key = prop.get("key")
                key_name = (
                    key.get("name")
                    if isinstance(key, dict) and key.get("type") == "Identifier"
                    else key.get("value")
                    if isinstance(key, dict)
                    else None
                )
                property_value = prop.get("value")
                if key_name in {"url", "uri", "endpoint", "path"} and isinstance(
                    property_value, dict
                ):
                    return property_value
            return None
        return first

    def _published_endpoint_operand(
        self,
        call: dict[str, Any],
        source_range: tuple[int, int],
    ) -> dict[str, Any] | None:
        """Bind the native producer's URL slot to one actual argument subtree."""
        if not 0 <= source_range[0] < source_range[1] <= self.coordinate_length:
            return None
        nodes = self.nodes_by_coordinate_range.get(source_range, ())
        if len(nodes) != 1:
            return None
        operand = nodes[0]
        current = operand
        seen: set[int] = set()
        while id(current) not in seen:
            if not self._spend_relation_work():
                return None
            seen.add(id(current))
            edge = self._parent_edge(current)
            if edge is None:
                return None
            if edge.parent is call:
                return operand if edge.field == "arguments" else None
            current = edge.parent
        return None

    def _enclosing_function(
        self,
        node: dict[str, Any],
    ) -> dict[str, Any] | None:
        node_id = id(node)
        if node_id in self._enclosing_function_cache:
            return self._enclosing_function_cache[node_id]
        current = self._parent(node)
        while current is not None:
            if not self._spend_relation_work():
                return None
            if current.get("type") in _FUNCTION_TYPES:
                self._enclosing_function_cache[node_id] = current
                return current
            current = self._parent(current)
        self._enclosing_function_cache[node_id] = None
        return None

    def _exact_generator_iteration_context(
        self,
        invocation: dict[str, Any],
        function: dict[str, Any],
    ) -> bool:
        if function.get("generator") is not True:
            return False
        edge = self._parent_edge(invocation)
        if (
            edge is None
            or edge.parent.get("type") != "ForOfStatement"
            or edge.field != "right"
            or bool(edge.parent.get("await")) != (function.get("async") is True)
        ):
            return False
        arguments = invocation.get("arguments")
        candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        if not isinstance(arguments, list) or type(candidates) is not tuple:
            return False
        argument_ids = {id(argument) for argument in arguments if isinstance(argument, dict)}
        matched = 0
        for candidate in candidates:
            if not self._spend_relation_work():
                return False
            expression_range = getattr(candidate, "expression_range", None)
            literal_keys = getattr(candidate, "literal_keys", None)
            if (
                type(expression_range) is not tuple
                or len(expression_range) != 2
                or not all(type(offset) is int for offset in expression_range)
                or type(literal_keys) is not frozenset
            ):
                continue
            expression_nodes = [
                node
                for node in self.nodes_by_coordinate_range.get(expression_range, ())
                if node.get("type") == "CallExpression"
                and self._enclosing_function(node) is function
            ]
            if len(expression_nodes) != 1:
                continue
            if not any(
                len(self.literal_nodes_by_key.get(origin_key, ())) == 1
                and id(self.literal_nodes_by_key[origin_key][0]) in argument_ids
                for origin_key in literal_keys
            ):
                continue
            matched += 1
            if matched > 1:
                return False
        return matched == 1

    def _endpoint_bound_argument_use_node(
        self,
        argument: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Retain the bind-time site only for a directly captured primitive literal."""
        if (
            argument.get("type") not in {"Literal", "StringLiteral"}
            or type(argument.get("value")) not in {str, int, float, bool, type(None)}
            or "regex" in argument
            or "bigint" in argument
        ):
            # Identifiers and other expressions need captured-value semantics;
            # resolving them at the eventual invocation could observe a later write.
            return None
        edge = self._parent_edge(argument)
        if (
            edge is None
            or edge.field != "arguments"
            or type(edge.index) is not int
            or edge.index <= 0
        ):
            return None
        bind_call = edge.parent
        callee = bind_call.get("callee")
        arguments = bind_call.get("arguments")
        if (
            bind_call.get("type") != "CallExpression"
            or bind_call.get("optional")
            or not isinstance(callee, dict)
            or callee.get("type") != "MemberExpression"
            or self._static_property_name(callee) != "bind"
            or not isinstance(arguments, list)
            or edge.index >= len(arguments)
            or arguments[edge.index] is not argument
        ):
            return None
        return bind_call

    def _endpoint_parameter_contexts(
        self,
        endpoint_call: dict[str, Any],
    ) -> tuple[dict[str, _ParameterValue], ...]:
        function = self._enclosing_function(endpoint_call)
        if self._work_exhausted:
            return ()
        if function is None:
            return ({},)
        cache_key = id(function)
        cached = self._endpoint_parameter_contexts_cache.get(cache_key)
        if cached is not None:
            return cached
        parameters = function.get("params") or []
        if not parameters:
            resolved: tuple[dict[str, _ParameterValue], ...] = ({},)
            self._endpoint_parameter_contexts_cache[cache_key] = resolved
            return resolved
        for parameter in parameters:
            if not self._spend_relation_work():
                return ()
            if (
                not isinstance(parameter, dict)
                or parameter.get("type") != "Identifier"
                or not isinstance(parameter.get("name"), str)
            ):
                return ({},)
        invocations = tuple(self.invocations_by_function.get(cache_key, ()))
        if len(invocations) > MAX_SEMANTIC_PARAMETER_CONTEXTS:
            self._record_incomplete(
                "parameter_context_cap",
                limit=MAX_SEMANTIC_PARAMETER_CONTEXTS,
            )
            return ()
        if not invocations:
            resolved = ({},)
            self._endpoint_parameter_contexts_cache[cache_key] = resolved
            return resolved
        contexts: list[dict[str, _ParameterValue]] = []
        for invocation in invocations:
            arguments = invocation.get("arguments") or []
            target = self.callable_target_by_invocation.get(id(invocation))
            bound_arguments = target.bound_arguments if target is not None else ()
            if not self._spend_relation_work(len(bound_arguments) + len(arguments)):
                return ()
            bound_use_nodes: list[dict[str, Any]] = []
            bound_context_valid = target is None or target.function is function
            for argument in bound_arguments:
                bind_call = self._endpoint_bound_argument_use_node(argument)
                if bind_call is None:
                    bound_context_valid = False
                    break
                bound_use_nodes.append(bind_call)
            supplied_count = len(arguments)
            arguments = [*bound_arguments, *arguments]
            conditional_invocation = self._is_conditional(invocation)
            exact_generator_iteration = False
            if conditional_invocation:
                exact_generator_iteration = self._exact_generator_iteration_context(
                    invocation,
                    function,
                )
                if self._work_exhausted:
                    return ()
            if (
                invocation.get("optional")
                or (conditional_invocation and not exact_generator_iteration)
                or not bound_context_valid
                or len(arguments) != len(parameters)
                or any(not isinstance(argument, dict) for argument in arguments)
                or (
                    bound_arguments
                    and any(argument.get("type") == "SpreadElement" for argument in arguments)
                )
            ):
                self._record_incomplete("call_context_ambiguous")
                resolved = ({},)
                self._endpoint_parameter_contexts_cache[cache_key] = resolved
                return resolved
            if not self._spend_relation_work(len(parameters)):
                return ()
            use_nodes = [*bound_use_nodes, *([invocation] * supplied_count)]
            contexts.append(
                {
                    str(parameter["name"]): _ParameterValue(argument, use_node, {})
                    for parameter, argument, use_node in zip(
                        parameters, arguments, use_nodes, strict=True,
                    )
                }
            )
        resolved = tuple(contexts)
        self._endpoint_parameter_contexts_cache[cache_key] = resolved
        return resolved

    def _authenticated_endpoint_operands(
        self,
        finding: Finding,
    ) -> tuple[_AuthenticatedEndpointOperand, ...]:
        cache_key = id(finding)
        cached = self._authenticated_endpoint_operands_cache.get(cache_key, _UNKNOWN)
        if cached is not _UNKNOWN:
            return cached if isinstance(cached, tuple) else ()

        metadata = finding.metadata
        expected_node_type = {
            "api_endpoint": "CallExpression",
            "websocket_url": "NewExpression",
        }.get(finding.value_type)
        line = finding.evidence.line
        column = finding.evidence.column
        if (
            type(metadata) is not dict
            or finding.rule_id != "endpoint-detector"
            or finding.category is not Category.ENDPOINT
            # A request published under the documented external-code assumption (00_WORKPLAN
            # 2.1 P3) is not proven: it never authenticates the provenance of what reaches it.
            or _ASSUMED_PROVENANCE_TAG in finding.tags
            or "provenance_assumptions" in metadata
            or expected_node_type is None
            or finding.evidence.file_hash != self.ir.file_hash
            or finding.evidence.file_hash != self.analysis_file_hash
            or finding.evidence.file_url != self.ir.file_url
            or finding.evidence.ast_node_type != expected_node_type
            or type(line) is not int
            or type(column) is not int
            or line <= 0
            or column < 0
        ):
            self._authenticated_endpoint_operands_cache[cache_key] = None
            return ()
        function_name = metadata.get("function")
        if type(function_name) is not str or not function_name:
            self._authenticated_endpoint_operands_cache[cache_key] = None
            return ()

        primary_site = (line, column)
        if finding.value_type == "api_endpoint":
            raw_sites = metadata.get("call_sites")
            if type(raw_sites) is not list or not raw_sites:
                self._authenticated_endpoint_operands_cache[cache_key] = None
                return ()
            parsed_sites: list[tuple[int, int]] = []
            for raw_site in raw_sites:
                if not self._spend_relation_work():
                    return ()
                if (
                    type(raw_site) is not tuple
                    or len(raw_site) != 2
                    or type(raw_site[0]) is not int
                    or type(raw_site[1]) is not int
                    or raw_site[0] <= 0
                    or raw_site[1] < 0
                ):
                    self._authenticated_endpoint_operands_cache[cache_key] = None
                    return ()
                parsed_sites.append(raw_site)
            sites = tuple(parsed_sites)
            if sites != tuple(sorted(set(sites))) or primary_site not in sites:
                self._authenticated_endpoint_operands_cache[cache_key] = None
                return ()
        else:
            if "call_sites" in metadata:
                self._authenticated_endpoint_operands_cache[cache_key] = None
                return ()
            sites = (primary_site,)

        structural_operands: list[tuple[dict[str, Any], dict[str, Any]]] = []
        function_terminal = function_name.rsplit(".", 1)[-1].lower()
        argument_sources: dict[tuple[int, int], set[tuple[int, int]]] = defaultdict(set)
        authority = (
            self._trusted_endpoint_finding_authorities.get(id(finding))
            if self._trusted_endpoint_finding_authorities is not None else None
        )
        if type(authority) is TrustedEndpointFindingAuthority and authority.matches(finding):
            for source_line, source_column, start, end in authority.url_argument_sources:
                if not self._spend_relation_work():
                    return ()
                argument_sources[(source_line, source_column)].add((start, end))
        for site in sites:
            site_operands: list[tuple[dict[str, Any], dict[str, Any]]] = []
            for call in self.calls_by_location.get(site, ()):
                if not self._spend_relation_work():
                    return ()
                if (
                    call.get("type") != expected_node_type
                    or self._callee_terminal_name(call.get("callee") or {}) != function_terminal
                ):
                    continue
                published = argument_sources.get(site, set())
                operand = (
                    self._published_endpoint_operand(call, next(iter(published)))
                    if len(published) == 1 else None
                )
                if operand is None:
                    operand = self._endpoint_operand(call, function_name)
                if self._work_exhausted:
                    return ()
                if operand is not None:
                    site_operands.append((call, operand))
            if len(site_operands) != 1:
                self._authenticated_endpoint_operands_cache[cache_key] = None
                return ()
            structural_operands.extend(site_operands)

        traced: list[
            tuple[
                dict[str, Any],
                dict[str, Any],
                tuple[dict[str, _ParameterValue], ...],
                tuple[tuple[int, Literal["decoded_endpoint", "credential_endpoint"]], ...],
            ]
        ] = []
        has_matching_evidence = False
        for call, operand in structural_operands:
            parameter_contexts = self._endpoint_parameter_contexts(call)
            if self._work_exhausted or not parameter_contexts:
                return ()
            matched_evidence: list[
                tuple[int, Literal["decoded_endpoint", "credential_endpoint"]]
            ] = []
            seen_evidence: set[
                tuple[int, Literal["decoded_endpoint", "credential_endpoint"]]
            ] = set()
            for parameters in parameter_contexts:
                decoded_origins = self._trace_atob(
                    operand,
                    call,
                    parameters,
                    depth=0,
                    call_depth=0,
                )
                if self._work_exhausted:
                    return ()
                for decoded in decoded_origins:
                    if not self._spend_relation_work():
                        return ()
                    if not self._endpoint_values_match(
                        decoded.decoded_value,
                        finding.extracted_value,
                    ):
                        continue
                    semantic_class: Literal["decoded_endpoint", "credential_endpoint"] = (
                        "credential_endpoint"
                        if self._endpoint_carries_credential(decoded.decoded_value)
                        else "decoded_endpoint"
                    )
                    evidence = (id(decoded.origin.node), semantic_class)
                    if evidence in seen_evidence:
                        continue
                    seen_evidence.add(evidence)
                    matched_evidence.append(evidence)
                    has_matching_evidence = True
            traced.append((call, operand, parameter_contexts, tuple(matched_evidence)))

        if has_matching_evidence and finding.extracted_value != "${dynamic}":
            for call, operand, parameter_contexts, cached_evidence in traced:
                if cached_evidence:
                    continue
                raw_origins: list[_LiteralOrigin] = []
                seen_raw_origin_ids: set[int] = set()
                for parameters in parameter_contexts:
                    for origin in self._literal_origins(
                        operand,
                        call,
                        parameters,
                        depth=0,
                        call_depth=0,
                    ):
                        if not self._spend_relation_work():
                            return ()
                        origin_id = id(origin.node)
                        if origin_id in seen_raw_origin_ids:
                            continue
                        seen_raw_origin_ids.add(origin_id)
                        raw_origins.append(origin)
                    if self._work_exhausted:
                        return ()
                if not any(
                    self._endpoint_values_match(origin.value, finding.extracted_value)
                    for origin in raw_origins
                ):
                    self._authenticated_endpoint_operands_cache[cache_key] = None
                    return ()

        resolved = tuple(
            _AuthenticatedEndpointOperand(call, operand, site_evidence)
            for call, operand, _parameter_contexts, site_evidence in traced
        )
        self._authenticated_endpoint_operands_cache[cache_key] = resolved
        return resolved

    def _collect_endpoint_evidence(self) -> None:
        for finding in self.findings:
            if not self._spend_relation_work():
                return
            if (
                finding.category is not Category.ENDPOINT
                or finding.value_type not in _ENDPOINT_TYPES
            ):
                continue
            for authenticated in self._authenticated_endpoint_operands(finding):
                for origin_id, semantic_class in authenticated.evidence:
                    origin_node = self.nodes_by_id.get(origin_id)
                    if not isinstance(origin_node, dict):
                        continue
                    origin_value = origin_node.get("value")
                    if isinstance(origin_value, str):
                        self._add_evidence(
                            semantic_class,
                            _LiteralOrigin(origin_value, origin_node),
                        )

    def _endpoint_values_match(self, decoded_value: str, finding_value: str) -> bool:
        if (
            decoded_value == finding_value
            or redact_url_query_values(decoded_value) == finding_value
        ):
            return True
        projected = self._endpoint_value_projection_cache.get(decoded_value)
        if projected is None:
            if not self._spend_relation_work(max(1, len(decoded_value))):
                return False
            projected = redact_text(decoded_value)
            self._endpoint_value_projection_cache[decoded_value] = projected
        return projected == finding_value

    def _endpoint_carries_credential(self, value: str) -> bool:
        candidate = value
        if not value.startswith(("http://", "https://", "ws://", "wss://", "//")):
            candidate = f"https://semantic.invalid{value if value.startswith('/') else '/' + value}"
        parsed = urlsplit("https:" + candidate if candidate.startswith("//") else candidate)
        if parsed.username or parsed.password:
            return True
        for name, field_value in parse_qsl(parsed.query, keep_blank_values=True):
            if not self._spend_relation_work():
                return True
            if (
                field_value
                and credential_slot_for_name(
                    name,
                    location="query",
                )
                is not None
            ):
                return True
        provider_prefixes = (
            "AKIA",
            "ASIA",
            "ghp_",
            "github_pat_",
            "sk_live_",
            "rk_live_",
            "xoxb-",
            "xoxp-",
        )
        for segment in parsed.path.split("/"):
            if not self._spend_relation_work():
                return True
            if not segment:
                continue
            if segment.startswith(provider_prefixes):
                return True
            if (
                len(segment) >= 16
                and any(char.isalpha() for char in segment)
                and any(char.isdigit() for char in segment)
            ):
                return True
        return False

    def _member_was_written(
        self,
        expression: dict[str, Any],
        use_node: dict[str, Any],
    ) -> bool:
        static_path = self._static_member_path(expression)
        if static_path is None:
            return True
        root, path = static_path
        owner_id = self._execution_owner(use_node)
        use_position = self._node_position(use_node)
        if self._work_exhausted:
            return True
        writes: list[_MemberWrite] = []
        for write in self.member_writes.get(root, []):
            if not self._spend_relation_work():
                return True
            if (
                write.owner_id == owner_id
                and write.position < use_position
                and (write.path is None or write.path == path)
            ):
                writes.append(write)
        if len(writes) > MAX_SEMANTIC_WRITES_PER_TARGET:
            self._record_incomplete(
                "write_candidate_cap",
                limit=MAX_SEMANTIC_WRITES_PER_TARGET,
            )
            return True
        return bool(writes)

    def _sdk_root(
        self,
        expression: dict[str, Any],
        sdk: str,
        use_node: dict[str, Any],
        *,
        depth: int,
    ) -> bool:
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return False
        expression_type = expression.get("type")
        if expression_type == "Identifier":
            name = expression.get("name")
            if not isinstance(name, str):
                return False
            binding = self._binding_at(name, use_node)
            if isinstance(binding, _Binding):
                if binding.kind == "import":
                    return binding.sdk == sdk and self._symbol_is_stable(
                        name,
                        use_node,
                        member_path=None,
                    )
                return self._commonjs_sdk_binding(binding, use_node) == sdk
            normalized = re.sub(r"[^a-z0-9]", "", name.lower())
            return (
                binding is None
                and normalized in _SDK_GLOBAL_ROOTS.get(sdk, frozenset())
                and self._symbol_is_stable(
                    name,
                    use_node,
                    member_path=None,
                )
                and self._global_host_sdk_state_is_stable(
                    name,
                    sdk,
                    use_node,
                    member_path=None,
                )
            )
        if expression_type == "CallExpression":
            callee = expression.get("callee")
            return isinstance(callee, dict) and self._sdk_root(
                callee,
                sdk,
                expression,
                depth=depth + 1,
            )
        if expression_type == "MemberExpression":
            static_path = self._static_member_path(expression)
            if static_path is not None:
                root, path = static_path
                if (
                    root in {"window", "self", "globalThis"}
                    and len(path) == 1
                    and re.sub(r"[^a-z0-9]", "", path[0].lower())
                    in _SDK_GLOBAL_ROOTS.get(sdk, frozenset())
                    and self._binding_at(root, use_node) is None
                    and not self._member_was_written(expression, use_node)
                ):
                    return True
            child = expression.get("object")
            return isinstance(child, dict) and self._sdk_root(
                child,
                sdk,
                use_node,
                depth=depth + 1,
            )
        return False

    def _direct_sdk_root(
        self,
        expression: dict[str, Any],
        sdk: str,
        use_node: dict[str, Any],
        *,
        depth: int,
    ) -> bool:
        if expression.get("type") == "Identifier":
            return self._sdk_root(
                expression,
                sdk,
                use_node,
                depth=depth + 1,
            )
        static_path = self._static_member_path(expression)
        if (
            static_path is None
            or static_path[0] not in {"window", "self", "globalThis"}
            or len(static_path[1]) != 1
        ):
            return False
        return self._sdk_root(
            expression,
            sdk,
            use_node,
            depth=depth + 1,
        )

    def _direct_sdk_factory_call(
        self,
        expression: dict[str, Any],
        sdk: str,
        use_node: dict[str, Any],
        *,
        depth: int,
    ) -> bool:
        if expression.get("type") != "CallExpression" or expression.get("optional"):
            return False
        callee = expression.get("callee")
        if not isinstance(callee, dict) or self._callee_terminal_name(
            callee
        ) not in _SDK_CALLABLE_FACTORY_NAMES.get(sdk, frozenset()):
            return False
        if callee.get("type") == "Identifier":
            return self._direct_sdk_root(
                callee,
                sdk,
                use_node,
                depth=depth + 1,
            )
        receiver = callee.get("object")
        return (
            isinstance(receiver, dict)
            and self._sdk_member_is_stable(callee, use_node, sdk=sdk)
            and self._direct_sdk_root(
                receiver,
                sdk,
                use_node,
                depth=depth + 1,
            )
        )

    def _identifier_writes_before(
        self,
        name: str,
        binding_position: int,
        use_node: dict[str, Any],
    ) -> bool:
        owner_id = self._execution_owner(use_node)
        use_position = self._node_position(use_node)
        if self._work_exhausted:
            return True
        writes: list[_IdentifierWrite] = []
        for write in self.identifier_writes.get(name, []):
            if not self._spend_relation_work():
                return True
            if write.owner_id == owner_id and binding_position < write.position < use_position:
                writes.append(write)
        if len(writes) > MAX_SEMANTIC_WRITES_PER_TARGET:
            self._record_incomplete(
                "write_candidate_cap",
                limit=MAX_SEMANTIC_WRITES_PER_TARGET,
            )
            return True
        return bool(writes)

    def _identifier_origin(
        self,
        name: str,
        use_node: dict[str, Any],
        *,
        depth: int = 0,
        seen: frozenset[tuple[int, str]] = frozenset(),
    ) -> tuple[tuple[str, int, int, str], int] | None:
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return None
        binding = self._binding_at(name, use_node)
        if binding is _UNKNOWN:
            return None
        if binding is None:
            return ("global", 0, 0, name), -1
        if not isinstance(binding, _Binding):
            return None
        binding_key = (binding.scope_id, binding.name)
        if binding_key in seen:
            return None
        if (
            binding.kind == "variable"
            and binding.declaration_kind == "const"
            and isinstance(binding.value, dict)
            and binding.value.get("type") == "Identifier"
            and not self._identifier_writes_before(
                binding.name,
                binding.position,
                use_node,
            )
        ):
            target_name = binding.value.get("name")
            if isinstance(target_name, str):
                return self._identifier_origin(
                    target_name,
                    binding.node,
                    depth=depth + 1,
                    seen=seen | {binding_key},
                )
        return (
            "binding",
            binding.scope_id,
            id(binding.node),
            binding.name,
        ), binding.position

    def _expression_origin(
        self,
        expression: dict[str, Any],
    ) -> tuple[tuple[str, int, int, str], int] | None:
        if expression.get("type") == "Identifier":
            name = expression.get("name")
            return self._identifier_origin(name, expression) if isinstance(name, str) else None
        static_path = self._static_member_path(expression)
        if static_path is None:
            return None
        return self._identifier_origin(static_path[0], expression)

    def _function_references_origin(
        self,
        function: dict[str, Any],
        origin: tuple[str, int, int, str],
    ) -> bool:
        body = function.get("body")
        if not isinstance(body, dict):
            return False
        pending = [body]
        visited = 0
        while pending:
            if not self._spend_relation_work():
                return True
            node = pending.pop()
            visited += 1
            if visited > MAX_SEMANTIC_WRITES_PER_TARGET:
                self._record_incomplete(
                    "write_candidate_cap",
                    limit=MAX_SEMANTIC_WRITES_PER_TARGET,
                )
                return True
            if node is not body and node.get("type") in _FUNCTION_TYPES:
                continue
            if node.get("type") == "Identifier":
                name = node.get("name")
                resolved = self._identifier_origin(name, node) if isinstance(name, str) else None
                if resolved is not None and resolved[0] == origin:
                    return True
            for key, value in node.items():
                if key in {"loc", "range", "_bundleinspector_source_coordinates"}:
                    continue
                if _is_parser_owned_non_source_child(node, key):
                    continue
                if isinstance(value, dict) and isinstance(value.get("type"), str):
                    pending.append(value)
                elif isinstance(value, list):
                    pending.extend(
                        item
                        for item in value
                        if isinstance(item, dict) and isinstance(item.get("type"), str)
                    )
        return False

    def stable_browser_name_call(self, call: dict, path: tuple[str, ...]) -> bool:
        """Only a source-bound call to an unshadowed, stable browser API owns a public name."""
        root, *members = path
        if (
            self.work_exhausted or self._binding_at(root, call) is not None
            or self.dynamic_scope_hazard_owners.intersection(self._scope_chain(call))
        ):
            return False
        if not self._symbol_is_stable(root, call, member_path=tuple(members) or None):
            return False
        global_path = path[1:] if root in _BROWSER_HOSTS else path
        return all(
            self._symbol_is_stable(host, call, member_path=global_path[:length])
            for host in _BROWSER_HOSTS
            for length in range(1, len(global_path) + 1)
        )

    def _symbol_is_stable(
        self,
        name: str,
        use_node: dict[str, Any],
        *,
        member_path: tuple[str, ...] | None,
    ) -> bool:
        cache_key = (name, id(use_node), member_path)
        cached = self._symbol_stability_cache.get(cache_key)
        if cached is not None:
            return cached
        result = self._compute_symbol_is_stable(
            name,
            use_node,
            member_path=member_path,
        )
        if not self._work_exhausted:
            self._symbol_stability_cache[cache_key] = result
        return result

    def _compute_symbol_is_stable(
        self,
        name: str,
        use_node: dict[str, Any],
        *,
        member_path: tuple[str, ...] | None,
    ) -> bool:
        resolved = self._identifier_origin(name, use_node)
        if resolved is None:
            return False
        origin, start_position = resolved
        use_position = self._node_position(use_node)
        owner_id = self._execution_owner(use_node)
        candidates = 0
        for identifier_records in self.identifier_writes.values():
            for identifier_write in identifier_records:
                if not self._spend_relation_work():
                    return False
                if identifier_write.owner_id != owner_id or not (
                    start_position < identifier_write.position < use_position
                ):
                    continue
                write_origin = self._identifier_origin(
                    identifier_write.name,
                    identifier_write.node,
                )
                if write_origin is None or write_origin[0] != origin:
                    continue
                candidates += 1
                if candidates > MAX_SEMANTIC_WRITES_PER_TARGET:
                    self._record_incomplete(
                        "write_candidate_cap",
                        limit=MAX_SEMANTIC_WRITES_PER_TARGET,
                    )
                return False
        if member_path is not None:
            for member_records in self.member_writes.values():
                for member_write in member_records:
                    if not self._spend_relation_work():
                        return False
                    if (
                        member_write.owner_id != owner_id
                        or not (start_position < member_write.position < use_position)
                        or (member_write.path is not None and member_write.path != member_path)
                    ):
                        continue
                    write_origin = self._identifier_origin(
                        member_write.root,
                        member_write.node,
                    )
                    if write_origin is None or write_origin[0] != origin:
                        continue
                    candidates += 1
                    if candidates > MAX_SEMANTIC_WRITES_PER_TARGET:
                        self._record_incomplete(
                            "write_candidate_cap",
                            limit=MAX_SEMANTIC_WRITES_PER_TARGET,
                        )
                    return False
        for candidate in self.effect_nodes_by_owner.get(owner_id, ()):
            if not self._spend_relation_work():
                return False
            position = self._node_position(candidate)
            if not (start_position < position < use_position):
                continue
            if candidate.get("type") == "AssignmentExpression":
                candidates += 1
                if candidates > MAX_SEMANTIC_WRITES_PER_TARGET:
                    self._record_incomplete(
                        "write_candidate_cap",
                        limit=MAX_SEMANTIC_WRITES_PER_TARGET,
                    )
                    return False
                left = candidate.get("left")
                right = candidate.get("right")
                right_origin = self._expression_origin(right) if isinstance(right, dict) else None
                if (
                    isinstance(left, dict)
                    and left.get("type") == "MemberExpression"
                    and right_origin is not None
                    and right_origin[0] == origin
                ):
                    return False
                continue
            if candidate.get("type") != "CallExpression":
                continue
            candidates += 1
            if candidates > MAX_SEMANTIC_WRITES_PER_TARGET:
                self._record_incomplete(
                    "write_candidate_cap",
                    limit=MAX_SEMANTIC_WRITES_PER_TARGET,
                )
                return False
            for argument in candidate.get("arguments") or []:
                if not self._spend_relation_work():
                    return False
                if not isinstance(argument, dict):
                    continue
                argument_origin = self._expression_origin(argument)
                if argument_origin is not None and argument_origin[0] == origin:
                    return False
            callee = candidate.get("callee")
            function = self._callable_node(callee, candidate) if isinstance(callee, dict) else None
            if function is not None and self._function_references_origin(function, origin):
                return False
        return True

    def _static_eval_write_path(
        self,
        target: dict[str, Any],
        *,
        normalized_name: str,
    ) -> tuple[str, ...] | object | None:
        if target.get("type") == "Identifier":
            name = target.get("name")
            return (name,) if isinstance(name, str) else None
        if target.get("type") != "MemberExpression":
            return None
        static_path = self._static_member_path(target)
        if static_path is not None:
            return (static_path[0], *static_path[1])

        current: object = target
        while isinstance(current, dict) and current.get("type") == "MemberExpression":
            current = current.get("object")
        root = current.get("name") if isinstance(current, dict) else None
        if not isinstance(root, str):
            return None
        normalized_root = re.sub(r"[^a-z0-9]", "", root.lower())
        if normalized_root == normalized_name or normalized_root in {
            "window",
            "self",
            "globalthis",
        }:
            return _UNKNOWN
        return None

    @staticmethod
    def _eval_write_affects_sdk(
        path: tuple[str, ...],
        *,
        normalized_name: str,
        normalized_member_path: tuple[str, ...],
    ) -> bool:
        normalized = tuple(part.lower() for part in path)
        if normalized and normalized[0] in {"window", "self", "globalthis"}:
            normalized = normalized[1:]
        if not normalized:
            return False
        written_root = re.sub(r"[^a-z0-9]", "", normalized[0])
        if written_root != normalized_name:
            return False
        written_tail = normalized[1:]
        return (
            len(written_tail) <= len(normalized_member_path)
            and normalized_member_path[: len(written_tail)] == written_tail
        )

    def _static_eval_sdk_mutation_state(
        self,
        source: str,
        *,
        normalized_name: str,
        normalized_member_path: tuple[str, ...],
        outer_conditional: bool,
    ) -> str:
        if len(source) > MAX_SEMANTIC_EVAL_SOURCE_LENGTH:
            return "ambiguous"
        from bundleInspector.parser.js_parser import parse_js

        parsed = parse_js(source)
        if not parsed.success or parsed.partial or not isinstance(parsed.ast, dict):
            return "ambiguous"

        conditional_containers = {
            "ArrowFunctionExpression",
            "CatchClause",
            "ConditionalExpression",
            "DoWhileStatement",
            "ForInStatement",
            "ForOfStatement",
            "ForStatement",
            "FunctionDeclaration",
            "FunctionExpression",
            "IfStatement",
            "LogicalExpression",
            "SwitchCase",
            "SwitchStatement",
            "TryStatement",
            "WhileStatement",
        }
        stack: list[tuple[dict[str, Any], bool]] = [(parsed.ast, outer_conditional)]
        visited = 0
        state = "none"
        while stack:
            node, conditional = stack.pop()
            visited += 1
            if visited > MAX_SEMANTIC_AST_NODES or not self._spend_relation_work():
                return "ambiguous"
            node_type = node.get("type")
            target: dict[str, Any] | None = None
            if node_type == "AssignmentExpression":
                candidate = node.get("left")
                target = candidate if isinstance(candidate, dict) else None
            elif node_type == "UpdateExpression" or (
                node_type == "UnaryExpression" and node.get("operator") == "delete"
            ):
                candidate = node.get("argument")
                target = candidate if isinstance(candidate, dict) else None
            if target is not None:
                path = self._static_eval_write_path(
                    target,
                    normalized_name=normalized_name,
                )
                if path is _UNKNOWN:
                    state = "ambiguous"
                elif isinstance(path, tuple) and self._eval_write_affects_sdk(
                    path,
                    normalized_name=normalized_name,
                    normalized_member_path=normalized_member_path,
                ):
                    if not conditional:
                        return "definite"
                    state = "ambiguous"

            child_conditional = conditional or node_type in conditional_containers
            for value in node.values():
                if isinstance(value, dict) and isinstance(value.get("type"), str):
                    stack.append((value, child_conditional))
                elif isinstance(value, list):
                    for child in reversed(value):
                        if isinstance(child, dict) and isinstance(child.get("type"), str):
                            stack.append((child, child_conditional))
        return state

    def _direct_eval_sdk_state_before_use(
        self,
        *,
        owner_id: int,
        use_position: int,
        normalized_name: str,
        normalized_member_path: tuple[str, ...],
    ) -> str:
        candidates = 0
        for call in self.direct_eval_calls_by_owner.get(owner_id, ()):
            if not self._spend_relation_work():
                return "ambiguous"
            if self._node_position(call) >= use_position:
                continue
            candidates += 1
            if candidates > MAX_SEMANTIC_WRITES_PER_TARGET:
                return "ambiguous"
            arguments = call.get("arguments") or []
            if not arguments:
                continue
            argument = arguments[0]
            if not isinstance(argument, dict) or argument.get("type") != "Literal":
                return "ambiguous"
            source = argument.get("value")
            if not isinstance(source, str):
                continue
            state = self._static_eval_sdk_mutation_state(
                source,
                normalized_name=normalized_name,
                normalized_member_path=normalized_member_path,
                outer_conditional=self._is_conditional(call),
            )
            if state != "none":
                return state
        return "none"

    def _global_host_sdk_state_is_stable(
        self,
        name: str,
        sdk: str,
        use_node: dict[str, Any],
        *,
        member_path: tuple[str, ...] | None,
    ) -> bool:
        if self._binding_at(name, use_node) is not None:
            return True
        normalized_name = re.sub(r"[^a-z0-9]", "", name.lower())
        if normalized_name not in _SDK_GLOBAL_ROOTS.get(sdk, frozenset()):
            return True
        owner_id = self._execution_owner(use_node)
        use_position = self._node_position(use_node)
        normalized_member_path = tuple(part.lower() for part in (member_path or ()))
        eval_state = self._direct_eval_sdk_state_before_use(
            owner_id=owner_id,
            use_position=use_position,
            normalized_name=normalized_name,
            normalized_member_path=normalized_member_path,
        )
        if eval_state != "none":
            if eval_state == "ambiguous":
                self._record_incomplete("sdk_provider_state_ambiguous")
            return False
        candidates = 0
        for host in ("window", "self", "globalThis"):
            host_binding = self._binding_at(host, use_node)
            if host_binding is _UNKNOWN:
                self._record_incomplete("sdk_provider_state_ambiguous")
                return False
            if host_binding is not None:
                continue
            for write in self.member_writes.get(host, ()):
                if not self._spend_relation_work():
                    return False
                if write.owner_id != owner_id or write.position >= use_position:
                    continue
                candidates += 1
                if candidates > MAX_SEMANTIC_WRITES_PER_TARGET:
                    self._record_incomplete(
                        "write_candidate_cap",
                        limit=MAX_SEMANTIC_WRITES_PER_TARGET,
                    )
                    return False
                if write.path is None:
                    if write.conditional:
                        self._record_incomplete("sdk_provider_state_ambiguous")
                    return False
                if not write.path:
                    continue
                written_root = re.sub(r"[^a-z0-9]", "", write.path[0].lower())
                if written_root != normalized_name:
                    continue
                written_tail = tuple(part.lower() for part in write.path[1:])
                if (
                    len(written_tail) > len(normalized_member_path)
                    or normalized_member_path[: len(written_tail)] != written_tail
                ):
                    continue
                if write.conditional:
                    self._record_incomplete("sdk_provider_state_ambiguous")
                return False
        return True

    def _sdk_member_is_stable(
        self,
        expression: dict[str, Any],
        use_node: dict[str, Any],
        *,
        sdk: str,
    ) -> bool:
        static_path = self._static_member_path(expression)
        if static_path is None or not static_path[1]:
            return False
        root, path = static_path
        return self._symbol_is_stable(
            root,
            use_node,
            member_path=path,
        ) and self._global_host_sdk_state_is_stable(
            root,
            sdk,
            use_node,
            member_path=path,
        )

    def _verified_sdk_client(
        self,
        expression: dict[str, Any],
        sdk: str,
        use_node: dict[str, Any],
        *,
        depth: int,
    ) -> bool:
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return False
        if expression.get("type") == "Identifier":
            name = expression.get("name")
            if not isinstance(name, str):
                return False
            binding = self._binding_at(name, use_node)
            if not isinstance(binding, _Binding) or binding.kind != "variable":
                return False
            if not self._symbol_is_stable(
                name,
                use_node,
                member_path=None,
            ):
                return False
            return isinstance(binding.value, dict) and self._verified_sdk_client(
                binding.value,
                sdk,
                binding.node,
                depth=depth + 1,
            )
        if expression.get("type") not in {"CallExpression", "NewExpression"}:
            return False
        callee = expression.get("callee")
        if not isinstance(callee, dict):
            return False
        if expression.get("type") == "NewExpression":
            return (
                callee.get("type") != "Identifier"
                or (
                    isinstance(callee.get("name"), str)
                    and self._symbol_is_stable(
                        callee["name"],
                        expression,
                        member_path=None,
                    )
                )
            ) and self._sdk_root(callee, sdk, expression, depth=depth + 1)
        method = self._callee_terminal_name(callee)
        if callee.get("type") == "Identifier":
            name = callee.get("name")
            if not isinstance(name, str) or not self._symbol_is_stable(
                name,
                expression,
                member_path=None,
            ):
                return False
            if method in _SDK_FACTORY_METHODS and self._sdk_root(
                callee,
                sdk,
                expression,
                depth=depth + 1,
            ):
                return True
            binding = self._binding_at(name, expression)
            if (
                not isinstance(binding, _Binding)
                or binding.kind != "variable"
                or binding.declaration_kind != "const"
                or not isinstance(binding.value, dict)
            ):
                return False
            target = binding.value
            if self._callee_terminal_name(target) not in _SDK_FACTORY_METHODS:
                return False
            if target.get("type") == "Identifier":
                return self._direct_sdk_root(
                    target,
                    sdk,
                    binding.node,
                    depth=depth + 1,
                )
            if target.get("type") != "MemberExpression":
                return False
            target_receiver = target.get("object")
            return (
                isinstance(target_receiver, dict)
                and self._sdk_member_is_stable(target, binding.node, sdk=sdk)
                and self._direct_sdk_root(
                    target_receiver,
                    sdk,
                    binding.node,
                    depth=depth + 1,
                )
            )
        if method not in _SDK_FACTORY_METHODS:
            return False
        receiver = callee.get("object")
        if isinstance(receiver, dict) and receiver.get("type") == "CallExpression":
            return method in _SDK_CHAIN_FACTORY_METHODS.get(
                sdk, frozenset()
            ) and self._direct_sdk_factory_call(
                receiver,
                sdk,
                expression,
                depth=depth + 1,
            )
        if not self._sdk_member_is_stable(callee, expression, sdk=sdk):
            return False
        return isinstance(receiver, dict) and self._direct_sdk_root(
            receiver,
            sdk,
            expression,
            depth=depth + 1,
        )

    def _verified_sdk_read(
        self,
        call: dict[str, Any],
        sdk: str,
    ) -> bool:
        callee = call.get("callee")
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
            return False
        method = self._callee_terminal_name(callee)
        if method not in _SDK_READ_METHODS.get(sdk, frozenset()):
            return False
        receiver = callee.get("object")
        property_name = self._static_property_name(callee)
        if not isinstance(receiver, dict) or not isinstance(property_name, str):
            return False
        if receiver.get("type") == "Identifier":
            receiver_name = receiver.get("name")
            if not isinstance(receiver_name, str) or not self._symbol_is_stable(
                receiver_name,
                call,
                member_path=(property_name,),
            ):
                return False
        elif receiver.get("type") not in {"CallExpression", "NewExpression"}:
            return False
        return self._verified_sdk_client(
            receiver,
            sdk,
            call,
            depth=0,
        )

    def _collect_flag_evidence(self) -> None:
        for finding in self.findings:
            if not self._spend_relation_work():
                return
            metadata = finding.metadata or {}
            sdk = metadata.get("sdk")
            flag_value = metadata.get("flag")
            if (
                finding.category is not Category.FLAG
                or finding.value_type != "flag_sdk"
                or not isinstance(sdk, str)
                or sdk not in _SDK_READ_METHODS
                or not isinstance(flag_value, str)
                or not flag_value
                or flag_value != finding.extracted_value
            ):
                continue
            location = (finding.evidence.line, finding.evidence.column)
            for call in self.calls_by_location.get(location, ()):
                if not self._spend_relation_work():
                    return
                if not self._verified_sdk_read(call, sdk):
                    if self._work_exhausted:
                        return
                    continue
                arguments = call.get("arguments") or []
                if not arguments or not isinstance(arguments[0], dict):
                    continue
                for origin in self._literal_origins(
                    arguments[0],
                    call,
                    {},
                    depth=0,
                ):
                    if not self._spend_relation_work():
                        return
                    if origin.value == flag_value:
                        self._add_evidence("flag_sdk_key", origin)

    def _literal_has_explicit_secret_context(self, literal: dict[str, Any]) -> bool:
        current = self._parent(literal)
        for _ in range(12):
            if current is None:
                return False
            if not self._spend_relation_work():
                return True
            node_type = current.get("type")
            name = ""
            if node_type == "VariableDeclarator":
                identifier = current.get("id")
                if isinstance(identifier, dict) and identifier.get("type") == "Identifier":
                    name = str(identifier.get("name") or "")
            elif node_type == "AssignmentExpression":
                target = current.get("left")
                if isinstance(target, dict):
                    if target.get("type") == "Identifier":
                        name = str(target.get("name") or "")
                    elif target.get("type") == "MemberExpression":
                        name = self._static_property_name(target) or ""
            elif node_type == "Property":
                key = current.get("key")
                if isinstance(key, dict):
                    name = str(key.get("name") or key.get("value") or "")
            if name:
                normalized = re.sub(r"[^a-z0-9_]", "", name.lower())
                tokens = {token.lower() for token in _TOKEN_SPLIT_RE.split(name) if token}
                if normalized in _EXPLICIT_SECRET_TOKENS or tokens & _EXPLICIT_SECRET_TOKENS:
                    if "flag" not in tokens and not normalized.startswith("flag"):
                        return True
            if node_type in {
                "CallExpression",
                "ReturnStatement",
                "ExpressionStatement",
                "Program",
            }:
                return False
            current = self._parent(current)
        return False

    def _add_evidence(
        self,
        semantic_class: Literal["decoded_endpoint", "credential_endpoint", "flag_sdk_key"],
        origin: _LiteralOrigin,
    ) -> None:
        if self._work_exhausted:
            return
        if self._literal_has_explicit_secret_context(origin.node):
            return
        if self._work_exhausted:
            return
        node_range = self._node_range(origin.node)
        if node_range is None or node_range[1] > self.coordinate_length:
            self._record_incomplete("source_span_out_of_bounds")
            return
        evidence = SemanticOccurrenceEvidence(
            semantic_class=semantic_class,
            identity=SemanticOccurrenceIdentity(
                file_hash=self.ir.file_hash,
                source_start=node_range[0],
                source_end=node_range[1],
                subject_sha256=hashlib.sha256(
                    origin.value.encode("utf-8", "surrogatepass")
                ).hexdigest(),
            ),
        )
        if evidence in self._evidence:
            return
        if len(self._evidence) >= MAX_SEMANTIC_EVIDENCE:
            self._record_incomplete(
                "evidence_output_cap",
                limit=MAX_SEMANTIC_EVIDENCE,
            )
            return
        self._evidence.add(evidence)

    def identity_for_potential(
        self,
        finding: Finding,
    ) -> SemanticOccurrenceIdentity | None:
        authority = self._potential_authority(finding)
        return authority.identity if authority is not None else None

    def _candidate_provenance_identity(
        self,
        finding: Finding,
        candidate: Any,
        start: int,
        end: int,
    ) -> SemanticOccurrenceIdentity | None:
        if not _exact_decoded_provenance_matches(
            finding,
            candidate,
            expected_file_hash=self.ir.file_hash,
            source_length=len(self.source_content),
            spend=self._spend_relation_work,
        ):
            if not self._work_exhausted:
                self._record_incomplete("occurrence_provenance_invalid")
            return None
        digest = hashlib.sha256(
            finding.extracted_value.encode("utf-8", "surrogatepass")
        ).hexdigest()
        return SemanticOccurrenceIdentity(
            file_hash=self.ir.file_hash,
            source_start=start,
            source_end=end,
            subject_sha256=digest,
        )

    def _potential_authority(self, finding: Finding) -> _PotentialAuthority | None:
        cached = self._potential_authority_cache.get(finding.id, _UNKNOWN)
        if cached is not _UNKNOWN:
            return cached if isinstance(cached, _PotentialAuthority) else None
        if self._work_exhausted or not self._spend_relation_work():
            return None
        if (
            type(finding) is not Finding
            or type(finding.evidence) is not Evidence
            or type(finding.metadata) is not dict
            or type(finding.tags) is not list
            or any(type(tag) is not str for tag in finding.tags)
            or type(finding.value_type) is not str
            or finding.category is not Category.SECRET
            or finding.value_type != "potential_secret"
            or "entropy" not in set(finding.tags)
            or type(finding.evidence.file_hash) is not str
            or finding.evidence.file_hash != self.ir.file_hash
            or type(finding.extracted_value) is not str
            or not finding.extracted_value
            or len(finding.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
        ):
            self._potential_authority_cache[finding.id] = None
            return None
        metadata = finding.metadata
        start = metadata.get("source_start")
        end = metadata.get("source_end")
        composed = metadata.get("static_composed")
        if type(start) is not int or type(end) is not int or type(composed) is not bool:
            self._record_incomplete("occurrence_provenance_invalid")
            self._potential_authority_cache[finding.id] = None
            return None
        candidate_key = (
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
            finding.evidence.ast_node_type,
            start,
            end,
            composed,
        )
        candidates = self._public_string_candidates_by_key.get(candidate_key, ())
        if len(candidates) != 1:
            if isinstance(metadata.get("static_transform"), str):
                self._potential_authority_cache[finding.id] = None
                return None
            self._record_incomplete("occurrence_provenance_invalid")
            self._potential_authority_cache[finding.id] = None
            return None
        ordinal, candidate = candidates[0]
        if getattr(candidate, "source_file_hash", None) != self.ir.file_hash:
            self._record_incomplete("occurrence_provenance_invalid")
            self._potential_authority_cache[finding.id] = None
            return None
        source_nodes = [
            node
            for node in self.nodes_by_source_range.get((start, end), ())
            if node.get("type") == finding.evidence.ast_node_type
            and self._node_location(node) == (finding.evidence.line, finding.evidence.column)
        ]
        if len(source_nodes) != 1:
            self._record_incomplete("occurrence_provenance_invalid")
            self._potential_authority_cache[finding.id] = None
            return None
        source_node = source_nodes[0]
        identity = self._candidate_provenance_identity(finding, candidate, start, end)
        if identity is None:
            self._potential_authority_cache[finding.id] = None
            return None
        if self._literal_has_explicit_secret_context(source_node):
            self._potential_authority_cache[finding.id] = None
            return None
        literal_keys = getattr(candidate, "literal_keys", None)
        if not isinstance(literal_keys, frozenset) or not literal_keys:
            self._record_incomplete("occurrence_provenance_invalid")
            self._potential_authority_cache[finding.id] = None
            return None
        authority = _PotentialAuthority(
            finding=finding,
            identity=identity,
            candidate_ordinal=ordinal,
            candidate=candidate,
            source_node=source_node,
            literal_keys=literal_keys,
        )
        self._potential_authority_cache[finding.id] = authority
        return authority

    def _transformed_credential_protection_identity(
        self,
        finding: Finding,
        authenticated_endpoint_ordinals: frozenset[int],
    ) -> tuple[SemanticOccurrenceIdentity, frozenset[int]] | None:
        if self._work_exhausted or not self._spend_relation_work():
            return None
        if (
            type(finding) is not Finding
            or type(finding.evidence) is not Evidence
            or type(finding.metadata) is not dict
            or type(finding.tags) is not list
            or any(type(tag) is not str for tag in finding.tags)
        ):
            return None
        metadata = finding.metadata
        start = metadata.get("source_start")
        end = metadata.get("source_end")
        composed = metadata.get("static_composed")
        transformed_tags = tuple(finding.tags)
        if (
            type(finding.id) is not str
            or not finding.id
            or type(finding.rule_id) is not str
            or finding.rule_id != "secret-detector"
            or finding.category is not Category.SECRET
            or type(finding.value_type) is not str
            or finding.value_type != "potential_secret"
            or transformed_tags
            not in {
                ("secret", "entropy", "encoded-source", "static-transform-atob"),
                (
                    "secret",
                    "entropy",
                    "entropy-no-context",
                    "encoded-source",
                    "static-transform-atob",
                ),
            }
            or type(finding.evidence.file_hash) is not str
            or finding.evidence.file_hash != self.ir.file_hash
            or type(finding.evidence.file_url) is not str
            or finding.evidence.file_url != self.ir.file_url
            or type(finding.evidence.ast_node_type) is not str
            or finding.evidence.ast_node_type != "CallExpression"
            or type(finding.evidence.line) is not int
            or finding.evidence.line <= 0
            or type(finding.evidence.column) is not int
            or finding.evidence.column < 0
            or type(finding.extracted_value) is not str
            or not finding.extracted_value
            or len(finding.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or type(metadata.get("static_transform")) is not str
            or metadata.get("static_transform") != "atob"
            or type(start) is not int
            or type(end) is not int
            or not (0 <= start < end <= len(self.source_content))
            or type(composed) is not bool
        ):
            return None
        source_key = (
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
            start,
            end,
            composed,
        )
        candidates = self._public_atob_candidates_by_source_key.get(source_key, ())
        if len(candidates) != 1:
            return None
        ordinal, candidate = candidates[0]
        if (
            type(getattr(candidate, "line", None)) is not int
            or candidate.line != finding.evidence.line
            or type(getattr(candidate, "column", None)) is not int
            or candidate.column != finding.evidence.column
            or type(getattr(candidate, "source_start", None)) is not int
            or candidate.source_start != start
            or type(getattr(candidate, "source_end", None)) is not int
            or candidate.source_end != end
            or type(getattr(candidate, "composed", None)) is not bool
            or candidate.composed is not composed
        ):
            return None
        decoded_value = getattr(candidate, "decoded_value", None)
        if type(decoded_value) is not str or len(decoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH:
            return None
        try:
            decoded_bytes = decoded_value.encode("latin-1")
        except UnicodeEncodeError:
            return None
        match_start = metadata.get("transformed_match_start")
        match_end = metadata.get("transformed_match_end")
        if (
            type(match_start) is not int
            or type(match_end) is not int
            or not (0 <= match_start < match_end <= len(decoded_value))
        ):
            return None
        decoded_match_bytes = decoded_value[match_start:match_end].encode("latin-1")
        if (
            type(metadata.get("decoded_value_length")) is not int
            or metadata.get("decoded_value_length") != len(decoded_value)
            or type(metadata.get("decoded_value_sha256")) is not str
            or metadata.get("decoded_value_sha256") != hashlib.sha256(decoded_bytes).hexdigest()
            or type(metadata.get("decoded_match_length")) is not int
            or metadata.get("decoded_match_length") != match_end - match_start
            or type(metadata.get("decoded_match_sha256")) is not str
            or metadata.get("decoded_match_sha256")
            != hashlib.sha256(decoded_match_bytes).hexdigest()
            or not self._endpoint_carries_credential(decoded_value)
        ):
            return None
        expression_range = getattr(candidate, "expression_range", None)
        if (
            type(expression_range) is not tuple
            or len(expression_range) != 2
            or type(expression_range[0]) is not int
            or type(expression_range[1]) is not int
        ):
            return None
        expression_nodes = self.nodes_by_coordinate_range.get(expression_range, ())
        if len(expression_nodes) != 1 or expression_nodes[0].get("type") != "CallExpression":
            return None
        exact_origin = self._public_atob_origin(ordinal, candidate)
        if exact_origin is None or self._work_exhausted:
            return None
        literal_keys = exact_origin[0][2]
        if any(len(self.literal_nodes_by_key.get(key, ())) != 1 for key in literal_keys):
            return None
        endpoint_ordinals_by_origin = self._authenticated_endpoint_atob_ordinals_by_origin(
            authenticated_endpoint_ordinals
        )
        linked_endpoint_ordinals = endpoint_ordinals_by_origin.get(exact_origin, frozenset())
        if not linked_endpoint_ordinals or self._work_exhausted:
            return None
        identity = self._candidate_provenance_identity(finding, candidate, start, end)
        if identity is None or self._work_exhausted:
            return None
        return identity, linked_endpoint_ordinals

    def _qualified_eval_source_valid(self, projection: EvalAtobProjectionV1) -> bool:
        """Validate registered nested source slices without promoting an outer literal."""
        if (
            type(projection) is not EvalAtobProjectionV1
            or type(projection.encoded_value) is not str or not projection.encoded_value
            or len(projection.encoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or type(projection.decoded_value) is not str
            or len(projection.decoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or projection.source_file_hash != self.ir.file_hash
            or type(projection.outer_literal_slices) is not tuple
            or not projection.outer_literal_slices
            or len(projection.outer_literal_slices) > MAX_SEMANTIC_EVIDENCE
        ):
            return False
        validated = _exact_source_span_projection(
            projection.decoded_source_spans, value_length=len(projection.encoded_value),
            source_length=len(self.source_content), spend=self._spend_relation_work,
        )
        if validated is None:
            return False
        region = projection.region
        if (
            type(region.program_source) is not str
            or len(region.program_source) > MAX_SEMANTIC_EVAL_SOURCE_LENGTH
            or region.outer_literal_key[2] != region.program_source
            or len(self.literal_nodes_by_key.get(region.outer_literal_key, ())) != 1
        ):
            return False
        expected: list[_DecodedSourceSpanProjection] = []
        pieces: list[str] = []
        cursor = 0
        for part in projection.outer_literal_slices:
            if not self._spend_relation_work(1 + len(region.source_spans)):
                return False
            if (
                type(part) is not OuterLiteralSliceV1 or part.literal_key != region.outer_literal_key
                or type(part.value_range) is not tuple or len(part.value_range) != 2
                or any(type(offset) is not int for offset in part.value_range)
            ):
                return False
            start, end = part.value_range
            if not 0 <= start < end <= len(region.program_source):
                return False
            spans = slice_decoded_source_spans(region.source_spans, start, end)
            if (
                not spans or spans[0].value_start != start or spans[-1].value_end != end
                or any(left.value_end != right.value_start for left, right in zip(spans, spans[1:], strict=False))
            ):
                return False
            pieces.append(region.program_source[start:end])
            expected.extend(
                (
                    cursor + span.value_start - start, cursor + span.value_end - start,
                    span.source_start, span.source_end, span.kind, span.mode,
                )
                for span in spans
            )
            cursor += end - start
        return "".join(pieces) == projection.encoded_value and tuple(expected) == validated[0]

    def qualified_eval_credential_protections(self) -> dict[str, SemanticOccurrenceIdentity]:
        """Protect exact transformed credentials; nested slices never suppress raw findings."""
        context = self._eval_authority_context
        if context is None or self._work_exhausted:
            return {}
        snapshot = _registered_eval_snapshot(self.public_static_analysis, self.ir, context)
        if type(snapshot) is not EvalProjectionSnapshot:
            return {}
        endpoint_links, secret_links = qualified_eval_consumptions(
            self.ir, context, snapshot, self.findings,
            self._trusted_endpoint_finding_authorities, spend=self._spend_relation_work,
        )
        endpoints: dict[EvalAtobProjectionV1, list[Finding]] = defaultdict(list)
        for link in endpoint_links:
            if not self._spend_relation_work():
                return {}
            endpoints[link.receipt.projection].append(link.finding)
        protected: dict[str, SemanticOccurrenceIdentity] = {}
        for linked in secret_links:
            if not self._spend_relation_work():
                return {}
            finding, projection = linked.finding, linked.projection
            if (
                finding.category is not Category.SECRET or finding.value_type != "potential_secret"
                or "entropy" not in finding.tags or finding.extracted_value != projection.encoded_value
                or not endpoints.get(projection)
                or not self._endpoint_carries_credential(projection.decoded_value)
                or not any(
                    self._endpoint_values_match(projection.decoded_value, endpoint.extracted_value)
                    for endpoint in endpoints[projection]
                )
                or not self._qualified_eval_source_valid(projection)
            ):
                continue
            metadata = finding.metadata
            start, end = projection.source_start, projection.source_end
            if (
                metadata.get("static_transform") != "atob" or metadata.get("static_composed") is not True
                or metadata.get("source_start") != start or metadata.get("source_end") != end
                or not 0 <= start < end <= len(self.source_content)
                or finding.evidence.file_url != self.ir.file_url
                or finding.evidence.line != projection.line or finding.evidence.column != projection.column
                or finding.evidence.ast_node_type != "CallExpression"
                or metadata.get("transformed_match_start") != linked.match_start
                or metadata.get("transformed_match_end") != linked.match_end
                or metadata.get("decoded_value_length") != len(projection.decoded_value)
                or metadata.get("decoded_match_length") != linked.match_end - linked.match_start
                or not _exact_decoded_provenance_payload_matches(
                    finding, projection.decoded_source_spans, expected_file_hash=self.ir.file_hash,
                    source_length=len(self.source_content), spend=self._spend_relation_work,
                )
            ):
                continue
            try:
                decoded_bytes = projection.decoded_value.encode("latin-1")
                match_bytes = projection.decoded_value[linked.match_start:linked.match_end].encode("latin-1")
            except UnicodeEncodeError:
                continue
            if (
                metadata.get("decoded_value_sha256") != hashlib.sha256(decoded_bytes).hexdigest()
                or metadata.get("decoded_match_sha256") != hashlib.sha256(match_bytes).hexdigest()
            ):
                continue
            identity = SemanticOccurrenceIdentity(
                file_hash=self.ir.file_hash, source_start=start, source_end=end,
                subject_sha256=hashlib.sha256(
                    finding.extracted_value.encode("utf-8", "surrogatepass")
                ).hexdigest(),
            )
            evidence = SemanticOccurrenceEvidence(semantic_class="credential_endpoint", identity=identity)
            if evidence not in self._evidence and len(self._evidence) >= MAX_SEMANTIC_EVIDENCE:
                self._record_incomplete("evidence_output_cap", limit=MAX_SEMANTIC_EVIDENCE)
                return {}
            self._evidence.add(evidence)
            protected[finding.id] = identity
        return {} if self._work_exhausted else protected

    @staticmethod
    def _join_proof_states(states: list[_ProofState]) -> _ProofState:
        if any(state == _RAW_USE for state in states):
            return _RAW_USE
        if any(state == _PROOF_UNKNOWN for state in states):
            return _PROOF_UNKNOWN
        return _TRANSFORM_ONLY

    @staticmethod
    def _exact_boolean_literal(node: Any) -> bool | None:
        value = node.get("value") if isinstance(node, dict) else None
        if (
            isinstance(node, dict)
            and node.get("type") in {"BooleanLiteral", "Literal"}
            and isinstance(value, bool)
        ):
            return value
        return None

    def _node_activation(self, node: dict[str, Any]) -> Literal["active", "inactive", "unknown"]:
        child = node
        current = self._parent(node)
        while current is not None:
            if not self._spend_relation_work():
                return "unknown"
            current_type = current.get("type")
            if current_type == "IfStatement":
                test = current.get("test")
                if (
                    isinstance(test, dict)
                    and test.get("type") in {"BooleanLiteral", "Literal"}
                    and isinstance(test.get("value"), bool)
                ):
                    if child is current.get("consequent") and not test["value"]:
                        return "inactive"
                    if child is current.get("alternate") and test["value"]:
                        return "inactive"
            elif current_type == "ConditionalExpression":
                test = current.get("test")
                if (
                    isinstance(test, dict)
                    and test.get("type") in {"BooleanLiteral", "Literal"}
                    and isinstance(test.get("value"), bool)
                ):
                    if child is current.get("consequent") and not test["value"]:
                        return "inactive"
                    if child is current.get("alternate") and test["value"]:
                        return "inactive"
            elif current_type == "LogicalExpression" and child is current.get("right"):
                left_value = self._exact_boolean_literal(current.get("left"))
                operator = current.get("operator")
                if (
                    (operator == "&&" and left_value is False)
                    or (operator == "||" and left_value is True)
                    or (operator == "??" and left_value is not None)
                ):
                    return "inactive"
            elif current_type == "AssignmentPattern" and child is current.get("right"):
                function = self._enclosing_function(current)
                if function is None:
                    return "unknown"
                parameters = function.get("params") or []
                try:
                    parameter_index = next(
                        index for index, parameter in enumerate(parameters) if parameter is current
                    )
                except StopIteration:
                    return "unknown"
                invocations = self.invocations_by_function.get(id(function), ())
                if not invocations:
                    return "inactive"
                activation: set[bool] = set()
                for invocation in invocations:
                    if not self._spend_relation_work():
                        return "unknown"
                    arguments = invocation.get("arguments") or []
                    if any(
                        isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                        for argument in arguments
                    ):
                        return "unknown"
                    activation.add(parameter_index >= len(arguments))
                if activation == {False}:
                    return "inactive"
                if activation == {True}:
                    return "active"
                return "unknown"
            elif current_type in {"FunctionExpression", "ArrowFunctionExpression"}:
                function_parent = self._parent(current)
                if (
                    isinstance(function_parent, dict)
                    and function_parent.get("type") == "VariableDeclarator"
                    and function_parent.get("init") is current
                ):
                    binding = self.bindings_by_declaration.get(id(function_parent))
                    if (
                        binding is not None
                        and binding.declaration_kind == "const"
                        and not self.references_by_binding.get(id(binding))
                        and not self._binding_is_directly_exported(binding)
                    ):
                        return "inactive"
            child = current
            current = self._parent(current)
        return "active"

    def _binding_is_directly_exported(self, binding: _Binding) -> bool:
        current: dict[str, Any] | None = binding.node
        for _ in range(3):
            if current is None:
                return False
            parent = self._parent(current)
            if parent is None:
                return False
            if parent.get("type") in {"ExportNamedDeclaration", "ExportDefaultDeclaration"}:
                return True
            current = parent
        return False

    def _binding_epoch_end(self, binding: _Binding, definition_position: int) -> int | None:
        writes = [
            write
            for write in self.writes_by_binding.get(id(binding), ())
            if write.position > definition_position
        ]
        if len(writes) > MAX_SEMANTIC_WRITES_PER_TARGET:
            self._record_incomplete(
                "write_candidate_cap",
                limit=MAX_SEMANTIC_WRITES_PER_TARGET,
            )
            return -1
        return writes[0].position if writes else None

    def _prove_binding_uses(
        self,
        binding: _Binding,
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
        *,
        definition_position: int | None = None,
        empty_is_raw: bool = False,
    ) -> _ProofState:
        binding_key = (id(binding), member_path)
        if binding_key in visiting:
            return _PROOF_UNKNOWN
        if (
            member_path == ("0",)
            and isinstance(binding.value, dict)
            and binding.value.get("type") == "ArrayExpression"
        ):
            vector_state = self._prove_public_vector_transfer(origin_key, binding=binding)
            if vector_state is not None:
                return vector_state
        if (
            binding.kind == "variable"
            and binding.declaration_kind == "var"
            and binding.scope_id == id(self.root)
            and isinstance(self.root, dict)
            and self.root.get("sourceType") == "script"
        ) or self._binding_is_directly_exported(binding):
            return _RAW_USE
        owner_id = self._execution_owner(binding.node)
        if owner_id in self.dynamic_scope_hazard_owners:
            return _PROOF_UNKNOWN
        if binding.kind == "parameter":
            function = self._parent(binding.node)
            if not isinstance(function, dict) or function.get("type") not in _FUNCTION_TYPES:
                function = self._enclosing_function(binding.node)
            if isinstance(function, dict) and id(function) in self.arguments_hazard_functions:
                return _PROOF_UNKNOWN
        start = binding.position if definition_position is None else definition_position
        epoch_end = self._binding_epoch_end(binding, start)
        if epoch_end == -1:
            return _PROOF_UNKNOWN
        references = [
            reference
            for reference in self.references_by_binding.get(id(binding), ())
            if self._node_position(reference) > start
            and (epoch_end is None or self._node_position(reference) < epoch_end)
        ]
        if not references:
            return _RAW_USE if empty_is_raw else _TRANSFORM_ONLY
        nested_visiting = visiting | {binding_key}
        states = [
            self._prove_carrier_slot(
                _CarrierSlot(reference, member_path),
                origin_key,
                protected_node_ids,
                nested_visiting,
            )
            for reference in references
        ]
        return self._join_proof_states(states)

    def _static_property_key(self, property_node: dict[str, Any]) -> str | None:
        key = property_node.get("key")
        if not isinstance(key, dict):
            return None
        if not property_node.get("computed") and key.get("type") == "Identifier":
            name = key.get("name")
            return name if isinstance(name, str) else None
        value = key.get("value")
        return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None

    def _exact_formal_parameter_index(
        self,
        call: dict[str, Any],
        argument_index: int,
    ) -> int | None:
        arguments = call.get("arguments")
        if (
            type(argument_index) is not int
            or argument_index < 0
            or not isinstance(arguments, list)
            or argument_index >= len(arguments)
            or not isinstance(arguments[argument_index], dict)
            or arguments[argument_index].get("type") == "SpreadElement"
        ):
            return None
        formal_index = 0
        for argument in arguments[:argument_index]:
            if not isinstance(argument, dict) or not self._spend_relation_work():
                return None
            if argument.get("type") != "SpreadElement":
                formal_index += 1
                continue
            spread_argument = argument.get("argument")
            if (
                not isinstance(spread_argument, dict)
                or spread_argument.get("type") != "ArrayExpression"
            ):
                return None
            elements = spread_argument.get("elements")
            if not isinstance(elements, list):
                return None
            for element in elements:
                if not self._spend_relation_work():
                    return None
                if element is not None and (
                    not isinstance(element, dict) or element.get("type") == "SpreadElement"
                ):
                    return None
            formal_index += len(elements)
        return formal_index

    def _exact_parameter_carrier_binding(
        self,
        parameter: dict[str, Any],
        member_path: tuple[str, ...],
    ) -> tuple[_Binding, tuple[str, ...]] | None:
        is_pattern = parameter.get("type") != "Identifier"
        if is_pattern and not self._exact_parameter_pattern_is_safe(parameter):
            return None
        current = parameter
        remaining = member_path
        visited: set[int] = set()
        for depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            current_id = id(current)
            if current_id in visited:
                return None
            visited.add(current_id)
            current_type = current.get("type")
            if current_type == "Identifier":
                binding = self.bindings_by_declaration.get(current_id)
                if (
                    binding is not None
                    and binding.kind == "parameter"
                    and (
                        not is_pattern
                        or len(self.bindings.get((binding.scope_id, binding.name), ())) == 1
                    )
                ):
                    return binding, remaining
                return None
            if current_type == "AssignmentPattern":
                left = current.get("left")
                if remaining or not isinstance(left, dict):
                    return None
                # The selected member path proves that this occurrence supplies the value, so the
                # already-validated literal default is not evaluated for this carrier invocation.
                current = left
                continue
            if current_type == "RestElement":
                return None
            if current_type not in {"ObjectPattern", "ArrayPattern"} or not remaining:
                return None
            if depth >= MAX_SEMANTIC_RESOLVE_DEPTH:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return None
            if not self._spend_relation_work():
                return None

            segment = remaining[0]
            selected: dict[str, Any] | None = None
            if current_type == "ObjectPattern":
                properties = current.get("properties")
                if not isinstance(properties, list):
                    return None
                seen_keys: set[str] = set()
                for property_node in properties:
                    if not isinstance(property_node, dict) or not self._spend_relation_work():
                        return None
                    if (
                        property_node.get("type") != "Property"
                        or property_node.get("computed")
                        or property_node.get("kind") not in {None, "init"}
                        or property_node.get("method") is True
                    ):
                        return None
                    key = self._static_property_key(property_node)
                    value = property_node.get("value")
                    if (
                        key is None
                        or key in seen_keys
                        or not isinstance(value, dict)
                        or value.get("type") == "RestElement"
                    ):
                        return None
                    seen_keys.add(key)
                    if key == segment:
                        selected = value
            else:
                element_index = js_array_index(segment)
                if element_index is None:
                    return None
                elements = current.get("elements")
                if not isinstance(elements, list):
                    return None
                for element in elements:
                    if not self._spend_relation_work():
                        return None
                    if element is not None and (
                        not isinstance(element, dict)
                        or element.get("type") in {"AssignmentPattern", "RestElement"}
                    ):
                        return None
                if element_index < len(elements) and isinstance(elements[element_index], dict):
                    selected = elements[element_index]
            if selected is None:
                return None
            current = selected
            remaining = remaining[1:]
        return None

    def _exact_parameter_pattern_is_safe(self, pattern: dict[str, Any]) -> bool:
        if pattern.get("type") == "Identifier":
            name = pattern.get("name")
            return isinstance(name, str) and bool(name)
        pending: list[tuple[dict[str, Any], int]] = [(pattern, 0)]
        visited: set[int] = set()
        binding_names: set[str] = set()
        while pending:
            current, depth = pending.pop()
            if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return False
            current_id = id(current)
            if current_id in visited or not self._spend_relation_work():
                return False
            visited.add(current_id)
            current_type = current.get("type")
            if current_type == "Identifier":
                name = current.get("name")
                if not isinstance(name, str) or not name or name in binding_names:
                    return False
                binding_names.add(name)
                continue
            if current_type == "AssignmentPattern":
                left = current.get("left")
                right = current.get("right")
                if (
                    not isinstance(left, dict)
                    or not isinstance(right, dict)
                    or right.get("type")
                    not in {
                        "BooleanLiteral",
                        "Literal",
                        "NullLiteral",
                        "NumericLiteral",
                        "StringLiteral",
                    }
                ):
                    return False
                pending.append((left, depth + 1))
                continue
            if current_type == "ObjectPattern":
                properties = current.get("properties")
                if not isinstance(properties, list):
                    return False
                for property_node in reversed(properties):
                    if not isinstance(property_node, dict) or not self._spend_relation_work():
                        return False
                    if (
                        property_node.get("type") != "Property"
                        or property_node.get("computed")
                        or property_node.get("kind") not in {None, "init"}
                        or property_node.get("method") is True
                    ):
                        return False
                    key = self._static_property_key(property_node)
                    value = property_node.get("value")
                    if key is None or not isinstance(value, dict):
                        return False
                    pending.append((value, depth + 1))
                continue
            if current_type == "ArrayPattern":
                elements = current.get("elements")
                if not isinstance(elements, list):
                    return False
                for element in reversed(elements):
                    if element is None:
                        continue
                    if not isinstance(element, dict):
                        return False
                    pending.append((element, depth + 1))
                continue
            return False
        return True

    def _member_is_invoked_receiver(self, member: dict[str, Any]) -> bool:
        current = member
        visited: set[int] = set()
        transparent_wrappers = {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSInstantiationExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
            "TSTypeAssertion",
        }
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            current_id = id(current)
            if current_id in visited or not self._spend_relation_work():
                return True
            visited.add(current_id)
            edge = self._parent_edge(current)
            if edge is None:
                return False
            parent = edge.parent
            parent_type = parent.get("type")
            if parent_type == "CallExpression" and edge.field == "callee":
                return True
            if parent_type == "TaggedTemplateExpression" and edge.field == "tag":
                return True
            if parent_type in transparent_wrappers and edge.field == "expression":
                current = parent
                continue
            return False
        return True

    def _native_atob_argument_index(self, call: dict[str, Any]) -> int | None:
        callee = call.get("callee")
        if not isinstance(callee, dict):
            return None
        if self._resolved_callee_is_atob(callee, call):
            return 0
        if callee.get("type") != "MemberExpression":
            return None
        method = self._static_property_name(callee)
        target = callee.get("object")
        if method != "call" or not isinstance(target, dict):
            return None
        if self._resolved_callee_is_atob(target, call):
            return 1
        return None

    def _native_atob_fallback_is_rooted(self, call: dict[str, Any]) -> bool:
        """Require an actual caller chain before suppressing an unprojected origin.

        A dormant endpoint inventory also contains the decoder in a returned
        closure. A dynamic URL there does not prove that the returned callable
        was ever invoked, especially after its result slot has been replaced.
        """
        pending = [(call, 0)]
        seen: set[int] = set()
        while pending:
            current, depth = pending.pop()
            if not self._spend_relation_work():
                return False
            if depth > MAX_SEMANTIC_CALL_DEPTH:
                self._record_incomplete("direct_call_depth_cap", limit=MAX_SEMANTIC_CALL_DEPTH)
                return False
            if id(current) in seen or self._node_activation(current) != "active":
                continue
            seen.add(id(current))
            function = self._enclosing_function(current)
            if function is None:
                return not self._work_exhausted
            # Creating a generator is not a body invocation. Those continuations
            # require the public producer's exact candidate instead of fallback.
            if function.get("generator"):
                continue
            for invocation in self.invocations_by_function.get(id(function), ()):
                if not self._spend_relation_work():
                    return False
                pending.append((invocation, depth + 1))
        return False

    def _exact_public_prebound_atob_argument(
        self,
        call: dict[str, Any],
        argument_index: int,
        origin_key: tuple[int, int, str],
    ) -> Any | None:
        if argument_index <= 0:
            return None
        callee = call.get("callee")
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
            return None
        target = callee.get("object")
        if (
            self._static_property_name(callee) != "bind"
            or not isinstance(target, dict)
            or not self._resolved_callee_is_atob(target, call)
        ):
            return None
        raw_candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        if type(raw_candidates) is not tuple:
            return None
        matches: list[Any] = []
        for ordinal, candidate in enumerate(raw_candidates):
            if not self._spend_relation_work():
                return None
            exact_origin = self._public_atob_origin(ordinal, candidate)
            if self._work_exhausted:
                return None
            if exact_origin is not None and origin_key in exact_origin[0][2]:
                matches.append(candidate)
                if len(matches) > 1:
                    return None
        return matches[0] if len(matches) == 1 else None

    def _exact_captured_atob_apply_target(
        self,
        node: Any,
        use_node: dict[str, Any],
        *,
        depth: int = 0,
        resolving: frozenset[int] = frozenset(),
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return False
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
            "TSTypeAssertion",
        }:
            return self._exact_captured_atob_apply_target(
                node.get("expression"),
                use_node,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._exact_captured_atob_apply_target(
                    expressions[-1],
                    use_node,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if node_type == "MemberExpression":
            owner = node.get("object")
            return bool(
                self._static_property_name(node) == "apply"
                and isinstance(owner, dict)
                and self._resolved_callee_is_atob(owner, use_node)
            )
        if node_type != "Identifier":
            return False
        name = node.get("name")
        if not isinstance(name, str):
            return False
        binding = self._binding_at(name, use_node)
        if (
            not isinstance(binding, _Binding)
            or binding.kind != "variable"
            or binding.declaration_kind != "const"
            or id(binding) in resolving
        ):
            return False
        resolved = self._identifier_expression(name, use_node)
        return bool(
            isinstance(resolved, dict)
            and resolved is not node
            and self._exact_captured_atob_apply_target(
                resolved,
                use_node,
                depth=depth + 1,
                resolving=resolving | {id(binding)},
            )
        )

    def _exact_bound_callable_binding(
        self,
        call: dict[str, Any],
    ) -> _Binding | None:
        current = call
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            edge = self._parent_edge(current)
            if edge is None:
                return None
            parent = edge.parent
            if (
                parent.get("type")
                in {
                    "ChainExpression",
                    "ParenthesizedExpression",
                    "TSAsExpression",
                    "TSNonNullExpression",
                    "TSSatisfiesExpression",
                    "TSTypeAssertion",
                }
                and edge.field == "expression"
            ):
                current = parent
                continue
            if parent.get("type") != "VariableDeclarator" or edge.field != "init":
                return None
            binding = self.bindings_by_declaration.get(id(parent))
            return (
                binding
                if binding is not None
                and binding.kind == "variable"
                and binding.declaration_kind == "const"
                else None
            )
        self._record_incomplete(
            "resolve_depth_cap",
            limit=MAX_SEMANTIC_RESOLVE_DEPTH,
        )
        return None

    def _candidate_invokes_exact_binding(
        self,
        candidate: Any,
        binding: _Binding,
        *,
        ordinal: int | None = None,
    ) -> bool:
        expression_range = getattr(candidate, "expression_range", None)
        if not (
            type(expression_range) is tuple
            and len(expression_range) == 2
            and all(type(offset) is int for offset in expression_range)
        ):
            return False
        calls = tuple(
            node
            for node in self.nodes_by_coordinate_range.get(expression_range, ())
            if node.get("type") == "CallExpression" and self._node_range(node) == expression_range
        )
        if len(calls) != 1:
            return False
        call = calls[0]
        if self._is_conditional(call) and not self._exact_statically_active_conditional_path(call):
            return False
        callee = call.get("callee")
        arguments = call.get("arguments")
        if isinstance(arguments, list) and len(arguments) == 3:
            reflected_target = self._exact_authenticated_reflect_apply_target(
                call, candidate, binding, ordinal=ordinal,
            )
            if reflected_target is not None:
                callee = reflected_target
        return self._exact_bound_callable_reference(callee, call, binding)

    def _exact_bound_callable_reference(
        self,
        node: Any,
        use_node: dict[str, Any],
        expected: _Binding,
        *,
        depth: int = 0,
        resolving: frozenset[int] = frozenset(),
    ) -> bool:
        """Follow immutable lexical aliases, never a matching decoded string."""
        if not isinstance(node, dict) or not self._spend_relation_work():
            return False
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete("resolve_depth_cap", limit=MAX_SEMANTIC_RESOLVE_DEPTH)
            return False
        if node.get("type") == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return False
            # Only a literal prefix can be discarded without another effect or
            # raw-use proof. The producer still owns the complete invocation.
            if any(not isinstance(item, dict) or item.get("type") != "Literal" for item in expressions[:-1]):
                return False
            return self._exact_bound_callable_reference(
                expressions[-1], use_node, expected, depth=depth + 1, resolving=resolving,
            )
        if node.get("type") != "Identifier" or not isinstance(node.get("name"), str):
            return False
        binding = self._binding_at(node["name"], use_node)
        if (
            not isinstance(binding, _Binding)
            or id(binding) in resolving or self._binding_is_directly_exported(binding)
            or self._execution_owner(binding.node) in self.dynamic_scope_hazard_owners
        ):
            return False
        if binding.kind == "parameter":
            function = self._enclosing_function(node)
            references = self.references_by_binding.get(id(binding), ())
            if (
                function is None or self._enclosing_function(binding.node) is not function
                or id(function) in self.arguments_hazard_functions
                or self.writes_by_binding.get(id(binding))
                or len(self.invocations_by_function.get(id(function), ())) != 1
                or len(references) != 1 or references[0] is not node
            ):
                return False
            contexts = self._endpoint_parameter_contexts(use_node)
            parameter = contexts[0].get(binding.name) if len(contexts) == 1 else None
            if parameter is None:
                return False
            return self._exact_bound_callable_reference(
                parameter.expression, parameter.use_node, expected,
                depth=depth + 1, resolving=resolving | {id(binding)},
            )
        if (
            binding.kind != "variable" or binding.declaration_kind != "const"
            or self._identifier_expression(node["name"], use_node) is not binding.value
        ):
            return False
        if binding is expected:
            return True
        return self._exact_bound_callable_reference(
            binding.value, binding.node, expected,
            depth=depth + 1, resolving=resolving | {id(binding)},
        )

    def _exact_captured_reflect_apply(
        self, node: Any, use_node: dict[str, Any], *,
        depth: int = 0, resolving: frozenset[int] = frozenset(),
    ) -> bool:
        if not isinstance(node, dict) or not self._spend_relation_work():
            return False
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete("resolve_depth_cap", limit=MAX_SEMANTIC_RESOLVE_DEPTH)
            return False
        if node.get("type") == "MemberExpression":
            owner = node.get("object")
            return bool(
                not node.get("optional") and not node.get("computed")
                and self._static_property_name(node) == "apply"
                and isinstance(owner, dict) and owner.get("type") == "Identifier"
                and owner.get("name") == "Reflect" and self._binding_at("Reflect", use_node) is None
                and self._symbol_is_stable("Reflect", use_node, member_path=("apply",))
            )
        if node.get("type") != "Identifier" or not isinstance(node.get("name"), str):
            return False
        binding = self._binding_at(node["name"], use_node)
        if (
            not isinstance(binding, _Binding) or binding.kind != "variable"
            or binding.declaration_kind != "const" or id(binding) in resolving
            or self._binding_is_directly_exported(binding)
            or self._execution_owner(binding.node) in self.dynamic_scope_hazard_owners
            or self._identifier_expression(node["name"], use_node) is not binding.value
        ):
            return False
        return self._exact_captured_reflect_apply(
            binding.value, binding.node, depth=depth + 1, resolving=resolving | {id(binding)},
        )

    def _exact_authenticated_reflect_apply_target(
        self,
        call: dict[str, Any],
        candidate: Any,
        binding: _Binding,
        *,
        ordinal: int | None,
    ) -> dict[str, Any] | None:
        """Normalize one producer-authenticated, nonescaping Reflect.apply call."""
        expression_range = self._node_range(call)
        if expression_range is None or not self._spend_relation_work():
            return None
        indexed = self._public_atob_candidates_by_expression_range.get(expression_range, ())
        authenticated = self._authenticated_endpoint_atob_ordinals_cache
        if (
            type(ordinal) is not int
            or type(authenticated) is not frozenset
            or ordinal not in authenticated
            or len(indexed) != 1
            or indexed[0][0] != ordinal
            or indexed[0][1] is not candidate
            or getattr(candidate, "expression_range", None) != expression_range
            or self._public_atob_origin(ordinal, candidate) is None
            or self._work_exhausted
            or self._binding_is_directly_exported(binding)
            or self._execution_owner(binding.node) in self.dynamic_scope_hazard_owners
            or self._execution_owner(call) in self.dynamic_scope_hazard_owners
        ):
            return None
        callee = call.get("callee")
        arguments = call.get("arguments")
        if (
            call.get("optional")
            or not self._exact_captured_reflect_apply(callee, call)
            or not isinstance(arguments, list)
            or len(arguments) != 3
            or any(not isinstance(argument, dict) for argument in arguments)
        ):
            return None
        target, receiver, vector = arguments
        if (
            target.get("type") != "Identifier"
            or receiver.get("type") != "Literal"
            or receiver.get("value") is not None
            or receiver.get("raw") != "null"
            or "regex" in receiver
            or "bigint" in receiver
            or vector.get("type") != "ArrayExpression"
            or vector.get("elements") != []
        ):
            return None
        references = self.references_by_binding.get(id(binding), ())
        if len(references) != 1 or references[0] is not target:
            return None
        # The exact public candidate at this *whole call* is the native witness:
        # _atob_call_shape requires _reflect_apply_is_native (the lookup-time
        # target_mode="reflect" ledger) before publishing this wrapper. Neither
        # member spelling nor a matching decoded value supplies that authority.
        return target

    def _exact_immutable_atob_receiver(
        self,
        node: Any,
        use_node: dict[str, Any],
        *,
        depth: int = 0,
        resolving: frozenset[int] = frozenset(),
    ) -> bool:
        """Resolve only immutable receiver snapshots for captured-apply ownership."""
        if not isinstance(node, dict) or not self._spend_relation_work():
            return False
        if depth > MAX_SEMANTIC_RESOLVE_DEPTH:
            self._record_incomplete("resolve_depth_cap", limit=MAX_SEMANTIC_RESOLVE_DEPTH)
            return False
        if self._callee_is_atob(node, use_node):
            return True
        if node.get("type") == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions or any(
                not isinstance(item, dict) or item.get("type") != "Literal"
                for item in expressions[:-1]
            ):
                return False
            return self._exact_immutable_atob_receiver(
                expressions[-1], use_node, depth=depth + 1, resolving=resolving,
            )
        if node.get("type") != "Identifier" or not isinstance(node.get("name"), str):
            return False
        binding = self._binding_at(node["name"], use_node)
        if (
            not isinstance(binding, _Binding)
            or binding.kind != "variable"
            or binding.declaration_kind != "const"
            or id(binding) in resolving
            or self._identifier_expression(node["name"], use_node) is not binding.value
        ):
            return False
        return self._exact_immutable_atob_receiver(
            binding.value,
            binding.node,
            depth=depth + 1,
            resolving=resolving | {id(binding)},
        )

    def _exact_public_captured_apply_vector_member(
        self,
        call: dict[str, Any],
        argument_index: int,
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
    ) -> bool:
        if argument_index != 2 or member_path != ("0",) or self._is_conditional(call):
            return False
        callee = call.get("callee")
        arguments = call.get("arguments")
        if (
            call.get("optional")
            or not isinstance(callee, dict)
            or callee.get("type") != "MemberExpression"
            or callee.get("optional")
            or self._static_property_name(callee) != "bind"
            or not isinstance(arguments, list)
            or len(arguments) < 3
            or any(
                isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                for argument in arguments
            )
            or not isinstance(arguments[0], dict)
            or not self._exact_immutable_atob_receiver(arguments[0], call)
            or not self._exact_captured_atob_apply_target(callee.get("object"), call)
        ):
            return False
        binding = self._exact_bound_callable_binding(call)
        if binding is None:
            return False
        raw_candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        if type(raw_candidates) is not tuple:
            return False
        match: Any | None = None
        for ordinal, candidate in enumerate(raw_candidates):
            if not self._spend_relation_work():
                return False
            exact_origin = self._public_atob_origin(ordinal, candidate)
            if self._work_exhausted:
                return False
            if exact_origin is None or origin_key not in exact_origin[0][2]:
                continue
            if match is not None or not self._candidate_invokes_exact_binding(
                candidate, binding, ordinal=ordinal,
            ):
                return False
            match = candidate
        return match is not None

    def _captured_vector_local_binding(
        self, node: Any, use_node: dict[str, Any],
    ) -> tuple[_Binding, dict[str, Any]] | None:
        """Resolve a const array through lexical aliases or one exact parameter."""
        anchor = use_node
        seen: set[int] = set()
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if (
                not isinstance(node, dict) or node.get("type") != "Identifier"
                or not isinstance(node.get("name"), str) or not self._spend_relation_work()
            ):
                return None
            binding = self._binding_at(node["name"], node)
            if (
                not isinstance(binding, _Binding) or id(binding) in seen
                or self._binding_is_directly_exported(binding)
                or self.writes_by_binding.get(id(binding))
                or self._execution_owner(binding.node) in self.dynamic_scope_hazard_owners
            ):
                return None
            seen.add(id(binding))
            if binding.kind == "parameter":
                function = self._enclosing_function(binding.node)
                if function is None or id(function) in self.arguments_hazard_functions:
                    return None
                parameters = function.get("params")
                invocations = self.invocations_by_function.get(id(function), ())
                if (
                    not isinstance(parameters, list) or len(invocations) != 1
                    or any(not isinstance(parameter, dict) or parameter.get("type") != "Identifier"
                           for parameter in parameters)
                ):
                    return None
                indices = [index for index, parameter in enumerate(parameters) if parameter is binding.node]
                invocation = invocations[0]
                arguments = invocation.get("arguments")
                if (
                    len(indices) != 1 or invocation.get("optional")
                    or self._is_conditional(invocation) or not isinstance(arguments, list)
                    or indices[0] >= len(arguments)
                    or any(not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
                           for argument in arguments)
                ):
                    return None
                node, use_node, anchor = arguments[indices[0]], invocation, invocation
                continue
            if (
                binding.kind != "variable" or binding.declaration_kind != "const"
                or not isinstance(binding.value, dict)
                or self._identifier_expression(binding.name, use_node) is not binding.value
            ):
                return None
            if binding.value.get("type") == "ArrayExpression":
                return binding, anchor
            node, use_node = binding.value, binding.node
        self._record_incomplete("resolve_depth_cap", limit=MAX_SEMANTIC_RESOLVE_DEPTH)
        return None

    def _prove_captured_apply_slot_assignment(
        self,
        assignment: dict[str, Any],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState:
        """Follow one exact replacement of a captured local Array's first slot."""
        left = assignment.get("left")
        right = assignment.get("right")
        parent = self._parent(assignment)
        origin_nodes = self.literal_nodes_by_key.get(origin_key, ())
        if (
            assignment.get("operator") != "="
            or self._node_activation(assignment) != "active"
            or not isinstance(parent, dict)
            or parent.get("type") != "ExpressionStatement"
            or parent.get("expression") is not assignment
            or not isinstance(left, dict)
            or left.get("type") != "MemberExpression"
            or self._static_property_name(left) != "0"
            or not isinstance(right, dict)
            or len(origin_nodes) != 1 or origin_nodes[0] is not right
        ):
            return _RAW_USE
        resolved = self._captured_vector_local_binding(left.get("object"), assignment)
        if resolved is None:
            return _RAW_USE
        binding, assignment_anchor = resolved
        assert isinstance(binding.value, dict)
        elements = binding.value.get("elements")
        if (
            not isinstance(elements, list) or not elements
            or not isinstance(elements[0], dict)
            or elements[0].get("type") == "SpreadElement"
        ):
            return _RAW_USE

        # The public analyzer's existing array/descriptor ledger must already
        # bind this exact replacement literal to one authenticated endpoint.
        authenticated = self._authenticated_endpoint_atob_ordinals_cache
        candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        if type(authenticated) is not frozenset or type(candidates) is not tuple:
            return _PROOF_UNKNOWN
        matching_candidates: list[Any] = []
        for ordinal, candidate in enumerate(candidates):
            if not self._spend_relation_work():
                return _PROOF_UNKNOWN
            origin = self._public_atob_origin(ordinal, candidate)
            if origin is not None and origin_key in origin[0][2]:
                if ordinal not in authenticated or matching_candidates:
                    return _PROOF_UNKNOWN
                matching_candidates.append(candidate)
        if len(matching_candidates) != 1 or self._work_exhausted:
            return _PROOF_UNKNOWN
        candidate = matching_candidates[0]
        invocation_range = getattr(candidate, "expression_range", None)
        assignment_position = self._node_position(assignment_anchor)
        allocation_position = self._node_position(binding.value)
        if (
            type(invocation_range) is not tuple or len(invocation_range) != 2
            or type(invocation_range[0]) is not int
            or invocation_range[0] <= assignment_position
            or allocation_position >= assignment_position
        ):
            return _PROOF_UNKNOWN

        bound_calls = 0
        for reference in self.references_by_binding.get(id(binding), ()):
            if not self._spend_relation_work():
                return _PROOF_UNKNOWN
            edge = self._parent_edge(reference)
            # A fresh local vector can be captured on either side of its plain
            # replacement. The producer has already authenticated the consumed
            # origin; both operations must precede that exact invocation.
            if (
                edge is not None and edge.field == "arguments" and edge.index == 2
                and edge.parent.get("type") == "CallExpression"
                and allocation_position < self._node_position(edge.parent) < invocation_range[0]
                and (
                    self._node_position(edge.parent) < assignment_position
                    or self._execution_owner(edge.parent) == self._execution_owner(assignment_anchor)
                )
                and self._exact_public_captured_apply_vector_member(
                    edge.parent, 2, ("0",), origin_key,
                )
            ):
                bound_calls += 1
        if bound_calls != 1 or self._work_exhausted:
            return _PROOF_UNKNOWN

        # Exempt only this plain overwrite. The complete root/alias/parameter
        # reference walk still rejects raw reads, escapes and RHS consumption.
        return self._prove_binding_uses(
            binding,
            ("0",),
            origin_key,
            (*protected_node_ids, id(left)),
            visiting,
            empty_is_raw=True,
        )

    def _closed_vector_intrinsic_prefix(
        self, call: dict[str, Any], origin_key: tuple[int, int, str] | None,
        *, initializer: bool = False,
    ) -> bool:
        """Prove the untouched intrinsic from a closed declaration-only prefix.

        A matching property name is insufficient: preceding calls, host reads,
        imports or writes can replace the method. This narrow lane admits only
        literal containers, lexical aliases and authenticated decoder captures.
        """
        if not isinstance(self.root, dict):
            return False
        statement = self._parent(call)
        if initializer:
            if (
                not isinstance(statement, dict) or statement.get("type") != "VariableDeclarator"
                or statement.get("init") is not call
                or not isinstance(statement.get("id"), dict)
                or statement["id"].get("type") != "Identifier"
            ):
                return False
            declaration = self._parent(statement)
            if (
                not isinstance(declaration, dict) or declaration.get("type") != "VariableDeclaration"
                or declaration.get("kind") != "const"
                or declaration.get("declarations") != [statement]
            ):
                return False
            statement = declaration
        body = self.root.get("body")
        if (
            not isinstance(statement, dict)
            or (not initializer and (
                statement.get("type") != "ExpressionStatement" or statement.get("expression") is not call
            ))
            or self._parent(statement) is not self.root
            or not isinstance(body, list) or id(self.root) in self.dynamic_scope_hazard_owners
        ):
            return False
        for preceding in body:
            if preceding is statement:
                return True
            if not self._spend_relation_work() or not isinstance(preceding, dict):
                return False
            if preceding.get("type") == "EmptyStatement":
                continue
            if preceding.get("type") != "VariableDeclaration" or preceding.get("kind") != "const":
                return False
            declarations = preceding.get("declarations")
            if not isinstance(declarations, list):
                return False
            for declaration in declarations:
                if not self._spend_relation_work() or not isinstance(declaration, dict):
                    return False
                declared, value = declaration.get("id"), declaration.get("init")
                if not isinstance(declared, dict) or declared.get("type") != "Identifier" or not isinstance(value, dict):
                    return False
                kind = value.get("type")
                if kind == "Literal" and value.get("regex") is None and value.get("bigint") is None:
                    continue
                if kind == "ArrayExpression":
                    elements = value.get("elements")
                    if not isinstance(elements, list) or any(
                        not isinstance(element, dict) or element.get("type") != "Literal"
                        or element.get("regex") is not None or element.get("bigint") is not None
                        for element in elements
                    ) or not self._spend_relation_work(len(elements)):
                        return False
                    continue
                if kind == "Identifier":
                    binding = self._binding_at(str(value.get("name") or ""), value)
                    if (
                        isinstance(binding, _Binding) and binding.kind == "variable"
                        and binding.declaration_kind == "const" and binding.position < self._node_position(value)
                        and not self.writes_by_binding.get(id(binding))
                    ):
                        continue
                    return False
                if kind == "MemberExpression" and self._exact_captured_atob_apply_target(value, value):
                    continue
                if kind == "CallExpression" and origin_key is not None and self._exact_public_captured_apply_vector_member(
                    value, 2, ("0",), origin_key,
                ):
                    continue
                return False
        return False

    def _exact_intrinsic_identity_carrier(self, call: dict[str, Any], argument_index: int) -> bool:
        """Prove a native integrity call returns its fresh ordinary container.

        Resolve the selected method before argument evaluation. Only a closed
        declaration prefix and a single fresh literal argument are admitted;
        aliases, preceding effects, proxies and extra arguments stay unproved.
        """
        callee, arguments = call.get("callee"), call.get("arguments")
        if (
            argument_index != 0 or call.get("type") != "CallExpression" or call.get("optional")
            or not isinstance(callee, dict) or callee.get("type") != "MemberExpression"
            or callee.get("optional")
            or self._static_property_name(callee) not in {"freeze", "seal", "preventExtensions"}
            or not isinstance(arguments, list) or len(arguments) != 1
            or not isinstance(arguments[0], dict)
            or arguments[0].get("type") not in {"ArrayExpression", "ObjectExpression"}
        ):
            return False
        owner = callee.get("object")
        if (
            not isinstance(owner, dict) or owner.get("type") != "Identifier"
            or owner.get("name") != "Object" or self._binding_at("Object", call) is not None
        ):
            return False
        return self._closed_vector_intrinsic_prefix(call, None, initializer=True)

    def _prove_vector_intrinsic_transfer(
        self, call: dict[str, Any], argument_index: int, member_path: tuple[str, ...],
        origin_key: tuple[int, int, str], protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState | None:
        """A native data write transfers an occurrence into the captured slot."""
        callee, arguments = call.get("callee"), call.get("arguments")
        if (
            call.get("optional") or not isinstance(callee, dict) or callee.get("type") != "MemberExpression"
            or callee.get("optional") or not isinstance(arguments, list)
            or any(not isinstance(argument, dict) or argument.get("type") == "SpreadElement" for argument in arguments)
        ):
            return None
        owner = callee.get("object")
        name = owner.get("name") if isinstance(owner, dict) and owner.get("type") == "Identifier" else None
        method = self._static_property_name(callee)
        if (
            (name, method) not in {("Reflect", "set"), ("Object", "assign"), ("Object", "defineProperty")}
            or not isinstance(name, str) or self._binding_at(name, call) is not None
            or not arguments or not self._closed_vector_intrinsic_prefix(call, origin_key)
        ):
            return None
        resolved = self._captured_vector_local_binding(arguments[0], call)
        if resolved is None:
            return None

        def data_fields(node: dict[str, Any]) -> dict[str, dict[str, Any]] | None:
            if node.get("type") != "ObjectExpression" or not isinstance(node.get("properties"), list):
                return None
            fields: dict[str, dict[str, Any]] = {}
            for prop in node["properties"]:
                if not self._spend_relation_work() or not isinstance(prop, dict):
                    return None
                key, value = self._static_property_key(prop), prop.get("value")
                if (
                    prop.get("type") != "Property" or prop.get("computed") or prop.get("method")
                    or prop.get("kind") not in {None, "init"} or key is None or key in fields
                    or not isinstance(value, dict) or value.get("type") != "Literal"
                    or value.get("regex") is not None or value.get("bigint") is not None
                ):
                    return None
                fields[key] = value
            return fields

        written: dict[str, Any] | None = None
        value_index = 2
        value_path: tuple[str, ...] = ()
        if method == "set" and len(arguments) == 3:
            if arguments[1].get("type") == "Literal" and type(arguments[1].get("value")) in {str, int} and str(arguments[1]["value"]) == "0":
                written = arguments[2]
        elif method == "assign" and len(arguments) == 2:
            fields = data_fields(arguments[1])
            written = fields.get("0") if fields is not None and set(fields) == {"0"} else None
            value_index, value_path = 1, ("0",)
        elif method == "defineProperty" and len(arguments) == 3:
            fields = data_fields(arguments[2])
            if (
                arguments[1].get("type") == "Literal" and type(arguments[1].get("value")) in {str, int}
                and str(arguments[1]["value"]) == "0" and fields is not None
                and set(fields) <= {"value", "writable", "configurable", "enumerable"}
                and all(type(value.get("value")) is bool for key, value in fields.items() if key != "value")
            ):
                written = fields.get("value")
            value_path = ("value",)
        if (
            not isinstance(written, dict) or written.get("type") != "Literal"
            or not isinstance(written.get("value"), str)
        ):
            return None
        if argument_index == 0 and member_path == ("0",):
            return (
                _TRANSFORM_ONLY if self._origin_has_authenticated_public_consumption(origin_key)
                else _RAW_USE
            )
        origins = self.literal_nodes_by_key.get(origin_key, ())
        if (
            argument_index != value_index or member_path != value_path
            or len(origins) != 1 or origins[0] is not written
        ):
            return None
        return self._prove_binding_uses(
            resolved[0], ("0",), origin_key, protected_node_ids, visiting, empty_is_raw=True,
        )

    def _vector_proof_straight_line_path(self, node: dict[str, Any]) -> tuple[int, ...] | None:
        """Allow the producer's exact root path, including a try body's prefix."""
        current = node
        path: list[int] = []
        while current is not self.root:
            if not self._spend_relation_work():
                return None
            parent = self._parent(current)
            if parent is None or parent.get("type") in _FUNCTION_TYPES:
                return None
            if parent.get("type") == "TryStatement":
                if parent.get("block") is not current:
                    return None
                path.append(id(current))
            elif parent.get("type") in _CONDITIONAL_PARENT_TYPES:
                return None
            current = parent
        return tuple(path)

    def _prove_public_vector_transfer(
        self,
        origin_key: tuple[int, int, str],
        *,
        binding: _Binding | None = None,
        argument_call: dict[str, Any] | None = None,
        argument_index: int | None = None,
    ) -> _ProofState | None:
        """Consume native ledger evidence, then check every carrier reference.

        The producer owns slot transitions and selected-method authority. This
        consumer never reconstructs mutations from names or matching strings.
        Unlisted references, including a different slot before a shift or an
        operation after decoding, keep the original occurrence raw.
        """
        from bundleInspector.rules.detectors.public_config import (
            StaticAtobVectorOwnershipProof,
            static_atob_vector_ownership_proof,
        )

        if argument_call is not None:
            callee = argument_call.get("callee")
            if (
                not isinstance(callee, dict) or callee.get("type") != "MemberExpression"
                or self._static_property_name(callee) not in {"fill", "push"}
            ):
                return None
        origins = self.literal_nodes_by_key.get(origin_key, ())
        candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        authenticated = self._authenticated_endpoint_atob_ordinals_cache
        context = self._eval_authority_context
        if (
            len(origins) != 1 or type(candidates) is not tuple
            or type(authenticated) is not frozenset or context is None
        ):
            return None
        matches: list[tuple[int, Any]] = []
        for ordinal, candidate in enumerate(candidates):
            if not self._spend_relation_work():
                return _PROOF_UNKNOWN
            origin = self._public_atob_origin(ordinal, candidate)
            if origin is not None and origin_key in origin[0][2]:
                matches.append((ordinal, candidate))
                if len(matches) > 1:
                    return None
        if len(matches) != 1 or matches[0][0] not in authenticated:
            return None
        candidate = matches[0][1]
        proof = static_atob_vector_ownership_proof(self.ir, context, candidate)
        if type(proof) is not StaticAtobVectorOwnershipProof:
            return None
        if proof.candidate is not candidate or proof.origin_node is not origins[0]:
            return _PROOF_UNKNOWN
        allocation = proof.allocation_node
        declaration = self._parent(allocation)
        actual_binding = (
            self.bindings_by_declaration.get(id(declaration))
            if isinstance(declaration, dict) else None
        )
        path = self._vector_proof_straight_line_path(allocation)
        if (
            not isinstance(actual_binding, _Binding)
            or actual_binding.kind != "variable" or actual_binding.declaration_kind != "const"
            or actual_binding.value is not allocation or allocation.get("type") != "ArrayExpression"
            or declaration is None or declaration.get("init") is not allocation
            or binding is not None and actual_binding is not binding
            or self._binding_is_directly_exported(actual_binding)
            or self.writes_by_binding.get(id(actual_binding))
            or path is None or self._vector_proof_straight_line_path(proof.origin_node) != path
            or id(self.root) in self.dynamic_scope_hazard_owners
        ):
            return _PROOF_UNKNOWN
        capture, consuming = proof.capture_call, proof.consuming_call
        if (
            self.nodes_by_id.get(id(capture)) is not capture
            or self.nodes_by_id.get(id(consuming)) is not consuming
            or self._node_range(consuming) != getattr(candidate, "expression_range", None)
            or self._vector_proof_straight_line_path(capture) != path
            or self._vector_proof_straight_line_path(consuming) != path
            or not self._node_position(allocation) < self._node_position(capture) < self._node_position(consuming)
        ):
            return _PROOF_UNKNOWN
        capture_arguments = capture.get("arguments")
        capture_callee = capture.get("callee")
        if (
            capture.get("type") != "CallExpression" or capture.get("optional")
            or not isinstance(capture_arguments, list) or len(capture_arguments) != 3
            or any(not isinstance(item, dict) or item.get("type") == "SpreadElement" for item in capture_arguments)
            or not isinstance(capture_callee, dict) or capture_callee.get("type") != "MemberExpression"
            or capture_callee.get("optional") or self._static_property_name(capture_callee) != "bind"
            or not self._exact_immutable_atob_receiver(capture_arguments[0], capture)
            or capture_arguments[1].get("type") != "Literal" or capture_arguments[1].get("value") is not None
            or capture_arguments[1].get("regex") is not None or capture_arguments[1].get("bigint") is not None
            or not self._exact_captured_atob_apply_target(capture_callee.get("object"), capture)
        ):
            return _PROOF_UNKNOWN
        capture_reference = capture_arguments[2]
        if (
            capture_reference.get("type") != "Identifier"
            or self._binding_at(str(capture_reference.get("name") or ""), capture_reference) is not actual_binding
            or self._identifier_expression(actual_binding.name, capture) is not allocation
        ):
            return _PROOF_UNKNOWN
        callable_binding = self._exact_bound_callable_binding(capture)
        consuming_callee = consuming.get("callee")
        callable_references = self.references_by_binding.get(id(callable_binding), ())
        if (
            callable_binding is None or self._binding_is_directly_exported(callable_binding)
            or not isinstance(consuming_callee, dict) or consuming_callee.get("type") != "Identifier"
            or consuming.get("optional") or consuming.get("arguments") != []
            or self._binding_at(str(consuming_callee.get("name") or ""), consuming) is not callable_binding
            or self._identifier_expression(callable_binding.name, consuming) is not capture
            or len(callable_references) != 1 or callable_references[0] is not consuming_callee
        ):
            return _RAW_USE
        operations: dict[int, Any] = {}
        selected_methods: dict[int, dict[str, Any]] = {}
        for operation in proof.operations:
            if not self._spend_relation_work():
                return _PROOF_UNKNOWN
            call = operation.call_node
            if (
                type(call) is not dict or self.nodes_by_id.get(id(call)) is not call
                or id(call) in operations
            ):
                return _PROOF_UNKNOWN
            operations[id(call)] = operation
            selected = operation.selected_method_node
            if selected is not None:
                if type(selected) is not dict or self.nodes_by_id.get(id(selected)) is not selected:
                    return _PROOF_UNKNOWN
                selected_methods[id(selected)] = selected
        if argument_call is not None:
            arguments = argument_call.get("arguments")
            if (
                not isinstance(arguments, list) or type(argument_index) is not int
                or not 0 <= argument_index < len(arguments) or arguments[argument_index] is not proof.origin_node
                or id(argument_call) not in operations
            ):
                return None
        approved: dict[int, dict[str, Any]] = {id(capture_reference): capture_reference}
        for reference in proof.receiver_references:
            if not self._spend_relation_work():
                return _PROOF_UNKNOWN
            if (
                type(reference) is not dict or reference.get("type") != "Identifier"
                or self.nodes_by_id.get(id(reference)) is not reference or id(reference) in approved
                or self._binding_at(str(reference.get("name") or ""), reference) is not actual_binding
                or self._vector_proof_straight_line_path(reference) != path
                or not self._node_position(allocation) < self._node_position(reference) < self._node_position(consuming)
            ):
                return _PROOF_UNKNOWN
            member = self._parent(reference)
            operation_node = self._parent(member) if isinstance(member, dict) else None
            statement = self._parent(operation_node) if isinstance(operation_node, dict) else None
            if (
                not isinstance(member, dict) or member.get("type") != "MemberExpression"
                or member.get("object") is not reference
                or not isinstance(operation_node, dict) or not isinstance(statement, dict)
                or statement.get("type") != "ExpressionStatement" or statement.get("expression") is not operation_node
            ):
                return _RAW_USE
            assert isinstance(operation_node, dict)
            if operation_node.get("type") == "CallExpression":
                selected_operation = operations.get(id(operation_node))
                if (
                    operation_node.get("callee") is not member or operation_node.get("optional")
                    or selected_operation is None or selected_operation.receiver_reference is not reference
                ):
                    return _RAW_USE
            elif operation_node.get("type") == "AssignmentExpression":
                selected = operation_node.get("right")
                if (
                    operation_node.get("operator") != "=" or operation_node.get("left") is not member
                    or type(selected) is not dict
                    or selected_methods.get(id(selected)) is not selected
                ):
                    return _RAW_USE
            else:
                return _RAW_USE
            approved[id(reference)] = reference
        references = self.references_by_binding.get(id(actual_binding), ())
        for reference in references:
            if not self._spend_relation_work():
                return _PROOF_UNKNOWN
            if approved.get(id(reference)) is not reference:
                return _RAW_USE
        return (
            _TRANSFORM_ONLY if len(references) == len(approved) and not self._work_exhausted
            else _PROOF_UNKNOWN
        )

    def _exact_public_atob(
        self,
        call: dict[str, Any],
        origin_key: tuple[int, int, str],
    ) -> Any | None:
        expression_range = self._node_range(call)
        if expression_range is None:
            return None
        candidates = self._public_atob_candidates_by_expression_range.get(expression_range, ())
        if len(candidates) != 1:
            return None
        candidate = candidates[0][1]
        raw_literal_keys: Any = getattr(candidate, "literal_keys", frozenset())
        literal_keys: frozenset[tuple[int, int, str]] = (
            raw_literal_keys if isinstance(raw_literal_keys, frozenset) else frozenset()
        )
        if (
            getattr(candidate, "source_file_hash", None) != self.ir.file_hash
            or origin_key not in literal_keys
        ):
            return None
        return candidate

    def _exact_public_atob_argument_carrier(
        self,
        call: dict[str, Any],
        origin_key: tuple[int, int, str],
    ) -> bool:
        return self._exact_public_atob(call, origin_key) is not None

    def _exact_static_selected_result(
        self,
        expression: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        current = expression
        visited: set[int] = set()
        for depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if not isinstance(current, dict):
                return None
            current_id = id(current)
            if current_id in visited:
                return None
            visited.add(current_id)
            current_type = current.get("type")
            if current_type == "CallExpression":
                return current
            selected: Any = None
            if current_type == "ConditionalExpression":
                test_value = self._exact_boolean_literal(current.get("test"))
                if test_value is None:
                    return None
                selected = current.get("consequent" if test_value else "alternate")
            elif current_type == "LogicalExpression":
                left = current.get("left")
                left_value = self._exact_boolean_literal(left)
                if left_value is None:
                    return None
                operator = current.get("operator")
                if operator == "&&":
                    selected = current.get("right") if left_value else left
                elif operator == "||":
                    selected = left if left_value else current.get("right")
                elif operator == "??":
                    selected = left
                else:
                    return None
            else:
                return None
            if depth >= MAX_SEMANTIC_RESOLVE_DEPTH:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return None
            if not isinstance(selected, dict) or not self._spend_relation_work():
                return None
            current = selected
        return None

    def _exact_statically_active_conditional_path(self, node: dict[str, Any]) -> bool:
        owner_id = self._execution_owner(node)
        if self._work_exhausted:
            return False
        child = node
        current = self._parent(node)
        visited: set[int] = set()
        for depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if current is None:
                return False
            if id(current) == owner_id:
                return True
            current_id = id(current)
            if current_id in visited or not self._spend_relation_work():
                return False
            visited.add(current_id)
            current_type = current.get("type")
            if current_type in {"ConditionalExpression", "IfStatement"}:
                test_value = self._exact_boolean_literal(current.get("test"))
                selected = current.get("consequent" if test_value else "alternate")
                if test_value is None or child is not selected:
                    return False
            elif current_type == "LogicalExpression":
                left_value = self._exact_boolean_literal(current.get("left"))
                operator = current.get("operator")
                if child is not current.get("right") or not (
                    (operator == "&&" and left_value is True)
                    or (operator == "||" and left_value is False)
                ):
                    return False
            elif current_type in _CONDITIONAL_PARENT_TYPES:
                return False
            child = current
            current = self._parent(current)
            if depth >= MAX_SEMANTIC_RESOLVE_DEPTH:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return False
        return False

    def _exact_public_atob_result_context(
        self,
        call: dict[str, Any],
        function: dict[str, Any],
        origin_key: tuple[int, int, str],
    ) -> bool:
        call_range = self._node_range(call)
        if call_range is None:
            return False
        call_candidates = self._public_atob_candidates_by_result_range.get(call_range, ())
        if len(call_candidates) != 1:
            return False
        call_candidate = call_candidates[0]
        result_expression = self._single_function_result(function)
        visited_function_ids = {id(function)}

        for depth in range(MAX_SEMANTIC_CALL_DEPTH + 1):
            result_expression = self._exact_static_selected_result(result_expression)
            if result_expression is None:
                return False
            expression_range = self._node_range(result_expression)
            if expression_range is None:
                return False
            expression_candidates = self._public_atob_candidates_by_expression_range.get(
                expression_range,
                (),
            )
            if expression_candidates:
                origin_match: tuple[int, Any] | None = None
                for indexed_ordinal, indexed_candidate in expression_candidates:
                    if not self._spend_relation_work():
                        return False
                    exact_origin = self._public_atob_origin(
                        indexed_ordinal,
                        indexed_candidate,
                    )
                    if self._work_exhausted:
                        return False
                    if exact_origin is None or origin_key not in exact_origin[0][2]:
                        continue
                    if origin_match is not None:
                        return False
                    origin_match = (indexed_ordinal, indexed_candidate)
                if origin_match is None or (
                    origin_match[0] != call_candidate[0]
                    or origin_match[1] is not call_candidate[1]
                ):
                    return False
                return True
            if depth >= MAX_SEMANTIC_CALL_DEPTH or not self._spend_relation_work():
                return False
            nested_function = self.callable_by_call.get(id(result_expression))
            if nested_function is None or id(nested_function) in visited_function_ids:
                return False
            visited_function_ids.add(id(nested_function))
            result_expression = self._single_function_result(nested_function)
        return False

    def _exact_terminal_websocket_result_context(
        self,
        result_expression: dict[str, Any],
        origin_key: tuple[int, int, str],
    ) -> bool:
        """Prove that a sole returned expression is the exact authenticated WebSocket sink."""
        arguments = result_expression.get("arguments")
        origin_nodes = self.literal_nodes_by_key.get(origin_key, ())
        if (
            result_expression.get("type") != "NewExpression"
            or not isinstance(arguments, list)
            or not arguments
            or len(origin_nodes) != 1
        ):
            return False

        origin_id = id(origin_nodes[0])
        matches = 0
        for finding in self.findings:
            if not self._spend_relation_work():
                return False
            if finding.value_type != "websocket_url":
                continue
            for authenticated in self._authenticated_endpoint_operands(finding):
                if not self._spend_relation_work():
                    return False
                if (
                    authenticated.call is not result_expression
                    or authenticated.operand is not arguments[0]
                ):
                    continue
                for evidence_origin_id, _semantic_class in authenticated.evidence:
                    if not self._spend_relation_work():
                        return False
                    if evidence_origin_id == origin_id:
                        matches += 1
                        if matches > 1:
                            return False
                        break
        return matches == 1

    def _exact_authenticated_public_atob_argument_state(
        self,
        call: dict[str, Any],
        argument_index: int,
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState | None:
        """Prove one exact call argument through an authenticated atob candidate."""

        authenticated = self._authenticated_endpoint_atob_ordinals_cache
        candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        arguments = call.get("arguments")
        if (
            type(authenticated) is not frozenset
            or type(candidates) is not tuple
            or type(argument_index) is not int
            or not isinstance(arguments, list)
            or not (0 <= argument_index < len(arguments))
            or not isinstance(arguments[argument_index], dict)
        ):
            return None

        origin_nodes = self.literal_nodes_by_key.get(origin_key, ())
        if len(origin_nodes) != 1:
            return None
        origin_node = origin_nodes[0]
        argument = arguments[argument_index]
        callee = call.get("callee")
        wrapper_name = (
            self._static_property_name(callee)
            if isinstance(callee, dict) and callee.get("type") == "MemberExpression"
            else None
        )

        formal_index: int | None
        remaining_member_path: tuple[str, ...] = ()
        if wrapper_name in {"bind", "call"}:
            if member_path or argument_index == 0 or argument is not origin_node:
                return None
            formal_index = argument_index - 1
        elif wrapper_name == "apply":
            if (
                argument_index != 1
                or argument.get("type") != "ArrayExpression"
                or len(member_path) != 1
            ):
                return None
            formal_index = js_array_index(member_path[0])
            if formal_index is None:
                return None
            elements = argument.get("elements")
            if (
                not isinstance(elements, list)
                or not (0 <= formal_index < len(elements))
                or elements[formal_index] is not origin_node
            ):
                return None
        else:
            if member_path or argument is not origin_node:
                return None
            formal_index = self._exact_formal_parameter_index(call, argument_index)
        if formal_index is None:
            return None

        matched_functions: list[dict[str, Any]] = []
        for ordinal in sorted(authenticated):
            if (
                type(ordinal) is not int
                or not (0 <= ordinal < len(candidates))
                or not self._spend_relation_work()
            ):
                return None
            candidate = candidates[ordinal]
            literal_keys = getattr(candidate, "literal_keys", None)
            expression_range = getattr(candidate, "expression_range", None)
            if (
                type(literal_keys) is not frozenset
                or origin_key not in literal_keys
                or type(expression_range) is not tuple
                or len(expression_range) != 2
                or not all(type(offset) is int for offset in expression_range)
            ):
                continue
            if self._public_atob_origin(ordinal, candidate) is None:
                if self._work_exhausted:
                    return None
                continue
            expression_nodes = [
                node
                for node in self.nodes_by_coordinate_range.get(expression_range, ())
                if node.get("type") == "CallExpression"
            ]
            if len(expression_nodes) != 1:
                continue
            function = self._enclosing_function(expression_nodes[0])
            if function is not None:
                matched_functions.append(function)
        if len(matched_functions) != 1:
            return None
        function = matched_functions[0]

        if wrapper_name in {"bind", "call", "apply"}:
            if not isinstance(callee, dict):
                return None
            wrapper_target = callee.get("object")
            if (
                not isinstance(wrapper_target, dict)
                or self._callable_node(wrapper_target, call) is not function
            ):
                return None

        parameters = function.get("params")
        if (
            not isinstance(parameters, list)
            or not (0 <= formal_index < len(parameters))
            or not isinstance(parameters[formal_index], dict)
            or id(function) in self.arguments_hazard_functions
        ):
            return None
        carrier_binding = self._exact_parameter_carrier_binding(
            parameters[formal_index],
            remaining_member_path,
        )
        if carrier_binding is None:
            return None
        binding, bound_member_path = carrier_binding
        return self._prove_binding_uses(
            binding,
            bound_member_path,
            origin_key,
            protected_node_ids,
            visiting,
            empty_is_raw=True,
        )

    def _prove_parameter_argument(
        self,
        call: dict[str, Any],
        argument_index: int,
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState:
        target = self.callable_target_by_invocation.get(id(call))
        if target is not None and (
            call.get("type") == "NewExpression" or target.bound_arguments
        ):
            invocation_index = self._exact_formal_parameter_index(call, argument_index)
            if invocation_index is None:
                return _RAW_USE
            return self._prove_exact_returned_callable_parameter(
                target,
                call,
                len(target.bound_arguments) + invocation_index,
                member_path,
                origin_key,
                protected_node_ids,
                visiting,
            )
        function = self.callable_by_call.get(id(call))
        if function is None:
            return _RAW_USE
        invocations = self.invocations_by_function.get(id(function), ())
        if call not in invocations:
            return _PROOF_UNKNOWN
        if self._is_conditional(call):
            exact_conditional_context = self._exact_generator_iteration_context(call, function)
            if self._work_exhausted:
                return _PROOF_UNKNOWN
            if not exact_conditional_context:
                exact_conditional_context = self._exact_statically_active_conditional_path(call)
            if self._work_exhausted or not exact_conditional_context:
                return _PROOF_UNKNOWN
        parameter_index = self._exact_formal_parameter_index(call, argument_index)
        if parameter_index is None:
            return _RAW_USE
        parameters = function.get("params") or []
        if parameter_index >= len(parameters):
            return _RAW_USE
        parameter = parameters[parameter_index]
        if not isinstance(parameter, dict):
            return _PROOF_UNKNOWN
        arguments = call.get("arguments")
        has_spread_argument = isinstance(arguments, list) and any(
            isinstance(argument, dict) and argument.get("type") == "SpreadElement"
            for argument in arguments
        )
        requires_public_result_context = (
            len(invocations) != 1
            or parameter.get("type") != "Identifier"
            or has_spread_argument
        )
        exact_parameter_context = False
        single_result = self._single_function_result(function)
        permits_parameter_context = single_result is None or (
            self._exact_terminal_websocket_result_context(single_result, origin_key)
        )
        parameter_name = parameter.get("name")
        if (
            permits_parameter_context
            and
            len(invocations) != 1
            and parameter.get("type") == "Identifier"
            and isinstance(parameter_name, str)
            and not has_spread_argument
            and isinstance(arguments, list)
            and 0 <= argument_index < len(arguments)
        ):
            parameter_contexts = self._endpoint_parameter_contexts(parameter)
            if self._work_exhausted:
                return _PROOF_UNKNOWN
            for context in parameter_contexts:
                if not self._spend_relation_work():
                    return _PROOF_UNKNOWN
                parameter_value = context.get(parameter_name)
                if (
                    parameter_value is not None
                    and parameter_value.use_node is call
                    and parameter_value.expression is arguments[argument_index]
                ):
                    exact_parameter_context = True
                    break
        if (
            requires_public_result_context
            and not exact_parameter_context
            and not self._exact_public_atob_result_context(
                call,
                function,
                origin_key,
            )
        ):
            return _PROOF_UNKNOWN
        if id(function) in self.arguments_hazard_functions:
            return _PROOF_UNKNOWN
        carrier_binding = self._exact_parameter_carrier_binding(parameter, member_path)
        if carrier_binding is None:
            return _PROOF_UNKNOWN
        binding, remaining_member_path = carrier_binding
        return self._prove_binding_uses(
            binding,
            remaining_member_path,
            origin_key,
            protected_node_ids,
            visiting,
            empty_is_raw=True,
        )

    def _prove_exact_returned_callable_parameter(
        self,
        target: _ExactCallableTarget,
        invocation: dict[str, Any],
        parameter_index: int,
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState:
        if invocation.get("optional"):
            return _PROOF_UNKNOWN
        target_invocations = self.invocations_by_function.get(id(target.function), ())
        if len(target_invocations) != 1 or target_invocations[0] is not invocation:
            return _PROOF_UNKNOWN
        if self._is_conditional(invocation):
            exact_context = self._exact_generator_iteration_context(invocation, target.function)
            if self._work_exhausted:
                return _PROOF_UNKNOWN
            if not exact_context:
                exact_context = self._exact_statically_active_conditional_path(invocation)
            if self._work_exhausted or not exact_context:
                return _PROOF_UNKNOWN
        returned = self._exact_unique_returned_callable_target(target)
        if returned is None:
            # A bound native decoder has no local function node. Its consumed
            # public origin authenticates the native bind; every use of the
            # constructor parameter must still pass the ordinary carrier proof.
            result = self._single_function_result(target.function)
            arguments = result.get("arguments") if isinstance(result, dict) else None
            if not (
                isinstance(result, dict) and result.get("type") == "CallExpression"
                and isinstance(arguments, list) and len(arguments) == 2
                and self._origin_has_authenticated_public_consumption(origin_key)
                and self._exact_public_prebound_atob_argument(result, 1, origin_key) is not None
            ):
                return _RAW_USE
        else:
            returned_invocations = self.invocations_by_function.get(id(returned.function), ())
            if len(returned_invocations) != 1:
                return _PROOF_UNKNOWN
            returned_invocation = returned_invocations[0]
            returned_target = self.callable_target_by_invocation.get(id(returned_invocation))
            if (
                returned_target is None
                or returned_target.function is not returned.function
                or returned_target.returned_from is not invocation
                or returned_invocation.get("optional")
            ):
                return _PROOF_UNKNOWN
            if self._is_conditional(returned_invocation):
                exact_return_context = self._exact_statically_active_conditional_path(
                    returned_invocation
                )
                if self._work_exhausted or not exact_return_context:
                    return _PROOF_UNKNOWN
        parameters = target.function.get("params")
        if (
            not isinstance(parameters, list)
            or not (0 <= parameter_index < len(parameters))
            or not isinstance(parameters[parameter_index], dict)
            or id(target.function) in self.arguments_hazard_functions
        ):
            return _RAW_USE
        carrier_binding = self._exact_parameter_carrier_binding(
            parameters[parameter_index],
            member_path,
        )
        if carrier_binding is None:
            return _PROOF_UNKNOWN
        binding, remaining_member_path = carrier_binding
        if self.writes_by_binding.get(id(binding)):
            return _PROOF_UNKNOWN
        return self._prove_binding_uses(
            binding,
            remaining_member_path,
            origin_key,
            protected_node_ids,
            visiting,
            empty_is_raw=True,
        )

    def _prove_bound_callable_argument(
        self,
        bind_call: dict[str, Any],
        argument_index: int,
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState | None:
        arguments = bind_call.get("arguments")
        callee = bind_call.get("callee")
        if (
            argument_index <= 0
            or not isinstance(arguments, list)
            or not (argument_index < len(arguments))
            or not isinstance(arguments[argument_index], dict)
            or not isinstance(callee, dict)
            or callee.get("type") != "MemberExpression"
            or self._static_property_name(callee) != "bind"
        ):
            return None
        argument = arguments[argument_index]
        uses = self.bound_invocations_by_argument.get(id(argument), ())
        if not uses:
            return None
        if len(uses) != 1:
            return _PROOF_UNKNOWN
        invocation, parameter_index = uses[0]
        target = self.callable_target_by_invocation.get(id(invocation))
        if (
            target is None
            or not (0 <= parameter_index < len(target.bound_arguments))
            or target.bound_arguments[parameter_index] is not argument
        ):
            return _PROOF_UNKNOWN
        return self._prove_exact_returned_callable_parameter(
            target,
            invocation,
            parameter_index,
            member_path,
            origin_key,
            protected_node_ids,
            visiting,
        )

    def _prove_function_result(
        self,
        function: dict[str, Any],
        member_path: tuple[str, ...],
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState:
        invocations = self.invocations_by_function.get(id(function), ())
        if len(invocations) != 1:
            return _PROOF_UNKNOWN
        return self._prove_carrier_slot(
            _CarrierSlot(invocations[0], member_path),
            origin_key,
            protected_node_ids,
            visiting,
        )

    def _origin_has_authenticated_public_consumption(self, origin_key: tuple[int, int, str]) -> bool:
        """An overwrite exemption requires proof that this occurrence was used.

        The native-decoder fallback can identify a transport without tracking
        mutable slot epochs. It must not credit a previous slot value merely
        because a later value is passed to that transport.
        """
        authenticated = self._authenticated_endpoint_atob_ordinals_cache
        if type(authenticated) is not frozenset:
            return False
        origins = self._authenticated_endpoint_atob_ordinals_by_origin(authenticated)
        for origin in origins:
            if not self._spend_relation_work():
                return False
            if origin_key in origin[0][2]:
                return True
        return False

    def _exact_public_native_array_spread(
        self, slot: _CarrierSlot, spread: dict[str, Any], origin_key: tuple[int, int, str],
    ) -> bool:
        """Follow a consumed first cell through an untouched Array iterator.

        The decoder proof authenticates the consumed occurrence, but does not
        prove that iteration could not expose its raw bytes. Require a closed
        prefix and literal-only cells before connecting this individual use.
        The ordinary binding walk still checks every other reference/escape.
        """
        if slot.member_path != ("0",) or spread.get("argument") is not slot.node:
            return False
        vector = slot.node
        if vector.get("type") == "Identifier":
            resolved = self._captured_vector_local_binding(vector, spread)
            if resolved is None or not isinstance(resolved[0].value, dict):
                return False
            vector = resolved[0].value
        elements = vector.get("elements")
        origins = self.literal_nodes_by_key.get(origin_key, ())
        if (
            vector.get("type") != "ArrayExpression" or not isinstance(elements, list) or not elements
            or len(origins) != 1 or elements[0] is not origins[0]
            or not self._spend_relation_work(len(elements))
            or any(not isinstance(element, dict) or element.get("type") != "Literal"
                   or element.get("regex") is not None or element.get("bigint") is not None
                   for element in elements)
            or not self._origin_has_authenticated_public_consumption(origin_key)
        ):
            return False
        current = spread
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if not self._spend_relation_work():
                return False
            edge = self._parent_edge(current)
            if edge is None:
                return False
            parent = edge.parent
            if parent.get("type") == "ArrayExpression" and parent.get("elements") == [current]:
                current = parent
                continue
            if parent.get("type") == "SpreadElement" and parent.get("argument") is current:
                current = parent
                continue
            if parent.get("type") != "CallExpression" or parent.get("optional"):
                return False
            callee, arguments = parent.get("callee"), parent.get("arguments")
            if not isinstance(callee, dict) or not isinstance(arguments, list):
                return False
            direct = (
                callee.get("type") == "Identifier" and callee.get("name") == "atob"
                and arguments == [current] and current.get("type") == "SpreadElement"
            )
            receiver = callee.get("object")
            apply = (
                callee.get("type") == "MemberExpression" and not callee.get("optional")
                and self._static_property_name(callee) == "apply"
                and isinstance(receiver, dict) and receiver.get("type") == "Identifier"
                and receiver.get("name") == "atob" and len(arguments) == 2
                and isinstance(arguments[0], dict) and arguments[0].get("type") == "Literal"
                and arguments[0].get("value") is None
                and arguments[1] is current and current.get("type") == "ArrayExpression"
            )
            if (
                not (direct or apply) or self._binding_at("atob", parent) is not None
                or self._exact_public_atob(parent, origin_key) is None
            ):
                return False
            outer = self._parent(parent)
            if not isinstance(outer, dict) or outer.get("type") != "CallExpression" or outer.get("optional"):
                return False
            target = outer.get("callee")
            return (
                isinstance(target, dict) and target.get("type") == "Identifier"
                and target.get("name") == "fetch" and self._binding_at("fetch", outer) is None
                and outer.get("arguments") == [parent]
                and self._closed_vector_intrinsic_prefix(outer, origin_key)
            )
        self._record_incomplete("resolve_depth_cap", limit=MAX_SEMANTIC_RESOLVE_DEPTH)
        return False

    def _prove_carrier_slot(
        self,
        slot: _CarrierSlot,
        origin_key: tuple[int, int, str],
        protected_node_ids: tuple[int, ...],
        visiting: frozenset[tuple[int, tuple[str, ...]]],
    ) -> _ProofState:
        cache_key = (id(slot.node), slot.member_path, origin_key, protected_node_ids)
        cached = self._carrier_proof_cache.get(cache_key)
        if cached is not None:
            return cached
        visit_key = (id(slot.node), slot.member_path)
        if visit_key in visiting:
            return _PROOF_UNKNOWN
        if not self._spend_relation_work():
            return _PROOF_UNKNOWN
        if id(slot.node) in protected_node_ids and not slot.member_path:
            self._carrier_proof_cache[cache_key] = _TRANSFORM_ONLY
            return _TRANSFORM_ONLY
        activation = self._node_activation(slot.node)
        if activation == "inactive":
            self._carrier_proof_cache[cache_key] = _TRANSFORM_ONLY
            return _TRANSFORM_ONLY
        edge = self._parent_edge(slot.node)
        if edge is None:
            return _PROOF_UNKNOWN
        parent = edge.parent
        parent_type = parent.get("type")
        state: _ProofState
        if parent_type == "TemplateLiteral" and edge.field in {"quasis", "expressions"}:
            state = self._prove_carrier_slot(
                _CarrierSlot(parent, slot.member_path),
                origin_key,
                protected_node_ids,
                visiting | {visit_key},
            )
        elif (
            parent_type == "BinaryExpression"
            and parent.get("operator") == "+"
            and edge.field
            in {
                "left",
                "right",
            }
        ):
            state = self._prove_carrier_slot(
                _CarrierSlot(parent, slot.member_path),
                origin_key,
                protected_node_ids,
                visiting | {visit_key},
            )
        elif parent_type == "SequenceExpression" and edge.field == "expressions":
            expressions = parent.get("expressions") or []
            state = (
                self._prove_carrier_slot(
                    _CarrierSlot(parent, slot.member_path),
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
                if edge.index == len(expressions) - 1
                else _RAW_USE
            )
        elif parent_type == "ConditionalExpression" and edge.field in {"consequent", "alternate"}:
            state = self._prove_carrier_slot(
                _CarrierSlot(parent, slot.member_path),
                origin_key,
                protected_node_ids,
                visiting | {visit_key},
            )
        elif (
            parent_type
            in {
                "ChainExpression",
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
                "TSTypeAssertion",
            }
            and edge.field == "expression"
        ):
            state = self._prove_carrier_slot(
                _CarrierSlot(parent, slot.member_path),
                origin_key,
                protected_node_ids,
                visiting | {visit_key},
            )
        elif parent_type == "VariableDeclarator" and edge.field == "init":
            binding = self.bindings_by_declaration.get(id(parent))
            state = (
                self._prove_binding_uses(
                    binding,
                    slot.member_path,
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
                if binding is not None
                else _PROOF_UNKNOWN
            )
        elif (
            parent_type == "AssignmentExpression" and edge.field == "left"
            and parent.get("operator") == "=" and not slot.member_path
            and slot.node.get("type") == "MemberExpression"
        ):
            # PutValue does not read the previous cell, but that alone cannot
            # prove its value reached a later decoder. Only the producer's
            # occurrence-bound consumption proof can exempt this overwrite.
            state = (
                _TRANSFORM_ONLY if self._origin_has_authenticated_public_consumption(origin_key)
                else _RAW_USE
            )
        elif parent_type == "AssignmentExpression" and edge.field == "right":
            left = parent.get("left")
            if isinstance(left, dict) and left.get("type") == "Identifier":
                resolved_binding = self._binding_at(str(left.get("name") or ""), left)
                state = (
                    self._prove_binding_uses(
                        resolved_binding,
                        slot.member_path,
                        origin_key,
                        protected_node_ids,
                        visiting | {visit_key},
                        definition_position=self._node_position(parent),
                    )
                    if isinstance(resolved_binding, _Binding)
                    else _RAW_USE
                )
            elif not slot.member_path:
                state = self._prove_captured_apply_slot_assignment(
                    parent, origin_key, protected_node_ids, visiting | {visit_key},
                )
            else:
                state = _RAW_USE
        elif parent_type == "Property" and edge.field == "value":
            key = self._static_property_key(parent)
            container = self._parent(parent)
            if (
                key is None
                or key == "__proto__"
                or parent.get("kind") not in {None, "init"}
                or not isinstance(container, dict)
                or container.get("type") != "ObjectExpression"
            ):
                state = _PROOF_UNKNOWN
            else:
                state = self._prove_carrier_slot(
                    _CarrierSlot(container, (key, *slot.member_path)),
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
        elif (
            parent_type == "ArrayExpression" and edge.field == "elements" and edge.index is not None
        ):
            state = self._prove_carrier_slot(
                _CarrierSlot(parent, (str(edge.index), *slot.member_path)),
                origin_key,
                protected_node_ids,
                visiting | {visit_key},
            )
        elif parent_type == "MemberExpression" and edge.field == "object":
            property_name = self._static_property_name(parent)
            if not slot.member_path:
                state = _RAW_USE
            elif property_name is not None and property_name != slot.member_path[0]:
                state = _RAW_USE if self._member_is_invoked_receiver(parent) else _TRANSFORM_ONLY
            elif property_name is None:
                state = _PROOF_UNKNOWN
            else:
                state = self._prove_carrier_slot(
                    _CarrierSlot(parent, slot.member_path[1:]),
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
        elif parent_type in {"CallExpression", "NewExpression"} and edge.field == "arguments":
            bound_state = (
                self._prove_bound_callable_argument(
                    parent,
                    edge.index,
                    slot.member_path,
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
                if parent_type == "CallExpression" and edge.index is not None
                else None
            )
            intrinsic_state = (
                self._prove_vector_intrinsic_transfer(
                    parent, edge.index, slot.member_path, origin_key, protected_node_ids, visiting | {visit_key},
                )
                if parent_type == "CallExpression" and edge.index is not None else None
            )
            if edge.index is None:
                state = _RAW_USE
            elif bound_state is not None:
                state = bound_state
            elif intrinsic_state is not None:
                state = intrinsic_state
            elif self._exact_intrinsic_identity_carrier(parent, edge.index):
                state = self._prove_carrier_slot(
                    _CarrierSlot(parent, slot.member_path),
                    origin_key, protected_node_ids, visiting | {visit_key},
                )
            elif (
                parent_type == "CallExpression" and not slot.member_path
                and (vector_state := self._prove_public_vector_transfer(
                    origin_key, argument_call=parent, argument_index=edge.index,
                )) is not None
            ):
                state = vector_state
            elif slot.member_path:
                if parent_type == "CallExpression" and self._exact_public_atob_argument_carrier(
                    parent,
                    origin_key,
                ):
                    state = _TRANSFORM_ONLY
                elif parent_type == "CallExpression" and (
                    self._exact_public_captured_apply_vector_member(
                        parent,
                        edge.index,
                        slot.member_path,
                        origin_key,
                    )
                ):
                    state = _TRANSFORM_ONLY
                elif parent_type == "CallExpression" and id(parent) in self.callable_by_call:
                    state = self._prove_parameter_argument(
                        parent,
                        edge.index,
                        slot.member_path,
                        origin_key,
                        protected_node_ids,
                        visiting | {visit_key},
                    )
                else:
                    state = _RAW_USE
            else:
                exact_atob = self._exact_public_atob(parent, origin_key)
                native_atob_index = self._native_atob_argument_index(parent)
                if exact_atob is not None:
                    if native_atob_index == edge.index:
                        self._native_atob_call_ids_by_origin[origin_key].add(id(parent))
                    state = _TRANSFORM_ONLY
                elif native_atob_index == edge.index:
                    self._native_atob_call_ids_by_origin[origin_key].add(id(parent))
                    state = _TRANSFORM_ONLY
                elif (
                    self._exact_public_prebound_atob_argument(parent, edge.index, origin_key)
                    is not None
                ):
                    state = _TRANSFORM_ONLY
                elif exact_atob is not None:
                    state = _RAW_USE
                else:
                    state = self._prove_parameter_argument(
                        parent,
                        edge.index,
                        slot.member_path,
                        origin_key,
                        protected_node_ids,
                        visiting | {visit_key},
                    )
            if edge.index is not None and state == _RAW_USE:
                authenticated_state = self._exact_authenticated_public_atob_argument_state(
                    parent,
                    edge.index,
                    slot.member_path,
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
                if authenticated_state is not None:
                    state = authenticated_state
        elif parent_type == "SpreadElement":
            state = (
                _TRANSFORM_ONLY if self._exact_public_native_array_spread(slot, parent, origin_key)
                else _PROOF_UNKNOWN
            )
        elif parent_type == "AssignmentPattern" and edge.field == "right":
            left = parent.get("left")
            binding = self.bindings_by_declaration.get(id(left)) if isinstance(left, dict) else None
            state = (
                self._prove_binding_uses(
                    binding,
                    slot.member_path,
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                    empty_is_raw=True,
                )
                if binding is not None
                else _PROOF_UNKNOWN
            )
        elif parent_type == "ReturnStatement" and edge.field == "argument":
            function = self._enclosing_function(parent)
            state = (
                self._prove_function_result(
                    function,
                    slot.member_path,
                    origin_key,
                    protected_node_ids,
                    visiting | {visit_key},
                )
                if function is not None
                else _RAW_USE
            )
        elif parent_type == "ArrowFunctionExpression" and edge.field == "body":
            state = self._prove_function_result(
                parent,
                slot.member_path,
                origin_key,
                protected_node_ids,
                visiting | {visit_key},
            )
        elif parent_type in {"ExportNamedDeclaration", "ExportDefaultDeclaration"}:
            state = _RAW_USE
        else:
            state = _RAW_USE
        if activation == "unknown" and state == _RAW_USE:
            state = _PROOF_UNKNOWN
        self._carrier_proof_cache[cache_key] = state
        return state

    def _result_reaches_any_target(
        self,
        node: dict[str, Any],
        target_node_ids: frozenset[int],
        visiting: frozenset[tuple[int, tuple[str, ...]]] = frozenset(),
        member_path: tuple[str, ...] = (),
    ) -> bool:
        node_id = id(node)
        if not member_path and node_id in target_node_ids:
            return True
        visit_key = (node_id, member_path)
        if (
            visit_key in visiting
            or len(member_path) > MAX_SEMANTIC_RESOLVE_DEPTH
            or not self._spend_relation_work()
        ):
            return False
        edge = self._parent_edge(node)
        if edge is None:
            return False
        parent = edge.parent
        parent_type = parent.get("type")
        nested = visiting | {visit_key}
        if (
            parent_type
            in {
                "ChainExpression",
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSSatisfiesExpression",
                "TSTypeAssertion",
            }
            and edge.field == "expression"
        ):
            return self._result_reaches_any_target(
                parent,
                target_node_ids,
                nested,
                member_path,
            )
        if parent_type == "SequenceExpression" and edge.field == "expressions":
            expressions = parent.get("expressions") or []
            return edge.index == len(expressions) - 1 and self._result_reaches_any_target(
                parent,
                target_node_ids,
                nested,
                member_path,
            )
        if parent_type == "Property" and edge.field == "value":
            key = self._static_property_key(parent)
            container = self._parent(parent)
            if (
                key is None
                or key == "__proto__"
                or parent.get("kind") not in {None, "init"}
                or not isinstance(container, dict)
                or container.get("type") != "ObjectExpression"
            ):
                return False
            return self._result_reaches_any_target(
                container,
                target_node_ids,
                nested,
                (key, *member_path),
            )
        if parent_type == "ArrayExpression" and edge.field == "elements" and edge.index is not None:
            return self._result_reaches_any_target(
                parent,
                target_node_ids,
                nested,
                (str(edge.index), *member_path),
            )
        if (
            parent_type == "CallExpression" and edge.field == "arguments" and edge.index is not None
            and self._exact_intrinsic_identity_carrier(parent, edge.index)
        ):
            return self._result_reaches_any_target(parent, target_node_ids, nested, member_path)
        if parent_type == "VariableDeclarator" and edge.field == "init":
            binding = self.bindings_by_declaration.get(id(parent))
            return bool(
                binding is not None
                and any(
                    self._result_reaches_any_target(
                        reference,
                        target_node_ids,
                        nested,
                        member_path,
                    )
                    for reference in self.references_by_binding.get(id(binding), ())
                )
            )
        if parent_type == "MemberExpression" and edge.field == "object":
            if not member_path:
                return False
            property_name = self._static_property_name(parent)
            if property_name is None or property_name != member_path[0]:
                return False
            return self._result_reaches_any_target(
                parent,
                target_node_ids,
                nested,
                member_path[1:],
            )
        if parent_type == "ReturnStatement" and edge.field == "argument":
            function = self._enclosing_function(parent)
            invocations = self.invocations_by_function.get(id(function), ()) if function else ()
            return len(invocations) == 1 and self._result_reaches_any_target(
                invocations[0],
                target_node_ids,
                nested,
                member_path,
            )
        if parent_type == "ArrowFunctionExpression" and edge.field == "body":
            invocations = self.invocations_by_function.get(id(parent), ())
            return len(invocations) == 1 and self._result_reaches_any_target(
                invocations[0],
                target_node_ids,
                nested,
                member_path,
            )
        return False

    def _endpoint_operands_by_value(self) -> dict[str, tuple[dict[str, Any], ...]]:
        if self._endpoint_operands_cache is not None:
            return self._endpoint_operands_cache
        endpoint_operands: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for finding in self.findings:
            if not self._spend_relation_work():
                return {}
            if (
                finding.category is not Category.ENDPOINT
                or finding.value_type not in _ENDPOINT_TYPES
            ):
                continue
            for authenticated in self._authenticated_endpoint_operands(finding):
                endpoint_operands[finding.extracted_value].append(authenticated.operand)
        resolved = {value: tuple(operands) for value, operands in endpoint_operands.items()}
        self._endpoint_operands_cache = resolved
        return resolved

    def _authenticated_endpoint_atob_ordinals(
        self,
        endpoint_operands: Mapping[str, tuple[dict[str, Any], ...]],
    ) -> frozenset[int]:
        if self._authenticated_endpoint_atob_ordinals_cache is not None:
            return self._authenticated_endpoint_atob_ordinals_cache
        authenticated: set[int] = set()
        endpoint_origin_ids: dict[str, set[int]] = defaultdict(set)
        for finding in self.findings:
            if not self._spend_relation_work():
                return frozenset()
            if (
                finding.category is not Category.ENDPOINT
                or finding.value_type not in _ENDPOINT_TYPES
            ):
                continue
            for authenticated_operand in self._authenticated_endpoint_operands(finding):
                for origin_id, _semantic_class in authenticated_operand.evidence:
                    if not self._spend_relation_work():
                        return frozenset()
                    endpoint_origin_ids[finding.extracted_value].add(origin_id)
        analysis = self.public_static_analysis
        for ordinal, candidate in enumerate(getattr(analysis, "atob_candidates", ())):
            if not self._spend_relation_work():
                return frozenset()
            expression_range = getattr(candidate, "expression_range", None)
            if (
                not isinstance(expression_range, tuple)
                or len(expression_range) != 2
                or not all(type(offset) is int for offset in expression_range)
            ):
                continue
            expression_candidates = self._public_atob_candidates_by_expression_range.get(
                expression_range, ()
            )
            if len(expression_candidates) != 1:
                context_qualified = False
                exact_origin = self._public_atob_origin(ordinal, candidate)
                if self._work_exhausted:
                    return frozenset()
                if exact_origin is not None:
                    source_origin, candidate_decoded_value = exact_origin
                    matching_origin_ids: set[int] = set()
                    for endpoint_value, origin_ids in endpoint_origin_ids.items():
                        if not self._spend_relation_work():
                            return frozenset()
                        if self._endpoint_values_match(
                            candidate_decoded_value,
                            endpoint_value,
                        ):
                            matching_origin_ids.update(origin_ids)
                    for origin_key in source_origin[2]:
                        if not self._spend_relation_work():
                            return frozenset()
                        origin_nodes = self.literal_nodes_by_key.get(origin_key, ())
                        if (
                            len(origin_nodes) == 1
                            and id(origin_nodes[0]) in matching_origin_ids
                        ):
                            context_qualified = True
                            break
                outer_ranges = tuple(
                    result_range
                    for result_range in getattr(candidate, "result_expression_ranges", ())
                    if result_range != expression_range
                )
                if not context_qualified and (
                    not outer_ranges
                    or any(
                        len(
                            self._public_atob_candidates_by_result_range.get(result_range, ())
                        )
                        != 1
                        for result_range in outer_ranges
                    )
                ):
                    continue
            decoded_value = getattr(candidate, "decoded_value", None)
            if not isinstance(decoded_value, str):
                continue
            target_node_ids = frozenset(
                id(operand)
                for endpoint_value, operands in endpoint_operands.items()
                if endpoint_value == "${dynamic}"
                or self._endpoint_values_match(decoded_value, endpoint_value)
                for operand in operands
            )
            if not target_node_ids:
                continue
            result_ranges = (
                expression_range,
                *getattr(candidate, "result_expression_ranges", ()),
            )
            result_nodes = [
                node
                for result_range in dict.fromkeys(result_ranges)
                for node in self.nodes_by_coordinate_range.get(result_range, ())
            ]
            if any(
                self._result_reaches_any_target(result_node, target_node_ids)
                for result_node in result_nodes
            ):
                authenticated.add(ordinal)
        resolved = frozenset(authenticated)
        self._authenticated_endpoint_atob_ordinals_cache = resolved
        return resolved

    def _public_atob_origin(
        self,
        ordinal: int,
        candidate: Any,
    ) -> _AtobTransformedOriginKey | None:
        if ordinal in self._public_atob_origin_cache:
            return self._public_atob_origin_cache[ordinal]
        atob_candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        if (
            type(ordinal) is not int
            or type(atob_candidates) is not tuple
            or not (0 <= ordinal < len(atob_candidates))
            or atob_candidates[ordinal] is not candidate
            or not self._spend_relation_work()
        ):
            if not self._work_exhausted:
                self._public_atob_origin_cache[ordinal] = None
            return None
        validated = _exact_atob_origin(
            candidate,
            expected_file_hash=self.ir.file_hash,
            source_length=len(self.source_content),
            spend=self._spend_relation_work,
        )
        if self._work_exhausted:
            return None
        origin = validated[2] if validated is not None else None
        self._public_atob_origin_cache[ordinal] = origin
        return origin

    def _authenticated_endpoint_atob_ordinals_by_origin(
        self,
        authenticated_endpoint_ordinals: frozenset[int],
    ) -> dict[_AtobTransformedOriginKey, frozenset[int]]:
        cached = self._authenticated_endpoint_atob_ordinals_by_origin_cache
        if cached is not None:
            return cached
        atob_candidates = getattr(self.public_static_analysis, "atob_candidates", None)
        if (
            type(authenticated_endpoint_ordinals) is not frozenset
            or type(atob_candidates) is not tuple
            or len(authenticated_endpoint_ordinals) > MAX_SEMANTIC_EVIDENCE
        ):
            return {}
        grouped: dict[_AtobTransformedOriginKey, set[int]] = defaultdict(set)
        for ordinal in sorted(authenticated_endpoint_ordinals):
            if type(ordinal) is not int or not (0 <= ordinal < len(atob_candidates)):
                return {}
            origin = self._public_atob_origin(ordinal, atob_candidates[ordinal])
            if self._work_exhausted:
                return {}
            if origin is None:
                return {}
            grouped[origin].add(ordinal)
        resolved = {origin: frozenset(ordinals) for origin, ordinals in grouped.items()}
        self._authenticated_endpoint_atob_ordinals_by_origin_cache = resolved
        return resolved

    def _potential_carrier_state(
        self,
        authority: _PotentialAuthority,
        protected_node_ids: tuple[int, ...],
    ) -> _ProofState:
        states: list[_ProofState] = []
        for origin_key in sorted(authority.literal_keys):
            origin_nodes = self.literal_nodes_by_key.get(origin_key, ())
            if len(origin_nodes) != 1:
                states.append(_PROOF_UNKNOWN)
                continue
            states.append(
                self._prove_carrier_slot(
                    _CarrierSlot(origin_nodes[0]),
                    origin_key,
                    protected_node_ids,
                    frozenset(),
                )
            )
        return self._join_proof_states(states) if states else _PROOF_UNKNOWN

    def exact_secret_carrier_decisions(
        self,
        authorities: tuple[_PotentialAuthority, ...],
        transformed_credential_atob_ordinals: frozenset[int] = frozenset(),
    ) -> tuple[frozenset[str], frozenset[str]]:
        if self.public_static_analysis is None or self._work_exhausted:
            return frozenset(), frozenset()
        if any(
            reason
            in {
                "direct_call_depth_cap",
                "resolve_depth_cap",
                "write_candidate_cap",
            }
            for reason, _limit in self._events
        ):
            return frozenset(), frozenset()
        endpoint_operands = self._endpoint_operands_by_value()
        if self._work_exhausted or not endpoint_operands:
            return frozenset(), frozenset()
        endpoint_ordinals = self._authenticated_endpoint_atob_ordinals(endpoint_operands)
        if self._work_exhausted:
            return frozenset(), frozenset()
        atob_candidates = tuple(getattr(self.public_static_analysis, "atob_candidates", ()))
        linked: dict[str, tuple[int, ...]] = {}
        for authority in authorities:
            ordinals = tuple(
                ordinal
                for ordinal in sorted(endpoint_ordinals)
                if authority.literal_keys
                <= getattr(atob_candidates[ordinal], "literal_keys", frozenset())
            )
            if ordinals:
                linked[authority.finding.id] = ordinals
        unlinked_states: dict[str, _ProofState] = {}
        for authority in authorities:
            if authority.finding.id in linked:
                continue
            unlinked_states[authority.finding.id] = self._potential_carrier_state(authority, ())
        if self._work_exhausted or any(
            reason in {"direct_call_depth_cap", "resolve_depth_cap", "write_candidate_cap"}
            for reason, _limit in self._events
        ):
            return frozenset(), frozenset()
        dynamic_target_node_ids = frozenset(
            id(operand) for operand in endpoint_operands.get("${dynamic}", ())
        )
        fallback_blocked_ranges = frozenset(
            {
                *getattr(self.public_static_analysis, "blocked_atob_expression_ranges", ()),
                *getattr(self.public_static_analysis, "_uncertain_atob_expression_ranges", ()),
                *getattr(
                    self.public_static_analysis,
                    "_no_normal_completion_expression_ranges",
                    (),
                ),
                *(
                    source_range
                    for candidate in getattr(self.public_static_analysis, "_degraded_atob_candidates", ())
                    for source_range in (candidate.expression_range, *candidate.result_expression_ranges)
                ),
            }
        )
        native_transport_call_ids = frozenset(
            call_id
            for call_id in sorted(
                {
                    call_id
                    for call_ids in self._native_atob_call_ids_by_origin.values()
                    for call_id in call_ids
                },
                key=lambda item: self._node_position(self.nodes_by_id[item]),
            )
            if dynamic_target_node_ids
            and (call_range := self._node_range(self.nodes_by_id[call_id])) is not None
            and call_range not in fallback_blocked_ranges
            and not self._public_atob_candidates_by_expression_range.get(call_range)
            and self._native_atob_fallback_is_rooted(self.nodes_by_id[call_id])
            and self._result_reaches_any_target(
                self.nodes_by_id[call_id],
                dynamic_target_node_ids,
            )
        )
        if self._work_exhausted:
            return frozenset(), frozenset()
        fallback_decoded_values: dict[str, str] = {}
        for authority in authorities:
            finding_id = authority.finding.id
            if finding_id in linked or unlinked_states.get(finding_id) != _TRANSFORM_ONLY:
                continue
            shared_transport_call_ids = set(native_transport_call_ids)
            for origin_key in authority.literal_keys:
                shared_transport_call_ids.intersection_update(
                    self._native_atob_call_ids_by_origin.get(origin_key, set())
                )
            if not shared_transport_call_ids:
                continue
            candidate_value = getattr(authority.candidate, "value", None)
            if not isinstance(candidate_value, str):
                continue
            decoded = decode_browser_atob(candidate_value)
            if not decoded.resolved:
                continue
            linked[finding_id] = ()
            fallback_decoded_values[finding_id] = decoded.value
        linked_origin_keys = frozenset(
            origin_key
            for authority in authorities
            if authority.finding.id in linked
            for origin_key in authority.literal_keys
        )
        protected_authorities: list[_PotentialAuthority] = []
        for authority in authorities:
            if (
                authority.finding.id in linked
                or not bool(getattr(authority.candidate, "composed", False))
                or not (authority.literal_keys & linked_origin_keys)
            ):
                continue
            origin_key = min(authority.literal_keys)
            own_state = self._prove_carrier_slot(
                _CarrierSlot(authority.source_node),
                origin_key,
                (),
                frozenset(),
            )
            if own_state != _TRANSFORM_ONLY:
                protected_authorities.append(authority)
        protected_node_ids = tuple(sorted(id(item.source_node) for item in protected_authorities))
        candidate_protected_ids = {item.finding.id for item in protected_authorities}
        composed_protection_dependencies: dict[str, frozenset[str]] = {}
        candidate_suppressed_ids: set[str] = set()
        for authority in authorities:
            linked_ordinals = linked.get(authority.finding.id)
            if linked_ordinals is None:
                continue
            decoded_values = [
                str(getattr(atob_candidates[ordinal], "decoded_value", ""))
                for ordinal in linked_ordinals
            ]
            fallback_value = fallback_decoded_values.get(authority.finding.id)
            if fallback_value is not None:
                decoded_values.append(fallback_value)
            carries_credential = any(
                self._endpoint_carries_credential(value) for value in decoded_values
            )
            if carries_credential:
                if transformed_credential_atob_ordinals.intersection(linked_ordinals) and (
                    self._potential_carrier_state(authority, protected_node_ids) == _TRANSFORM_ONLY
                ):
                    candidate_suppressed_ids.add(authority.finding.id)
                    composed_protection_dependencies[authority.finding.id] = frozenset(
                        protected.finding.id
                        for protected in protected_authorities
                        if authority.literal_keys & protected.literal_keys
                    )
                    continue
                candidate_protected_ids.add(authority.finding.id)
                continue
            if self._potential_carrier_state(authority, protected_node_ids) == _TRANSFORM_ONLY:
                candidate_suppressed_ids.add(authority.finding.id)
                composed_protection_dependencies[authority.finding.id] = frozenset(
                    protected.finding.id
                    for protected in protected_authorities
                    if authority.literal_keys & protected.literal_keys
                )
        if self._work_exhausted:
            return frozenset(), frozenset()
        authority_by_id = {authority.finding.id: authority for authority in authorities}
        published_identities = {item.identity for item in self._evidence}
        output_count = len(self._evidence)
        suppressed_ids: set[str] = set()
        protected_ids: set[str] = set()

        def admit(finding_id: str) -> bool:
            nonlocal output_count
            identity = authority_by_id[finding_id].identity
            if identity in published_identities:
                return True
            if output_count >= MAX_SEMANTIC_EVIDENCE:
                self._record_incomplete(
                    "evidence_output_cap",
                    limit=MAX_SEMANTIC_EVIDENCE,
                )
                return False
            published_identities.add(identity)
            output_count += 1
            return True

        for authority in authorities:
            finding_id = authority.finding.id
            if finding_id in candidate_protected_ids and admit(finding_id):
                protected_ids.add(finding_id)
        for authority in authorities:
            finding_id = authority.finding.id
            required_protections = composed_protection_dependencies.get(finding_id, frozenset())
            if (
                finding_id in candidate_suppressed_ids
                and required_protections <= protected_ids
                and admit(finding_id)
            ):
                suppressed_ids.add(finding_id)
        return frozenset(suppressed_ids), frozenset(protected_ids)


def _empty_flag_static_evidence() -> VerifiedFlagStaticEvidence:
    return VerifiedFlagStaticEvidence((), frozenset(), ())


def verified_flag_static_evidence(
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    analysis_context: AnalysisContext | None = None,
    property_names: frozenset[str] = frozenset(),
    lexical_call_names: frozenset[str] = frozenset(),
    include_sdk_reads: bool = True,
) -> VerifiedFlagStaticEvidence:
    """Return atomic, exact flag facts for one source-authenticated analysis."""

    authority_context = _public_static_authority_context(
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        analysis_context=analysis_context,
    )
    if authority_context is None:
        return _empty_flag_static_evidence()
    from bundleInspector.rules.detectors.public_config import (
        public_static_analysis,
        source_bound_ir_view,
    )

    source_view = source_bound_ir_view(
        ir,
        authority_context,
        analysis=public_static_analysis(ir, authority_context),
    )
    if source_view is None or source_view.partial:
        return _empty_flag_static_evidence()
    analyzer = _SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
    )
    has_sdk_read_candidate = False
    has_lexical_call_candidate = False
    for call in source_view.function_calls:
        if not analyzer._spend_relation_work():
            return _empty_flag_static_evidence()
        call_name = call.name.lower() if isinstance(call.name, str) else ""
        if include_sdk_reads and (call_name in _SDK_READ_METHOD_NAMES or call_name == "[computed]"):
            has_sdk_read_candidate = True
        if call_name in lexical_call_names:
            has_lexical_call_candidate = True
        if has_sdk_read_candidate and has_lexical_call_candidate:
            break
    has_property_candidate = any(
        name in source_view.property_names or name in source_view.identifiers
        for name in property_names
    )
    if not (has_sdk_read_candidate or has_lexical_call_candidate or has_property_candidate):
        return _empty_flag_static_evidence()
    if not analyzer.prepare():
        return _empty_flag_static_evidence()
    sdk_reads: list[VerifiedSDKFlagRead] = []
    lexically_bound_calls: set[tuple[int, int, str]] = set()
    property_keys: list[VerifiedFlagPropertyKey] = []
    output_count = 0
    for node in analyzer.nodes:
        if not analyzer._spend_relation_work():
            return _empty_flag_static_evidence()
        node_type = node.get("type")
        if node_type == "Property" and has_property_candidate:
            key = node.get("key")
            value = node.get("value")
            name = key.get("name") if isinstance(key, dict) else None
            if (
                isinstance(key, dict)
                and isinstance(name, str)
                and name in property_names
                and not node.get("computed")
                and not node.get("method")
                and not node.get("shorthand")
                and node.get("kind", "init") == "init"
                and isinstance(value, dict)
            ):
                location = analyzer._node_location(key)
                if location is not None:
                    if output_count >= MAX_SEMANTIC_EVIDENCE:
                        analyzer._record_incomplete(
                            "evidence_output_cap",
                            limit=MAX_SEMANTIC_EVIDENCE,
                        )
                        break
                    property_keys.append(VerifiedFlagPropertyKey(name, location[0], location[1]))
                    output_count += 1
            continue
        if node_type != "CallExpression":
            continue
        callee = node.get("callee")
        if not isinstance(callee, dict):
            continue
        if (
            has_lexical_call_candidate
            and callee.get("type") == "Identifier"
            and isinstance(callee.get("name"), str)
            and callee["name"].lower() in lexical_call_names
        ):
            binding = analyzer._binding_at(callee["name"], node)
            if binding is not None or not analyzer._symbol_is_stable(
                callee["name"],
                node,
                member_path=None,
            ):
                location = analyzer._node_location(node)
                if location is not None:
                    if output_count >= MAX_SEMANTIC_EVIDENCE:
                        analyzer._record_incomplete(
                            "evidence_output_cap",
                            limit=MAX_SEMANTIC_EVIDENCE,
                        )
                        break
                    lexically_bound_calls.add((location[0], location[1], callee["name"].lower()))
                    output_count += 1
        if not has_sdk_read_candidate:
            continue
        providers: list[str] = []
        for sdk in sorted(_SDK_READ_METHODS):
            if not analyzer._spend_relation_work():
                return _empty_flag_static_evidence()
            if analyzer._verified_sdk_read(node, sdk):
                providers.append(sdk)
            if analyzer.work_exhausted:
                return _empty_flag_static_evidence()
        if len(providers) != 1:
            if len(providers) > 1:
                analyzer._record_incomplete("sdk_provider_ambiguous")
            continue
        arguments = node.get("arguments") or []
        if not arguments or not isinstance(arguments[0], dict):
            continue
        argument_range = analyzer._node_range(arguments[0])
        if argument_range is None:
            continue
        origins = analyzer._literal_origins(
            arguments[0],
            node,
            {},
            depth=0,
        )
        exact_origins = {(origin.value, analyzer._node_range(origin.node)) for origin in origins}
        if len(exact_origins) != 1:
            continue
        flag_value, origin_range = next(iter(exact_origins))
        if origin_range is None:
            continue
        location = analyzer._node_location(node)
        if location is None or analyzer.work_exhausted:
            continue
        if output_count >= MAX_SEMANTIC_EVIDENCE:
            analyzer._record_incomplete(
                "evidence_output_cap",
                limit=MAX_SEMANTIC_EVIDENCE,
            )
            break
        sdk_reads.append(
            VerifiedSDKFlagRead(
                line=location[0],
                column=location[1],
                sdk=providers[0],
                method=analyzer._callee_terminal_name(callee),
                flag_value=flag_value,
                argument_range=argument_range,
            )
        )
        output_count += 1
    if analyzer.work_exhausted:
        return _empty_flag_static_evidence()
    sdk_reads.sort(
        key=lambda read: (
            read.line,
            read.column,
            read.argument_range,
            read.sdk,
            read.method,
        )
    )
    property_keys.sort(key=lambda key: (key.line, key.column, key.value))
    return VerifiedFlagStaticEvidence(
        tuple(sdk_reads),
        frozenset(lexically_bound_calls),
        tuple(property_keys),
    )


def verified_sdk_flag_reads(
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    analysis_context: AnalysisContext | None = None,
) -> dict[tuple[int, int], str]:
    """Return exact call locations mapped to one verified SDK provider."""

    evidence = verified_flag_static_evidence(
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        analysis_context=analysis_context,
    )
    return {(read.line, read.column): read.sdk for read in evidence.sdk_reads}


@dataclass(slots=True)
class _SemanticFilterCandidates:
    config_findings: list[Finding]
    route_findings: list[Finding]
    potential_findings: list[Finding]
    has_semantic_producer: bool


def _empty_secret_decisions() -> SemanticSecretOccurrenceDecisions:
    return SemanticSecretOccurrenceDecisions(frozenset(), frozenset())


def _empty_context_filter_decisions() -> SemanticContextFilterDecisions:
    return SemanticContextFilterDecisions(frozenset(), _empty_secret_decisions())


_ORDINARY_ENTROPY_TAGS = {
    ("secret", "entropy"),
    ("secret", "entropy", "entropy-no-context"),
}
_TRANSFORMED_ENTROPY_TAGS = {
    ("secret", "entropy", "encoded-source", "static-transform-atob"),
    (
        "secret",
        "entropy",
        "entropy-no-context",
        "encoded-source",
        "static-transform-atob",
    ),
}


@dataclass(slots=True)
class _WorkExhaustionProofBudget:
    remaining: int

    @classmethod
    def bounded(cls) -> _WorkExhaustionProofBudget:
        return cls(MAX_SEMANTIC_AST_NODES + MAX_SEMANTIC_EVIDENCE * MAX_SEMANTIC_RESOLVE_DEPTH)

    def spend(self, units: int = 1) -> bool:
        if units < 0 or units > self.remaining:
            return False
        self.remaining -= units
        return True


@dataclass(frozen=True, slots=True)
class _WorkExhaustionAstIndex:
    endpoint_nodes_by_site: Mapping[tuple[str, int, int], tuple[dict[str, Any], ...]]
    const_initializers: Mapping[str, tuple[tuple[dict[str, Any], tuple[int, int]], ...]]
    declaration_counts: Mapping[str, int]
    mutated_names: frozenset[str]
    alias_scope_ambiguous: bool


@dataclass(frozen=True, slots=True)
class _WorkExhaustionAtobFact:
    candidate: Any
    source_ranges: tuple[tuple[int, int], ...]
    literal_keys: frozenset[tuple[int, int, str]]
    result_ranges: tuple[tuple[int, int], ...]
    source_origin_key: _AtobSourceOriginKey
    transformed_origin_key: _AtobTransformedOriginKey


@dataclass(frozen=True, slots=True)
class _WorkExhaustionStringFact:
    candidate: Any
    source_ranges: tuple[tuple[int, int], ...]
    literal_keys: frozenset[tuple[int, int, str]]
    origin_key: _AtobSourceOriginKey


def _work_exhaustion_binding_names(
    pattern: Any,
    *,
    depth: int = 0,
) -> tuple[str, ...] | None:
    if depth > MAX_SEMANTIC_RESOLVE_DEPTH or not isinstance(pattern, dict):
        return None
    node_type = pattern.get("type")
    if node_type == "Identifier":
        name = pattern.get("name")
        return (name,) if isinstance(name, str) and name else None
    if node_type in {"RestElement", "ExperimentalRestProperty"}:
        return _work_exhaustion_binding_names(pattern.get("argument"), depth=depth + 1)
    if node_type == "AssignmentPattern":
        return _work_exhaustion_binding_names(pattern.get("left"), depth=depth + 1)
    if node_type == "ArrayPattern":
        elements = pattern.get("elements")
        if not isinstance(elements, list):
            return None
        names: list[str] = []
        for element in elements:
            if element is None:
                continue
            nested = _work_exhaustion_binding_names(element, depth=depth + 1)
            if nested is None:
                return None
            names.extend(nested)
        return tuple(names)
    if node_type == "ObjectPattern":
        properties = pattern.get("properties")
        if not isinstance(properties, list):
            return None
        names = []
        for prop in properties:
            if not isinstance(prop, dict):
                return None
            if prop.get("type") in {"RestElement", "ExperimentalRestProperty"}:
                nested = _work_exhaustion_binding_names(prop.get("argument"), depth=depth + 1)
            elif prop.get("type") == "Property":
                nested = _work_exhaustion_binding_names(prop.get("value"), depth=depth + 1)
            else:
                return None
            if nested is None:
                return None
            names.extend(nested)
        return tuple(names)
    return None


def _work_exhaustion_assignment_names(target: Any) -> tuple[str, ...] | None:
    if isinstance(target, dict) and target.get("type") == "MemberExpression":
        return ()
    return _work_exhaustion_binding_names(target)


def _work_exhaustion_ast_index(
    root: dict[str, Any],
    budget: _WorkExhaustionProofBudget,
) -> _WorkExhaustionAstIndex | None:
    if root.get("type") != "Program":
        return None
    program_range = _SemanticEvidenceAnalyzer._node_range(root)
    if program_range is None:
        return None
    pending: list[tuple[dict[str, Any], dict[str, Any] | None, tuple[int, int]]] = [
        (root, None, program_range)
    ]
    seen: set[int] = set()
    endpoint_nodes: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
    const_initializers: dict[str, list[tuple[dict[str, Any], tuple[int, int]]]] = defaultdict(list)
    declaration_counts: dict[str, int] = defaultdict(int)
    mutated_names: set[str] = set()
    alias_scope_ambiguous = False

    def record_declarations(pattern: Any) -> tuple[str, ...] | None:
        nonlocal alias_scope_ambiguous
        names = _work_exhaustion_binding_names(pattern)
        if names is None:
            alias_scope_ambiguous = True
            return None
        for name in names:
            declaration_counts[name] += 1
        return names

    while pending:
        if len(seen) >= MAX_SEMANTIC_AST_NODES or not budget.spend():
            return None
        node, parent, parent_range = pending.pop()
        node_id = id(node)
        if node_id in seen:
            return None
        seen.add(node_id)
        node_range = program_range if node is root else _SemanticEvidenceAnalyzer._node_range(node)
        if (
            node_range is None
            or not (program_range[0] <= node_range[0] < node_range[1] <= program_range[1])
            or not (parent_range[0] <= node_range[0] < node_range[1] <= parent_range[1])
        ):
            return None
        node_type = node.get("type")
        if node_type in {"CallExpression", "NewExpression"}:
            location = _SemanticEvidenceAnalyzer._node_location(node)
            if location is None:
                return None
            endpoint_nodes[(str(node_type), location[0], location[1])].append(node)
            callee = node.get("callee")
            if (
                node_type == "CallExpression"
                and isinstance(callee, dict)
                and callee.get("type") == "Identifier"
                and callee.get("name") == "eval"
            ):
                alias_scope_ambiguous = True
        elif node_type == "WithStatement":
            alias_scope_ambiguous = True
        elif node_type == "VariableDeclarator":
            names = record_declarations(node.get("id"))
            identifier = node.get("id")
            initializer = node.get("init")
            if (
                names is not None
                and len(names) == 1
                and isinstance(parent, dict)
                and parent.get("type") == "VariableDeclaration"
                and parent.get("kind") == "const"
                and isinstance(identifier, dict)
                and identifier.get("type") == "Identifier"
                and isinstance(initializer, dict)
            ):
                const_initializers[names[0]].append((initializer, node_range))
        elif node_type in _FUNCTION_TYPES:
            identifier = node.get("id")
            if identifier is not None:
                record_declarations(identifier)
            parameters = node.get("params")
            if not isinstance(parameters, list):
                alias_scope_ambiguous = True
            else:
                for parameter in parameters:
                    record_declarations(parameter)
        elif node_type in {"ClassDeclaration", "ClassExpression"}:
            identifier = node.get("id")
            if identifier is not None:
                record_declarations(identifier)
        elif node_type == "CatchClause":
            parameter = node.get("param")
            if parameter is not None:
                record_declarations(parameter)
        elif node_type == "ImportDeclaration":
            specifiers = node.get("specifiers")
            if not isinstance(specifiers, list):
                alias_scope_ambiguous = True
            else:
                for specifier in specifiers:
                    if not isinstance(specifier, dict):
                        alias_scope_ambiguous = True
                        continue
                    record_declarations(specifier.get("local"))
        elif node_type == "AssignmentExpression":
            names = _work_exhaustion_assignment_names(node.get("left"))
            if names is None:
                alias_scope_ambiguous = True
            else:
                mutated_names.update(names)
        elif node_type == "UpdateExpression":
            names = _work_exhaustion_assignment_names(node.get("argument"))
            if names is None:
                alias_scope_ambiguous = True
            else:
                mutated_names.update(names)
        elif node_type in {"ForInStatement", "ForOfStatement"}:
            target = node.get("left")
            if not (isinstance(target, dict) and target.get("type") == "VariableDeclaration"):
                names = _work_exhaustion_assignment_names(target)
                if names is None:
                    alias_scope_ambiguous = True
                else:
                    mutated_names.update(names)

        children: list[dict[str, Any]] = []
        for key, value in node.items():
            if key in {"loc", "range", AST_SOURCE_COORDINATE_METADATA_KEY}:
                continue
            if _is_parser_owned_non_source_child(node, key):
                continue
            if isinstance(value, dict) and isinstance(value.get("type"), str):
                children.append(value)
            elif isinstance(value, list):
                children.extend(
                    item
                    for item in value
                    if isinstance(item, dict) and isinstance(item.get("type"), str)
                )
        pending.extend((child, node, node_range) for child in reversed(children))

    frozen_nodes = {
        key: tuple(
            sorted(
                nodes,
                key=lambda item: (
                    _SemanticEvidenceAnalyzer._node_range(item) or (-1, -1),
                    str(item.get("type") or ""),
                ),
            )
        )
        for key, nodes in endpoint_nodes.items()
    }
    frozen_initializers = {
        name: tuple(sorted(items, key=lambda item: item[1]))
        for name, items in const_initializers.items()
    }
    return _WorkExhaustionAstIndex(
        endpoint_nodes_by_site=frozen_nodes,
        const_initializers=frozen_initializers,
        declaration_counts=dict(declaration_counts),
        mutated_names=frozenset(mutated_names),
        alias_scope_ambiguous=alias_scope_ambiguous,
    )


def _work_exhaustion_literal_keys(
    candidate: Any,
    budget: _WorkExhaustionProofBudget,
) -> frozenset[tuple[int, int, str]] | None:
    return _exact_literal_keys(candidate, spend=budget.spend)


def _work_exhaustion_result_ranges(
    candidate: Any,
    *,
    program_range: tuple[int, int],
    budget: _WorkExhaustionProofBudget,
) -> tuple[tuple[int, int], ...] | None:
    raw_ranges = getattr(candidate, "result_expression_ranges", None)
    if type(raw_ranges) is not tuple or len(raw_ranges) > MAX_SEMANTIC_EVIDENCE:
        return None
    ranges: set[tuple[int, int]] = set()
    for item in raw_ranges:
        if not budget.spend():
            return None
        if (
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not int
            or type(item[1]) is not int
            or not (program_range[0] <= item[0] < item[1] <= program_range[1])
        ):
            return None
        ranges.add(item)
    return tuple(sorted(ranges))


def _work_exhaustion_public_facts(
    public_analysis: Any,
    *,
    ir: IntermediateRepresentation,
    source_length: int,
    budget: _WorkExhaustionProofBudget,
) -> (
    tuple[
        tuple[_WorkExhaustionAtobFact, ...],
        Mapping[tuple[object, ...], tuple[_WorkExhaustionStringFact, ...]],
    ]
    | None
):
    from bundleInspector.rules.detectors.public_config import (
        PublicStaticAnalysis,
        StaticAtobCandidate,
        StaticStringCandidate,
    )

    raw_atob_candidates = getattr(public_analysis, "atob_candidates", None)
    raw_string_candidates = getattr(public_analysis, "candidates", None)
    root = ir.raw_ast
    program_range = _SemanticEvidenceAnalyzer._node_range(root) if type(root) is dict else None
    coordinate_space = (
        authoritative_ast_source_coordinate_space(root) if type(root) is dict else None
    )
    expected_utf16 = coordinate_space == "utf16_code_unit"
    if (
        type(public_analysis) is not PublicStaticAnalysis
        or public_analysis.source_binding_valid is not True
        or public_analysis.authority_valid is not True
        or type(public_analysis.source_offsets_are_utf16) is not bool
        or coordinate_space not in {"unicode_code_point", "utf16_code_unit"}
        or public_analysis.source_offsets_are_utf16 is not expected_utf16
        or type(raw_atob_candidates) is not tuple
        or type(raw_string_candidates) is not tuple
        or len(raw_atob_candidates) > MAX_SEMANTIC_PUBLIC_FACTS
        or len(raw_string_candidates) > MAX_SEMANTIC_PUBLIC_FACTS
        or program_range is None
    ):
        return None
    atob_facts: list[_WorkExhaustionAtobFact] = []
    for candidate in raw_atob_candidates:
        if not budget.spend():
            return None
        decoded_value = getattr(candidate, "decoded_value", None)
        encoded_value = getattr(candidate, "encoded_value", None)
        line = getattr(candidate, "line", None)
        column = getattr(candidate, "column", None)
        source_start = getattr(candidate, "source_start", None)
        source_end = getattr(candidate, "source_end", None)
        composed = getattr(candidate, "composed", None)
        source_file_hash = getattr(candidate, "source_file_hash", None)
        decoded_source_spans = getattr(candidate, "decoded_source_spans", None)
        expression_range = getattr(candidate, "expression_range", None)
        if (
            type(candidate) is not StaticAtobCandidate
            or type(decoded_value) is not str
            or type(encoded_value) is not str
            or len(decoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or len(encoded_value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or type(line) is not int
            or line <= 0
            or type(column) is not int
            or column < 0
            or type(source_start) is not int
            or type(source_end) is not int
            or not (0 <= source_start < source_end <= source_length)
            or type(composed) is not bool
            or type(expression_range) is not tuple
            or len(expression_range) != 2
            or type(expression_range[0]) is not int
            or type(expression_range[1]) is not int
            or not (
                program_range[0] <= expression_range[0] < expression_range[1] <= program_range[1]
            )
            or not budget.spend(max(1, len(decoded_value) + len(encoded_value)))
        ):
            return None
        exact_origin = _exact_atob_origin(
            candidate,
            expected_file_hash=ir.file_hash,
            source_length=source_length,
            spend=budget.spend,
        )
        result_ranges = _work_exhaustion_result_ranges(
            candidate,
            program_range=program_range,
            budget=budget,
        )
        if result_ranges is None:
            return None
        provenance_unavailable = source_file_hash is None and decoded_source_spans is None
        if provenance_unavailable:
            if (
                _exact_literal_key_collection(
                    candidate,
                    attribute="literal_keys",
                    allow_empty=True,
                    spend=budget.spend,
                )
                is None
            ):
                return None
            continue
        if (
            type(source_file_hash) is not str
            or source_file_hash != ir.file_hash
            or decoded_source_spans is None
        ):
            return None
        if encoded_value == "":
            if (
                decoded_value != ""
                or type(decoded_source_spans) is not tuple
                or decoded_source_spans
                or _exact_literal_key_collection(
                    candidate,
                    attribute="literal_keys",
                    allow_empty=True,
                    spend=budget.spend,
                )
                is None
            ):
                return None
            continue
        if exact_origin is None:
            return None
        literal_keys, source_ranges, transformed_origin_key = exact_origin
        atob_facts.append(
            _WorkExhaustionAtobFact(
                candidate=candidate,
                source_ranges=source_ranges,
                literal_keys=literal_keys,
                result_ranges=result_ranges,
                source_origin_key=transformed_origin_key[0],
                transformed_origin_key=transformed_origin_key,
            )
        )

    strings_by_key: dict[tuple[object, ...], list[_WorkExhaustionStringFact]] = defaultdict(list)
    for candidate in raw_string_candidates:
        if not budget.spend():
            return None
        value = getattr(candidate, "value", None)
        line = getattr(candidate, "line", None)
        column = getattr(candidate, "column", None)
        ast_node_type = getattr(candidate, "ast_node_type", None)
        source_start = getattr(candidate, "source_start", None)
        source_end = getattr(candidate, "source_end", None)
        composed = getattr(candidate, "composed", None)
        source_file_hash = getattr(candidate, "source_file_hash", None)
        decoded_source_spans = getattr(candidate, "decoded_source_spans", None)
        if (
            type(candidate) is not StaticStringCandidate
            or type(value) is not str
            or len(value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or type(line) is not int
            or line <= 0
            or type(column) is not int
            or column < 0
            or type(ast_node_type) is not str
            or not ast_node_type
            or type(source_start) is not int
            or type(source_end) is not int
            or not (0 <= source_start < source_end <= source_length)
            or type(composed) is not bool
            or not budget.spend(max(1, len(value)))
        ):
            return None
        provenance_unavailable = source_file_hash is None and decoded_source_spans is None
        if provenance_unavailable or value == "":
            neutral_literal_keys = _exact_literal_key_collection(
                candidate,
                attribute="literal_keys",
                allow_empty=True,
                spend=budget.spend,
            )
            direct_literal_keys = _exact_literal_key_collection(
                candidate,
                attribute="direct_literal_keys",
                allow_empty=True,
                spend=budget.spend,
            )
            property_name = getattr(candidate, "property_name", None)
            if (
                neutral_literal_keys is None
                or direct_literal_keys is None
                or not direct_literal_keys.issubset(neutral_literal_keys)
                or (property_name is not None and type(property_name) is not str)
                or (
                    not provenance_unavailable
                    and (
                        type(source_file_hash) is not str
                        or source_file_hash != ir.file_hash
                        or type(decoded_source_spans) is not tuple
                        or decoded_source_spans
                    )
                )
            ):
                return None
            continue
        if (
            type(source_file_hash) is not str
            or source_file_hash != ir.file_hash
            or decoded_source_spans is None
        ):
            return None
        string_literal_keys = _work_exhaustion_literal_keys(candidate, budget)
        span_projection = _exact_decoded_source_span_projection(
            candidate,
            value_length=len(value),
            source_length=source_length,
            spend=budget.spend,
        )
        if string_literal_keys is None or span_projection is None:
            return None
        decoded_spans, source_ranges = span_projection
        origin_key: _AtobSourceOriginKey = (
            ir.file_hash,
            value,
            string_literal_keys,
            decoded_spans,
        )
        fact = _WorkExhaustionStringFact(
            candidate,
            source_ranges,
            string_literal_keys,
            origin_key,
        )
        key: tuple[object, ...] = (
            value,
            line,
            column,
            ast_node_type,
            source_start,
            source_end,
            composed,
        )
        strings_by_key[key].append(fact)
    return tuple(atob_facts), {key: tuple(values) for key, values in strings_by_key.items()}


def _work_exhaustion_provenance_matches(
    finding: Finding,
    candidate: Any,
    *,
    expected_file_hash: str,
    source_length: int,
    budget: _WorkExhaustionProofBudget,
) -> bool:
    return _exact_decoded_provenance_matches(
        finding,
        candidate,
        expected_file_hash=expected_file_hash,
        source_length=source_length,
        spend=budget.spend,
    )


def _work_exhaustion_endpoint_carries_credential(value: str) -> bool:
    candidate = value
    if not value.startswith(("http://", "https://", "ws://", "wss://", "//")):
        candidate = f"https://semantic.invalid{value if value.startswith('/') else '/' + value}"
    parsed = urlsplit("https:" + candidate if candidate.startswith("//") else candidate)
    if parsed.username or parsed.password:
        return True
    try:
        query_fields = parse_qsl(parsed.query, keep_blank_values=True)
    except ValueError:
        return False
    if any(
        field_value and credential_slot_for_name(name, location="query") is not None
        for name, field_value in query_fields
    ):
        return True
    provider_prefixes = (
        "AKIA",
        "ASIA",
        "ghp_",
        "github_pat_",
        "sk_live_",
        "rk_live_",
        "xoxb-",
        "xoxp-",
    )
    return any(
        segment.startswith(provider_prefixes)
        or (
            len(segment) >= 16
            and any(character.isalpha() for character in segment)
            and any(character.isdigit() for character in segment)
        )
        for segment in parsed.path.split("/")
        if segment
    )


def _work_exhaustion_endpoint_projection_values(value: str) -> frozenset[str]:
    return frozenset((value, redact_url_query_values(value), redact_text(value)))


def _work_exhaustion_endpoint_operand(
    call: dict[str, Any],
    function_name: str,
) -> dict[str, Any] | None:
    arguments = call.get("arguments")
    if not isinstance(arguments, list):
        return None
    terminal = _SemanticEvidenceAnalyzer._callee_terminal_name(call.get("callee") or {})
    normalized = function_name.lower()
    if call.get("type") == "NewExpression":
        if normalized != "websocket" and terminal != "websocket":
            return None
        return arguments[0] if arguments and isinstance(arguments[0], dict) else None
    if normalized == "open" or terminal == "open":
        return arguments[1] if len(arguments) > 1 and isinstance(arguments[1], dict) else None
    if normalized not in _HTTP_FIRST_ARGUMENTS and terminal not in _HTTP_FIRST_ARGUMENTS:
        return None
    if not arguments or not isinstance(arguments[0], dict):
        return None
    first = arguments[0]
    if first.get("type") != "ObjectExpression":
        return first
    matches: list[dict[str, Any]] = []
    properties = first.get("properties")
    if not isinstance(properties, list):
        return None
    for prop in properties:
        if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed"):
            continue
        key = prop.get("key")
        key_name = (
            key.get("name")
            if isinstance(key, dict) and key.get("type") == "Identifier"
            else key.get("value")
            if isinstance(key, dict)
            else None
        )
        property_value = prop.get("value")
        if key_name in {"url", "uri", "endpoint", "path"} and isinstance(property_value, dict):
            matches.append(property_value)
    return matches[0] if len(matches) == 1 else None


def _work_exhaustion_resolve_result_range(
    operand: dict[str, Any],
    *,
    index: _WorkExhaustionAstIndex,
    unambiguous_result_ranges: frozenset[tuple[int, int]],
    budget: _WorkExhaustionProofBudget,
) -> tuple[int, int] | None:
    current = operand
    use_range = _SemanticEvidenceAnalyzer._node_range(current)
    if use_range is None:
        return None
    seen_names: set[str] = set()
    depth = 0
    while True:
        if not budget.spend():
            return None
        current_range = _SemanticEvidenceAnalyzer._node_range(current)
        if current_range in unambiguous_result_ranges:
            return current_range
        if current.get("type") != "Identifier" or index.alias_scope_ambiguous:
            return None
        name = current.get("name")
        if (
            not isinstance(name, str)
            or not name
            or name in seen_names
            or depth >= MAX_SEMANTIC_RESOLVE_DEPTH
            or index.declaration_counts.get(name) != 1
            or name in index.mutated_names
        ):
            return None
        initializers = index.const_initializers.get(name, ())
        if len(initializers) != 1:
            return None
        initializer, declaration_range = initializers[0]
        if declaration_range[1] > use_range[0]:
            return None
        seen_names.add(name)
        depth += 1
        current = initializer
        next_use_range = _SemanticEvidenceAnalyzer._node_range(current)
        if next_use_range is None:
            return None
        use_range = next_use_range


def _work_exhaustion_endpoint_tokens(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation,
    analysis_file_hash: str,
    source_length: int,
    atob_facts: tuple[_WorkExhaustionAtobFact, ...],
    trusted_endpoint_finding_authorities: Mapping[int, TrustedEndpointFindingAuthority] | None,
    budget: _WorkExhaustionProofBudget,
) -> (
    tuple[
        frozenset[tuple[str, tuple[tuple[int, int], ...]]],
        frozenset[tuple[str, tuple[int, int]]],
    ]
    | None
):
    if (
        trusted_endpoint_finding_authorities is None
        or len(trusted_endpoint_finding_authorities) > MAX_SEMANTIC_EVIDENCE
    ):
        return frozenset(), frozenset()
    range_owners: dict[tuple[int, int], set[int]] = defaultdict(set)
    for ordinal, fact in enumerate(atob_facts):
        for result_range in fact.result_ranges:
            if not budget.spend():
                return None
            range_owners[result_range].add(ordinal)
    unambiguous_result_ranges = frozenset(
        result_range for result_range, owners in range_owners.items() if len(owners) == 1
    )
    interval_tokens: set[tuple[str, tuple[tuple[int, int], ...]]] = set()
    ast_authorities: list[TrustedEndpointFindingAuthority] = []
    for finding in findings:
        if not budget.spend():
            return None
        if finding.category is not Category.ENDPOINT or finding.value_type not in _ENDPOINT_TYPES:
            continue
        authority = trusted_endpoint_finding_authorities.get(id(finding))
        if type(authority) is not TrustedEndpointFindingAuthority or not authority.matches(finding):
            continue
        if (
            authority.evidence_file_url != ir.file_url
            or authority.evidence_file_hash != analysis_file_hash
            or authority.evidence_file_hash != ir.file_hash
            or not budget.spend(max(1, len(authority.extracted_value)))
        ):
            continue
        if authority.value_type == "api_endpoint" and authority.source_protection_intervals:
            ranges: list[tuple[int, int]] = []
            for (
                version,
                coordinate_space,
                file_hash,
                start,
                end,
            ) in authority.source_protection_intervals:
                if not budget.spend():
                    return None
                if (
                    version != 1
                    or coordinate_space != "unicode_code_point"
                    or file_hash != analysis_file_hash
                    or not (0 <= start < end <= source_length)
                ):
                    ranges = []
                    break
                ranges.append((start, end))
            canonical = tuple(ranges)
            if canonical and canonical == tuple(sorted(set(canonical))):
                interval_tokens.add((authority.extracted_value, canonical))
            continue
        ast_authorities.append(authority)

    range_tokens: set[tuple[str, tuple[int, int]]] = set()
    if not ast_authorities:
        return frozenset(interval_tokens), frozenset()
    root = ir.raw_ast
    if not isinstance(root, dict):
        return None
    index = _work_exhaustion_ast_index(root, budget)
    if index is None:
        return None
    for authority in ast_authorities:
        sites = (
            authority.metadata_call_sites
            if authority.value_type == "api_endpoint"
            else ((authority.evidence_line, authority.evidence_column),)
        )
        expected_node_type = (
            "CallExpression" if authority.value_type == "api_endpoint" else "NewExpression"
        )
        terminal = authority.metadata_function.rsplit(".", 1)[-1].lower()
        for line, column in sites:
            if not budget.spend():
                return None
            candidates = tuple(
                node
                for node in index.endpoint_nodes_by_site.get((expected_node_type, line, column), ())
                if _SemanticEvidenceAnalyzer._callee_terminal_name(node.get("callee") or {})
                == terminal
            )
            if len(candidates) != 1:
                return None
            operand = _work_exhaustion_endpoint_operand(candidates[0], authority.metadata_function)
            if operand is None:
                return None
            resolved_result_range = _work_exhaustion_resolve_result_range(
                operand,
                index=index,
                unambiguous_result_ranges=unambiguous_result_ranges,
                budget=budget,
            )
            if resolved_result_range is not None:
                range_tokens.add((authority.extracted_value, resolved_result_range))
    return frozenset(interval_tokens), frozenset(range_tokens)


def _work_exhaustion_transformed_secret_matches(
    finding: Finding,
    fact: _WorkExhaustionAtobFact,
    *,
    expected_file_hash: str,
    source_length: int,
    budget: _WorkExhaustionProofBudget,
) -> bool:
    metadata = finding.metadata
    candidate = fact.candidate
    decoded_value = getattr(candidate, "decoded_value", None)
    if type(metadata) is not dict or type(decoded_value) is not str:
        return False
    try:
        decoded_bytes = decoded_value.encode("latin-1")
    except UnicodeEncodeError:
        return False
    match_start = metadata.get("transformed_match_start")
    match_end = metadata.get("transformed_match_end")
    if (
        type(match_start) is not int
        or type(match_end) is not int
        or not (0 <= match_start < match_end <= len(decoded_value))
    ):
        return False
    try:
        match_bytes = decoded_value[match_start:match_end].encode("latin-1")
    except UnicodeEncodeError:
        return False
    return bool(
        type(metadata.get("decoded_value_length")) is int
        and metadata.get("decoded_value_length") == len(decoded_value)
        and type(metadata.get("decoded_value_sha256")) is str
        and metadata.get("decoded_value_sha256") == hashlib.sha256(decoded_bytes).hexdigest()
        and type(metadata.get("decoded_match_length")) is int
        and metadata.get("decoded_match_length") == match_end - match_start
        and type(metadata.get("decoded_match_sha256")) is str
        and metadata.get("decoded_match_sha256") == hashlib.sha256(match_bytes).hexdigest()
        and _work_exhaustion_provenance_matches(
            finding,
            candidate,
            expected_file_hash=expected_file_hash,
            source_length=source_length,
            budget=budget,
        )
    )


def _work_exhaustion_protected_secret_ids(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    public_analysis: Any,
    trusted_endpoint_finding_authorities: Mapping[int, TrustedEndpointFindingAuthority] | None,
) -> frozenset[str]:
    if (
        type(findings) is not list
        or type(source_content) is not str
        or type(analysis_file_hash) is not str
        or not analysis_file_hash
        or analysis_file_hash != ir.file_hash
        or len(findings) > MAX_SEMANTIC_EVIDENCE
        or any(type(finding) is not Finding for finding in findings)
    ):
        return frozenset()
    finding_ids = [finding.id for finding in findings]
    if any(type(finding_id) is not str or not finding_id for finding_id in finding_ids):
        return frozenset()
    if len(set(finding_ids)) != len(finding_ids):
        return frozenset()
    budget = _WorkExhaustionProofBudget.bounded()
    public_facts = _work_exhaustion_public_facts(
        public_analysis,
        ir=ir,
        source_length=len(source_content),
        budget=budget,
    )
    if public_facts is None:
        return frozenset()
    atob_facts, strings_by_key = public_facts
    endpoint_tokens = _work_exhaustion_endpoint_tokens(
        findings,
        ir=ir,
        analysis_file_hash=analysis_file_hash,
        source_length=len(source_content),
        atob_facts=atob_facts,
        trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
        budget=budget,
    )
    if endpoint_tokens is None:
        return frozenset()
    interval_tokens, range_tokens = endpoint_tokens
    carried_atob_indexes: set[int] = set()
    for ordinal, fact in enumerate(atob_facts):
        if not budget.spend():
            return frozenset()
        decoded_value = getattr(fact.candidate, "decoded_value", None)
        if type(decoded_value) is not str or not _work_exhaustion_endpoint_carries_credential(
            decoded_value
        ):
            continue
        projections = _work_exhaustion_endpoint_projection_values(decoded_value)
        interval_carried = any(
            (projection, fact.source_ranges) in interval_tokens for projection in projections
        )
        range_carried = any(
            (projection, result_range) in range_tokens
            for projection in projections
            for result_range in fact.result_ranges
        )
        if interval_carried or range_carried:
            carried_atob_indexes.add(ordinal)
    carried_source_origins = frozenset(
        atob_facts[ordinal].source_origin_key for ordinal in carried_atob_indexes
    )
    carried_transformed_origins = frozenset(
        atob_facts[ordinal].transformed_origin_key for ordinal in carried_atob_indexes
    )
    transformed_by_key: dict[tuple[object, ...], list[int]] = defaultdict(list)
    for ordinal, fact in enumerate(atob_facts):
        if not budget.spend():
            return frozenset()
        candidate = fact.candidate
        transformed_by_key[
            (
                getattr(candidate, "encoded_value", None),
                getattr(candidate, "line", None),
                getattr(candidate, "column", None),
                getattr(candidate, "source_start", None),
                getattr(candidate, "source_end", None),
                getattr(candidate, "composed", None),
            )
        ].append(ordinal)

    protected: set[str] = set()
    for finding in findings:
        if (
            type(finding.evidence) is not Evidence
            or type(finding.metadata) is not dict
            or type(finding.tags) is not list
            or any(type(tag) is not str for tag in finding.tags)
            or type(finding.extracted_value) is not str
        ):
            continue
        if not budget.spend(max(1, len(finding.extracted_value))):
            return frozenset()
        metadata = finding.metadata
        tags = tuple(finding.tags)
        line = finding.evidence.line
        column = finding.evidence.column
        source_start = metadata.get("source_start")
        source_end = metadata.get("source_end")
        composed = metadata.get("static_composed")
        if (
            type(finding.rule_id) is not str
            or finding.rule_id != "secret-detector"
            or finding.category is not Category.SECRET
            or type(finding.value_type) is not str
            or finding.value_type != "potential_secret"
            or not finding.extracted_value
            or len(finding.extracted_value) > MAX_SEMANTIC_SUBJECT_LENGTH
            or type(finding.evidence.file_url) is not str
            or finding.evidence.file_url != ir.file_url
            or type(finding.evidence.file_hash) is not str
            or finding.evidence.file_hash != analysis_file_hash
            or type(line) is not int
            or line <= 0
            or type(column) is not int
            or column < 0
            or type(source_start) is not int
            or type(source_end) is not int
            or not (0 <= source_start < source_end <= len(source_content))
            or type(composed) is not bool
        ):
            continue
        if tags in _TRANSFORMED_ENTROPY_TAGS:
            if (
                type(finding.evidence.ast_node_type) is not str
                or finding.evidence.ast_node_type != "CallExpression"
                or type(metadata.get("static_transform")) is not str
                or metadata.get("static_transform") != "atob"
            ):
                continue
            transformed_key = (
                finding.extracted_value,
                line,
                column,
                source_start,
                source_end,
                composed,
            )
            ordinals = transformed_by_key.get(transformed_key, ())
            if len(ordinals) != 1:
                continue
            transformed_fact = atob_facts[ordinals[0]]
            if (
                transformed_fact.transformed_origin_key in carried_transformed_origins
                and _work_exhaustion_transformed_secret_matches(
                    finding,
                    transformed_fact,
                    expected_file_hash=analysis_file_hash,
                    source_length=len(source_content),
                    budget=budget,
                )
            ):
                protected.add(finding.id)
        elif tags in _ORDINARY_ENTROPY_TAGS:
            if (
                "static_transform" in metadata
                or type(finding.evidence.ast_node_type) is not str
                or not finding.evidence.ast_node_type
            ):
                continue
            ordinary_key = (
                finding.extracted_value,
                line,
                column,
                finding.evidence.ast_node_type,
                source_start,
                source_end,
                composed,
            )
            string_facts = strings_by_key.get(ordinary_key, ())
            if len(string_facts) != 1:
                continue
            string_fact = string_facts[0]
            if (
                string_fact.origin_key in carried_source_origins
                and _work_exhaustion_provenance_matches(
                    finding,
                    string_fact.candidate,
                    expected_file_hash=analysis_file_hash,
                    source_length=len(source_content),
                    budget=budget,
                )
            ):
                protected.add(finding.id)
        if len(protected) > MAX_SEMANTIC_EVIDENCE:
            return frozenset()
    return frozenset(protected)


def _work_exhaustion_context_filter_decisions(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    public_analysis: Any,
    trusted_endpoint_finding_authorities: Mapping[int, TrustedEndpointFindingAuthority] | None,
) -> SemanticContextFilterDecisions:
    protected_finding_ids = _work_exhaustion_protected_secret_ids(
        findings,
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        public_analysis=public_analysis,
        trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
    )
    return SemanticContextFilterDecisions(
        frozenset(),
        SemanticSecretOccurrenceDecisions(
            frozenset(),
            frozenset(),
            frozenset(),
            protected_finding_ids,
        ),
    )


def _public_static_authority_context(
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    analysis_context: AnalysisContext | None,
) -> AnalysisContext | None:
    authority = _public_static_authority(
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        analysis_context=analysis_context,
    )
    return authority[0] if authority is not None else None


def _public_static_authority(
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    analysis_context: AnalysisContext | None,
) -> tuple[AnalysisContext, Any] | None:
    from bundleInspector.rules.detectors.public_config import public_static_analysis

    context = analysis_context
    if (
        context is None
        or context.file_hash != analysis_file_hash
        or context.source_content != source_content
        or (analysis_metadata is not None and context.metadata is not analysis_metadata)
    ):
        context = AnalysisContext(
            file_url=ir.file_url,
            file_hash=analysis_file_hash or "",
            source_content=source_content,
            metadata=analysis_metadata if analysis_metadata is not None else {},
        )
    analysis = public_static_analysis(ir, context)
    return (context, analysis) if analysis.authority_valid else None


def _exact_static_atob_values(analysis: Any) -> Mapping[tuple[int, int], str]:
    from bundleInspector.rules.detectors.public_config import (
        PublicStaticAnalysis,
        StaticAtobCandidate,
    )

    raw_candidates = getattr(analysis, "atob_candidates", None)
    if (
        type(analysis) is not PublicStaticAnalysis
        or analysis.source_binding_valid is not True
        or analysis.authority_valid is not True
        or type(raw_candidates) is not tuple
        or len(raw_candidates) > MAX_SEMANTIC_PUBLIC_FACTS
    ):
        return {}
    raw_blocked_ranges = getattr(analysis, "blocked_atob_expression_ranges", None)
    if (
        type(raw_blocked_ranges) is not tuple
        or len(raw_blocked_ranges) > MAX_SEMANTIC_EVIDENCE
        or any(
            type(blocked_range) is not tuple
            or len(blocked_range) != 2
            or not all(type(offset) is int for offset in blocked_range)
            for blocked_range in raw_blocked_ranges
        )
    ):
        return {}
    values_by_range: dict[tuple[int, int], set[str]] = defaultdict(set)
    blocked_ranges = frozenset(raw_blocked_ranges)
    for candidate in raw_candidates:
        result_ranges = getattr(candidate, "result_expression_ranges", None)
        expression_range = getattr(candidate, "expression_range", None)
        decoded_value = getattr(candidate, "decoded_value", None)
        encoded_value = getattr(candidate, "encoded_value", None)
        source_file_hash = getattr(candidate, "source_file_hash", None)
        decoded_source_spans = getattr(candidate, "decoded_source_spans", None)
        if (
            type(candidate) is not StaticAtobCandidate
            or type(result_ranges) is not tuple
            or len(result_ranges) > MAX_SEMANTIC_EVIDENCE
            or type(expression_range) is not tuple
            or len(expression_range) != 2
            or not all(type(offset) is int for offset in expression_range)
            or type(decoded_value) is not str
            or not decoded_value
            or type(encoded_value) is not str
            or not encoded_value
            or type(source_file_hash) is not str
            or type(decoded_source_spans) is not tuple
            or any(
                type(result_range) is not tuple
                or len(result_range) != 2
                or not all(type(offset) is int for offset in result_range)
                for result_range in result_ranges
            )
        ):
            continue
        ranges = {expression_range, *result_ranges}
        if expression_range in blocked_ranges and any(
            result_range != expression_range for result_range in result_ranges
        ):
            ranges.discard(expression_range)
        for result_range in ranges:
            values_by_range[result_range].add(decoded_value)
    return {
        result_range: next(iter(values))
        for result_range, values in values_by_range.items()
        if len(values) == 1
    }


def _collect_semantic_filter_candidates(
    analyzer: _SemanticEvidenceAnalyzer,
    findings: list[Finding],
    *,
    include_route_components: bool,
    include_secrets: bool,
    trusted_route_finding_authorities: Mapping[int, TrustedRouteFindingAuthority] | None = None,
) -> _SemanticFilterCandidates:
    config_findings: list[Finding] = []
    route_findings: list[Finding] = []
    potential_findings: list[Finding] = []
    has_semantic_producer = False
    for finding in findings:
        if not analyzer._spend_relation_work():
            break
        if include_route_components:
            if (
                finding.rule_id == "endpoint-detector"
                and finding.category is Category.ENDPOINT
                and finding.evidence.ast_node_type in _CONFIG_ENDPOINT_AST_TYPES
            ):
                config_findings.append(finding)
            else:
                metadata = finding.metadata or {}
                if (
                    finding.rule_id == "route-detector"
                    and finding.category is Category.ENDPOINT
                    and finding.value_type == "client_route"
                    and metadata.get("kind") in {"route_catalog", "route_enum"}
                    and metadata.get("resolution_status") == "static"
                    and metadata.get("raw_path") == finding.extracted_value
                    and finding.evidence.ast_node_type
                ):
                    authority = (
                        trusted_route_finding_authorities.get(id(finding))
                        if trusted_route_finding_authorities is not None
                        else None
                    )
                    if authority is None or not authority.matches(finding):
                        analyzer._record_incomplete("route_finding_provenance_invalid")
                    else:
                        route_findings.append(finding)
        if include_secrets:
            if (
                finding.category is Category.SECRET
                and finding.value_type == "potential_secret"
                and "entropy" in set(finding.tags or ())
            ):
                potential_findings.append(finding)
            if (
                finding.category is Category.ENDPOINT and finding.value_type in _ENDPOINT_TYPES
            ) or (
                finding.category is Category.FLAG
                and finding.value_type == "flag_sdk"
                and isinstance((finding.metadata or {}).get("sdk"), str)
                and isinstance((finding.metadata or {}).get("flag"), str)
            ):
                has_semantic_producer = True
    return _SemanticFilterCandidates(
        config_findings,
        route_findings,
        potential_findings,
        has_semantic_producer,
    )


def _literal_is_static_string_contributor(
    analyzer: _SemanticEvidenceAnalyzer,
    literal: dict[str, Any],
    route_source: dict[str, Any],
) -> bool:
    """Prove every literal-to-route parent edge contributes to the static string result."""

    current = literal
    while current is not route_source:
        if not analyzer._spend_relation_work():
            return False
        parent = analyzer._parent(current)
        if parent is None:
            return False
        parent_type = parent.get("type")
        if parent_type in {"BinaryExpression", "LogicalExpression"}:
            if parent.get("operator") != "+" or not (
                parent.get("left") is current or parent.get("right") is current
            ):
                return False
        elif parent_type == "TemplateLiteral":
            is_template_component = False
            template_children = (
                parent.get("quasis") or ()
                if current.get("type") == "TemplateElement"
                else parent.get("expressions") or ()
            )
            for expression in template_children:
                if not analyzer._spend_relation_work():
                    return False
                if expression is current:
                    is_template_component = True
                    break
            if not is_template_component:
                return False
        elif parent_type == "ConditionalExpression":
            test = parent.get("test")
            consequent = parent.get("consequent")
            alternate = parent.get("alternate")
            selected: object | None = None
            if (
                isinstance(test, dict)
                and test.get("type") in {"BooleanLiteral", "Literal"}
                and isinstance(test.get("value"), bool)
            ):
                selected = consequent if test["value"] else alternate
            elif (
                isinstance(consequent, dict)
                and isinstance(alternate, dict)
                and consequent.get("type") in {"Literal", "StringLiteral"}
                and alternate.get("type") in {"Literal", "StringLiteral"}
                and isinstance(consequent.get("value"), str)
                and consequent.get("value") == alternate.get("value")
                and (current is consequent or current is alternate)
            ):
                selected = current
            if selected is not current:
                return False
        elif parent_type == "SequenceExpression":
            expressions = parent.get("expressions") or ()
            if not expressions or expressions[-1] is not current:
                return False
        elif parent_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSSatisfiesExpression",
            "TSTypeAssertion",
        }:
            if parent.get("expression") is not current:
                return False
        else:
            return False
        current = parent
    return True


def _route_component_config_ids_prepared(
    analyzer: _SemanticEvidenceAnalyzer,
    candidates: _SemanticFilterCandidates,
) -> frozenset[str]:
    valid_config_findings: list[Finding] = []
    route_findings_by_key: dict[tuple[int, int, str], list[Finding]] = defaultdict(list)
    for finding in candidates.config_findings:
        if not analyzer._spend_relation_work():
            return frozenset()
        if finding.evidence.file_hash != analyzer.ir.file_hash:
            analyzer._record_incomplete("route_component_provenance_invalid")
            continue
        valid_config_findings.append(finding)
    for finding in candidates.route_findings:
        if not analyzer._spend_relation_work():
            return frozenset()
        if finding.evidence.file_hash != analyzer.ir.file_hash:
            analyzer._record_incomplete("route_component_provenance_invalid")
            continue
        route_findings_by_key[
            (
                finding.evidence.line,
                finding.evidence.column,
                finding.evidence.ast_node_type,
            )
        ].append(finding)
    if not valid_config_findings or not route_findings_by_key:
        return frozenset()

    route_nodes_by_key: dict[tuple[int, int, str], list[dict[str, Any]]] = defaultdict(list)
    route_keys = frozenset(route_findings_by_key)
    config_occurrences = frozenset(
        (
            finding.evidence.line,
            finding.evidence.column,
            finding.extracted_value,
        )
        for finding in valid_config_findings
        if finding.evidence.ast_node_type in {"Literal", "StringLiteral"}
    )
    composed_config_source_keys = frozenset(
        (
            finding.evidence.line,
            finding.evidence.column,
            finding.evidence.ast_node_type,
        )
        for finding in valid_config_findings
        if finding.evidence.ast_node_type in {"BinaryExpression", "TemplateLiteral"}
    )
    literal_nodes_by_occurrence: dict[tuple[int, int, str], list[dict[str, Any]]] = defaultdict(
        list
    )
    composed_config_nodes_by_key: dict[tuple[int, int, str], list[dict[str, Any]]] = defaultdict(
        list
    )
    for node in analyzer.nodes:
        if not analyzer._spend_relation_work():
            return frozenset()
        location = analyzer._node_location(node)
        if location is None:
            continue
        node_type = str(node.get("type") or "")
        route_key = (location[0], location[1], node_type)
        if route_key in route_keys:
            route_nodes_by_key[route_key].append(node)
        if route_key in composed_config_source_keys:
            composed_config_nodes_by_key[route_key].append(node)
        raw_value = node.get("value")
        value = (
            raw_value.get("cooked")
            if node_type == "TemplateElement" and isinstance(raw_value, dict)
            else raw_value
        )
        if node_type in {"Literal", "StringLiteral", "TemplateElement"} and isinstance(value, str):
            literal_key = (location[0], location[1], value)
            if literal_key in config_occurrences:
                literal_nodes_by_occurrence[literal_key].append(node)

    ambiguous_route_keys: set[tuple[int, int, str]] = set()
    route_finding_by_node_id: dict[int, Finding] = {}
    for key, route_findings in route_findings_by_key.items():
        if not analyzer._spend_relation_work():
            return frozenset()
        route_nodes = route_nodes_by_key.get(key, ())
        if len(route_findings) != 1 or len(route_nodes) != 1:
            ambiguous_route_keys.add(key)
            analyzer._record_incomplete("route_component_ambiguous")
            continue
        route_finding_by_node_id[id(route_nodes[0])] = route_findings[0]

    suppressed: set[str] = set()
    for finding in valid_config_findings:
        if not analyzer._spend_relation_work():
            return frozenset()
        occurrence = (
            finding.evidence.line,
            finding.evidence.column,
            finding.extracted_value,
        )
        if finding.evidence.ast_node_type in {"BinaryExpression", "TemplateLiteral"}:
            source_key = (
                finding.evidence.line,
                finding.evidence.column,
                finding.evidence.ast_node_type,
            )
            config_nodes = composed_config_nodes_by_key.get(source_key, ())
        else:
            config_nodes = literal_nodes_by_occurrence.get(occurrence, ())
        if len(config_nodes) != 1:
            if len(config_nodes) > 1:
                analyzer._record_incomplete("route_component_ambiguous")
            continue
        config_node = config_nodes[0]
        current: dict[str, Any] | None = config_node
        proven = False
        while current is not None:
            if not analyzer._spend_relation_work():
                return frozenset()
            location = analyzer._node_location(current)
            current_key = (
                (location[0], location[1], str(current.get("type") or ""))
                if location is not None
                else None
            )
            if current_key in route_findings_by_key:
                if current_key not in ambiguous_route_keys:
                    route_finding = route_finding_by_node_id.get(id(current))
                    raw_path = (
                        (route_finding.metadata or {}).get("raw_path")
                        if route_finding is not None
                        else None
                    )
                    proven = bool(
                        route_finding is not None
                        and route_finding.evidence.file_url == finding.evidence.file_url
                        and isinstance(raw_path, str)
                        and (
                            (current is config_node and raw_path == finding.extracted_value)
                            or (
                                current is not config_node
                                and finding.extracted_value in raw_path
                                and _literal_is_static_string_contributor(
                                    analyzer,
                                    config_node,
                                    current,
                                )
                            )
                        )
                    )
                break
            current = analyzer._parent(current)
        if not proven:
            continue
        if len(suppressed) >= MAX_SEMANTIC_EVIDENCE:
            analyzer._record_incomplete(
                "evidence_output_cap",
                limit=MAX_SEMANTIC_EVIDENCE,
            )
            return frozenset()
        suppressed.add(finding.id)
    return frozenset() if analyzer.work_exhausted else frozenset(suppressed)


def _semantic_secret_decisions_prepared(
    analyzer: _SemanticEvidenceAnalyzer,
    potential_findings: list[Finding],
) -> SemanticSecretOccurrenceDecisions:
    evidence = analyzer.analyze_prepared()
    if analyzer.work_exhausted:
        return _empty_secret_decisions()
    sorted_potential_findings = sorted(
        potential_findings,
        key=lambda item: (
            int((item.metadata or {}).get("source_start", -1)),
            int((item.metadata or {}).get("source_end", -1)),
            item.evidence.ast_node_type,
            item.id,
        ),
    )
    authenticated_endpoint_ordinals: frozenset[int] = frozenset()
    if any(
        (finding.metadata or {}).get("static_transform") == "atob"
        for finding in sorted_potential_findings
    ):
        endpoint_operands = analyzer._endpoint_operands_by_value()
        if analyzer.work_exhausted:
            return _empty_secret_decisions()
        authenticated_endpoint_ordinals = analyzer._authenticated_endpoint_atob_ordinals(
            endpoint_operands
        )
        if analyzer.work_exhausted:
            return _empty_secret_decisions()
    authorities: list[_PotentialAuthority] = []
    potential_identities_by_id: dict[str, SemanticOccurrenceIdentity] = {}
    credential_safety_protected_ids: set[str] = set()
    transformed_credential_atob_ordinals: set[int] = set()
    for finding in sorted_potential_findings:
        authority = analyzer._potential_authority(finding)
        if analyzer.work_exhausted:
            return _empty_secret_decisions()
        if authority is not None:
            authorities.append(authority)
            potential_identities_by_id[finding.id] = authority.identity
        protection = (
            analyzer._transformed_credential_protection_identity(
                finding,
                authenticated_endpoint_ordinals,
            )
            if (finding.metadata or {}).get("static_transform") == "atob"
            else None
        )
        if analyzer.work_exhausted:
            return _empty_secret_decisions()
        if protection is not None:
            protection_identity, protection_ordinals = protection
            existing_identity = potential_identities_by_id.get(finding.id)
            if existing_identity is not None and existing_identity != protection_identity:
                analyzer._record_incomplete("occurrence_provenance_invalid")
                continue
            potential_identities_by_id[finding.id] = protection_identity
            credential_safety_protected_ids.add(finding.id)
            transformed_credential_atob_ordinals.update(protection_ordinals)
            protection_evidence = SemanticOccurrenceEvidence(
                semantic_class="credential_endpoint",
                identity=protection_identity,
            )
            if protection_evidence not in analyzer._evidence:
                if len(analyzer._evidence) >= MAX_SEMANTIC_EVIDENCE:
                    analyzer._record_incomplete(
                        "evidence_output_cap",
                        limit=MAX_SEMANTIC_EVIDENCE,
                    )
                else:
                    analyzer._evidence.add(protection_evidence)
    evidence = frozenset(analyzer._evidence)
    potential_identities = frozenset(potential_identities_by_id.values())
    suppressions_set: set[SemanticOccurrenceIdentity] = set()
    protections_set: set[SemanticOccurrenceIdentity] = set()
    for item in evidence:
        if not analyzer._spend_relation_work():
            return _empty_secret_decisions()
        if item.identity not in potential_identities:
            continue
        if item.semantic_class == "flag_sdk_key":
            suppressions_set.add(item.identity)
        elif item.semantic_class == "credential_endpoint":
            protections_set.add(item.identity)
    exact_suppressed_ids, exact_protected_ids = analyzer.exact_secret_carrier_decisions(
        tuple(authorities),
        frozenset(transformed_credential_atob_ordinals),
    )
    if analyzer.work_exhausted:
        return _empty_secret_decisions()
    for finding_id in exact_suppressed_ids:
        identity = potential_identities_by_id.get(finding_id)
        if identity is not None:
            suppressions_set.add(identity)
    for finding_id in exact_protected_ids:
        identity = potential_identities_by_id.get(finding_id)
        if identity is not None:
            protections_set.add(identity)
    nested_protections = analyzer.qualified_eval_credential_protections()
    if analyzer.work_exhausted:
        return _empty_secret_decisions()
    for finding_id, identity in nested_protections.items():
        potential_identities_by_id[finding_id] = identity
        credential_safety_protected_ids.add(finding_id)
        protections_set.add(identity)
    suppressions = frozenset(suppressions_set - protections_set)
    protections = frozenset(protections_set)
    suppressed_finding_ids: set[str] = set()
    protected_finding_ids: set[str] = set(credential_safety_protected_ids)
    for finding_id, identity in potential_identities_by_id.items():
        if not analyzer._spend_relation_work():
            return _empty_secret_decisions()
        if (
            identity in suppressions
            and finding_id not in exact_protected_ids
            and finding_id not in credential_safety_protected_ids
        ):
            suppressed_finding_ids.add(finding_id)
        if identity in protections:
            protected_finding_ids.add(finding_id)
    return SemanticSecretOccurrenceDecisions(
        suppressions,
        protections,
        frozenset(suppressed_finding_ids),
        frozenset(protected_finding_ids),
    )


def _materialize_final_analyzer_evidence(
    analyzer: _SemanticEvidenceAnalyzer,
    *,
    source_authority_rejected: bool = False,
) -> SargMaterialization:
    """Capture one raw-free SARG view from the analyzer's already-final state."""

    incomplete_reasons = tuple(reason for reason, _limit in analyzer._events)
    if analyzer.work_exhausted:
        completion = AnalyzerCompletionState.RELATION_WORK_EXHAUSTED
    elif source_authority_rejected:
        completion = AnalyzerCompletionState.SOURCE_AUTHORITY_REJECTED
    elif not analyzer.authoritative:
        completion = AnalyzerCompletionState.PARTIAL_AUTHORITY
    elif incomplete_reasons:
        completion = AnalyzerCompletionState.OTHER_INCOMPLETE
    else:
        completion = AnalyzerCompletionState.COMPLETE
    authority = AnalyzerAuthoritySnapshot(
        source_file_hash=analyzer.ir.file_hash,
        completion=completion,
        relation_work=analyzer.relation_work,
        relation_work_limit=MAX_SEMANTIC_RELATION_WORK,
        incomplete_reasons=incomplete_reasons,
    )
    return materialize_analyzer_evidence(
        authority=authority,
        evidence=cast(Any, frozenset(analyzer._evidence)),
    )


def semantic_context_filter_decisions(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation | None,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    trusted_endpoint_finding_authorities: Mapping[int, TrustedEndpointFindingAuthority]
    | None = None,
    trusted_route_finding_authorities: Mapping[int, TrustedRouteFindingAuthority] | None = None,
    analysis_context: AnalysisContext | None = None,
) -> SemanticContextFilterDecisions:
    """Return route and secret decisions from one AST index and one aggregate work budget."""

    if analysis_context is not None:
        analysis_context.semantic_sarg_materialization = None
    if ir is None or not isinstance(ir.raw_ast, dict):
        return _empty_context_filter_decisions()
    public_authority = _public_static_authority(
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        analysis_context=analysis_context,
    )
    if public_authority is None:
        return _empty_context_filter_decisions()
    authority_context, public_analysis = public_authority
    analyzer = _SemanticEvidenceAnalyzer(
        findings=findings,
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        static_atob_values=_exact_static_atob_values(public_analysis),
        public_static_analysis=public_analysis,
        eval_authority_context=authority_context,
        trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
    )
    candidates = _collect_semantic_filter_candidates(
        analyzer,
        findings,
        include_route_components=True,
        include_secrets=True,
        trusted_route_finding_authorities=trusted_route_finding_authorities,
    )
    route_required = bool(candidates.config_findings and candidates.route_findings)
    secret_required = bool(candidates.potential_findings and candidates.has_semantic_producer)
    if analyzer.work_exhausted:
        if secret_required and analysis_context is not None:
            analysis_context.semantic_sarg_materialization = (
                _materialize_final_analyzer_evidence(analyzer)
            )
        return _work_exhaustion_context_filter_decisions(
            findings,
            ir=ir,
            source_content=source_content,
            analysis_file_hash=analysis_file_hash,
            public_analysis=public_analysis,
            trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
        )
    if not (route_required or secret_required):
        return _empty_context_filter_decisions()
    if not analyzer.prepare():
        if secret_required and analysis_context is not None:
            analysis_context.semantic_sarg_materialization = (
                _materialize_final_analyzer_evidence(
                    analyzer,
                    source_authority_rejected=True,
                )
            )
        if analyzer.work_exhausted:
            return _work_exhaustion_context_filter_decisions(
                findings,
                ir=ir,
                source_content=source_content,
                analysis_file_hash=analysis_file_hash,
                public_analysis=public_analysis,
                trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
            )
        return _empty_context_filter_decisions()
    route_ids = (
        _route_component_config_ids_prepared(analyzer, candidates)
        if route_required
        else frozenset()
    )
    if analyzer.work_exhausted:
        if secret_required and analysis_context is not None:
            analysis_context.semantic_sarg_materialization = (
                _materialize_final_analyzer_evidence(analyzer)
            )
        return _work_exhaustion_context_filter_decisions(
            findings,
            ir=ir,
            source_content=source_content,
            analysis_file_hash=analysis_file_hash,
            public_analysis=public_analysis,
            trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
        )
    secret_decisions = (
        _semantic_secret_decisions_prepared(analyzer, candidates.potential_findings)
        if secret_required
        else _empty_secret_decisions()
    )
    final_work_exhausted = analyzer.work_exhausted
    if secret_required and analysis_context is not None:
        analysis_context.semantic_sarg_materialization = (
            _materialize_final_analyzer_evidence(analyzer)
        )
    if final_work_exhausted:
        return _work_exhaustion_context_filter_decisions(
            findings,
            ir=ir,
            source_content=source_content,
            analysis_file_hash=analysis_file_hash,
            public_analysis=public_analysis,
            trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
        )
    return SemanticContextFilterDecisions(route_ids, secret_decisions)


def route_inventory_component_config_finding_ids(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation | None,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    trusted_route_finding_authorities: Mapping[int, TrustedRouteFindingAuthority] | None = None,
    analysis_context: AnalysisContext | None = None,
) -> frozenset[str]:
    """Return config findings proven to be contributing components of emitted route catalogs."""

    if ir is None or not isinstance(ir.raw_ast, dict):
        return frozenset()
    authority_context = _public_static_authority_context(
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        analysis_context=analysis_context,
    )
    if authority_context is None:
        return frozenset()
    analyzer = _SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
    )
    candidates = _collect_semantic_filter_candidates(
        analyzer,
        findings,
        include_route_components=True,
        include_secrets=False,
        trusted_route_finding_authorities=trusted_route_finding_authorities,
    )
    if (
        analyzer.work_exhausted
        or not candidates.config_findings
        or not candidates.route_findings
        or not analyzer.prepare()
    ):
        return frozenset()
    decisions = _route_component_config_ids_prepared(analyzer, candidates)
    return frozenset() if analyzer.work_exhausted else decisions


def semantic_secret_occurrence_decisions(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation | None,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    analysis_context: AnalysisContext | None = None,
) -> SemanticSecretOccurrenceDecisions:
    """Return exact potential-secret suppression/protection decisions."""

    if ir is None or not isinstance(ir.raw_ast, dict):
        return _empty_secret_decisions()
    public_authority = _public_static_authority(
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        analysis_context=analysis_context,
    )
    if public_authority is None:
        return _empty_secret_decisions()
    _, public_analysis = public_authority
    analyzer = _SemanticEvidenceAnalyzer(
        findings=findings,
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
        static_atob_values=_exact_static_atob_values(public_analysis),
        public_static_analysis=public_analysis,
    )
    candidates = _collect_semantic_filter_candidates(
        analyzer,
        findings,
        include_route_components=False,
        include_secrets=True,
    )
    if (
        analyzer.work_exhausted
        or not candidates.potential_findings
        or not candidates.has_semantic_producer
        or not analyzer.prepare()
    ):
        return _empty_secret_decisions()
    decisions = _semantic_secret_decisions_prepared(
        analyzer,
        candidates.potential_findings,
    )
    return _empty_secret_decisions() if analyzer.work_exhausted else decisions
