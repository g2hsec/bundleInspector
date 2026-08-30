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
from typing import Any, Literal
from urllib.parse import parse_qsl

from bundleInspector.core.http_cross_asset_authority import (
    HTTP_AUTHORITY_SCHEMA_REVISION,
    MAX_HTTP_AUTHORITY_ENVELOPE_BYTES,
    MAX_HTTP_AUTHORITY_OUTPUT_UNITS,
    HttpAssetAuthorityEnvelopeV1,
    HttpAuthenticatedSpanV1,
    HttpAuthorityIncompleteReason,
    HttpAuthorityJoinKeyV1,
    HttpAuthorityStatus,
    HttpConsumerDisposition,
    HttpMethod,
    HttpModuleObservationV1,
    HttpRealmConflictReason,
    HttpRealmConflictV1,
    HttpRestConsumerClaimV1,
    HttpRestProducerFactV1,
    derive_http_export_sha256,
    derive_http_module_sha256,
    derive_http_realm_sha256,
    derive_http_span_ref_sha256,
    derive_http_unknown_realm_sha256,
    encode_http_asset_authority_envelope,
)
from bundleInspector.core.url_utils import safe_urlsplit as urlsplit
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_SOURCE_SHA256_METADATA_KEY,
    authoritative_ast_source_coordinate_space,
)
from bundleInspector.parser.static_intrinsics import decode_browser_atob
from bundleInspector.reporter.redaction import (
    credential_slot_for_name,
    redact_text,
    redact_url_query_values,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.models import (
    Category,
    DecodedSourceSpan,
    Evidence,
    Finding,
    FindingSourceProtectionInterval,
    IntermediateRepresentation,
)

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
_SAFE_DOCUMENT_FILTER_SCHEMA = (
    "all",
    "trash",
    "proofread",
    "allNotMigrated",
    "archived",
    "migrationTried",
    "notMigrationCompleted",
)
_SAFE_DOCUMENT_FILTER_ROLE_INDEXES = frozenset({2, 3, 4, 6})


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
    if node.get("type") == "Literal" and isinstance(node.get("value"), str):
        return node["value"]
    return None


def _safe_is_exact_empty_object(node: Any) -> bool:
    return bool(
        isinstance(node, dict)
        and node.get("type") == "ObjectExpression"
        and type(node.get("properties")) is list
        and not node["properties"]
    )


def _safe_plain_identifier_member(
    node: Any,
    property_name: str,
) -> dict[str, Any] | None:
    if (
        not isinstance(node, dict)
        or node.get("type") != "MemberExpression"
        or node.get("computed") is not False
        or (node.get("optional") is not None and node.get("optional") is not False)
    ):
        return None
    prop = node.get("property")
    owner = node.get("object")
    if (
        not isinstance(prop, dict)
        or prop.get("type") != "Identifier"
        or prop.get("name") != property_name
        or not isinstance(owner, dict)
    ):
        return None
    return owner


def _safe_maybe_document_filter_carrier(node: Any) -> bool:
    if (
        not isinstance(node, dict)
        or node.get("type") != "AssignmentExpression"
        or node.get("operator") != "="
        or not isinstance(node.get("left"), dict)
        or node["left"].get("type") != "Identifier"
    ):
        return False
    logical = node.get("right")
    if (
        not isinstance(logical, dict)
        or logical.get("type") != "LogicalExpression"
        or logical.get("operator") != "||"
        or _safe_plain_identifier_member(logical.get("left"), "DocumentFilter") is None
    ):
        return False
    reset = logical.get("right")
    return bool(
        isinstance(reset, dict)
        and reset.get("type") == "AssignmentExpression"
        and reset.get("operator") == "="
        and _safe_plain_identifier_member(reset.get("left"), "DocumentFilter") is not None
        and _safe_is_exact_empty_object(reset.get("right"))
    )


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


def collect_safe_string_roles(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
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
        != hashlib.sha256(source.encode("utf-8")).hexdigest()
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
        for value in node.values():
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))

    roles: dict[tuple[int, int, str], SafeStringRole] = {}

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

    document_filter_candidates = tuple(
        node for node in nodes if _safe_maybe_document_filter_carrier(node)
    )

    for node in nodes:
        node_type = node.get("type")

        if node_type == "CallExpression":
            arguments = node.get("arguments")
            callee = node.get("callee")
            callee_path = _safe_static_path(callee)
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
                and _safe_literal_key(arguments[0]) is not None
                and _safe_literal_key(arguments[0])[2] == ""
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
            property_name = _safe_literal_key(node.get("property"))
            if (
                owner_path
                and _safe_is_status_name(owner_path[-1])
                and property_name is not None
                and not _safe_is_credential_name(property_name[2])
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

    if document_filter_candidates:
        analyzer = _SemanticEvidenceAnalyzer(
            findings=[],
            ir=ir,
            source_content=source,
            analysis_file_hash=context.file_hash,
            analysis_metadata=context.metadata,
        )
        if analyzer.prepare():
            document_filter_literals = analyzer._document_filter_safe_literals(
                document_filter_candidates
            )
            if document_filter_literals is None or analyzer.work_exhausted:
                return {}
            for literal in document_filter_literals:
                mark(literal, SafeStringRole.ENUM_OR_STATUS_VALUE)
        elif analyzer.work_exhausted:
            return {}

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
    metadata = finding.metadata
    provenance = metadata.get("decoded_source_provenance")
    expected_spans = getattr(candidate, "decoded_source_spans", None)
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
    digest = hashlib.sha256(finding.extracted_value.encode("utf-8")).hexdigest()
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
]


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
    if (
        type(function) is not str
        or not function
        or len(function) > MAX_SEMANTIC_SUBJECT_LENGTH
        or call_sites is None
        or source_intervals is None
        or (finding.value_type == "websocket_url" and source_intervals)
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


_LexicalOccurrenceKind = Literal[
    "declaration",
    "nonref",
    "read",
    "write",
    "read_write",
]
_ExactLexicalOccurrence = tuple[dict[str, Any], _LexicalOccurrenceKind]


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
    ) -> None:
        self.findings = findings
        self.ir = ir
        self.source_content = source_content
        self.analysis_file_hash = analysis_file_hash
        self.analysis_metadata = analysis_metadata
        self.static_atob_values = static_atob_values or {}
        self.public_static_analysis = public_static_analysis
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
        self._identifiers_by_name: dict[str, tuple[dict[str, Any], ...]] | None = None
        self._exact_lexical_occurrence_cache: dict[
            int,
            tuple[_ExactLexicalOccurrence, ...],
        ] = {}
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
        utf16_length = len(self.source_content.encode("utf-16-le")) // 2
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
            if not self._spend_relation_work(len(arguments)):
                return ()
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
                or len(arguments) != len(parameters)
                or any(not isinstance(argument, dict) for argument in arguments)
            ):
                self._record_incomplete("call_context_ambiguous")
                resolved = ({},)
                self._endpoint_parameter_contexts_cache[cache_key] = resolved
                return resolved
            if not self._spend_relation_work(len(parameters)):
                return ()
            contexts.append(
                {
                    str(parameter["name"]): _ParameterValue(argument, invocation, {})
                    for parameter, argument in zip(parameters, arguments, strict=True)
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
                subject_sha256=hashlib.sha256(origin.value.encode("utf-8")).hexdigest(),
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
        digest = hashlib.sha256(finding.extracted_value.encode("utf-8")).hexdigest()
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

    @staticmethod
    def _binding_declaration_identifier(binding: _Binding) -> dict[str, Any] | None:
        if binding.kind == "parameter":
            return binding.node if binding.node.get("type") == "Identifier" else None
        identifier = binding.node.get("id")
        return (
            identifier
            if isinstance(identifier, dict) and identifier.get("type") == "Identifier"
            else None
        )

    def _identifier_nodes_by_name(
        self,
    ) -> dict[str, tuple[dict[str, Any], ...]] | None:
        if self._identifiers_by_name is not None:
            return self._identifiers_by_name
        if not self._spend_relation_work(max(1, len(self.nodes))):
            return None
        identifiers: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for node in self.nodes:
            name = node.get("name")
            if node.get("type") == "Identifier" and isinstance(name, str) and name:
                identifiers[name].append(node)
        result = {name: tuple(nodes) for name, nodes in identifiers.items()}
        if self._work_exhausted:
            return None
        self._identifiers_by_name = result
        return result

    def _lexical_occurrence_kind(
        self,
        node: dict[str, Any],
        declaration: dict[str, Any],
    ) -> _LexicalOccurrenceKind | None:
        if node is declaration:
            return "declaration"
        current = node
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            edge = self._parent_edge(current)
            if edge is None:
                break
            parent = edge.parent
            parent_type = parent.get("type")
            if parent_type == "AssignmentExpression" and edge.field == "left":
                return "write" if parent.get("operator") == "=" else "read_write"
            if parent_type == "UpdateExpression" and edge.field == "argument":
                return "read_write"
            if (
                parent_type == "UnaryExpression"
                and parent.get("operator") == "delete"
                and edge.field == "argument"
            ):
                return "write"
            if parent_type in {"ForInStatement", "ForOfStatement"} and edge.field == "left":
                return "write"
            if (
                (parent_type == "Property" and edge.field == "value")
                or (parent_type == "ObjectPattern" and edge.field == "properties")
                or (parent_type == "ArrayPattern" and edge.field == "elements")
                or (parent_type == "AssignmentPattern" and edge.field == "left")
                or (parent_type == "RestElement" and edge.field == "argument")
            ):
                current = parent
                continue
            break
        else:
            self._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            return None
        return "read" if self._identifier_is_reference(node) else "nonref"

    def _exact_lexical_occurrences(
        self,
        binding: _Binding,
    ) -> tuple[_ExactLexicalOccurrence, ...] | None:
        cached = self._exact_lexical_occurrence_cache.get(id(binding))
        if cached is not None:
            if not self._spend_relation_work(max(1, len(cached))):
                return None
            return cached
        identifiers_by_name = self._identifier_nodes_by_name()
        if identifiers_by_name is None:
            return None

        declaration = self._binding_declaration_identifier(binding)
        scope_node = self.nodes_by_id.get(binding.scope_id)
        scope_range = self._node_range(scope_node) if isinstance(scope_node, dict) else None
        raw_candidates = identifiers_by_name.get(binding.name, ())
        if declaration is None or scope_range is None:
            return None
        candidates = tuple(
            node
            for node in raw_candidates
            for node_range in (self._node_range(node),)
            if node_range is not None
            and scope_range[0] <= node_range[0] < node_range[1] <= scope_range[1]
        )
        reserve = max(
            1,
            len(raw_candidates)
            + len(candidates) * (MAX_SEMANTIC_RESOLVE_DEPTH + 4),
        )
        if not self._spend_relation_work(reserve):
            return None

        occurrences: list[_ExactLexicalOccurrence] = []
        for node in candidates:
            current: dict[str, Any] | None = node
            nearest_records: list[_Binding] | None = None
            for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
                if current is None:
                    break
                if current.get("type") in _SCOPE_TYPES:
                    records = self.bindings.get((id(current), binding.name), ())
                    if records:
                        nearest_records = list(records)
                        break
                current = self._parent(current)
            else:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return None
            if (
                nearest_records is None
                or len(nearest_records) != 1
                or nearest_records[0] is not binding
            ):
                continue
            kind = self._lexical_occurrence_kind(node, declaration)
            if kind is None:
                return None
            occurrences.append((node, kind))
        occurrences.sort(
            key=lambda occurrence: (
                self._node_position(occurrence[0]),
                occurrence[1],
            )
        )
        result = tuple(occurrences)
        if self._work_exhausted:
            return None
        self._exact_lexical_occurrence_cache[id(binding)] = result
        return result

    def _exact_lexical_occurrences_equal(
        self,
        binding: _Binding,
        allowed: tuple[_ExactLexicalOccurrence, ...],
    ) -> bool:
        occurrences = self._exact_lexical_occurrences(binding)
        return occurrences is not None and self._lexical_occurrences_equal(
            occurrences,
            allowed,
        )

    @staticmethod
    def _lexical_occurrences_equal(
        occurrences: tuple[_ExactLexicalOccurrence, ...],
        allowed: tuple[_ExactLexicalOccurrence, ...],
    ) -> bool:
        return {
            (id(node), kind)
            for node, kind in occurrences
            if kind != "nonref"
        } == {(id(node), kind) for node, kind in allowed}

    @staticmethod
    def _member_write_root_identifier(node: dict[str, Any]) -> dict[str, Any] | None:
        current = node
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if current.get("type") == "Identifier":
                return current
            if current.get("type") != "MemberExpression":
                return None
            child = current.get("object")
            if not isinstance(child, dict):
                return None
            current = child
        return None

    def _binding_has_member_write(
        self,
        binding: _Binding,
        occurrences: tuple[_ExactLexicalOccurrence, ...],
    ) -> bool:
        writes = self.member_writes.get(binding.name, ())
        if not self._spend_relation_work(max(1, len(writes))):
            return True
        lexical_node_ids = {id(node) for node, kind in occurrences if kind != "nonref"}
        for write in writes:
            root = self._member_write_root_identifier(write.node)
            if root is None or id(root) in lexical_node_ids:
                return True
        return False

    def _factory_has_unbound_arguments(self, factory: dict[str, Any]) -> bool:
        identifiers_by_name = self._identifier_nodes_by_name()
        if identifiers_by_name is None:
            return True
        factory_range = self._node_range(factory)
        if factory_range is None:
            return True
        raw_candidates = identifiers_by_name.get("arguments", ())
        candidates = tuple(
            node
            for node in raw_candidates
            for node_range in (self._node_range(node),)
            if node_range is not None
            and factory_range[0] <= node_range[0] < node_range[1] <= factory_range[1]
        )
        reserve = max(1, len(raw_candidates) + len(candidates) * (MAX_SEMANTIC_RESOLVE_DEPTH + 2))
        if not self._spend_relation_work(reserve):
            return True
        for node in candidates:
            if not self._identifier_is_reference(node):
                continue
            current: dict[str, Any] | None = node
            explicitly_bound = False
            for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
                if current is None:
                    break
                if current.get("type") in _SCOPE_TYPES and self.bindings.get(
                    (id(current), "arguments")
                ):
                    explicitly_bound = True
                    break
                current = self._parent(current)
            else:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return True
            if not explicitly_bound:
                return True
        return False

    def _document_filter_safe_literals(
        self,
        candidates: tuple[dict[str, Any], ...],
    ) -> tuple[dict[str, Any], ...] | None:
        """Prove the exact emitted DocumentFilter table without retaining partial results."""

        literals: list[dict[str, Any]] = []
        for candidate in candidates:
            if not self._spend_relation_work():
                return None
            proven = self._prove_document_filter_carrier(candidate)
            if self._work_exhausted:
                return None
            if proven is None:
                continue
            if len(literals) > MAX_SEMANTIC_EVIDENCE - len(proven):
                self._record_incomplete(
                    "evidence_output_cap",
                    limit=MAX_SEMANTIC_EVIDENCE,
                )
                return None
            literals.extend(proven)
        return tuple(literals)

    def _document_filter_factory_host_is_exact(
        self,
        *,
        host_binding: Any,
        host_read: dict[str, Any],
        host_reset: dict[str, Any],
        namespace_binding: _Binding,
        carrier_binding: _Binding,
        owner_id: int,
    ) -> bool:
        factory = self.nodes_by_id.get(owner_id)
        factory_body = factory.get("body") if isinstance(factory, dict) else None
        parameters = factory.get("params") if isinstance(factory, dict) else None
        if (
            not isinstance(factory, dict)
            or factory.get("type") != "FunctionExpression"
            or not isinstance(factory_body, dict)
            or factory_body.get("type") != "BlockStatement"
            or type(parameters) is not list
            or len(parameters) != 3
            or any(
                not isinstance(parameter, dict)
                or parameter.get("type") != "Identifier"
                or not isinstance(parameter.get("name"), str)
                or not parameter.get("name")
                for parameter in parameters
            )
            or len({parameter["name"] for parameter in parameters}) != 3
        ):
            return False
        factory_range = self._node_range(factory)
        if factory_range is None or self._factory_has_unbound_arguments(factory):
            return False
        if not self._spend_relation_work(len(self.dynamic_scope_hazard_owners)):
            return False
        if any(
            isinstance(hazard_owner, dict)
            and (hazard_range := self._node_range(hazard_owner)) is not None
            and factory_range[0]
            <= hazard_range[0]
            < hazard_range[1]
            <= factory_range[1]
            for hazard_id in self.dynamic_scope_hazard_owners
            for hazard_owner in (self.nodes_by_id.get(hazard_id),)
        ):
            return False

        parameter_bindings: list[_Binding] = []
        for parameter in parameters:
            if not self._spend_relation_work():
                return False
            binding = self.bindings_by_declaration.get(id(parameter))
            if (
                not isinstance(binding, _Binding)
                or binding.kind != "parameter"
                or binding.node is not parameter
                or binding.scope_id != owner_id
                or len(self.bindings.get((owner_id, binding.name), ())) != 1
            ):
                return False
            parameter_bindings.append(binding)

        if (
            not isinstance(host_binding, _Binding)
            or host_binding.kind != "variable"
            or host_binding.declaration_kind != "let"
            or host_binding.scope_id != id(factory_body)
            or host_binding.name in {binding.name for binding in parameter_bindings}
            or self._execution_owner(host_binding.node) != owner_id
            or len(self.bindings.get((host_binding.scope_id, host_binding.name), ())) != 1
            or self._binding_is_directly_exported(host_binding)
            or not (
                host_binding.position
                < namespace_binding.position
                < carrier_binding.position
            )
        ):
            return False
        host_declaration = self._parent(host_binding.node)
        host_initializer = host_binding.value
        if (
            host_binding.node.get("type") != "VariableDeclarator"
            or not isinstance(host_declaration, dict)
            or host_declaration.get("type") != "VariableDeclaration"
            or host_declaration.get("kind") != "let"
            or type(host_declaration.get("declarations")) is not list
            or len(host_declaration["declarations"]) != 1
            or host_declaration["declarations"][0] is not host_binding.node
            or self._parent(host_declaration) is not factory_body
            or not isinstance(host_initializer, dict)
            or host_initializer.get("type") != "Identifier"
            or not isinstance(host_initializer.get("name"), str)
        ):
            return False

        host_writes = self.writes_by_binding.get(id(host_binding), ())
        if (
            self._binding_at(host_binding.name, host_reset["left"]) is not host_binding
            or len(host_writes) != 1
            or host_writes[0].node is not host_reset["left"]
            or host_writes[0].value is not host_reset.get("right")
            or host_writes[0].owner_id != owner_id
            or host_writes[0].position <= host_binding.position
            or self._node_position(host_read) <= host_binding.position
        ):
            return False

        class_binding = self._binding_at(host_initializer["name"], host_initializer)
        if (
            not isinstance(class_binding, _Binding)
            or class_binding.kind != "variable"
            or class_binding.declaration_kind != "const"
            or class_binding.scope_id != id(factory_body)
            or class_binding.name in {
                host_binding.name,
                *(binding.name for binding in parameter_bindings),
            }
            or self._execution_owner(class_binding.node) != owner_id
            or len(self.bindings.get((class_binding.scope_id, class_binding.name), ())) != 1
            or self._binding_is_directly_exported(class_binding)
            or not isinstance(class_binding.value, dict)
            or class_binding.value.get("type") != "ClassExpression"
            or not (class_binding.position < host_binding.position)
        ):
            return False
        class_declaration = self._parent(class_binding.node)
        if (
            class_binding.node.get("type") != "VariableDeclarator"
            or not isinstance(class_declaration, dict)
            or class_declaration.get("type") != "VariableDeclaration"
            or class_declaration.get("kind") != "const"
            or type(class_declaration.get("declarations")) is not list
            or len(class_declaration["declarations"]) != 1
            or class_declaration["declarations"][0] is not class_binding.node
            or self._parent(class_declaration) is not factory_body
        ):
            return False

        class_occurrences = self._exact_lexical_occurrences(class_binding)
        if class_occurrences is None:
            return False
        class_allowed: list[_ExactLexicalOccurrence] = [
            (class_binding.node["id"], "declaration"),
            (host_initializer, "read"),
        ]
        for reference, kind in class_occurrences:
            if kind == "nonref" or any(reference is node for node, _kind in class_allowed):
                continue
            if (
                kind != "read"
                or not (
                    class_binding.position
                    < self._node_position(reference)
                    < host_binding.position
                )
                or self._execution_owner(reference) != owner_id
            ):
                return False
            current = reference
            saw_member = False
            for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
                parent = self._parent(current)
                if (
                    not isinstance(parent, dict)
                    or parent.get("type") != "MemberExpression"
                    or parent.get("object") is not current
                ):
                    break
                property_name = self._static_property_name(parent)
                if property_name is None or _safe_is_credential_name(property_name):
                    return False
                saw_member = True
                current = parent
            else:
                self._record_incomplete(
                    "resolve_depth_cap",
                    limit=MAX_SEMANTIC_RESOLVE_DEPTH,
                )
                return False
            assignment = self._parent(current)
            if (
                not saw_member
                or not isinstance(assignment, dict)
                or assignment.get("type") != "AssignmentExpression"
                or assignment.get("operator") != "="
                or assignment.get("left") is not current
                or self._execution_owner(assignment) != owner_id
                or self._is_conditional(assignment)
            ):
                return False
            class_allowed.append((reference, "read"))
        if not self._lexical_occurrences_equal(
            class_occurrences,
            tuple(class_allowed),
        ):
            return False

        host_occurrences = self._exact_lexical_occurrences(host_binding)
        if host_occurrences is None:
            return False
        getter_references = [
            node
            for node, kind in host_occurrences
            if kind == "read" and node is not host_read
        ]
        if len(getter_references) != 1 or not self._lexical_occurrences_equal(
            host_occurrences,
            (
                (host_binding.node["id"], "declaration"),
                (getter_references[0], "read"),
                (host_read, "read"),
                (host_reset["left"], "write"),
            ),
        ):
            return False
        return self._document_filter_getter_is_exact(
            getter_references[0],
            factory=factory,
            factory_body=factory_body,
            parameter_bindings=tuple(parameter_bindings),
            class_binding=class_binding,
        )

    def _document_filter_getter_is_exact(
        self,
        reference: dict[str, Any],
        *,
        factory: dict[str, Any],
        factory_body: dict[str, Any],
        parameter_bindings: tuple[_Binding, _Binding, _Binding],
        class_binding: _Binding,
    ) -> bool:
        arrow = self._parent(reference)
        prop = self._parent(arrow) if isinstance(arrow, dict) else None
        export_map = self._parent(prop) if isinstance(prop, dict) else None
        call = self._parent(export_map) if isinstance(export_map, dict) else None
        statement = self._parent(call) if isinstance(call, dict) else None
        export_key = _safe_property_name(prop.get("key")) if isinstance(prop, dict) else None
        export_properties = (
            export_map.get("properties") if isinstance(export_map, dict) else None
        )
        if (
            not isinstance(arrow, dict)
            or arrow.get("type") != "ArrowFunctionExpression"
            or type(arrow.get("params")) is not list
            or arrow["params"]
            or arrow.get("body") is not reference
            or arrow.get("expression") is not True
            or arrow.get("async") is True
            or not isinstance(prop, dict)
            or prop.get("type") != "Property"
            or prop.get("value") is not arrow
            or prop.get("computed") is not False
            or prop.get("kind") != "init"
            or prop.get("method") is not False
            or prop.get("shorthand") is not False
            or not isinstance(export_key, str)
            or not export_key
            or export_key == "__proto__"
            or _safe_is_credential_name(export_key)
            or not isinstance(export_map, dict)
            or export_map.get("type") != "ObjectExpression"
            or type(export_properties) is not list
            or len(export_properties) != 1
            or export_properties[0] is not prop
            or not isinstance(call, dict)
            or call.get("type") != "CallExpression"
            or call.get("optional") is True
            or not isinstance(statement, dict)
            or statement.get("type") != "ExpressionStatement"
            or statement.get("expression") is not call
            or self._parent(statement) is not factory_body
            or self._execution_owner(call) != id(factory)
            or self._node_position(reference) >= class_binding.position
        ):
            return False
        arguments = call.get("arguments")
        if (
            type(arguments) is not list
            or len(arguments) != 2
            or arguments[1] is not export_map
            or not isinstance(arguments[0], dict)
            or arguments[0].get("type") != "Identifier"
            or self._binding_at(arguments[0].get("name", ""), arguments[0])
            is not parameter_bindings[1]
        ):
            return False
        callee_owner = _safe_plain_identifier_member(call.get("callee"), "d")
        if (
            callee_owner is None
            or callee_owner.get("type") != "Identifier"
            or self._binding_at(callee_owner.get("name", ""), callee_owner)
            is not parameter_bindings[2]
        ):
            return False

        loader_occurrences = self._exact_lexical_occurrences(parameter_bindings[2])
        if loader_occurrences is None:
            return False
        saw_target_loader = False
        for occurrence, kind in loader_occurrences:
            if kind == "nonref":
                continue
            if occurrence is parameter_bindings[2].node:
                if kind != "declaration":
                    return False
                continue
            if occurrence is callee_owner:
                if kind != "read":
                    return False
                saw_target_loader = True
                continue
            direct_call = self._parent(occurrence)
            if (
                kind != "read"
                or not isinstance(direct_call, dict)
                or direct_call.get("type") != "CallExpression"
                or direct_call.get("callee") is not occurrence
                or direct_call.get("optional") is True
                or self._execution_owner(direct_call) != id(factory)
            ):
                return False
        return bool(
            saw_target_loader
            and self._exact_lexical_occurrences_equal(
                parameter_bindings[1],
                (
                    (parameter_bindings[1].node, "declaration"),
                    (arguments[0], "read"),
                ),
            )
            and not self._binding_has_member_write(
                parameter_bindings[2],
                loader_occurrences,
            )
        )

    def _prove_document_filter_carrier(
        self,
        candidate: dict[str, Any],
    ) -> tuple[dict[str, Any], ...] | None:
        carrier_identifier = candidate.get("left")
        logical = candidate.get("right")
        if (
            candidate.get("type") != "AssignmentExpression"
            or candidate.get("operator") != "="
            or not isinstance(carrier_identifier, dict)
            or carrier_identifier.get("type") != "Identifier"
            or not isinstance(carrier_identifier.get("name"), str)
            or not isinstance(logical, dict)
            or logical.get("type") != "LogicalExpression"
            or logical.get("operator") != "||"
        ):
            return None
        carrier_name = carrier_identifier["name"]
        owner_id = self._execution_owner(candidate)
        owner = self.nodes_by_id.get(owner_id)
        carrier_binding = self._binding_at(carrier_name, carrier_identifier)
        if (
            not isinstance(owner, dict)
            or owner.get("type") not in _FUNCTION_TYPES
            or not isinstance(carrier_binding, _Binding)
            or carrier_binding.kind != "variable"
            or carrier_binding.declaration_kind != "var"
            or carrier_binding.value is not None
            or carrier_binding.scope_id != owner_id
            or len(self.bindings.get((carrier_binding.scope_id, carrier_name), ())) != 1
            or self._binding_is_directly_exported(carrier_binding)
        ):
            return None
        carrier_writes = self.writes_by_binding.get(id(carrier_binding), ())
        if (
            self._work_exhausted
            or self._execution_owner(carrier_binding.node) != owner_id
            or owner_id in self.dynamic_scope_hazard_owners
            or len(carrier_writes) != 1
            or carrier_writes[0].node is not carrier_identifier
            or carrier_writes[0].value is not logical
            or carrier_writes[0].owner_id != owner_id
            or carrier_writes[0].conditional
            or carrier_binding.position >= carrier_writes[0].position
        ):
            return None

        first_member = self._parent(candidate)
        first_write = self._parent(first_member) if isinstance(first_member, dict) else None
        sequence = self._parent(first_write) if isinstance(first_write, dict) else None
        sequence_edge = self._parent_edge(first_write) if isinstance(first_write, dict) else None
        if (
            not isinstance(first_member, dict)
            or _safe_plain_identifier_member(first_member, "all") is not candidate
            or not isinstance(first_write, dict)
            or first_write.get("type") != "AssignmentExpression"
            or first_write.get("operator") != "="
            or first_write.get("left") is not first_member
            or not isinstance(sequence, dict)
            or sequence.get("type") != "SequenceExpression"
            or sequence_edge is None
            or sequence_edge.parent is not sequence
            or sequence_edge.field != "expressions"
            or type(sequence_edge.index) is not int
        ):
            return None
        expressions = sequence.get("expressions")
        first_index = sequence_edge.index
        if (
            type(expressions) is not list
            or first_index < 0
            or first_index + len(_SAFE_DOCUMENT_FILTER_SCHEMA) > len(expressions)
        ):
            return None

        schema_literals: list[dict[str, Any]] = []
        carrier_references: list[dict[str, Any]] = []
        for offset, property_name in enumerate(_SAFE_DOCUMENT_FILTER_SCHEMA):
            if not self._spend_relation_work():
                return None
            expression = expressions[first_index + offset]
            if (
                not isinstance(expression, dict)
                or expression.get("type") != "AssignmentExpression"
                or expression.get("operator") != "="
                or self._execution_owner(expression) != owner_id
                or self._is_conditional(expression)
            ):
                return None
            member = expression.get("left")
            member_owner = _safe_plain_identifier_member(member, property_name)
            literal = expression.get("right")
            if (
                member_owner is None
                or not isinstance(literal, dict)
                or literal.get("type") != "Literal"
                or not isinstance(literal.get("value"), str)
            ):
                return None
            if offset == 0:
                if expression is not first_write or member_owner is not candidate:
                    return None
            else:
                if (
                    member_owner.get("type") != "Identifier"
                    or member_owner.get("name") != carrier_name
                    or self._binding_at(carrier_name, member_owner) is not carrier_binding
                ):
                    return None
                carrier_references.append(member_owner)
            schema_literals.append(literal)

        if not self._exact_lexical_occurrences_equal(
            carrier_binding,
            (
                (carrier_binding.node["id"], "declaration"),
                (carrier_identifier, "write"),
                *((reference, "read") for reference in carrier_references),
            ),
        ):
            return None

        namespace_read = logical.get("left")
        namespace_reset = logical.get("right")
        namespace_read_base = _safe_plain_identifier_member(
            namespace_read,
            "DocumentFilter",
        )
        if (
            namespace_read_base is None
            or namespace_read_base.get("type") != "Identifier"
            or not isinstance(namespace_reset, dict)
            or namespace_reset.get("type") != "AssignmentExpression"
            or namespace_reset.get("operator") != "="
            or not _safe_is_exact_empty_object(namespace_reset.get("right"))
        ):
            return None
        namespace_reset_member = namespace_reset.get("left")
        namespace_reset_base = _safe_plain_identifier_member(
            namespace_reset_member,
            "DocumentFilter",
        )
        namespace_name = namespace_read_base.get("name")
        if (
            namespace_reset_base is None
            or namespace_reset_base.get("type") != "Identifier"
            or namespace_reset_base.get("name") != namespace_name
            or not isinstance(namespace_name, str)
            or namespace_name in {carrier_name, ""}
        ):
            return None
        namespace_binding = self._binding_at(namespace_name, namespace_read_base)
        if (
            not isinstance(namespace_binding, _Binding)
            or self._binding_at(namespace_name, namespace_reset_base) is not namespace_binding
            or namespace_binding.kind != "variable"
            or namespace_binding.declaration_kind != "var"
            or namespace_binding.value is not None
            or namespace_binding.scope_id != owner_id
            or len(self.bindings.get((namespace_binding.scope_id, namespace_name), ())) != 1
            or self._binding_is_directly_exported(namespace_binding)
        ):
            return None
        namespace_writes = self.writes_by_binding.get(id(namespace_binding), ())
        if (
            len(namespace_writes) != 1
            or namespace_writes[0].owner_id != owner_id
            or namespace_writes[0].position >= carrier_writes[0].position
            or self._execution_owner(namespace_binding.node) != owner_id
        ):
            return None
        namespace_initializer = self._parent(namespace_writes[0].node)
        initializer_logical = namespace_writes[0].value
        if (
            not isinstance(namespace_initializer, dict)
            or namespace_initializer.get("type") != "AssignmentExpression"
            or namespace_initializer.get("operator") != "="
            or namespace_initializer.get("left") is not namespace_writes[0].node
            or namespace_initializer.get("right") is not initializer_logical
            or not isinstance(initializer_logical, dict)
            or initializer_logical.get("type") != "LogicalExpression"
            or initializer_logical.get("operator") != "||"
            or self._execution_owner(namespace_initializer) != owner_id
        ):
            return None
        host_read = initializer_logical.get("left")
        host_reset = initializer_logical.get("right")
        if (
            not isinstance(host_read, dict)
            or host_read.get("type") != "Identifier"
            or not isinstance(host_read.get("name"), str)
            or not isinstance(host_reset, dict)
            or host_reset.get("type") != "AssignmentExpression"
            or host_reset.get("operator") != "="
            or not isinstance(host_reset.get("left"), dict)
            or host_reset["left"].get("type") != "Identifier"
            or host_reset["left"].get("name") != host_read.get("name")
            or host_read.get("name") in {carrier_name, namespace_name}
            or not _safe_is_exact_empty_object(host_reset.get("right"))
            or self._execution_owner(host_reset) != owner_id
        ):
            return None
        host_binding = self._binding_at(host_read["name"], host_read)
        if not self._document_filter_factory_host_is_exact(
            host_binding=host_binding,
            host_read=host_read,
            host_reset=host_reset,
            namespace_binding=namespace_binding,
            carrier_binding=carrier_binding,
            owner_id=owner_id,
        ):
            return None

        allowed_namespace_references = [
            namespace_read_base,
            namespace_reset_base,
        ]
        initializer_parent = self._parent(namespace_initializer)
        initializer_edge = self._parent_edge(namespace_initializer)
        if (
            isinstance(initializer_parent, dict)
            and initializer_parent.get("type") == "MemberExpression"
            and initializer_parent.get("object") is namespace_initializer
            and initializer_parent.get("computed") is False
            and isinstance(initializer_parent.get("property"), dict)
            and initializer_parent["property"].get("type") == "Identifier"
            and isinstance(initializer_parent["property"].get("name"), str)
            and initializer_parent["property"].get("name") != "DocumentFilter"
        ):
            prior_property = initializer_parent["property"]["name"]
            prior_logical = self._parent(initializer_parent)
            prior_reset = prior_logical.get("right") if isinstance(prior_logical, dict) else None
            prior_reset_base = (
                _safe_plain_identifier_member(prior_reset.get("left"), prior_property)
                if isinstance(prior_reset, dict)
                else None
            )
            if (
                not isinstance(prior_logical, dict)
                or prior_logical.get("type") != "LogicalExpression"
                or prior_logical.get("operator") != "||"
                or prior_logical.get("left") is not initializer_parent
                or self._is_conditional(prior_logical)
                or not isinstance(prior_reset, dict)
                or prior_reset.get("type") != "AssignmentExpression"
                or prior_reset.get("operator") != "="
                or prior_reset_base is None
                or prior_reset_base.get("type") != "Identifier"
                or prior_reset_base.get("name") != namespace_name
                or self._binding_at(namespace_name, prior_reset_base) is not namespace_binding
                or not _safe_is_exact_empty_object(prior_reset.get("right"))
            ):
                return None
            allowed_namespace_references.append(prior_reset_base)
        elif not (
            isinstance(initializer_parent, dict)
            and (
                (
                    initializer_parent.get("type") == "ExpressionStatement"
                    and initializer_parent.get("expression") is namespace_initializer
                )
                or (
                    initializer_parent.get("type") == "SequenceExpression"
                    and initializer_edge is not None
                    and initializer_edge.parent is initializer_parent
                    and initializer_edge.field == "expressions"
                    and type(initializer_edge.index) is int
                )
            )
            and not namespace_writes[0].conditional
        ):
            return None

        if not self._exact_lexical_occurrences_equal(
            namespace_binding,
            (
                (namespace_binding.node["id"], "declaration"),
                (namespace_writes[0].node, "write"),
                *((reference, "read") for reference in allowed_namespace_references),
            ),
        ):
            return None

        return tuple(
            schema_literals[index] for index in _SAFE_DOCUMENT_FILTER_ROLE_INDEXES
        )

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
                if not segment.isdigit():
                    return None
                element_index = int(segment)
                if str(element_index) != segment:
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
        if self._is_conditional(call):
            return False
        callee = call.get("callee")
        if not isinstance(callee, dict) or callee.get("type") != "Identifier":
            return False
        name = callee.get("name")
        if not isinstance(name, str) or self._binding_at(name, call) is not binding:
            return False
        return self._identifier_expression(name, call) is binding.value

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
            or not self._resolved_callee_is_atob(arguments[0], call)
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
            if match is not None or not self._candidate_invokes_exact_binding(candidate, binding):
                return False
            match = candidate
        return match is not None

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
            if current_type == "ConditionalExpression":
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
                or not member_path[0].isdigit()
            ):
                return None
            formal_index = int(member_path[0])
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
            return _RAW_USE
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
            if edge.index is None:
                state = _RAW_USE
            elif bound_state is not None:
                state = bound_state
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
            state = _PROOF_UNKNOWN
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
    has_property_candidate = any(name in source_view.identifiers for name in property_names)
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
        include_route_components=True,
        include_secrets=True,
        trusted_route_finding_authorities=trusted_route_finding_authorities,
    )
    route_required = bool(candidates.config_findings and candidates.route_findings)
    secret_required = bool(candidates.potential_findings and candidates.has_semantic_producer)
    if analyzer.work_exhausted:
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
    if analyzer.work_exhausted:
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


class _HttpAuthorityConflict(RuntimeError):
    """Internal fail-closed signal; never carries source-derived text."""


class _HttpAuthorityBudgetExhausted(RuntimeError):
    """Internal signal for the analyzer-owned aggregate work cap."""


class _HttpAuthorityOutputCap(RuntimeError):
    """Internal signal for an atomic public-output cap failure."""


class _HttpAuthoritySourceRejected(RuntimeError):
    """Internal signal for a malformed or unauthenticated AST/source pair."""


@dataclass(frozen=True, slots=True)
class _HttpWebpackFactory:
    realm: str
    realm_root: str
    realm_members: tuple[str, ...]
    module: int
    factory: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _HttpFactoryContext:
    record: _HttpWebpackFactory
    module_binding: _Binding
    exports_binding: _Binding
    loader_binding: _Binding


@dataclass(frozen=True, slots=True)
class _HttpExportedClass:
    export_name: str
    class_binding: _Binding
    getter: dict[str, Any]
    registration: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _HttpShallowInventory:
    records: tuple[_HttpWebpackFactory, ...]
    module_observations: tuple[HttpModuleObservationV1, ...]
    realm_conflicts: tuple[HttpRealmConflictV1, ...]


def _http_ast_children(
    node: dict[str, Any],
) -> tuple[tuple[dict[str, Any], str, int | None], ...]:
    children: list[tuple[dict[str, Any], str, int | None]] = []
    for field_name, value in node.items():
        if field_name in {"loc", "range", AST_SOURCE_COORDINATE_METADATA_KEY}:
            continue
        if _is_parser_owned_non_source_child(node, field_name):
            continue
        if isinstance(value, dict) and isinstance(value.get("type"), str):
            children.append((value, field_name, None))
        elif isinstance(value, list):
            children.extend(
                (item, field_name, index)
                for index, item in enumerate(value)
                if isinstance(item, dict) and isinstance(item.get("type"), str)
            )
    return tuple(children)


def _http_shallow_walk(
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[tuple[dict[str, Any], dict[str, Any] | None, str, int | None], ...]:
    """Authenticate the raw tree without retaining a whole-asset semantic index."""

    root = analyzer.root
    program_range = analyzer.program_range
    if not isinstance(root, dict) or program_range is None:
        raise _HttpAuthoritySourceRejected
    pending: list[tuple[dict[str, Any], dict[str, Any] | None, str, int | None]] = [
        (root, None, "", None)
    ]
    seen: set[int] = set()
    result: list[tuple[dict[str, Any], dict[str, Any] | None, str, int | None]] = []
    while pending:
        if not analyzer._spend_relation_work():
            raise _HttpAuthorityBudgetExhausted
        node, parent, field_name, index = pending.pop()
        node_id = id(node)
        if node_id in seen or not isinstance(node.get("type"), str):
            raise _HttpAuthoritySourceRejected
        seen.add(node_id)
        node_range = program_range if node is root else analyzer._node_range(node)
        parent_range = (
            program_range if parent is root else analyzer._node_range(parent or {})
        )
        if (
            node_range is None
            or not (
                program_range[0]
                <= node_range[0]
                < node_range[1]
                <= program_range[1]
            )
            or (
                parent is not None
                and (
                    parent_range is None
                    or not (
                        parent_range[0]
                        <= node_range[0]
                        < node_range[1]
                        <= parent_range[1]
                    )
                )
            )
        ):
            raise _HttpAuthoritySourceRejected
        result.append((node, parent, field_name, index))
        pending.extend(
            (child, node, child_field, child_index)
            for child, child_field, child_index in reversed(_http_ast_children(node))
        )
    return tuple(result)


def _http_shallow_span(
    node: dict[str, Any],
    *,
    source_file_sha256: str,
    analyzer: _SemanticEvidenceAnalyzer,
) -> HttpAuthenticatedSpanV1:
    coordinate_range = analyzer._node_range(node)
    if coordinate_range is None:
        raise _HttpAuthoritySourceRejected
    source_range = analyzer._coordinate_boundaries_to_indices(
        coordinate_range[0],
        coordinate_range[1],
        coordinate_space=(
            "utf16_code_unit"
            if analyzer.coordinate_space == "utf16_code_unit"
            else "unicode_code_point"
        ),
    )
    if source_range is None or not (
        0 <= source_range[0] < source_range[1] <= len(analyzer.source_content)
    ):
        raise _HttpAuthoritySourceRejected
    return HttpAuthenticatedSpanV1(
        source_file_sha256=source_file_sha256,
        source_start=source_range[0],
        source_end=source_range[1],
        span_ref_sha256=derive_http_span_ref_sha256(
            source_file_sha256,
            source_range[0],
            source_range[1],
        ),
    )


def _http_shallow_realm_path(node: Any) -> tuple[str, tuple[str, ...]] | None:
    members: list[str] = []
    current = node
    for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
        if not isinstance(current, dict):
            return None
        if current.get("type") == "Identifier":
            root = current.get("name")
            if root not in {"globalThis", "self", "window"}:
                return None
            path = tuple(reversed(members))
            if (
                len(path) != 1
                or not path[0].startswith("webpackChunk")
                or len(path[0]) <= len("webpackChunk")
                or _safe_is_credential_name(path[0])
            ):
                return None
            return root, path
        if current.get("type") != "MemberExpression":
            return None
        name = _http_member_name(current)
        if name is None:
            return None
        members.append(name)
        current = current.get("object")
    return None


def _http_canonical_realm(realm_path: tuple[str, tuple[str, ...]]) -> str:
    # Browser globals denote one runtime realm; their spelling is not an authority boundary.
    return ".".join(("browser-global", *realm_path[1]))


def _http_identifier_name(node: Any) -> str | None:
    if not isinstance(node, dict) or node.get("type") != "Identifier":
        return None
    name = node.get("name")
    return name if isinstance(name, str) and name else None


def _http_exact_literal(node: Any) -> bool:
    return isinstance(node, dict) and node.get("type") == "Literal"


def _http_optional_estree_false_or_null(
    node: dict[str, Any],
    field_name: str,
) -> bool:
    value = node.get(field_name)
    return field_name not in node or value is None or value is False


def _http_registry_method_flag_is_canonical(node: dict[str, Any]) -> bool:
    value = node.get("method")
    return "method" not in node or value is None or type(value) is bool


def _http_is_write_boundary(
    node: dict[str, Any],
    parent: dict[str, Any] | None,
    field_name: str,
) -> bool:
    if parent is None:
        return False
    parent_type = parent.get("type")
    return (
        parent_type == "AssignmentExpression" and field_name == "left"
    ) or (
        parent_type == "UpdateExpression" and field_name == "argument"
    ) or (
        parent_type == "UnaryExpression"
        and parent.get("operator") == "delete"
        and field_name == "argument"
    ) or (
        parent_type in {"ForInStatement", "ForOfStatement"}
        and field_name == "left"
    )


def _http_realm_use_is_mutating(
    node: dict[str, Any],
    parent_contexts: dict[int, tuple[dict[str, Any] | None, str]],
) -> bool:
    current = node
    for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
        parent, field_name = parent_contexts.get(id(current), (None, ""))
        if _http_is_write_boundary(current, parent, field_name):
            return True
        if (
            isinstance(parent, dict)
            and parent.get("type") == "MemberExpression"
            and field_name == "object"
        ):
            current = parent
            continue
        if (
            isinstance(parent, dict)
            and parent.get("type") == "ChainExpression"
            and field_name == "expression"
        ):
            current = parent
            continue
        if (
            isinstance(parent, dict)
            and parent.get("type") == "CallExpression"
            and field_name == "callee"
            and _http_member_name(current) == "push"
        ):
            return True
        return False
    return True


def _http_realm_use_is_canonical_initialization(
    node: dict[str, Any],
    realm_path: tuple[str, tuple[str, ...]],
    parent_contexts: dict[int, tuple[dict[str, Any] | None, str]],
) -> bool:
    parent, field_name = parent_contexts.get(id(node), (None, ""))
    assignment: dict[str, Any] | None = None
    if (
        isinstance(parent, dict)
        and parent.get("type") == "AssignmentExpression"
        and field_name == "left"
    ):
        assignment = parent
    elif (
        isinstance(parent, dict)
        and parent.get("type") == "LogicalExpression"
        and field_name == "left"
    ):
        grandparent, parent_field = parent_contexts.get(id(parent), (None, ""))
        if (
            isinstance(grandparent, dict)
            and grandparent.get("type") == "AssignmentExpression"
            and parent_field == "right"
        ):
            assignment = grandparent
    if assignment is None or assignment.get("operator") != "=":
        return False
    logical = assignment.get("right")
    empty = logical.get("right") if isinstance(logical, dict) else None
    return (
        _http_shallow_realm_path(assignment.get("left")) == realm_path
        and isinstance(logical, dict)
        and logical.get("type") == "LogicalExpression"
        and logical.get("operator") == "||"
        and _http_shallow_realm_path(logical.get("left")) == realm_path
        and isinstance(empty, dict)
        and empty.get("type") == "ArrayExpression"
        and empty.get("elements") == []
        and id(node) in {id(assignment.get("left")), id(logical.get("left"))}
    )


def _http_direct_variable_declarators(
    statements: list[Any],
) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    declarations: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    duplicates: set[str] = set()
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("type") != "VariableDeclaration":
            continue
        raw_declarations = statement.get("declarations")
        if type(raw_declarations) is not list:
            continue
        for declarator in raw_declarations:
            identifier = declarator.get("id") if isinstance(declarator, dict) else None
            name = _http_identifier_name(identifier)
            initializer = declarator.get("init") if isinstance(declarator, dict) else None
            if name is None or not isinstance(initializer, dict):
                continue
            if name in declarations:
                duplicates.add(name)
            declarations[name] = (declarator, initializer)
    for duplicate in duplicates:
        declarations.pop(duplicate, None)
    return declarations


def _http_runtime_bootstrap(
    runtime: Any,
    *,
    expected_realm: tuple[str, tuple[str, ...]],
    analyzer: _SemanticEvidenceAnalyzer,
) -> set[int] | None:
    if (
        not isinstance(runtime, dict)
        or runtime.get("type") != "ArrowFunctionExpression"
        or runtime.get("async") is True
        or runtime.get("generator") is True
    ):
        return None
    body = runtime.get("body")
    statements = body.get("body") if isinstance(body, dict) else None
    if not isinstance(body, dict) or body.get("type") != "BlockStatement" or type(
        statements
    ) is not list:
        return None
    if not analyzer._spend_relation_work(max(1, 2 * len(statements))):
        raise _HttpAuthorityBudgetExhausted
    declarations = _http_direct_variable_declarators(statements)
    for_each_candidates: list[
        tuple[str, str, dict[str, Any], dict[str, Any]]
    ] = []
    push_candidates: list[tuple[str, str, dict[str, Any]]] = []
    for statement in statements:
        expression = statement.get("expression") if isinstance(statement, dict) else None
        if not isinstance(expression, dict):
            continue
        if expression.get("type") == "CallExpression":
            callee = expression.get("callee")
            receiver = callee.get("object") if isinstance(callee, dict) else None
            arguments = expression.get("arguments")
            if (
                _http_member_name(callee) == "forEach"
                and (queue_name := _http_identifier_name(receiver)) is not None
                and type(arguments) is list
                and len(arguments) == 1
            ):
                bound_call = arguments[0]
                bound_callee = (
                    bound_call.get("callee") if isinstance(bound_call, dict) else None
                )
                callback_reference = (
                    bound_callee.get("object") if isinstance(bound_callee, dict) else None
                )
                bound_arguments = (
                    bound_call.get("arguments") if isinstance(bound_call, dict) else None
                )
                callback_name = _http_identifier_name(callback_reference)
                if (
                    isinstance(bound_call, dict)
                    and bound_call.get("type") == "CallExpression"
                    and _http_member_name(bound_callee) == "bind"
                    and callback_name is not None
                    and type(bound_arguments) is list
                    and len(bound_arguments) == 2
                    and all(_http_exact_literal(value) for value in bound_arguments)
                ):
                    for_each_candidates.append(
                        (queue_name, callback_name, expression, callback_reference)
                    )
        if expression.get("type") != "AssignmentExpression" or expression.get(
            "operator"
        ) != "=":
            continue
        left = expression.get("left")
        queue_reference = left.get("object") if isinstance(left, dict) else None
        queue_name = _http_identifier_name(queue_reference)
        bound_call = expression.get("right")
        bound_callee = bound_call.get("callee") if isinstance(bound_call, dict) else None
        callback_reference = (
            bound_callee.get("object") if isinstance(bound_callee, dict) else None
        )
        callback_name = _http_identifier_name(callback_reference)
        bound_arguments = bound_call.get("arguments") if isinstance(bound_call, dict) else None
        prior_call = (
            bound_arguments[1]
            if type(bound_arguments) is list and len(bound_arguments) == 2
            else None
        )
        prior_callee = prior_call.get("callee") if isinstance(prior_call, dict) else None
        prior_member = prior_callee.get("object") if isinstance(prior_callee, dict) else None
        prior_queue_reference = (
            prior_member.get("object") if isinstance(prior_member, dict) else None
        )
        prior_arguments = prior_call.get("arguments") if isinstance(prior_call, dict) else None
        if (
            _http_member_name(left) == "push"
            and queue_name is not None
            and isinstance(bound_call, dict)
            and bound_call.get("type") == "CallExpression"
            and _http_member_name(bound_callee) == "bind"
            and callback_name is not None
            and type(bound_arguments) is list
            and len(bound_arguments) == 2
            and _http_exact_literal(bound_arguments[0])
            and isinstance(prior_call, dict)
            and prior_call.get("type") == "CallExpression"
            and _http_member_name(prior_callee) == "bind"
            and _http_member_name(prior_member) == "push"
            and _http_identifier_name(prior_queue_reference) == queue_name
            and type(prior_arguments) is list
            and len(prior_arguments) == 1
            and _http_identifier_name(prior_arguments[0]) == queue_name
        ):
            push_candidates.append((queue_name, callback_name, expression))
    if len(for_each_candidates) != 1 or len(push_candidates) != 1:
        return None
    queue_name, callback_name, for_each_call, _callback_read = for_each_candidates[0]
    push_queue, push_callback, push_assignment = push_candidates[0]
    if (queue_name, callback_name) != (push_queue, push_callback):
        return None
    queue_declaration = declarations.get(queue_name)
    callback_declaration = declarations.get(callback_name)
    if queue_declaration is None or callback_declaration is None:
        return None
    queue_declarator, queue_initializer = queue_declaration
    _callback_declarator, callback_initializer = callback_declaration
    logical = queue_initializer.get("right")
    left = queue_initializer.get("left")
    if (
        queue_initializer.get("type") != "AssignmentExpression"
        or queue_initializer.get("operator") != "="
        or _http_shallow_realm_path(left) != expected_realm
        or not isinstance(logical, dict)
        or logical.get("type") != "LogicalExpression"
        or logical.get("operator") != "||"
        or _http_shallow_realm_path(logical.get("left")) != expected_realm
        or not isinstance(logical.get("right"), dict)
        or logical["right"].get("type") != "ArrayExpression"
        or logical["right"].get("elements") != []
        or callback_initializer.get("type") != "ArrowFunctionExpression"
        or callback_initializer.get("async") is True
        or callback_initializer.get("generator") is True
    ):
        return None
    assignment_range = _SemanticEvidenceAnalyzer._node_range(queue_initializer)
    for_each_range = _SemanticEvidenceAnalyzer._node_range(for_each_call)
    push_range = _SemanticEvidenceAnalyzer._node_range(push_assignment)
    if (
        assignment_range is None
        or for_each_range is None
        or push_range is None
        or not assignment_range[1] < for_each_range[0] < for_each_range[1] < push_range[0]
    ):
        return None
    queue_occurrences = 0
    callback_occurrences = 0
    browser_root_shadow = False
    pending = [runtime]
    seen: set[int] = set()
    while pending:
        if not analyzer._spend_relation_work():
            raise _HttpAuthorityBudgetExhausted
        node = pending.pop()
        if id(node) in seen:
            return None
        seen.add(id(node))
        if node.get("type") in {
            "VariableDeclarator",
            "FunctionDeclaration",
            "ClassDeclaration",
        }:
            declared = node.get("id")
            browser_root_shadow = browser_root_shadow or _http_identifier_name(declared) in {
                "globalThis",
                "self",
                "window",
            }
        if node is runtime:
            params = node.get("params")
            if type(params) is not list or any(
                _http_identifier_name(parameter) in {"globalThis", "self", "window"}
                for parameter in params
            ):
                return None
        if node.get("type") == "Identifier":
            queue_occurrences += node.get("name") == queue_name
            callback_occurrences += node.get("name") == callback_name
        pending.extend(child for child, _field, _index in _http_ast_children(node))
    if browser_root_shadow or queue_occurrences != 5 or callback_occurrences != 3:
        return None
    queue_identifier = queue_declarator.get("id")
    if not isinstance(queue_identifier, dict):
        return None
    return {id(left), id(logical["left"])}


MAX_HTTP_RUNTIME_AST_NODES = 256
MAX_HTTP_RUNTIME_CHUNK_IDS = 64
MAX_HTTP_RUNTIME_RELATION_WORK = 512


def _http_bounded_runtime_nodes(
    runtime: Any,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[dict[str, Any], ...] | None:
    if not isinstance(runtime, dict):
        return None
    pending = [runtime]
    nodes: list[dict[str, Any]] = []
    seen: set[int] = set()
    while pending:
        if len(nodes) >= MAX_HTTP_RUNTIME_AST_NODES:
            return None
        node = pending.pop()
        node_id = id(node)
        if node_id in seen or not isinstance(node.get("type"), str):
            return None
        seen.add(node_id)
        nodes.append(node)
        pending.extend(child for child, _field, _index in _http_ast_children(node))
    relation_work = max(1, 2 * len(nodes))
    if relation_work > MAX_HTTP_RUNTIME_RELATION_WORK:
        return None
    # Reserve the complete bounded proof cost before interpreting any subtree node.
    if not analyzer._spend_relation_work(relation_work):
        raise _HttpAuthorityBudgetExhausted
    return tuple(nodes)


def _http_runtime_subtree_analyzer(
    runtime: dict[str, Any],
    *,
    outer_analyzer: _SemanticEvidenceAnalyzer,
) -> _SemanticEvidenceAnalyzer:
    root = outer_analyzer.ir.raw_ast
    if not isinstance(root, dict):
        raise _HttpAuthoritySourceRejected
    synthetic_root = dict(root)
    synthetic_root["body"] = [runtime]
    synthetic_ir = outer_analyzer.ir.model_copy(update={"raw_ast": synthetic_root})
    subtree = _SemanticEvidenceAnalyzer(
        findings=[],
        ir=synthetic_ir,
        source_content=outer_analyzer.source_content,
        analysis_file_hash=outer_analyzer.analysis_file_hash,
        analysis_metadata=outer_analyzer.analysis_metadata,
        static_atob_values=outer_analyzer.static_atob_values,
        public_static_analysis=outer_analyzer.public_static_analysis,
    )
    prepared = subtree.prepare()
    if not outer_analyzer._spend_relation_work(subtree.relation_work):
        raise _HttpAuthorityBudgetExhausted
    if not prepared:
        if subtree.work_exhausted or not subtree.authoritative:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthoritySourceRejected
    return subtree


def _http_runtime_sync_arrow(
    node: Any,
    *,
    parameter_count: int,
    expression: bool,
) -> tuple[list[Any], dict[str, Any]] | None:
    params = node.get("params") if isinstance(node, dict) else None
    body = node.get("body") if isinstance(node, dict) else None
    if (
        not isinstance(node, dict)
        or node.get("type") != "ArrowFunctionExpression"
        or not _http_optional_estree_false_or_null(node, "async")
        or not _http_optional_estree_false_or_null(node, "generator")
        or node.get("expression") is not expression
        or type(params) is not list
        or len(params) != parameter_count
        or any(_http_identifier_name(parameter) is None for parameter in params)
        or not isinstance(body, dict)
    ):
        return None
    return params, body


def _http_runtime_static_member(
    node: Any,
) -> tuple[str, dict[str, Any], dict[str, Any]] | None:
    if (
        not isinstance(node, dict)
        or node.get("type") != "MemberExpression"
        or node.get("computed") is not False
        or not _http_optional_estree_false_or_null(node, "optional")
    ):
        return None
    owner = node.get("object")
    prop = node.get("property")
    member = _http_identifier_name(prop)
    if (
        _http_identifier_name(owner) is None
        or member is None
        or _safe_is_credential_name(member)
    ):
        return None
    return member, owner, prop


def _http_runtime_call(
    node: Any,
    *,
    argument_count: int,
) -> tuple[dict[str, Any], list[Any]] | None:
    callee = node.get("callee") if isinstance(node, dict) else None
    arguments = node.get("arguments") if isinstance(node, dict) else None
    if (
        not isinstance(node, dict)
        or node.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(node, "optional")
        or not isinstance(callee, dict)
        or type(arguments) is not list
        or len(arguments) != argument_count
        or any(
            not isinstance(argument, dict)
            or argument.get("type") == "SpreadElement"
            for argument in arguments
        )
    ):
        return None
    return callee, arguments


def _http_runtime_nonnegative_integer(node: Any) -> bool:
    return (
        isinstance(node, dict)
        and node.get("type") == "Literal"
        and type(node.get("value")) is int
        and node["value"] >= 0
    )


def _http_runtime_exact_binding_reads(
    declaration: dict[str, Any],
    *,
    expected_kind: str,
    reads: set[int],
    expect_member_write: bool,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    name = _http_identifier_name(declaration)
    binding = analyzer.bindings_by_declaration.get(id(declaration))
    if binding is None and name is not None:
        binding = analyzer._binding_at(name, declaration)
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
    if (
        not isinstance(binding, _Binding)
        or binding.kind != expected_kind
        or analyzer._binding_declaration_identifier(binding) is not declaration
        or len(analyzer.bindings.get((binding.scope_id, binding.name), ())) != 1
    ):
        return False
    occurrences = analyzer._exact_lexical_occurrences(binding)
    if occurrences is None:
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        return False
    observed_reads: set[int] = set()
    saw_declaration = False
    for occurrence, kind in occurrences:
        if occurrence is declaration:
            if saw_declaration or kind != "declaration":
                return False
            saw_declaration = True
        elif kind == "read":
            observed_reads.add(id(occurrence))
        else:
            return False
    has_member_write = analyzer._binding_has_member_write(binding, occurrences)
    if analyzer.work_exhausted:
        raise _HttpAuthorityBudgetExhausted
    return (
        saw_declaration
        and observed_reads == reads
        and has_member_write is expect_member_write
    )


def _http_runtime_integrity(
    runtime: Any,
    *,
    analyzer: _SemanticEvidenceAnalyzer,
) -> set[int] | None:
    nodes = _http_bounded_runtime_nodes(runtime, analyzer)
    if nodes is None:
        return None
    runtime_arrow = _http_runtime_sync_arrow(
        runtime,
        parameter_count=0,
        expression=False,
    )
    if runtime_arrow is not None:
        _params, body = runtime_arrow
        if body.get("type") == "BlockStatement" and body.get("body") == []:
            return set() if len(nodes) == 2 else None

    runtime_arrow = _http_runtime_sync_arrow(
        runtime,
        parameter_count=1,
        expression=False,
    )
    if runtime_arrow is None:
        return None
    runtime_params, runtime_body = runtime_arrow
    statements = runtime_body.get("body")
    if (
        runtime_body.get("type") != "BlockStatement"
        or type(statements) is not list
        or len(statements) != 2
    ):
        return None
    loader_declaration = runtime_params[0]
    loader_name = _http_identifier_name(loader_declaration)

    declaration_statement = statements[0]
    declarations = (
        declaration_statement.get("declarations")
        if isinstance(declaration_statement, dict)
        else None
    )
    if (
        not isinstance(declaration_statement, dict)
        or declaration_statement.get("type") != "VariableDeclaration"
        or declaration_statement.get("kind") != "var"
        or type(declarations) is not list
        or len(declarations) != 1
    ):
        return None
    declarator = declarations[0]
    helper_declaration = declarator.get("id") if isinstance(declarator, dict) else None
    helper = declarator.get("init") if isinstance(declarator, dict) else None
    helper_arrow = _http_runtime_sync_arrow(
        helper,
        parameter_count=1,
        expression=True,
    )
    if (
        not isinstance(declarator, dict)
        or declarator.get("type") != "VariableDeclarator"
        or _http_identifier_name(helper_declaration) is None
        or helper_arrow is None
    ):
        return None
    helper_params, helper_body = helper_arrow
    helper_parameter = helper_params[0]
    helper_call = _http_runtime_call(helper_body, argument_count=1)
    if helper_call is None:
        return None
    helper_callee, helper_arguments = helper_call
    controlled_assignment = helper_arguments[0]
    controlled_member = (
        controlled_assignment.get("left")
        if isinstance(controlled_assignment, dict)
        and controlled_assignment.get("type") == "AssignmentExpression"
        and controlled_assignment.get("operator") == "="
        else None
    )
    controlled = _http_runtime_static_member(controlled_member)
    controlled_right = (
        controlled_assignment.get("right")
        if isinstance(controlled_assignment, dict)
        else None
    )
    if (
        _http_identifier_name(helper_callee) != loader_name
        or controlled is None
        or controlled[0] != "s"
        or _http_identifier_name(controlled[1]) != loader_name
        or _http_identifier_name(controlled_right)
        != _http_identifier_name(helper_parameter)
    ):
        return None

    expression_statement = statements[1]
    sequence = (
        expression_statement.get("expression")
        if isinstance(expression_statement, dict)
        and expression_statement.get("type") == "ExpressionStatement"
        else None
    )
    expressions = (
        sequence.get("expressions")
        if isinstance(sequence, dict) and sequence.get("type") == "SequenceExpression"
        else None
    )
    if type(expressions) is not list or len(expressions) != 2:
        return None
    scheduled = _http_runtime_call(expressions[0], argument_count=3)
    terminal = _http_runtime_call(expressions[1], argument_count=0)
    if scheduled is None or terminal is None:
        return None
    scheduled_callee, scheduled_arguments = scheduled
    terminal_callee, _terminal_arguments = terminal
    scheduled_member = _http_runtime_static_member(scheduled_callee)
    terminal_member = _http_runtime_static_member(terminal_callee)
    chunks = scheduled_arguments[1]
    chunk_elements = (
        chunks.get("elements")
        if isinstance(chunks, dict) and chunks.get("type") == "ArrayExpression"
        else None
    )
    callback = scheduled_arguments[2]
    callback_arrow = _http_runtime_sync_arrow(
        callback,
        parameter_count=0,
        expression=True,
    )
    if (
        scheduled_member is None
        or terminal_member is None
        or scheduled_member[0] != terminal_member[0]
        or scheduled_member[0] == "s"
        or _http_identifier_name(scheduled_member[1]) != loader_name
        or _http_identifier_name(terminal_member[1]) != loader_name
        or not _http_runtime_nonnegative_integer(scheduled_arguments[0])
        or type(chunk_elements) is not list
        or not (1 <= len(chunk_elements) <= MAX_HTTP_RUNTIME_CHUNK_IDS)
        or not all(_http_runtime_nonnegative_integer(item) for item in chunk_elements)
        or len({item["value"] for item in chunk_elements}) != len(chunk_elements)
        or callback_arrow is None
    ):
        return None
    _callback_params, callback_body = callback_arrow
    callback_expressions = (
        callback_body.get("expressions")
        if callback_body.get("type") == "SequenceExpression"
        else None
    )
    if type(callback_expressions) is not list or len(callback_expressions) != 3:
        return None
    callback_reads: list[dict[str, Any]] = []
    callback_literals: list[dict[str, Any]] = []
    for expression in callback_expressions:
        helper_invocation = _http_runtime_call(expression, argument_count=1)
        if helper_invocation is None:
            return None
        callback_callee, callback_arguments = helper_invocation
        if (
            _http_identifier_name(callback_callee)
            != _http_identifier_name(helper_declaration)
            or not _http_runtime_nonnegative_integer(callback_arguments[0])
        ):
            return None
        callback_reads.append(callback_callee)
        callback_literals.append(callback_arguments[0])
    if len({item["value"] for item in callback_literals}) != 3:
        return None

    calls = {
        id(node)
        for node in nodes
        if node.get("type") == "CallExpression"
    }
    assignments = {
        id(node)
        for node in nodes
        if node.get("type") == "AssignmentExpression"
    }
    expected_calls = {
        id(helper_body),
        id(expressions[0]),
        id(expressions[1]),
        *(id(expression) for expression in callback_expressions),
    }
    if (
        len(nodes) != 38 + len(chunk_elements)
        or calls != expected_calls
        or assignments != {id(controlled_assignment)}
    ):
        return None

    identifier_nodes = {
        id(node)
        for node in nodes
        if node.get("type") == "Identifier"
    }
    expected_identifiers = {
        id(loader_declaration),
        id(helper_declaration),
        id(helper_parameter),
        id(helper_callee),
        id(controlled[1]),
        id(controlled[2]),
        id(controlled_right),
        id(scheduled_member[1]),
        id(scheduled_member[2]),
        id(terminal_member[1]),
        id(terminal_member[2]),
        *(id(reference) for reference in callback_reads),
    }
    if identifier_nodes != expected_identifiers:
        return None

    runtime_analyzer = _http_runtime_subtree_analyzer(
        runtime,
        outer_analyzer=analyzer,
    )
    if not _http_runtime_exact_binding_reads(
        loader_declaration,
        expected_kind="parameter",
        reads={
            id(helper_callee),
            id(controlled[1]),
            id(scheduled_member[1]),
            id(terminal_member[1]),
        },
        expect_member_write=True,
        analyzer=runtime_analyzer,
    ):
        return None
    if not _http_runtime_exact_binding_reads(
        helper_declaration,
        expected_kind="variable",
        reads={id(reference) for reference in callback_reads},
        expect_member_write=False,
        analyzer=runtime_analyzer,
    ):
        return None
    if not _http_runtime_exact_binding_reads(
        helper_parameter,
        expected_kind="parameter",
        reads={id(controlled_right)},
        expect_member_write=False,
        analyzer=runtime_analyzer,
    ):
        return None
    return set()


def _http_program_shadowed_browser_globals(root: dict[str, Any]) -> set[str]:
    statements = root.get("body")
    shadowed: set[str] = set()
    if type(statements) is not list:
        return shadowed
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        candidates: list[Any] = []
        if statement.get("type") == "VariableDeclaration":
            declarations = statement.get("declarations")
            if type(declarations) is list:
                candidates.extend(
                    declaration.get("id")
                    for declaration in declarations
                    if isinstance(declaration, dict)
                )
        elif statement.get("type") in {"FunctionDeclaration", "ClassDeclaration"}:
            candidates.append(statement.get("id"))
        elif statement.get("type") == "ImportDeclaration":
            specifiers = statement.get("specifiers")
            if type(specifiers) is list:
                candidates.extend(
                    specifier.get("local")
                    for specifier in specifiers
                    if isinstance(specifier, dict)
                )
        shadowed.update(
            name
            for candidate in candidates
            if (name := _http_identifier_name(candidate))
            in {"globalThis", "self", "window"}
        )
    return shadowed


def _http_shallow_inventory(
    analyzer: _SemanticEvidenceAnalyzer,
    *,
    source_file_sha256: str,
    authority_binding_key: bytes,
) -> _HttpShallowInventory:
    root = analyzer.root
    statements = root.get("body") if isinstance(root, dict) else None
    if not isinstance(root, dict) or type(statements) is not list:
        raise _HttpAuthoritySourceRejected
    shadowed_roots = _http_program_shadowed_browser_globals(root)
    allowed_realm_nodes: set[int] = set()
    records: list[_HttpWebpackFactory] = []
    observations_by_module: dict[tuple[str, str], HttpModuleObservationV1] = {}
    raw_record_keys: dict[tuple[str, int], list[_HttpWebpackFactory]] = defaultdict(list)
    conflicts: dict[tuple[str, str, str], HttpRealmConflictV1] = {}
    blocked_realms: set[str] = set()
    unknown_realm_conflict = False

    def add_conflict(
        node: dict[str, Any],
        reason: HttpRealmConflictReason,
        realm: str | None,
    ) -> None:
        nonlocal unknown_realm_conflict
        if realm is None:
            unknown_realm_conflict = True
        else:
            blocked_realms.add(realm)
        realm_sha256 = (
            derive_http_realm_sha256(
                realm,
                authority_binding_key=authority_binding_key,
            )
            if realm is not None
            else derive_http_unknown_realm_sha256(authority_binding_key)
        )
        span = _http_shallow_span(
            node,
            source_file_sha256=source_file_sha256,
            analyzer=analyzer,
        )
        conflict = HttpRealmConflictV1(realm_sha256, span, reason)
        conflicts[(realm_sha256, span.span_ref_sha256, reason.value)] = conflict
        if len(observations_by_module) + len(conflicts) > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
            raise _HttpAuthorityOutputCap

    for statement in statements:
        if not analyzer._spend_relation_work():
            raise _HttpAuthorityBudgetExhausted
        expression = statement.get("expression") if isinstance(statement, dict) else None
        if not isinstance(expression, dict) or expression.get("type") != "CallExpression":
            continue
        callee = expression.get("callee")
        if _http_member_name(callee) != "push":
            continue
        receiver = callee.get("object") if isinstance(callee, dict) else None
        if not isinstance(receiver, dict) or receiver.get("type") != "AssignmentExpression":
            continue
        left = receiver.get("left")
        realm_path = _http_shallow_realm_path(left)
        if realm_path is None:
            continue
        realm_root, realm_members = realm_path
        realm = _http_canonical_realm(realm_path)
        if expression.get("optional") not in {None, False}:
            add_conflict(expression, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, realm)
            continue
        if realm_root in shadowed_roots:
            add_conflict(expression, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, None)
            continue
        logical = receiver.get("right")
        if (
            receiver.get("operator") != "="
            or not isinstance(logical, dict)
            or logical.get("type") != "LogicalExpression"
            or logical.get("operator") != "||"
            or _http_shallow_realm_path(logical.get("left")) != realm_path
            or not isinstance(logical.get("right"), dict)
            or logical["right"].get("type") != "ArrayExpression"
            or logical["right"].get("elements") != []
        ):
            add_conflict(expression, HttpRealmConflictReason.REALM_MUTATION, realm)
            continue
        allowed_realm_nodes.update((id(left), id(logical["left"])))
        arguments = expression.get("arguments")
        payload_node = (
            arguments[0]
            if type(arguments) is list and len(arguments) == 1
            else None
        )
        payload = (
            payload_node.get("elements")
            if isinstance(payload_node, dict)
            and payload_node.get("type") == "ArrayExpression"
            else None
        )
        if type(payload) is not list or len(payload) not in {2, 3}:
            add_conflict(expression, HttpRealmConflictReason.RUNTIME_PAYLOAD, realm)
            continue
        chunk_ids, registry = payload[:2]
        raw_chunk_ids = (
            chunk_ids.get("elements")
            if isinstance(chunk_ids, dict) and chunk_ids.get("type") == "ArrayExpression"
            else None
        )
        canonical_chunk_ids: set[tuple[type[Any], Any]] = set()
        if type(raw_chunk_ids) is not list or not raw_chunk_ids:
            add_conflict(payload_node, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, realm)
        else:
            for chunk_id in raw_chunk_ids:
                value = chunk_id.get("value") if isinstance(chunk_id, dict) else None
                identity = (type(value), value)
                if (
                    not isinstance(chunk_id, dict)
                    or chunk_id.get("type") != "Literal"
                    or isinstance(value, bool)
                    or not isinstance(value, (int, str))
                    or value == ""
                    or identity in canonical_chunk_ids
                ):
                    add_conflict(
                        chunk_id if isinstance(chunk_id, dict) else payload_node,
                        HttpRealmConflictReason.AMBIGUOUS_REGISTRY,
                        realm,
                    )
                    break
                canonical_chunk_ids.add(identity)
        if len(payload) == 3:
            runtime = payload[2]
            allowed_runtime_nodes = _http_runtime_integrity(
                runtime,
                analyzer=analyzer,
            )
            if allowed_runtime_nodes is None:
                add_conflict(
                    runtime if isinstance(runtime, dict) else payload_node,
                    HttpRealmConflictReason.RUNTIME_PAYLOAD,
                    realm,
                )
            else:
                allowed_realm_nodes.update(allowed_runtime_nodes)
        properties = (
            registry.get("properties")
            if isinstance(registry, dict) and registry.get("type") == "ObjectExpression"
            else None
        )
        if type(properties) is not list:
            add_conflict(payload_node, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, realm)
            continue
        realm_sha256 = derive_http_realm_sha256(
            realm,
            authority_binding_key=authority_binding_key,
        )
        for prop in properties:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                add_conflict(
                    prop if isinstance(prop, dict) else registry,
                    HttpRealmConflictReason.AMBIGUOUS_REGISTRY,
                    realm,
                )
                continue
            key = prop.get("key")
            module = key.get("value") if isinstance(key, dict) else None
            factory = prop.get("value")
            if (
                prop.get("computed") is not False
                or type(module) is not int
                or module < 0
                or not isinstance(factory, dict)
            ):
                add_conflict(prop, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, realm)
                continue
            module_sha256 = derive_http_module_sha256(
                str(module),
                authority_binding_key=authority_binding_key,
            )
            observation = HttpModuleObservationV1(
                realm_sha256,
                module_sha256,
                _http_shallow_span(
                    factory,
                    source_file_sha256=source_file_sha256,
                    analyzer=analyzer,
                ),
            )
            observation_key = (realm_sha256, module_sha256)
            if observation_key in observations_by_module:
                add_conflict(factory, HttpRealmConflictReason.MODULE_COLLISION, realm)
            else:
                observations_by_module[observation_key] = observation
            if (
                prop.get("kind") != "init"
                or not _http_registry_method_flag_is_canonical(prop)
                or not _http_optional_estree_false_or_null(prop, "shorthand")
                or factory.get("type") != "FunctionExpression"
                or factory.get("async") is not False
                or factory.get("generator") is not False
            ):
                add_conflict(prop, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, realm)
                continue
            params = factory.get("params")
            if (
                factory.get("type") == "FunctionExpression"
                and factory.get("async") is not True
                and factory.get("generator") is not True
                and type(params) is list
                and len(params) == 3
                and all(_http_identifier_name(parameter) is not None for parameter in params)
                and len({parameter["name"] for parameter in params}) == 3
            ):
                record = _HttpWebpackFactory(
                    realm=realm,
                    realm_root=realm_root,
                    realm_members=realm_members,
                    module=module,
                    factory=factory,
                )
                raw_record_keys[(realm, module)].append(record)
    walked = _http_shallow_walk(analyzer)
    parent_contexts = {
        id(node): (parent, field_name)
        for node, parent, field_name, _index in walked
    }
    for node, parent, field_name, _index in walked:
        realm_path = _http_shallow_realm_path(node)
        if realm_path is not None:
            realm = _http_canonical_realm(realm_path)
            if realm_path[0] in shadowed_roots:
                add_conflict(node, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, None)
            elif (
                id(node) not in allowed_realm_nodes
                and not _http_realm_use_is_canonical_initialization(
                    node,
                    realm_path,
                    parent_contexts,
                )
                and _http_realm_use_is_mutating(node, parent_contexts)
            ):
                add_conflict(node, HttpRealmConflictReason.REALM_MUTATION, realm)
        if (
            node.get("type") == "MemberExpression"
            and node.get("computed") is True
            and _http_identifier_name(node.get("object"))
            in {"globalThis", "self", "window"}
        ):
            add_conflict(node, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, None)
        if (
            node.get("type") == "Identifier"
            and node.get("name") in {"globalThis", "self", "window"}
            and _http_is_write_boundary(node, parent, field_name)
        ):
            add_conflict(node, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, None)
        if (
            node.get("type") == "Identifier"
            and node.get("name") in shadowed_roots
            and parent is not None
            and field_name in {"id", "local"}
        ):
            add_conflict(node, HttpRealmConflictReason.AMBIGUOUS_REGISTRY, None)
    for key, candidates in raw_record_keys.items():
        if len(candidates) == 1 and not unknown_realm_conflict and key[0] not in blocked_realms:
            records.append(candidates[0])
        elif candidates:
            # The observations retain one bounded inventory row; collisions cannot produce facts.
            realm, _module = key
            for candidate in candidates[1:]:
                add_conflict(
                    candidate.factory,
                    HttpRealmConflictReason.MODULE_COLLISION,
                    realm,
                )
    observations = tuple(
        sorted(
            observations_by_module.values(),
            key=lambda item: (
                item.realm_sha256,
                item.module_sha256,
                item.factory_span.source_file_sha256,
                item.factory_span.source_start,
                item.factory_span.source_end,
                item.factory_span.span_ref_sha256,
            ),
        )
    )
    realm_conflicts = tuple(
        sorted(
            conflicts.values(),
            key=lambda item: (
                item.realm_sha256,
                item.conflict_span.source_file_sha256,
                item.conflict_span.source_start,
                item.conflict_span.source_end,
                item.conflict_span.span_ref_sha256,
                item.reason.value,
            ),
        )
    )
    return _HttpShallowInventory(tuple(records), observations, realm_conflicts)


def _http_spend(analyzer: _SemanticEvidenceAnalyzer, units: int = 1) -> None:
    if not analyzer._spend_relation_work(units):
        raise _HttpAuthorityBudgetExhausted


def _http_occurrences(
    analyzer: _SemanticEvidenceAnalyzer,
    binding: _Binding,
) -> tuple[_ExactLexicalOccurrence, ...]:
    occurrences = analyzer._exact_lexical_occurrences(binding)
    if occurrences is None:
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    return occurrences


def _http_binding_reference(
    node: Any,
    binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    if not isinstance(node, dict) or node.get("type") != "Identifier":
        return False
    resolved = analyzer.binding_by_reference.get(id(node))
    if resolved is binding:
        return True
    if resolved is not None or node.get("name") != binding.name:
        return False
    return any(
        occurrence is node and kind == "read"
        for occurrence, kind in _http_occurrences(analyzer, binding)
    )


def _http_member_name(node: Any) -> str | None:
    if (
        not isinstance(node, dict)
        or node.get("type") != "MemberExpression"
        or node.get("computed") is not False
        or node.get("optional") not in {None, False}
    ):
        return None
    prop = node.get("property")
    name = prop.get("name") if isinstance(prop, dict) else None
    return name if isinstance(name, str) and name else None


def _http_static_realm_path(
    node: Any,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[str, tuple[str, ...]] | None:
    members: list[str] = []
    current = node
    for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
        _http_spend(analyzer)
        if not isinstance(current, dict):
            return None
        if current.get("type") == "Identifier":
            root = current.get("name")
            if root not in {"globalThis", "self", "window"}:
                return None
            binding = analyzer._binding_at(root, current)
            if analyzer.work_exhausted:
                raise _HttpAuthorityBudgetExhausted
            if binding is not None:
                raise _HttpAuthorityConflict
            result = tuple(reversed(members))
            if (
                len(result) != 1
                or not result[0].startswith("webpackChunk")
                or len(result[0]) <= len("webpackChunk")
                or _safe_is_credential_name(result[0])
            ):
                return None
            return root, result
        if current.get("type") != "MemberExpression":
            return None
        name = _http_member_name(current)
        if name is None:
            return None
        members.append(name)
        current = current.get("object")
    analyzer._record_incomplete(
        "resolve_depth_cap",
        limit=MAX_SEMANTIC_RESOLVE_DEPTH,
    )
    raise _HttpAuthorityConflict


def _http_chunk_factories(
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[_HttpWebpackFactory, ...]:
    root = analyzer.root
    statements = root.get("body") if isinstance(root, dict) else None
    if type(statements) is not list:
        raise _HttpAuthorityConflict
    factories: list[_HttpWebpackFactory] = []
    allowed_realm_writes: dict[tuple[str, tuple[str, ...]], set[int]] = defaultdict(set)
    seen_modules: set[tuple[str, int]] = set()
    for statement in statements:
        _http_spend(analyzer)
        if not isinstance(statement, dict) or statement.get("type") != "ExpressionStatement":
            continue
        call = statement.get("expression")
        if not isinstance(call, dict) or call.get("type") != "CallExpression":
            continue
        callee = call.get("callee")
        if _http_member_name(callee) != "push":
            continue
        receiver = callee.get("object") if isinstance(callee, dict) else None
        if not isinstance(receiver, dict) or receiver.get("type") != "AssignmentExpression":
            continue
        left = receiver.get("left")
        realm_path = _http_static_realm_path(left, analyzer)
        if realm_path is None:
            continue
        if receiver.get("operator") != "=":
            raise _HttpAuthorityConflict
        logical = receiver.get("right")
        if (
            not isinstance(logical, dict)
            or logical.get("type") != "LogicalExpression"
            or logical.get("operator") != "||"
            or _http_static_realm_path(logical.get("left"), analyzer) != realm_path
            or not isinstance(logical.get("right"), dict)
            or logical["right"].get("type") != "ArrayExpression"
            or logical["right"].get("elements") != []
        ):
            raise _HttpAuthorityConflict
        arguments = call.get("arguments")
        if (
            call.get("optional") not in {None, False}
            or type(arguments) is not list
            or len(arguments) not in {1}
            or not isinstance(arguments[0], dict)
            or arguments[0].get("type") != "ArrayExpression"
        ):
            raise _HttpAuthorityConflict
        payload = arguments[0].get("elements")
        if type(payload) is not list or len(payload) not in {2, 3}:
            raise _HttpAuthorityConflict
        chunk_ids = payload[0]
        registry = payload[1]
        if (
            not isinstance(chunk_ids, dict)
            or chunk_ids.get("type") != "ArrayExpression"
            or type(chunk_ids.get("elements")) is not list
            or not chunk_ids["elements"]
            or not isinstance(registry, dict)
            or registry.get("type") != "ObjectExpression"
        ):
            raise _HttpAuthorityConflict
        canonical_chunk_ids: set[tuple[type[Any], Any]] = set()
        for chunk_id in chunk_ids["elements"]:
            _http_spend(analyzer)
            value = chunk_id.get("value") if isinstance(chunk_id, dict) else None
            if (
                not isinstance(chunk_id, dict)
                or chunk_id.get("type") != "Literal"
                or isinstance(value, bool)
                or not isinstance(value, (int, str))
                or value == ""
            ):
                raise _HttpAuthorityConflict
            identity = (type(value), value)
            if identity in canonical_chunk_ids:
                raise _HttpAuthorityConflict
            canonical_chunk_ids.add(identity)
        realm_root, realm_members = realm_path
        realm = ".".join((realm_root, *realm_members))
        allowed_realm_writes[realm_path].add(id(left))
        properties = registry.get("properties")
        if type(properties) is not list or not properties:
            raise _HttpAuthorityConflict
        local_modules: set[int] = set()
        for prop in properties:
            _http_spend(analyzer)
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                raise _HttpAuthorityConflict
            key = prop.get("key")
            module = key.get("value") if isinstance(key, dict) else None
            if (
                prop.get("computed") is not False
                or prop.get("kind") != "init"
                or prop.get("method") is not False
                or prop.get("shorthand") is not False
                or type(module) is not int
                or module < 0
            ):
                raise _HttpAuthorityConflict
            if module in local_modules or (realm, module) in seen_modules:
                raise _HttpAuthorityConflict
            local_modules.add(module)
            seen_modules.add((realm, module))
            factory = prop.get("value")
            params = factory.get("params") if isinstance(factory, dict) else None
            if (
                not isinstance(factory, dict)
                or factory.get("type") not in _FUNCTION_TYPES
                or factory.get("async") is True
                or factory.get("generator") is True
            ):
                raise _HttpAuthorityConflict
            if (
                factory.get("type") != "FunctionExpression"
                or type(params) is not list
                or len(params) != 3
                or any(
                    not isinstance(parameter, dict)
                    or parameter.get("type") != "Identifier"
                    or not isinstance(parameter.get("name"), str)
                    or not parameter.get("name")
                    for parameter in params
                )
                or len({parameter["name"] for parameter in params}) != 3
            ):
                continue
            factories.append(
                _HttpWebpackFactory(
                    realm=realm,
                    realm_root=realm_root,
                    realm_members=realm_members,
                    module=module,
                    factory=factory,
                )
            )
    for realm_path, allowed_ids in allowed_realm_writes.items():
        realm_root, realm_members = realm_path
        writes = analyzer.member_writes.get(realm_root, ())
        _http_spend(analyzer, max(1, len(writes)))
        for write in writes:
            if write.path is None or write.path == realm_members:
                if id(write.node) not in allowed_ids:
                    raise _HttpAuthorityConflict
    return tuple(factories)


def _http_factory_context(
    record: _HttpWebpackFactory,
    analyzer: _SemanticEvidenceAnalyzer,
) -> _HttpFactoryContext:
    factory = record.factory
    params = factory.get("params")
    if type(params) is not list or len(params) != 3:
        raise _HttpAuthorityConflict
    bindings: list[_Binding] = []
    for parameter in params:
        _http_spend(analyzer)
        binding = analyzer.bindings_by_declaration.get(id(parameter))
        if (
            not isinstance(binding, _Binding)
            or binding.kind != "parameter"
            or binding.scope_id != id(factory)
            or len(analyzer.bindings.get((id(factory), binding.name), ())) != 1
        ):
            raise _HttpAuthorityConflict
        bindings.append(binding)
    factory_range = analyzer._node_range(factory)
    if factory_range is None:
        raise _HttpAuthorityConflict
    _http_spend(analyzer, max(1, len(analyzer.dynamic_scope_hazard_owners)))
    if any(
        isinstance(owner, dict)
        and (owner_range := analyzer._node_range(owner)) is not None
        and factory_range[0] <= owner_range[0] < owner_range[1] <= factory_range[1]
        for owner_id in analyzer.dynamic_scope_hazard_owners
        for owner in (analyzer.nodes_by_id.get(owner_id),)
    ):
        raise _HttpAuthorityConflict
    if analyzer._factory_has_unbound_arguments(factory):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    context = _HttpFactoryContext(record, bindings[0], bindings[1], bindings[2])
    _http_validate_module_binding(context, analyzer)
    _http_validate_loader_binding(context, analyzer)
    _http_validate_exports_binding(context, analyzer)
    return context


def _http_module_named_class_expression_shadow_ids(
    context: _HttpFactoryContext,
    binding: _Binding,
    occurrences: tuple[_ExactLexicalOccurrence, ...],
    analyzer: _SemanticEvidenceAnalyzer,
) -> frozenset[int]:
    factory = context.record.factory
    factory_range = analyzer._node_source_range(factory)
    _http_spend(
        analyzer,
        max(1, len(occurrences) * (MAX_SEMANTIC_RESOLVE_DEPTH + 8)),
    )
    if factory_range is None:
        raise _HttpAuthorityConflict

    anchors: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
    shadow_ids: set[int] = set()
    for occurrence, kind in occurrences:
        if kind != "nonref":
            continue
        edge = analyzer._parent_edge(occurrence)
        class_expression = edge.parent if edge is not None else None
        class_body = (
            class_expression.get("body")
            if isinstance(class_expression, dict)
            else None
        )
        if (
            edge is None
            or edge.field != "id"
            or edge.index is not None
            or not isinstance(class_expression, dict)
            or class_expression.get("type") != "ClassExpression"
            or class_expression.get("id") is not occurrence
            or occurrence.get("type") != "Identifier"
            or occurrence.get("name") != binding.name
        ):
            continue
        class_range = analyzer._node_source_range(class_expression)
        body_range = (
            analyzer._node_source_range(class_body)
            if isinstance(class_body, dict)
            else None
        )
        if (
            not isinstance(class_body, dict)
            or class_body.get("type") != "ClassBody"
            or class_range is None
            or body_range is None
            or not (
                factory_range[0]
                < class_range[0]
                < body_range[0]
                < body_range[1]
                <= class_range[1]
                < factory_range[1]
            )
            or id(class_expression) in anchors
        ):
            raise _HttpAuthorityConflict
        anchors[id(class_expression)] = (class_expression, class_body)
        shadow_ids.add(id(occurrence))

    for occurrence, kind in occurrences:
        if kind != "read":
            continue
        current = occurrence
        visited: set[int] = set()
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if current is factory:
                break
            current_id = id(current)
            if current_id in visited:
                raise _HttpAuthorityConflict
            visited.add(current_id)
            edge = analyzer._parent_edge(current)
            if edge is None or not isinstance(edge.parent, dict):
                raise _HttpAuthorityConflict
            parent = edge.parent
            class_identifier = (
                parent.get("id")
                if parent.get("type") == "ClassExpression"
                else None
            )
            if (
                isinstance(class_identifier, dict)
                and class_identifier.get("type") == "Identifier"
                and class_identifier.get("name") == binding.name
            ):
                anchor = anchors.get(id(parent))
                occurrence_range = analyzer._node_source_range(occurrence)
                if anchor is None:
                    break
                class_expression, class_body = anchor
                class_range = analyzer._node_source_range(class_expression)
                body_range = analyzer._node_source_range(class_body)
                if (
                    edge.field != "body"
                    or edge.index is not None
                    or current is not class_body
                    or parent.get("body") is not class_body
                    or occurrence_range is None
                    or class_range is None
                    or body_range is None
                    or not (
                        factory_range[0]
                        < class_range[0]
                        < body_range[0]
                        < occurrence_range[0]
                        < occurrence_range[1]
                        < body_range[1]
                        <= class_range[1]
                        < factory_range[1]
                    )
                ):
                    raise _HttpAuthorityConflict
                shadow_ids.add(id(occurrence))
                break
            current = parent
        else:
            analyzer._record_incomplete(
                "resolve_depth_cap",
                limit=MAX_SEMANTIC_RESOLVE_DEPTH,
            )
            raise _HttpAuthorityConflict
    return frozenset(shadow_ids)


def _http_validate_module_binding(
    context: _HttpFactoryContext,
    analyzer: _SemanticEvidenceAnalyzer,
) -> None:
    binding = context.module_binding
    declaration = analyzer._binding_declaration_identifier(binding)
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer._binding_has_member_write(binding, occurrences):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    shadow_ids = _http_module_named_class_expression_shadow_ids(
        context,
        binding,
        occurrences,
        analyzer,
    )
    residual = tuple(
        (occurrence, kind)
        for occurrence, kind in occurrences
        if id(occurrence) not in shadow_ids
    )
    if residual != ((declaration, "declaration"),):
        raise _HttpAuthorityConflict


def _http_candidate_factory_ids(
    records: tuple[_HttpWebpackFactory, ...],
    analyzer: _SemanticEvidenceAnalyzer,
) -> frozenset[int]:
    """Select only factories that syntactically expose or import the target HTTP surface."""

    loader_by_factory: dict[int, _Binding] = {}
    for record in records:
        _http_spend(analyzer)
        params = record.factory.get("params")
        loader_node = params[2] if type(params) is list and len(params) == 3 else None
        loader = (
            analyzer.bindings_by_declaration.get(id(loader_node))
            if isinstance(loader_node, dict)
            else None
        )
        if isinstance(loader, _Binding) and loader.kind == "parameter":
            loader_by_factory[id(record.factory)] = loader
    candidates: set[int] = set()
    for factory_id, loader in loader_by_factory.items():
        for effect in analyzer.effect_nodes_by_owner.get(factory_id, ()):
            _http_spend(analyzer)
            callee = effect.get("callee") if effect.get("type") == "CallExpression" else None
            owner = callee.get("object") if isinstance(callee, dict) else None
            if _http_member_name(callee) == "d" and _http_binding_reference(
                owner,
                loader,
                analyzer,
            ):
                candidates.add(factory_id)
                break
    for binding in analyzer.bindings_by_declaration.values():
        _http_spend(analyzer)
        initializer = binding.value
        if (
            binding.kind != "variable"
            or not isinstance(initializer, dict)
            or initializer.get("type") != "CallExpression"
        ):
            continue
        callee_binding = analyzer.binding_by_reference.get(id(initializer.get("callee")))
        owner_id = analyzer._execution_owner(binding.node)
        if loader_by_factory.get(owner_id) is not callee_binding:
            continue
        arguments = initializer.get("arguments")
        module = (
            arguments[0].get("value")
            if type(arguments) is list
            and len(arguments) == 1
            and isinstance(arguments[0], dict)
            and arguments[0].get("type") == "Literal"
            else None
        )
        if type(module) is int and module >= 0:
            candidates.add(owner_id)
    return frozenset(candidates)


def _http_validate_loader_binding(
    context: _HttpFactoryContext,
    analyzer: _SemanticEvidenceAnalyzer,
) -> None:
    binding = context.loader_binding
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer._binding_has_member_write(binding, occurrences):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    saw_declaration = False
    for occurrence, kind in occurrences:
        _http_spend(analyzer)
        if occurrence is binding.node:
            if kind != "declaration":
                raise _HttpAuthorityConflict
            saw_declaration = True
            continue
        if kind != "read":
            raise _HttpAuthorityConflict
        edge = analyzer._parent_edge(occurrence)
        if edge is None:
            raise _HttpAuthorityConflict
        parent = edge.parent
        if parent.get("type") == "CallExpression" and edge.field == "callee":
            continue
        if parent.get("type") != "MemberExpression" or edge.field != "object":
            raise _HttpAuthorityConflict
        if _http_member_name(parent) is None:
            raise _HttpAuthorityConflict
        call_edge = analyzer._parent_edge(parent)
        if (
            call_edge is None
            or call_edge.parent.get("type") != "CallExpression"
            or call_edge.field != "callee"
        ):
            raise _HttpAuthorityConflict
    if not saw_declaration:
        raise _HttpAuthorityConflict


def _http_validate_exports_binding(
    context: _HttpFactoryContext,
    analyzer: _SemanticEvidenceAnalyzer,
) -> None:
    binding = context.exports_binding
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer._binding_has_member_write(binding, occurrences):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    for occurrence, kind in occurrences:
        _http_spend(analyzer)
        if occurrence is binding.node:
            if kind != "declaration":
                raise _HttpAuthorityConflict
            continue
        if kind != "read":
            raise _HttpAuthorityConflict
        edge = analyzer._parent_edge(occurrence)
        call = edge.parent if edge is not None else None
        if (
            edge is None
            or not isinstance(call, dict)
            or call.get("type") != "CallExpression"
            or edge.field != "arguments"
        ):
            raise _HttpAuthorityConflict
        callee = call.get("callee")
        owner = callee.get("object") if isinstance(callee, dict) else None
        if _http_member_name(callee) is None or not _http_binding_reference(
            owner,
            context.loader_binding,
            analyzer,
        ):
            raise _HttpAuthorityConflict


def _http_exported_classes(
    context: _HttpFactoryContext,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[_HttpExportedClass, ...]:
    exports: list[_HttpExportedClass] = []
    seen_names: set[str] = set()
    saw_registration = False
    registration_count = 0
    for effect in analyzer.effect_nodes_by_owner.get(id(context.record.factory), ()):
        _http_spend(analyzer)
        if effect.get("type") != "CallExpression":
            continue
        callee = effect.get("callee")
        owner = callee.get("object") if isinstance(callee, dict) else None
        if _http_member_name(callee) != "d" or not _http_binding_reference(
            owner,
            context.loader_binding,
            analyzer,
        ):
            continue
        saw_registration = True
        registration_count += 1
        expression_edge = analyzer._parent_edge(effect)
        expression_statement = expression_edge.parent if expression_edge is not None else None
        block_edge = (
            analyzer._parent_edge(expression_statement)
            if isinstance(expression_statement, dict)
            else None
        )
        if (
            expression_edge is None
            or not isinstance(expression_statement, dict)
            or expression_statement.get("type") != "ExpressionStatement"
            or expression_edge.field != "expression"
            or block_edge is None
            or block_edge.parent is not context.record.factory.get("body")
            or block_edge.field != "body"
        ):
            raise _HttpAuthorityConflict
        arguments = effect.get("arguments")
        if (
            effect.get("optional") not in {None, False}
            or type(arguments) is not list
            or len(arguments) != 2
            or not _http_binding_reference(
                arguments[0],
                context.exports_binding,
                analyzer,
            )
            or not isinstance(arguments[1], dict)
            or arguments[1].get("type") != "ObjectExpression"
        ):
            raise _HttpAuthorityConflict
        properties = arguments[1].get("properties")
        if type(properties) is not list or not properties:
            raise _HttpAuthorityConflict
        if len(properties) > MAX_SEMANTIC_PUBLIC_FACTS:
            raise _HttpAuthorityOutputCap
        _http_spend(analyzer, len(properties))
        validated: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for prop in properties:
            key = prop.get("key") if isinstance(prop, dict) else None
            export_name = (
                key.get("name")
                if isinstance(key, dict) and key.get("type") == "Identifier"
                else key.get("value")
                if isinstance(key, dict)
                and key.get("type") == "Literal"
                and type(key.get("value")) is str
                else None
            )
            getter = prop.get("value") if isinstance(prop, dict) else None
            reference = getter.get("body") if isinstance(getter, dict) else None
            if (
                not isinstance(prop, dict)
                or prop.get("type") != "Property"
                or prop.get("computed") is not False
                or prop.get("kind") != "init"
                or prop.get("method") is not False
                or prop.get("shorthand") is not False
                or not isinstance(export_name, str)
                or not export_name
                or export_name == "__proto__"
                or _safe_is_credential_name(export_name)
                or export_name in seen_names
                or not isinstance(getter, dict)
                or getter.get("type") != "ArrowFunctionExpression"
                or getter.get("async") is not False
                or getter.get("generator") is not False
                or getter.get("expression") is not True
                or getter.get("params") != []
                or not isinstance(reference, dict)
                or reference.get("type") != "Identifier"
            ):
                raise _HttpAuthorityConflict
            seen_names.add(export_name)
            validated.append((export_name, getter, reference))
        for export_name, getter, reference in validated:
            class_binding = analyzer.binding_by_reference.get(id(reference))
            if class_binding is None:
                exact_candidates: list[_Binding] = []
                for scope_id in analyzer._scope_chain(reference):
                    _http_spend(analyzer)
                    scoped = analyzer.bindings.get(
                        (scope_id, _http_identifier_name(reference) or ""),
                        (),
                    )
                    if scoped:
                        exact_candidates = [
                            candidate
                            for candidate in scoped
                            if candidate.kind == "class"
                            and _http_binding_reference(reference, candidate, analyzer)
                        ]
                        break
                if len(exact_candidates) > 1:
                    raise _HttpAuthorityConflict
                class_binding = exact_candidates[0] if exact_candidates else None
            if (
                not isinstance(class_binding, _Binding)
                or class_binding.kind != "class"
                or class_binding.node.get("type") != "ClassDeclaration"
                or analyzer._execution_owner(class_binding.node)
                != id(context.record.factory)
            ):
                continue
            exports.append(
                _HttpExportedClass(
                    export_name=export_name,
                    class_binding=class_binding,
                    getter=getter,
                    registration=effect,
                )
            )
    if saw_registration:
        if registration_count != 1:
            raise _HttpAuthorityConflict
        _http_validate_exports_binding(context, analyzer)
    return tuple(exports)


def _http_single_function_result(function: dict[str, Any]) -> dict[str, Any] | None:
    body = function.get("body")
    if not isinstance(body, dict):
        return None
    if body.get("type") != "BlockStatement":
        return body
    statements = body.get("body")
    if (
        type(statements) is not list
        or len(statements) != 1
        or not isinstance(statements[0], dict)
        or statements[0].get("type") != "ReturnStatement"
        or not isinstance(statements[0].get("argument"), dict)
    ):
        return None
    return statements[0]["argument"]


def _http_rest_binding(
    function: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> _Binding | None:
    params = function.get("params")
    if type(params) is not list or len(params) != 1:
        return None
    rest = params[0]
    argument = rest.get("argument") if isinstance(rest, dict) else None
    if (
        not isinstance(rest, dict)
        or rest.get("type") != "RestElement"
        or not isinstance(argument, dict)
        or argument.get("type") != "Identifier"
    ):
        return None
    binding = analyzer.bindings_by_declaration.get(id(argument))
    if (
        not isinstance(binding, _Binding)
        or binding.kind != "parameter"
        or binding.scope_id != id(function)
        or len(analyzer.bindings.get((id(function), binding.name), ())) != 1
    ):
        return None
    return binding


def _http_validate_exact_binding_reads(
    binding: _Binding,
    allowed_reads: set[int],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer._binding_has_member_write(binding, occurrences):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    observed: set[int] = set()
    saw_declaration = False
    for occurrence, kind in occurrences:
        _http_spend(analyzer)
        if occurrence is analyzer._binding_declaration_identifier(binding):
            saw_declaration = kind == "declaration"
            if not saw_declaration:
                raise _HttpAuthorityConflict
        elif kind == "read":
            observed.add(id(occurrence))
        elif kind != "nonref":
            raise _HttpAuthorityConflict
    return saw_declaration and observed == allowed_reads


def _http_exact_spread_call(
    call: Any,
    binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> dict[str, Any] | None:
    if not isinstance(call, dict) or call.get("type") != "CallExpression":
        return None
    arguments = call.get("arguments")
    if type(arguments) is not list or len(arguments) != 1:
        return None
    spread = arguments[0]
    reference = spread.get("argument") if isinstance(spread, dict) else None
    return (
        reference
        if isinstance(spread, dict)
        and spread.get("type") == "SpreadElement"
        and _http_binding_reference(reference, binding, analyzer)
        else None
    )


def _http_static_class_call(
    call: Any,
    class_read_ids: set[int],
) -> tuple[str, dict[str, Any]] | None:
    if not isinstance(call, dict) or call.get("type") != "CallExpression":
        return None
    callee = call.get("callee")
    name = _http_member_name(callee)
    owner = callee.get("object") if isinstance(callee, dict) else None
    if (
        name is None
        or not isinstance(owner, dict)
        or owner.get("type") != "Identifier"
        or id(owner) not in class_read_ids
    ):
        return None
    return name, owner


def _http_wrapper_method(
    function: dict[str, Any],
    verb: HttpMethod,
    class_read_ids: set[int],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[str, set[int]] | None:
    rest = _http_rest_binding(function, analyzer)
    result = _http_single_function_result(function)
    if rest is None or not isinstance(result, dict) or result.get("type") != "CallExpression":
        return None
    callee = result.get("callee")
    if _http_member_name(callee) != "method":
        return None
    arguments = result.get("arguments")
    if (
        type(arguments) is not list
        or len(arguments) != 1
        or not isinstance(arguments[0], dict)
        or arguments[0].get("type") != "Literal"
        or arguments[0].get("value") != verb.value
    ):
        return None
    url_call = callee.get("object") if isinstance(callee, dict) else None
    static_call = _http_static_class_call(url_call, class_read_ids)
    if static_call is None:
        return None
    url_name, class_reference = static_call
    rest_reference = _http_exact_spread_call(url_call, rest, analyzer)
    if rest_reference is None or not _http_validate_exact_binding_reads(
        rest,
        {id(rest_reference)},
        analyzer,
    ):
        return None
    return url_name, {id(class_reference)}


def _http_url_method(
    function: dict[str, Any],
    class_read_ids: set[int],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[str, set[int]] | None:
    rest = _http_rest_binding(function, analyzer)
    result = _http_single_function_result(function)
    if rest is None or not isinstance(result, dict) or result.get("type") != "NewExpression":
        return None
    class_reference = result.get("callee")
    if (
        not isinstance(class_reference, dict)
        or class_reference.get("type") != "Identifier"
        or id(class_reference) not in class_read_ids
    ):
        return None
    arguments = result.get("arguments")
    if type(arguments) is not list or len(arguments) != 1:
        return None
    normalizer_call = arguments[0]
    static_call = _http_static_class_call(normalizer_call, class_read_ids)
    if static_call is None:
        return None
    normalizer_name, normalizer_class_reference = static_call
    rest_reference = _http_exact_spread_call(normalizer_call, rest, analyzer)
    if rest_reference is None or not _http_validate_exact_binding_reads(
        rest,
        {id(rest_reference)},
        analyzer,
    ):
        return None
    return normalizer_name, {id(class_reference), id(normalizer_class_reference)}


def _http_filter_callback(
    callback: Any,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    if (
        not isinstance(callback, dict)
        or callback.get("type") not in {"ArrowFunctionExpression", "FunctionExpression"}
        or callback.get("async") is True
        or callback.get("generator") is True
    ):
        return False
    params = callback.get("params")
    if (
        type(params) is not list
        or len(params) != 1
        or not isinstance(params[0], dict)
        or params[0].get("type") != "Identifier"
    ):
        return False
    binding = analyzer.bindings_by_declaration.get(id(params[0]))
    result = _http_single_function_result(callback)
    if (
        not isinstance(binding, _Binding)
        or binding.kind != "parameter"
        or binding.scope_id != id(callback)
        or not isinstance(result, dict)
        or result.get("type") != "BinaryExpression"
        or result.get("operator") != ">"
    ):
        return False
    left = result.get("left")
    right = result.get("right")
    reference = left.get("object") if isinstance(left, dict) else None
    if (
        _http_member_name(left) != "length"
        or not _http_binding_reference(reference, binding, analyzer)
        or not isinstance(right, dict)
        or right.get("type") != "Literal"
        or type(right.get("value")) is not int
        or right.get("value") != 0
    ):
        return False
    return _http_validate_exact_binding_reads(binding, {id(reference)}, analyzer)


def _http_exact_regex_replace_call(
    call: Any,
    *,
    owner: Any,
    pattern: str,
    replacement: str,
) -> bool:
    callee = call.get("callee") if isinstance(call, dict) else None
    arguments = call.get("arguments") if isinstance(call, dict) else None
    regex = arguments[0] if type(arguments) is list and len(arguments) == 2 else None
    replacement_node = arguments[1] if type(arguments) is list and len(arguments) == 2 else None
    regex_descriptor = regex.get("regex") if isinstance(regex, dict) else None
    return bool(
        isinstance(call, dict)
        and call.get("type") == "CallExpression"
        and _http_optional_estree_false_or_null(call, "optional")
        and _http_member_name(callee) == "replace"
        and isinstance(callee, dict)
        and callee.get("object") is owner
        and isinstance(regex, dict)
        and regex.get("type") == "Literal"
        and regex.get("value") is None
        and isinstance(regex_descriptor, dict)
        and regex_descriptor.get("pattern") == pattern
        and regex_descriptor.get("flags") == "g"
        and isinstance(replacement_node, dict)
        and replacement_node.get("type") == "Literal"
        and replacement_node.get("value") == replacement
    )


def _http_normalizer_companion_method(
    function: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    params = function.get("params")
    parameter = params[0] if type(params) is list and len(params) == 1 else None
    binding = (
        analyzer.bindings_by_declaration.get(id(parameter))
        if isinstance(parameter, dict)
        else None
    )
    body = function.get("body")
    statements = body.get("body") if isinstance(body, dict) else None
    return_statement = (
        statements[0] if type(statements) is list and len(statements) == 1 else None
    )
    outer_call = (
        return_statement.get("argument")
        if isinstance(return_statement, dict)
        else None
    )
    outer_callee = outer_call.get("callee") if isinstance(outer_call, dict) else None
    outer_assignment = (
        outer_callee.get("object") if isinstance(outer_callee, dict) else None
    )
    outer_left = (
        outer_assignment.get("left") if isinstance(outer_assignment, dict) else None
    )
    middle_call = (
        outer_assignment.get("right") if isinstance(outer_assignment, dict) else None
    )
    middle_callee = middle_call.get("callee") if isinstance(middle_call, dict) else None
    middle_assignment = (
        middle_callee.get("object") if isinstance(middle_callee, dict) else None
    )
    middle_left = (
        middle_assignment.get("left") if isinstance(middle_assignment, dict) else None
    )
    inner_call = (
        middle_assignment.get("right") if isinstance(middle_assignment, dict) else None
    )
    inner_callee = inner_call.get("callee") if isinstance(inner_call, dict) else None
    inner_owner = inner_callee.get("object") if isinstance(inner_callee, dict) else None
    if (
        function.get("type") != "FunctionExpression"
        or function.get("async") is not False
        or function.get("generator") is not False
        or id(function) in analyzer.dynamic_scope_hazard_owners
        or not isinstance(parameter, dict)
        or parameter.get("type") != "Identifier"
        or not isinstance(binding, _Binding)
        or binding.kind != "parameter"
        or binding.scope_id != id(function)
        or not isinstance(body, dict)
        or body.get("type") != "BlockStatement"
        or not isinstance(return_statement, dict)
        or return_statement.get("type") != "ReturnStatement"
        or not isinstance(outer_assignment, dict)
        or outer_assignment.get("type") != "AssignmentExpression"
        or outer_assignment.get("operator") != "="
        or not isinstance(middle_assignment, dict)
        or middle_assignment.get("type") != "AssignmentExpression"
        or middle_assignment.get("operator") != "="
        or not _http_binding_reference(inner_owner, binding, analyzer)
        or not _http_exact_regex_replace_call(
            inner_call,
            owner=inner_owner,
            pattern=r":\/",
            replacement="://",
        )
        or not _http_exact_regex_replace_call(
            middle_call,
            owner=middle_assignment,
            pattern=r"([^:\s])\/+",
            replacement="$1/",
        )
        or not _http_exact_regex_replace_call(
            outer_call,
            owner=outer_assignment,
            pattern=r"\/(\?|#)",
            replacement="$1",
        )
    ):
        return False
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer._binding_has_member_write(binding, occurrences):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    _http_spend(analyzer, max(1, len(occurrences)))
    declaration = analyzer._binding_declaration_identifier(binding)
    return analyzer._lexical_occurrences_equal(
        occurrences,
        (
            (declaration, "declaration"),
            (inner_owner, "read"),
            (middle_left, "write"),
            (outer_left, "write"),
        ),
    )


def _http_actual_normalizer_method(
    function: dict[str, Any],
    rest: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    body = function.get("body")
    statements = body.get("body") if isinstance(body, dict) else None
    declaration = statements[0] if type(statements) is list and len(statements) == 2 else None
    return_statement = statements[1] if type(statements) is list and len(statements) == 2 else None
    declarations = declaration.get("declarations") if isinstance(declaration, dict) else None
    declarator = declarations[0] if type(declarations) is list and len(declarations) == 1 else None
    local_identifier = declarator.get("id") if isinstance(declarator, dict) else None
    initializer = declarator.get("init") if isinstance(declarator, dict) else None
    local_binding = (
        analyzer._binding_at(local_identifier.get("name"), local_identifier)
        if isinstance(local_identifier, dict)
        else None
    )
    join_callee = initializer.get("callee") if isinstance(initializer, dict) else None
    join_arguments = initializer.get("arguments") if isinstance(initializer, dict) else None
    slice_call = join_callee.get("object") if isinstance(join_callee, dict) else None
    slice_arguments = slice_call.get("arguments") if isinstance(slice_call, dict) else None
    call_callee = slice_call.get("callee") if isinstance(slice_call, dict) else None
    slice_member = call_callee.get("object") if isinstance(call_callee, dict) else None
    array_receiver = slice_member.get("object") if isinstance(slice_member, dict) else None
    filter_call = slice_arguments[0] if type(slice_arguments) is list and len(slice_arguments) == 2 else None
    filter_callee = filter_call.get("callee") if isinstance(filter_call, dict) else None
    filter_arguments = filter_call.get("arguments") if isinstance(filter_call, dict) else None
    rest_reference = filter_callee.get("object") if isinstance(filter_callee, dict) else None
    return_call = (
        return_statement.get("argument")
        if isinstance(return_statement, dict)
        else None
    )
    return_callee = return_call.get("callee") if isinstance(return_call, dict) else None
    return_arguments = return_call.get("arguments") if isinstance(return_call, dict) else None
    class_reference = return_callee.get("object") if isinstance(return_callee, dict) else None
    local_reference = return_arguments[0] if type(return_arguments) is list and len(return_arguments) == 1 else None
    method_edge = analyzer._parent_edge(function)
    method = method_edge.parent if method_edge is not None else None
    body_edge = analyzer._parent_edge(method) if isinstance(method, dict) else None
    class_body = body_edge.parent if body_edge is not None else None
    class_edge = analyzer._parent_edge(class_body) if isinstance(class_body, dict) else None
    class_node = class_edge.parent if class_edge is not None else None
    class_binding = (
        analyzer.binding_by_reference.get(id(class_reference))
        if isinstance(class_reference, dict)
        else None
    )
    helper_name = _http_member_name(return_callee)
    elements = class_body.get("body") if isinstance(class_body, dict) else None
    if (
        id(function) in analyzer.dynamic_scope_hazard_owners
        or not isinstance(body, dict)
        or body.get("type") != "BlockStatement"
        or type(statements) is not list
        or len(statements) != 2
        or not isinstance(declaration, dict)
        or declaration.get("type") != "VariableDeclaration"
        or declaration.get("kind") != "const"
        or not isinstance(declarator, dict)
        or declarator.get("type") != "VariableDeclarator"
        or not isinstance(local_identifier, dict)
        or local_identifier.get("type") != "Identifier"
        or not isinstance(local_binding, _Binding)
        or local_binding.kind != "variable"
        or local_binding.scope_id != id(body)
        or local_binding.value is not initializer
        or analyzer._binding_declaration_identifier(local_binding) is not local_identifier
        or not isinstance(initializer, dict)
        or initializer.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(initializer, "optional")
        or _http_member_name(join_callee) != "join"
        or type(join_arguments) is not list
        or len(join_arguments) != 1
        or not isinstance(join_arguments[0], dict)
        or join_arguments[0].get("type") != "Literal"
        or join_arguments[0].get("value") != "/"
        or not isinstance(slice_call, dict)
        or slice_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(slice_call, "optional")
        or _http_member_name(call_callee) != "call"
        or _http_member_name(slice_member) != "slice"
        or not isinstance(array_receiver, dict)
        or array_receiver.get("type") != "ArrayExpression"
        or array_receiver.get("elements") != []
        or type(slice_arguments) is not list
        or len(slice_arguments) != 2
        or not isinstance(slice_arguments[1], dict)
        or slice_arguments[1].get("type") != "Literal"
        or type(slice_arguments[1].get("value")) is not int
        or slice_arguments[1].get("value") != 0
        or not isinstance(filter_call, dict)
        or filter_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(filter_call, "optional")
        or _http_member_name(filter_callee) != "filter"
        or type(filter_arguments) is not list
        or len(filter_arguments) != 1
        or not _http_binding_reference(rest_reference, rest, analyzer)
        or not _http_filter_callback(filter_arguments[0], analyzer)
        or not isinstance(return_statement, dict)
        or return_statement.get("type") != "ReturnStatement"
        or not isinstance(return_call, dict)
        or return_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(return_call, "optional")
        or not isinstance(helper_name, str)
        or not helper_name
        or not _http_binding_reference(local_reference, local_binding, analyzer)
        or method_edge is None
        or method_edge.field != "value"
        or not isinstance(method, dict)
        or method.get("type") != "MethodDefinition"
        or method.get("value") is not function
        or method.get("static") is not True
        or body_edge is None
        or body_edge.field != "body"
        or not isinstance(class_body, dict)
        or class_body.get("type") != "ClassBody"
        or class_body.get("body") is not elements
        or class_edge is None
        or class_edge.field != "body"
        or not isinstance(class_node, dict)
        or class_node.get("type") != "ClassDeclaration"
        or class_node.get("body") is not class_body
        or not isinstance(class_binding, _Binding)
        or class_binding.kind != "class"
        or class_binding.value is not class_node
        or type(elements) is not list
    ):
        return False
    _http_spend(analyzer, max(1, len(elements)))
    helpers = [
        element
        for element in elements
        if isinstance(element, dict)
        and element.get("type") == "MethodDefinition"
        and element.get("computed") is False
        and element.get("static") is True
        and element.get("kind") == "method"
        and _safe_property_name(element.get("key")) == helper_name
    ]
    helper_function = helpers[0].get("value") if len(helpers) == 1 else None
    if (
        not isinstance(helper_function, dict)
        or helper_function is function
        or not _http_normalizer_companion_method(helper_function, analyzer)
        or not _http_validate_exact_binding_reads(
            rest,
            {id(rest_reference)},
            analyzer,
        )
        or not _http_validate_exact_binding_reads(
            local_binding,
            {id(local_reference)},
            analyzer,
        )
    ):
        return False
    return True


def _http_normalizer_method(
    function: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    rest = _http_rest_binding(function, analyzer)
    result = _http_single_function_result(function)
    if rest is None:
        return False
    if result is None:
        return _http_actual_normalizer_method(function, rest, analyzer)
    if not isinstance(result, dict) or result.get("type") != "CallExpression":
        return False
    join_callee = result.get("callee")
    if _http_member_name(join_callee) != "join":
        return False
    join_arguments = result.get("arguments")
    if (
        type(join_arguments) is not list
        or len(join_arguments) != 1
        or not isinstance(join_arguments[0], dict)
        or join_arguments[0].get("type") != "Literal"
        or join_arguments[0].get("value") != "/"
    ):
        return False
    filter_call = join_callee.get("object") if isinstance(join_callee, dict) else None
    if not isinstance(filter_call, dict) or filter_call.get("type") != "CallExpression":
        return False
    filter_callee = filter_call.get("callee")
    if _http_member_name(filter_callee) != "filter":
        return False
    filter_arguments = filter_call.get("arguments")
    if type(filter_arguments) is not list or len(filter_arguments) != 1:
        return False
    receiver = filter_callee.get("object") if isinstance(filter_callee, dict) else None
    rest_reference: dict[str, Any] | None = None
    if _http_binding_reference(receiver, rest, analyzer):
        rest_reference = receiver
    elif isinstance(receiver, dict) and receiver.get("type") == "ArrayExpression":
        elements = receiver.get("elements")
        if type(elements) is list and len(elements) == 1:
            spread = elements[0]
            candidate = spread.get("argument") if isinstance(spread, dict) else None
            if (
                isinstance(spread, dict)
                and spread.get("type") == "SpreadElement"
                and _http_binding_reference(candidate, rest, analyzer)
            ):
                rest_reference = candidate
    if (
        rest_reference is None
        or not _http_filter_callback(filter_arguments[0], analyzer)
        or not _http_validate_exact_binding_reads(
            rest,
            {id(rest_reference)},
            analyzer,
        )
    ):
        return False
    return True


def _http_this_member_name(node: Any) -> str | None:
    if _http_member_name(node) is None or not isinstance(node, dict):
        return None
    owner = node.get("object")
    return (
        _http_member_name(node)
        if isinstance(owner, dict) and owner.get("type") == "ThisExpression"
        else None
    )


def _http_parameter_identifier(
    parameter: Any,
    analyzer: _SemanticEvidenceAnalyzer,
) -> dict[str, Any] | None:
    if not isinstance(parameter, dict):
        return None
    if parameter.get("type") == "Identifier":
        return parameter
    if parameter.get("type") == "AssignmentPattern":
        left = parameter.get("left")
        right = parameter.get("right")
        if not isinstance(left, dict) or left.get("type") != "Identifier":
            return None
        if isinstance(right, dict) and right.get("type") in {
            "Literal",
            "ArrayExpression",
            "ObjectExpression",
            "UnaryExpression",
        }:
            return left
        callee = right.get("callee") if isinstance(right, dict) else None
        writes = tuple(analyzer.identifier_writes.get("URLSearchParams", ()))
        _http_spend(analyzer, max(1, len(writes)))
        if (
            isinstance(right, dict)
            and right.get("type") == "NewExpression"
            and _http_optional_estree_false_or_null(right, "optional")
            and right.get("arguments") == []
            and _http_identifier_name(callee) == "URLSearchParams"
            and analyzer.binding_by_reference.get(id(callee)) is None
            and analyzer._binding_at("URLSearchParams", callee) is None
            and not writes
            and analyzer._execution_owner(callee)
            not in analyzer.dynamic_scope_hazard_owners
        ):
            return left
    return None


def _http_constructor_method_slot(
    function: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> str | None:
    params = function.get("params")
    body = function.get("body")
    statements = body.get("body") if isinstance(body, dict) else None
    if (
        type(params) is not list
        or len(params) != 9
        or type(statements) is not list
        or len(statements) != 1
        or not isinstance(statements[0], dict)
        or statements[0].get("type") != "ExpressionStatement"
    ):
        return None
    expression = statements[0].get("expression")
    assignments = expression.get("expressions") if isinstance(expression, dict) else None
    if (
        not isinstance(expression, dict)
        or expression.get("type") != "SequenceExpression"
        or type(assignments) is not list
        or len(assignments) != 9
    ):
        return None
    slot_names: list[str] = []
    for parameter, assignment in zip(params, assignments, strict=True):
        identifier = _http_parameter_identifier(parameter, analyzer)
        binding = (
            analyzer.bindings_by_declaration.get(id(identifier))
            if isinstance(identifier, dict)
            else None
        )
        left = assignment.get("left") if isinstance(assignment, dict) else None
        right = assignment.get("right") if isinstance(assignment, dict) else None
        slot_name = _http_this_member_name(left)
        if (
            not isinstance(binding, _Binding)
            or binding.kind != "parameter"
            or binding.scope_id != id(function)
            or not isinstance(assignment, dict)
            or assignment.get("type") != "AssignmentExpression"
            or assignment.get("operator") != "="
            or not isinstance(slot_name, str)
            or (
                _safe_is_credential_name(slot_name)
                and slot_name.lstrip("_").lower() != "cookies"
            )
            or not _http_binding_reference(right, binding, analyzer)
            or not _http_validate_exact_binding_reads(binding, {id(right)}, analyzer)
        ):
            return None
        slot_names.append(slot_name)
    if len(set(slot_names)) != 9:
        return None
    semantic_slots = {
        slot_name.lstrip("_").replace("-", "").lower(): slot_name
        for slot_name in slot_names
    }
    method_slots = [
        raw_name for normalized, raw_name in semantic_slots.items() if normalized == "method"
    ]
    url_slots = [raw_name for normalized, raw_name in semantic_slots.items() if normalized == "url"]
    if len(method_slots) != 1 or len(url_slots) != 1:
        return None
    return method_slots[0]


def _http_throw_error_statement(statement: Any) -> bool:
    if isinstance(statement, dict) and statement.get("type") == "BlockStatement":
        statements = statement.get("body")
        statement = (
            statements[0]
            if type(statements) is list and len(statements) == 1
            else None
        )
    argument = statement.get("argument") if isinstance(statement, dict) else None
    callee = argument.get("callee") if isinstance(argument, dict) else None
    return bool(
        isinstance(statement, dict)
        and statement.get("type") == "ThrowStatement"
        and isinstance(argument, dict)
        and argument.get("type") == "NewExpression"
        and _http_identifier_name(callee) == "Error"
    )


def _http_instance_method_existing_guard(
    existing: Any,
    *,
    method_slot: str,
    function: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    if _http_this_member_name(existing) == method_slot:
        return True
    callee = existing.get("callee") if isinstance(existing, dict) else None
    arguments = existing.get("arguments") if isinstance(existing, dict) else None
    boolean_writes = tuple(analyzer.identifier_writes.get("Boolean", ()))
    _http_spend(analyzer, max(1, len(boolean_writes)))
    return (
        isinstance(existing, dict)
        and existing.get("type") == "CallExpression"
        and _http_optional_estree_false_or_null(existing, "optional")
        and _http_identifier_name(callee) == "Boolean"
        and analyzer.binding_by_reference.get(id(callee)) is None
        and analyzer._binding_at("Boolean", callee) is None
        and not boolean_writes
        and analyzer._execution_owner(existing) == id(function)
        and id(function) not in analyzer.dynamic_scope_hazard_owners
        and type(arguments) is list
        and len(arguments) == 1
        and _http_this_member_name(arguments[0]) == method_slot
    )


def _http_instance_method_error_guard(
    statement: Any,
    *,
    method_slot: str,
    parameter_binding: _Binding,
    function: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[bool, dict[str, Any] | None]:
    if isinstance(statement, dict) and statement.get("type") == "BlockStatement":
        statements = statement.get("body")
        statement = (
            statements[0]
            if type(statements) is list and len(statements) == 1
            else None
        )
    argument = statement.get("argument") if isinstance(statement, dict) else None
    callee = argument.get("callee") if isinstance(argument, dict) else None
    arguments = argument.get("arguments") if isinstance(argument, dict) else None
    error_writes = tuple(analyzer.identifier_writes.get("Error", ()))
    _http_spend(analyzer, max(1, len(error_writes)))
    if (
        not isinstance(statement, dict)
        or statement.get("type") != "ThrowStatement"
        or not isinstance(argument, dict)
        or argument.get("type") != "NewExpression"
        or not _http_optional_estree_false_or_null(argument, "optional")
        or _http_identifier_name(callee) != "Error"
        or analyzer.binding_by_reference.get(id(callee)) is not None
        or analyzer._binding_at("Error", callee) is not None
        or error_writes
        or analyzer._execution_owner(argument) != id(function)
        or id(function) in analyzer.dynamic_scope_hazard_owners
        or type(arguments) is not list
        or len(arguments) != 1
    ):
        return False, None
    diagnostic = arguments[0]
    if (
        isinstance(diagnostic, dict)
        and diagnostic.get("type") == "Literal"
        and type(diagnostic.get("value")) is str
        and bool(diagnostic.get("value"))
    ):
        return True, None
    suffix = diagnostic.get("right") if isinstance(diagnostic, dict) else None
    prefix = diagnostic.get("left") if isinstance(diagnostic, dict) else None
    middle_literal = prefix.get("right") if isinstance(prefix, dict) else None
    slot_prefix = prefix.get("left") if isinstance(prefix, dict) else None
    slot = slot_prefix.get("right") if isinstance(slot_prefix, dict) else None
    leading_literal = slot_prefix.get("left") if isinstance(slot_prefix, dict) else None
    if (
        not isinstance(diagnostic, dict)
        or diagnostic.get("type") != "BinaryExpression"
        or diagnostic.get("operator") != "+"
        or not isinstance(prefix, dict)
        or prefix.get("type") != "BinaryExpression"
        or prefix.get("operator") != "+"
        or not isinstance(slot_prefix, dict)
        or slot_prefix.get("type") != "BinaryExpression"
        or slot_prefix.get("operator") != "+"
        or not isinstance(leading_literal, dict)
        or leading_literal.get("type") != "Literal"
        or type(leading_literal.get("value")) is not str
        or not leading_literal.get("value")
        or _http_this_member_name(slot) != method_slot
        or not isinstance(middle_literal, dict)
        or middle_literal.get("type") != "Literal"
        or type(middle_literal.get("value")) is not str
        or not middle_literal.get("value")
        or not _http_binding_reference(suffix, parameter_binding, analyzer)
    ):
        return False, None
    return True, suffix


def _http_instance_method_shape(
    function: dict[str, Any],
    *,
    method_slot: str,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    params = function.get("params")
    parameter = params[0] if type(params) is list and len(params) == 1 else None
    binding = (
        analyzer.bindings_by_declaration.get(id(parameter))
        if isinstance(parameter, dict)
        else None
    )
    body = function.get("body")
    statements = body.get("body") if isinstance(body, dict) else None
    if (
        not isinstance(binding, _Binding)
        or binding.kind != "parameter"
        or binding.scope_id != id(function)
        or type(statements) is not list
        or len(statements) != 2
    ):
        return False
    guard, return_statement = statements
    test = guard.get("test") if isinstance(guard, dict) else None
    existing = test.get("left") if isinstance(test, dict) else None
    comparison = test.get("right") if isinstance(test, dict) else None
    compared_slot = comparison.get("left") if isinstance(comparison, dict) else None
    compared_parameter = comparison.get("right") if isinstance(comparison, dict) else None
    returned = (
        return_statement.get("argument") if isinstance(return_statement, dict) else None
    )
    expressions = returned.get("expressions") if isinstance(returned, dict) else None
    assignment = expressions[0] if type(expressions) is list and len(expressions) == 2 else None
    assignment_left = assignment.get("left") if isinstance(assignment, dict) else None
    assignment_right = assignment.get("right") if isinstance(assignment, dict) else None
    error_guard, diagnostic_parameter = _http_instance_method_error_guard(
        guard.get("consequent") if isinstance(guard, dict) else None,
        method_slot=method_slot,
        parameter_binding=binding,
        function=function,
        analyzer=analyzer,
    )
    if (
        not isinstance(guard, dict)
        or guard.get("type") != "IfStatement"
        or guard.get("alternate") is not None
        or not error_guard
        or not isinstance(test, dict)
        or test.get("type") != "LogicalExpression"
        or test.get("operator") != "&&"
        or not _http_instance_method_existing_guard(
            existing,
            method_slot=method_slot,
            function=function,
            analyzer=analyzer,
        )
        or not isinstance(comparison, dict)
        or comparison.get("type") != "BinaryExpression"
        or comparison.get("operator") != "!=="
        or _http_this_member_name(compared_slot) != method_slot
        or not _http_binding_reference(compared_parameter, binding, analyzer)
        or not isinstance(return_statement, dict)
        or return_statement.get("type") != "ReturnStatement"
        or not isinstance(returned, dict)
        or returned.get("type") != "SequenceExpression"
        or type(expressions) is not list
        or len(expressions) != 2
        or not isinstance(assignment, dict)
        or assignment.get("type") != "AssignmentExpression"
        or assignment.get("operator") != "="
        or _http_this_member_name(assignment_left) != method_slot
        or not _http_binding_reference(assignment_right, binding, analyzer)
        or not isinstance(expressions[1], dict)
        or expressions[1].get("type") != "ThisExpression"
    ):
        return False
    allowed_parameter_reads = {id(compared_parameter), id(assignment_right)}
    if diagnostic_parameter is not None:
        allowed_parameter_reads.add(id(diagnostic_parameter))
    return _http_validate_exact_binding_reads(
        binding,
        allowed_parameter_reads,
        analyzer,
    )


MAX_HTTP_CLASS_POST_SEQUENCE_EXPRESSIONS = 64
MAX_HTTP_CLASS_POST_SEQUENCE_NODES = 256
MAX_HTTP_CLASS_ADJUNCT_ARROW_NODES = 256
MAX_HTTP_CLASS_ADJUNCT_ARROW_PARAMS = 64
_HTTP_CLASS_ADJUNCT_RESERVED_KEYS = frozenset(
    {
        "__proto__",
        "prototype",
        "constructor",
        "name",
        "length",
        "caller",
        "arguments",
        "call",
        "apply",
        "bind",
        "toString",
        "valueOf",
        "then",
        "hasOwnProperty",
        "toLocaleString",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "__defineGetter__",
        "__defineSetter__",
        "__lookupGetter__",
        "__lookupSetter__",
    }
)


@dataclass(frozen=True, slots=True)
class _HttpPostClassProof:
    class_read: dict[str, Any]
    class_write: dict[str, Any]
    proof_nodes: tuple[dict[str, Any], ...] = ()
    adjunct_keys: tuple[str, ...] = ()


def _http_exact_post_class_self_write(
    candidate: Any,
    candidate_node_ids: frozenset[int],
    binding: _Binding,
    occurrences: tuple[_ExactLexicalOccurrence, ...],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    if not isinstance(candidate, dict):
        return None
    if candidate.get("type") == "LogicalExpression":
        logical = candidate
        assignment = logical.get("right")
        fallback = assignment.get("right") if isinstance(assignment, dict) else None
    elif candidate.get("type") == "AssignmentExpression":
        assignment = candidate
        logical = assignment.get("right")
        fallback = logical.get("right") if isinstance(logical, dict) else None
    else:
        return None
    read = logical.get("left") if isinstance(logical, dict) else None
    write = assignment.get("left") if isinstance(assignment, dict) else None
    write_is_exact = isinstance(write, dict) and any(
        occurrence is write and kind == "write"
        for occurrence, kind in occurrences
    )
    candidate_occurrence_ids = candidate_node_ids & {
        id(occurrence) for occurrence, _kind in occurrences
    }
    if (
        not isinstance(assignment, dict)
        or assignment.get("type") != "AssignmentExpression"
        or assignment.get("operator") != "="
        or not isinstance(logical, dict)
        or logical.get("type") != "LogicalExpression"
        or logical.get("operator") != "||"
        or not _http_binding_reference(read, binding, analyzer)
        or not write_is_exact
        or not isinstance(fallback, dict)
        or candidate_occurrence_ids != {id(read), id(write)}
    ):
        return None
    return read, write


def _http_bounded_post_class_sequence_nodes(
    expressions: list[Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[frozenset[int], ...]:
    if not (1 <= len(expressions) <= MAX_HTTP_CLASS_POST_SEQUENCE_EXPRESSIONS):
        raise _HttpAuthorityConflict
    nodes_by_expression: list[set[int]] = [set() for _item in expressions]
    pending: list[tuple[int, dict[str, Any]]] = []
    for index, expression in enumerate(expressions):
        if not isinstance(expression, dict):
            raise _HttpAuthorityConflict
        pending.append((index, expression))
    seen: set[int] = set()
    while pending:
        if len(seen) >= MAX_HTTP_CLASS_POST_SEQUENCE_NODES:
            raise _HttpAuthorityConflict
        index, node = pending.pop()
        node_id = id(node)
        if node_id in seen or not isinstance(node.get("type"), str):
            raise _HttpAuthorityConflict
        seen.add(node_id)
        nodes_by_expression[index].add(node_id)
        pending.extend(
            (index, child)
            for child, _field, _child_index in _http_ast_children(node)
        )
    _http_spend(analyzer, max(1, len(seen)))
    return tuple(frozenset(nodes) for nodes in nodes_by_expression)


def _http_adjunct_empty_object(node: Any) -> bool:
    return (
        isinstance(node, dict)
        and node.get("type") == "ObjectExpression"
        and node.get("properties") == []
    )


def _http_adjunct_factory_binding(
    identifier: Any,
    *,
    class_binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> _Binding | None:
    if not isinstance(identifier, dict) or identifier.get("type") != "Identifier":
        return None
    name = identifier.get("name")
    if not isinstance(name, str) or not name:
        return None
    binding = analyzer._binding_at(name, identifier)
    if analyzer.work_exhausted:
        raise _HttpAuthorityBudgetExhausted
    factory_id = analyzer._execution_owner(class_binding.node)
    records = analyzer.bindings.get((factory_id, name), ())
    declaration = (
        analyzer._binding_declaration_identifier(binding)
        if isinstance(binding, _Binding)
        else None
    )
    if (
        not isinstance(binding, _Binding)
        or binding.kind != "variable"
        or binding.scope_id != factory_id
        or binding.declaration_kind != "var"
        or binding.value is not None
        or binding.node.get("type") != "VariableDeclarator"
        or binding.node.get("init") is not None
        or binding.position >= class_binding.position
        or len(records) != 1
        or records[0] is not binding
        or not isinstance(declaration, dict)
        or declaration.get("type") != "Identifier"
        or analyzer._execution_owner(binding.node) != factory_id
    ):
        return None
    return binding


def _http_adjunct_exact_identifier_write(
    binding: _Binding,
    *,
    node: dict[str, Any],
    value: dict[str, Any],
    owner_id: int,
    conditional: bool,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    writes = tuple(analyzer.writes_by_binding.get(id(binding), ()))
    _http_spend(analyzer, max(1, len(writes)))
    return (
        len(writes) == 1
        and writes[0].node is node
        and writes[0].value is value
        and writes[0].owner_id == owner_id
        and writes[0].conditional is conditional
    )


def _http_adjunct_member_writes(
    binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[_MemberWrite, ...]:
    candidates = tuple(analyzer.member_writes.get(binding.name, ()))
    _http_spend(
        analyzer,
        max(1, len(candidates) * (MAX_SEMANTIC_RESOLVE_DEPTH + 2)),
    )
    records: list[_MemberWrite] = []
    for record in candidates:
        root = analyzer._member_write_root_identifier(record.node)
        if root is not None and _http_binding_reference(root, binding, analyzer):
            records.append(record)
    return tuple(records)


def _http_adjunct_arrow_params_are_exact(arrow: dict[str, Any]) -> bool:
    params = arrow.get("params")
    if type(params) is not list or len(params) > MAX_HTTP_CLASS_ADJUNCT_ARROW_PARAMS:
        return False
    names: set[str] = set()
    for parameter in params:
        identifier = (
            parameter
            if isinstance(parameter, dict) and parameter.get("type") == "Identifier"
            else parameter.get("argument")
            if isinstance(parameter, dict) and parameter.get("type") == "RestElement"
            else None
        )
        name = identifier.get("name") if isinstance(identifier, dict) else None
        if (
            not isinstance(identifier, dict)
            or identifier.get("type") != "Identifier"
            or not isinstance(name, str)
            or not name
            or name in names
        ):
            return False
        names.add(name)
    return True


def _http_adjunct_arrow_is_noninterfering(
    arrow: Any,
    *,
    protected_occurrence_ids: frozenset[int],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    if not isinstance(arrow, dict) or arrow.get("type") != "ArrowFunctionExpression":
        return False
    pending = [arrow]
    seen: set[int] = set()
    while pending:
        if len(seen) >= MAX_HTTP_CLASS_ADJUNCT_ARROW_NODES:
            return False
        node = pending.pop()
        node_id = id(node)
        node_type = node.get("type")
        if node_id in seen or not isinstance(node_type, str):
            return False
        seen.add(node_id)
        if node_id in protected_occurrence_ids:
            return False
        if node_type == "ArrowFunctionExpression":
            if (
                node.get("async") is not False
                or node.get("generator") is not False
                or not _http_adjunct_arrow_params_are_exact(node)
            ):
                return False
        elif node_type in _FUNCTION_TYPES or node_type in {
            "ClassDeclaration",
            "ClassExpression",
        }:
            return False
        if node_type in {"ThisExpression", "Super"}:
            return False
        if (
            node_type == "Identifier"
            and node.get("name") == "arguments"
            and analyzer._identifier_is_reference(node)
        ):
            return False
        if node_type == "MetaProperty":
            meta = node.get("meta")
            prop = node.get("property")
            if (
                isinstance(meta, dict)
                and meta.get("type") == "Identifier"
                and meta.get("name") == "new"
                and isinstance(prop, dict)
                and prop.get("type") == "Identifier"
                and prop.get("name") == "target"
            ):
                return False
        if node_type == "CallExpression":
            callee = node.get("callee")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "Identifier"
                and callee.get("name") == "eval"
                and analyzer.binding_by_reference.get(id(callee)) is None
            ):
                return False
        pending.extend(
            child for child, _field, _child_index in _http_ast_children(node)
        )
    _http_spend(analyzer, max(1, len(seen)))
    return True


def _http_adjunct_holder_deferred_member1_read(
    occurrence: dict[str, Any],
    *,
    holder_binding: _Binding,
    member1_name: str,
    arrow2: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    member_edge = analyzer._parent_edge(occurrence)
    member = member_edge.parent if member_edge is not None else None
    sequence_edge = analyzer._parent_edge(member) if isinstance(member, dict) else None
    sequence = sequence_edge.parent if sequence_edge is not None else None
    expressions = sequence.get("expressions") if isinstance(sequence, dict) else None
    direct_call_edge = (
        analyzer._parent_edge(sequence) if isinstance(sequence, dict) else None
    )
    direct_call = direct_call_edge.parent if direct_call_edge is not None else None
    direct_arguments = (
        direct_call.get("arguments") if isinstance(direct_call, dict) else None
    )
    direct_argument = (
        direct_arguments[0]
        if type(direct_arguments) is list and len(direct_arguments) == 1
        else None
    )
    argument_binding = (
        analyzer.binding_by_reference.get(id(direct_argument))
        if isinstance(direct_argument, dict)
        else None
    )
    outer_call_edge = (
        analyzer._parent_edge(direct_call) if isinstance(direct_call, dict) else None
    )
    outer_call = outer_call_edge.parent if outer_call_edge is not None else None
    outer_arguments = outer_call.get("arguments") if isinstance(outer_call, dict) else None
    outer_callee = outer_call.get("callee") if isinstance(outer_call, dict) else None
    outer_argument0 = (
        outer_arguments[0]
        if type(outer_arguments) is list and len(outer_arguments) == 2
        else None
    )
    inner_arrow_edge = (
        analyzer._parent_edge(outer_call) if isinstance(outer_call, dict) else None
    )
    inner_arrow = inner_arrow_edge.parent if inner_arrow_edge is not None else None
    arrow2_edge = (
        analyzer._parent_edge(inner_arrow) if isinstance(inner_arrow, dict) else None
    )
    zero = expressions[0] if type(expressions) is list and len(expressions) == 2 else None
    return (
        member_edge is not None
        and member_edge.field == "object"
        and isinstance(member, dict)
        and member.get("type") == "MemberExpression"
        and member.get("computed") is False
        and _http_optional_estree_false_or_null(member, "optional")
        and _http_member_name(member) == member1_name
        and _http_binding_reference(occurrence, holder_binding, analyzer)
        and sequence_edge is not None
        and sequence_edge.field == "expressions"
        and sequence_edge.index == 1
        and isinstance(sequence, dict)
        and sequence.get("type") == "SequenceExpression"
        and type(expressions) is list
        and len(expressions) == 2
        and expressions[1] is member
        and isinstance(zero, dict)
        and zero.get("type") == "Literal"
        and type(zero.get("value")) is int
        and zero.get("value") == 0
        and direct_call_edge is not None
        and direct_call_edge.field == "callee"
        and isinstance(direct_call, dict)
        and direct_call.get("type") == "CallExpression"
        and _http_optional_estree_false_or_null(direct_call, "optional")
        and type(direct_arguments) is list
        and len(direct_arguments) == 1
        and isinstance(direct_argument, dict)
        and direct_argument.get("type") == "Identifier"
        and isinstance(argument_binding, _Binding)
        and argument_binding.kind == "parameter"
        and outer_call_edge is not None
        and outer_call_edge.field == "arguments"
        and outer_call_edge.index == 1
        and isinstance(outer_call, dict)
        and outer_call.get("type") == "CallExpression"
        and _http_optional_estree_false_or_null(outer_call, "optional")
        and type(outer_arguments) is list
        and len(outer_arguments) == 2
        and outer_arguments[1] is direct_call
        and _http_member_name(outer_callee) is not None
        and _http_member_name(outer_argument0) is not None
        and inner_arrow_edge is not None
        and inner_arrow_edge.field == "body"
        and isinstance(inner_arrow, dict)
        and inner_arrow.get("type") == "ArrowFunctionExpression"
        and arrow2_edge is not None
        and arrow2_edge.field == "body"
        and arrow2_edge.parent is arrow2
        and argument_binding.scope_id in {id(inner_arrow), id(arrow2)}
    )


def _http_post_class_adjunct(
    class_binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> _HttpPostClassProof | None:
    class_node = class_binding.node
    block = analyzer._parent(class_node)
    statements = block.get("body") if isinstance(block, dict) else None
    if type(statements) is not list:
        return None
    indices = [index for index, statement in enumerate(statements) if statement is class_node]
    if len(indices) != 1 or indices[0] + 1 >= len(statements):
        return None
    statement = statements[indices[0] + 1]
    sequence = statement.get("expression") if isinstance(statement, dict) else None
    expressions = sequence.get("expressions") if isinstance(sequence, dict) else None
    if (
        not isinstance(statement, dict)
        or statement.get("type") != "ExpressionStatement"
        or not isinstance(sequence, dict)
        or sequence.get("type") != "SequenceExpression"
        or type(expressions) is not list
        or len(expressions) != 3
    ):
        return None
    nodes_by_expression = _http_bounded_post_class_sequence_nodes(expressions, analyzer)
    element0, element1, element2 = expressions
    logical0 = element0.get("right") if isinstance(element0, dict) else None
    class_read = logical0.get("left") if isinstance(logical0, dict) else None
    class_assignment = logical0.get("right") if isinstance(logical0, dict) else None
    class_write = (
        class_assignment.get("left") if isinstance(class_assignment, dict) else None
    )
    class_fallback = (
        class_assignment.get("right") if isinstance(class_assignment, dict) else None
    )
    class_occurrences = _http_occurrences(analyzer, class_binding)
    element0_left = element0.get("left") if isinstance(element0, dict) else None
    element0_left_is_class_write = any(
        occurrence is element0_left and kind == "write"
        for occurrence, kind in class_occurrences
    )
    if element0_left_is_class_write:
        return None
    if not _http_binding_reference(class_read, class_binding, analyzer):
        return None
    class_write_is_exact = isinstance(class_write, dict) and any(
        occurrence is class_write and kind == "write"
        for occurrence, kind in class_occurrences
    )
    if (
        not isinstance(element0, dict)
        or element0.get("type") != "AssignmentExpression"
        or element0.get("operator") != "="
        or not isinstance(element0_left, dict)
        or element0_left.get("type") != "Identifier"
        or not isinstance(logical0, dict)
        or logical0.get("type") != "LogicalExpression"
        or logical0.get("operator") != "||"
        or not isinstance(class_assignment, dict)
        or class_assignment.get("type") != "AssignmentExpression"
        or class_assignment.get("operator") != "="
        or not class_write_is_exact
        or not _http_adjunct_empty_object(class_fallback)
    ):
        raise _HttpAuthorityConflict
    class_occurrence_ids = {
        id(node) for node, kind in class_occurrences if kind != "nonref"
    }
    if (
        nodes_by_expression[0] & class_occurrence_ids
        != {id(class_read), id(class_write)}
        or nodes_by_expression[1] & class_occurrence_ids
        or nodes_by_expression[2] & class_occurrence_ids
    ):
        raise _HttpAuthorityConflict

    alias_binding = _http_adjunct_factory_binding(
        element0_left,
        class_binding=class_binding,
        analyzer=analyzer,
    )
    if alias_binding is None or alias_binding is class_binding:
        raise _HttpAuthorityConflict
    element1_left = element1.get("left") if isinstance(element1, dict) else None
    member1_name = _http_member_name(element1_left)
    holder_assignment = (
        element1_left.get("object") if isinstance(element1_left, dict) else None
    )
    holder_write = (
        holder_assignment.get("left") if isinstance(holder_assignment, dict) else None
    )
    holder_logical = (
        holder_assignment.get("right") if isinstance(holder_assignment, dict) else None
    )
    alias_guard = (
        holder_logical.get("left") if isinstance(holder_logical, dict) else None
    )
    alias_initialize = (
        holder_logical.get("right") if isinstance(holder_logical, dict) else None
    )
    alias_guard_owner = alias_guard.get("object") if isinstance(alias_guard, dict) else None
    alias_initialize_left = (
        alias_initialize.get("left") if isinstance(alias_initialize, dict) else None
    )
    alias_initialize_owner = (
        alias_initialize_left.get("object")
        if isinstance(alias_initialize_left, dict)
        else None
    )
    alias_key = _http_member_name(alias_guard)
    alias_write_key = _http_member_name(alias_initialize_left)
    alias_fallback = (
        alias_initialize.get("right") if isinstance(alias_initialize, dict) else None
    )
    arrow1 = element1.get("right") if isinstance(element1, dict) else None
    if (
        not isinstance(element1, dict)
        or element1.get("type") != "AssignmentExpression"
        or element1.get("operator") != "="
        or not isinstance(element1_left, dict)
        or element1_left.get("type") != "MemberExpression"
        or element1_left.get("computed") is not False
        or not _http_optional_estree_false_or_null(element1_left, "optional")
        or not isinstance(member1_name, str)
        or not isinstance(holder_assignment, dict)
        or holder_assignment.get("type") != "AssignmentExpression"
        or holder_assignment.get("operator") != "="
        or not isinstance(holder_write, dict)
        or holder_write.get("type") != "Identifier"
        or not isinstance(holder_logical, dict)
        or holder_logical.get("type") != "LogicalExpression"
        or holder_logical.get("operator") != "||"
        or not isinstance(alias_guard, dict)
        or alias_guard.get("type") != "MemberExpression"
        or alias_guard.get("computed") is not False
        or not _http_optional_estree_false_or_null(alias_guard, "optional")
        or not isinstance(alias_initialize, dict)
        or alias_initialize.get("type") != "AssignmentExpression"
        or alias_initialize.get("operator") != "="
        or not isinstance(alias_initialize_left, dict)
        or alias_initialize_left.get("type") != "MemberExpression"
        or alias_initialize_left.get("computed") is not False
        or not _http_optional_estree_false_or_null(alias_initialize_left, "optional")
        or not isinstance(alias_key, str)
        or alias_write_key != alias_key
        or not _http_adjunct_empty_object(alias_fallback)
        or not isinstance(arrow1, dict)
        or arrow1.get("type") != "ArrowFunctionExpression"
    ):
        raise _HttpAuthorityConflict
    if not _http_binding_reference(alias_guard_owner, alias_binding, analyzer) or not (
        _http_binding_reference(alias_initialize_owner, alias_binding, analyzer)
    ):
        raise _HttpAuthorityConflict

    holder_binding = _http_adjunct_factory_binding(
        holder_write,
        class_binding=class_binding,
        analyzer=analyzer,
    )
    element2_left = element2.get("left") if isinstance(element2, dict) else None
    holder_read = element2_left.get("object") if isinstance(element2_left, dict) else None
    member2_name = _http_member_name(element2_left)
    arrow2 = element2.get("right") if isinstance(element2, dict) else None
    if (
        holder_binding is None
        or holder_binding is class_binding
        or holder_binding is alias_binding
        or not isinstance(element2, dict)
        or element2.get("type") != "AssignmentExpression"
        or element2.get("operator") != "="
        or not isinstance(element2_left, dict)
        or element2_left.get("type") != "MemberExpression"
        or element2_left.get("computed") is not False
        or not _http_optional_estree_false_or_null(element2_left, "optional")
        or not _http_binding_reference(holder_read, holder_binding, analyzer)
        or not isinstance(member2_name, str)
        or not isinstance(arrow2, dict)
        or arrow2.get("type") != "ArrowFunctionExpression"
    ):
        raise _HttpAuthorityConflict

    keys = (alias_key, member1_name, member2_name)
    if (
        len(set(keys)) != 3
        or any(
            not key
            or key in _HTTP_CLASS_ADJUNCT_RESERVED_KEYS
            or _safe_is_credential_name(key)
            for key in keys
        )
    ):
        raise _HttpAuthorityConflict
    alias_occurrences = _http_occurrences(analyzer, alias_binding)
    holder_occurrences = _http_occurrences(analyzer, holder_binding)
    alias_declaration = analyzer._binding_declaration_identifier(alias_binding)
    holder_declaration = analyzer._binding_declaration_identifier(holder_binding)
    holder_deferred_reads = tuple(
        node
        for node, kind in holder_occurrences
        if kind == "read" and node is not holder_read
    )
    if len(holder_deferred_reads) > 1 or (
        holder_deferred_reads
        and not _http_adjunct_holder_deferred_member1_read(
            holder_deferred_reads[0],
            holder_binding=holder_binding,
            member1_name=member1_name,
            arrow2=arrow2,
            analyzer=analyzer,
        )
    ):
        raise _HttpAuthorityConflict
    holder_deferred_read = holder_deferred_reads[0] if holder_deferred_reads else None
    holder_allowed_occurrences = (
        (holder_declaration, "declaration"),
        (holder_write, "write"),
        (holder_read, "read"),
    ) + (
        ((holder_deferred_read, "read"),)
        if holder_deferred_read is not None
        else ()
    )
    if (
        not isinstance(alias_declaration, dict)
        or not isinstance(holder_declaration, dict)
        or not analyzer._lexical_occurrences_equal(
            alias_occurrences,
            (
                (alias_declaration, "declaration"),
                (element0_left, "write"),
                (alias_guard_owner, "read"),
                (alias_initialize_owner, "read"),
            ),
        )
        or not analyzer._lexical_occurrences_equal(
            holder_occurrences,
            holder_allowed_occurrences,
        )
    ):
        raise _HttpAuthorityConflict
    factory_id = analyzer._execution_owner(class_binding.node)
    if (
        not _http_adjunct_exact_identifier_write(
            class_binding,
            node=class_write,
            value=class_fallback,
            owner_id=factory_id,
            conditional=True,
            analyzer=analyzer,
        )
        or not _http_adjunct_exact_identifier_write(
            alias_binding,
            node=element0_left,
            value=logical0,
            owner_id=factory_id,
            conditional=False,
            analyzer=analyzer,
        )
        or not _http_adjunct_exact_identifier_write(
            holder_binding,
            node=holder_write,
            value=holder_logical,
            owner_id=factory_id,
            conditional=False,
            analyzer=analyzer,
        )
    ):
        raise _HttpAuthorityConflict

    alias_member_writes = _http_adjunct_member_writes(alias_binding, analyzer)
    if (
        len(alias_member_writes) != 1
        or alias_member_writes[0].node is not alias_initialize_left
        or alias_member_writes[0].path != (alias_key,)
        or alias_member_writes[0].value is not alias_fallback
        or alias_member_writes[0].owner_id != factory_id
        or alias_member_writes[0].conditional is not True
    ):
        raise _HttpAuthorityConflict
    holder_member_writes = _http_adjunct_member_writes(holder_binding, analyzer)
    allowed_holder_member_nodes = {id(element1_left), id(element2_left)}
    if any(id(record.node) not in allowed_holder_member_nodes for record in holder_member_writes):
        raise _HttpAuthorityConflict
    holder_records_by_node = {id(record.node): record for record in holder_member_writes}
    if len(holder_records_by_node) != len(holder_member_writes):
        raise _HttpAuthorityConflict
    indexed_member2 = holder_records_by_node.get(id(element2_left))
    indexed_member1 = holder_records_by_node.get(id(element1_left))
    if (
        indexed_member2 is None
        or indexed_member2.path != (member2_name,)
        or indexed_member2.value is not arrow2
        or indexed_member2.owner_id != factory_id
        or indexed_member2.conditional is not False
        or (
            indexed_member1 is not None
            and (
                indexed_member1.path != (member1_name,)
                or indexed_member1.value is not arrow1
                or indexed_member1.owner_id != factory_id
                or indexed_member1.conditional is not False
            )
        )
        or {id(element1_left), *holder_records_by_node} != allowed_holder_member_nodes
    ):
        raise _HttpAuthorityConflict
    factory_effects = tuple(analyzer.effect_nodes_by_owner.get(factory_id, ()))
    _http_spend(analyzer, max(1, len(factory_effects)))
    if not any(effect is element1 for effect in factory_effects):
        raise _HttpAuthorityConflict

    protected_occurrence_ids = frozenset(
        id(node)
        for occurrence_set in (
            class_occurrences,
            alias_occurrences,
            holder_occurrences,
        )
        for node, kind in occurrence_set
        if kind != "nonref" and node is not holder_deferred_read
    )
    if not _http_adjunct_arrow_is_noninterfering(
        arrow1,
        protected_occurrence_ids=protected_occurrence_ids,
        analyzer=analyzer,
    ) or not _http_adjunct_arrow_is_noninterfering(
        arrow2,
        protected_occurrence_ids=protected_occurrence_ids,
        analyzer=analyzer,
    ):
        raise _HttpAuthorityConflict
    return _HttpPostClassProof(
        class_read=class_read,
        class_write=class_write,
        proof_nodes=(element0, element1, element2),
        adjunct_keys=keys,
    )


def _http_post_class_self_write(
    binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    class_node = binding.node
    block = analyzer._parent(class_node)
    statements = block.get("body") if isinstance(block, dict) else None
    if type(statements) is not list:
        return None
    indices = [index for index, statement in enumerate(statements) if statement is class_node]
    if len(indices) != 1 or indices[0] + 1 >= len(statements):
        return None
    statement = statements[indices[0] + 1]
    expression = statement.get("expression") if isinstance(statement, dict) else None
    if not isinstance(statement, dict) or statement.get("type") != "ExpressionStatement":
        return None
    occurrences = _http_occurrences(analyzer, binding)
    sequence_expressions = (
        expression.get("expressions")
        if isinstance(expression, dict) and expression.get("type") == "SequenceExpression"
        else None
    )
    expressions = sequence_expressions if type(sequence_expressions) is list else [expression]
    nodes_by_expression = _http_bounded_post_class_sequence_nodes(
        expressions,
        analyzer,
    )
    matches: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
    for index, candidate in enumerate(expressions):
        matched = _http_exact_post_class_self_write(
            candidate,
            nodes_by_expression[index],
            binding,
            occurrences,
            analyzer,
        )
        if matched is not None:
            matches.append((index, *matched))
    occurrence_ids = {id(occurrence) for occurrence, _kind in occurrences}
    if len(matches) != 1:
        if any(nodes & occurrence_ids for nodes in nodes_by_expression):
            raise _HttpAuthorityConflict
        return None
    match_index, read, write = matches[0]
    if nodes_by_expression[match_index] & occurrence_ids != {id(read), id(write)}:
        raise _HttpAuthorityConflict
    if any(
        index != match_index and nodes & occurrence_ids
        for index, nodes in enumerate(nodes_by_expression)
    ):
        raise _HttpAuthorityConflict
    return read, write


def _http_post_class_proof(
    binding: _Binding,
    analyzer: _SemanticEvidenceAnalyzer,
) -> _HttpPostClassProof | None:
    adjunct = _http_post_class_adjunct(binding, analyzer)
    if adjunct is not None:
        return adjunct
    self_write = _http_post_class_self_write(binding, analyzer)
    if self_write is None:
        return None
    class_read, class_write = self_write
    return _HttpPostClassProof(class_read=class_read, class_write=class_write)


def _http_extra_class_read_is_static_internal_call(
    occurrence: dict[str, Any],
    *,
    methods: dict[tuple[bool, str], tuple[dict[str, Any], dict[str, Any]]],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    static_method_by_owner = {
        id(function): element
        for (static, _name), (element, function) in methods.items()
        if static
        and element.get("kind") == "method"
        and element.get("computed") is False
        and element.get("static") is True
        and element.get("value") is function
    }
    if analyzer._execution_owner(occurrence) not in static_method_by_owner:
        return False
    edge = analyzer._parent_edge(occurrence)
    if edge is None:
        return False
    parent = edge.parent
    if (
        parent.get("type") == "NewExpression"
        and edge.field == "callee"
        and _http_optional_estree_false_or_null(parent, "optional")
    ):
        return True
    if (
        parent.get("type") != "MemberExpression"
        or edge.field != "object"
        or parent.get("computed") is not False
        or not _http_optional_estree_false_or_null(parent, "optional")
    ):
        return False
    member_name = _http_member_name(parent)
    if member_name is None or (True, member_name) not in methods:
        return False
    call_edge = analyzer._parent_edge(parent)
    call = call_edge.parent if call_edge is not None else None
    return (
        call_edge is not None
        and call_edge.field == "callee"
        and isinstance(call, dict)
        and call.get("type") == "CallExpression"
        and _http_optional_estree_false_or_null(call, "optional")
    )


MAX_HTTP_INTERNAL_DISPATCH_DIAGNOSTIC_NODES = 16


def _http_exact_direct_this_member(node: Any, name: str) -> bool:
    return bool(
        isinstance(node, dict)
        and node.get("type") == "MemberExpression"
        and node.get("computed") is False
        and _http_optional_estree_false_or_null(node, "optional")
        and _http_member_name(node) == name
        and isinstance(node.get("object"), dict)
        and node["object"].get("type") == "ThisExpression"
    )


def _http_internal_dispatch_error_diagnostic(
    node: Any,
    *,
    slot_name: str,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    _http_spend(analyzer, MAX_HTTP_INTERNAL_DISPATCH_DIAGNOSTIC_NODES)
    pending = [node]
    seen: set[int] = set()
    string_literals = 0
    slot_reads = 0
    while pending:
        if len(seen) >= MAX_HTTP_INTERNAL_DISPATCH_DIAGNOSTIC_NODES:
            return False
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            return False
        seen.add(id(current))
        if _http_exact_direct_this_member(current, slot_name):
            slot_reads += 1
            continue
        if current.get("type") == "Literal":
            value = current.get("value")
            if type(value) is not str or not value:
                return False
            string_literals += 1
            continue
        if current.get("type") != "BinaryExpression" or current.get("operator") != "+":
            return False
        left = current.get("left")
        right = current.get("right")
        if not isinstance(left, dict) or not isinstance(right, dict):
            return False
        pending.extend((right, left))
    return string_literals >= 1 and slot_reads == 1


def _http_extra_class_read_is_internal_instance_dispatch(
    occurrence: dict[str, Any],
    *,
    class_binding: _Binding,
    methods: dict[tuple[bool, str], tuple[dict[str, Any], dict[str, Any]]],
    normalizer_name: str,
    normalizer_record: tuple[dict[str, Any], dict[str, Any]],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    _http_spend(analyzer, 64)
    class_node = class_binding.node
    class_body = class_node.get("body") if isinstance(class_node, dict) else None
    elements = class_body.get("body") if isinstance(class_body, dict) else None
    target_record = methods.get((True, normalizer_name))
    dispatch_record = methods.get((False, normalizer_name))
    owner_element = (
        elements[10] if type(elements) is list and len(elements) == 27 else None
    )
    owner_function = (
        owner_element.get("value") if isinstance(owner_element, dict) else None
    )
    owner_name = _safe_property_name(
        owner_element.get("key") if isinstance(owner_element, dict) else None
    )
    owner_record = methods.get((False, owner_name or ""))
    target_element = target_record[0] if target_record is not None else None
    target_function = target_record[1] if target_record is not None else None
    dispatch_element = dispatch_record[0] if dispatch_record is not None else None
    dispatch_function = dispatch_record[1] if dispatch_record is not None else None
    if (
        class_binding.kind != "class"
        or not isinstance(class_node, dict)
        or class_node.get("type") != "ClassDeclaration"
        or not isinstance(class_body, dict)
        or class_body.get("type") != "ClassBody"
        or type(elements) is not list
        or len(elements) != 27
        or target_record is not normalizer_record
        or not isinstance(normalizer_name, str)
        or not normalizer_name
        or target_element is not elements[1]
        or not isinstance(target_element, dict)
        or target_element.get("type") != "MethodDefinition"
        or target_element.get("computed") is not False
        or target_element.get("static") is not True
        or target_element.get("kind") != "method"
        or target_element.get("value") is not target_function
        or not isinstance(target_function, dict)
        or target_function.get("type") != "FunctionExpression"
        or dispatch_record is None
        or dispatch_element is not elements[13]
        or not isinstance(dispatch_element, dict)
        or dispatch_element.get("type") != "MethodDefinition"
        or dispatch_element.get("computed") is not False
        or dispatch_element.get("static") is not False
        or dispatch_element.get("kind") != "method"
        or dispatch_element.get("value") is not dispatch_function
        or not isinstance(dispatch_function, dict)
        or dispatch_function.get("type") != "FunctionExpression"
        or owner_record is None
        or owner_record[0] is not owner_element
        or owner_record[1] is not owner_function
        or not isinstance(owner_element, dict)
        or owner_element.get("type") != "MethodDefinition"
        or owner_element.get("computed") is not False
        or owner_element.get("static") is not False
        or owner_element.get("kind") != "method"
        or owner_element.get("value") is not owner_function
        or not isinstance(owner_name, str)
        or not owner_name
        or owner_name == normalizer_name
        or not isinstance(owner_function, dict)
        or owner_function.get("type") != "FunctionExpression"
        or owner_function.get("id") is not None
        or not _http_optional_estree_false_or_null(owner_function, "async")
        or not _http_optional_estree_false_or_null(owner_function, "generator")
        or id(owner_function) in analyzer.dynamic_scope_hazard_owners
        or dispatch_function.get("id") is not None
        or not _http_optional_estree_false_or_null(dispatch_function, "async")
        or not _http_optional_estree_false_or_null(dispatch_function, "generator")
        or id(dispatch_function) in analyzer.dynamic_scope_hazard_owners
    ):
        return False

    owner_rest = _http_rest_binding(owner_function, analyzer)
    owner_body = owner_function.get("body")
    owner_statements = owner_body.get("body") if isinstance(owner_body, dict) else None
    guard = owner_statements[0] if type(owner_statements) is list and len(owner_statements) == 2 else None
    owner_return = owner_statements[1] if type(owner_statements) is list and len(owner_statements) == 2 else None
    guard_test = guard.get("test") if isinstance(guard, dict) else None
    expected_literal = guard_test.get("left") if isinstance(guard_test, dict) else None
    guarded_slot = guard_test.get("right") if isinstance(guard_test, dict) else None
    slot_name = _http_member_name(guarded_slot)
    throw_statement = guard.get("consequent") if isinstance(guard, dict) else None
    error = throw_statement.get("argument") if isinstance(throw_statement, dict) else None
    error_callee = error.get("callee") if isinstance(error, dict) else None
    error_arguments = error.get("arguments") if isinstance(error, dict) else None
    error_writes = tuple(analyzer.identifier_writes.get("Error", ()))
    _http_spend(analyzer, max(1, len(error_writes)))
    owner_result = owner_return.get("argument") if isinstance(owner_return, dict) else None
    owner_callee = owner_result.get("callee") if isinstance(owner_result, dict) else None
    owner_arguments = owner_result.get("arguments") if isinstance(owner_result, dict) else None
    owner_target_call = owner_arguments[0] if type(owner_arguments) is list and len(owner_arguments) == 1 else None
    owner_target_callee = owner_target_call.get("callee") if isinstance(owner_target_call, dict) else None
    owner_class_reference = owner_target_callee.get("object") if isinstance(owner_target_callee, dict) else None
    owner_target_arguments = owner_target_call.get("arguments") if isinstance(owner_target_call, dict) else None
    owner_spread = owner_target_arguments[0] if type(owner_target_arguments) is list and len(owner_target_arguments) == 1 else None
    owner_rest_reference = owner_spread.get("argument") if isinstance(owner_spread, dict) else None
    if (
        owner_rest is None
        or not isinstance(owner_body, dict)
        or owner_body.get("type") != "BlockStatement"
        or type(owner_statements) is not list
        or owner_statements != [guard, owner_return]
        or not isinstance(guard, dict)
        or guard.get("type") != "IfStatement"
        or guard.get("alternate") is not None
        or not isinstance(guard_test, dict)
        or guard_test.get("type") != "BinaryExpression"
        or guard_test.get("operator") != "!=="
        or not isinstance(expected_literal, dict)
        or expected_literal.get("type") != "Literal"
        or type(expected_literal.get("value")) is not str
        or not isinstance(slot_name, str)
        or not slot_name
        or not _http_exact_direct_this_member(guarded_slot, slot_name)
        or not isinstance(throw_statement, dict)
        or throw_statement.get("type") != "ThrowStatement"
        or not isinstance(error, dict)
        or error.get("type") != "NewExpression"
        or not _http_optional_estree_false_or_null(error, "optional")
        or _http_identifier_name(error_callee) != "Error"
        or analyzer.binding_by_reference.get(id(error_callee)) is not None
        or analyzer._binding_at("Error", error_callee) is not None
        or error_writes
        or analyzer._execution_owner(error) != id(owner_function)
        or type(error_arguments) is not list
        or len(error_arguments) != 1
        or not _http_internal_dispatch_error_diagnostic(error_arguments[0], slot_name=slot_name, analyzer=analyzer)
        or not isinstance(owner_return, dict)
        or owner_return.get("type") != "ReturnStatement"
        or not isinstance(owner_result, dict)
        or owner_result.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(owner_result, "optional")
        or not isinstance(owner_callee, dict)
        or owner_callee.get("type") != "MemberExpression"
        or owner_callee.get("computed") is not False
        or not _http_optional_estree_false_or_null(owner_callee, "optional")
        or _http_member_name(owner_callee) != normalizer_name
        or not isinstance(owner_callee.get("object"), dict)
        or owner_callee["object"].get("type") != "ThisExpression"
        or type(owner_arguments) is not list
        or owner_arguments != [owner_target_call]
        or not isinstance(owner_target_call, dict)
        or owner_target_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(owner_target_call, "optional")
        or not isinstance(owner_target_callee, dict)
        or owner_target_callee.get("type") != "MemberExpression"
        or owner_target_callee.get("computed") is not False
        or not _http_optional_estree_false_or_null(owner_target_callee, "optional")
        or _http_member_name(owner_target_callee) != normalizer_name
        or not _http_binding_reference(owner_class_reference, class_binding, analyzer)
        or not isinstance(owner_spread, dict)
        or owner_spread.get("type") != "SpreadElement"
        or not _http_binding_reference(owner_rest_reference, owner_rest, analyzer)
        or not _http_validate_exact_binding_reads(owner_rest, {id(owner_rest_reference)}, analyzer)
    ):
        return False

    dispatch_params = dispatch_function.get("params")
    dispatch_parameter = dispatch_params[0] if type(dispatch_params) is list and len(dispatch_params) == 1 else None
    dispatch_binding = analyzer.bindings_by_declaration.get(id(dispatch_parameter)) if isinstance(dispatch_parameter, dict) else None
    dispatch_result = _http_single_function_result(dispatch_function)
    dispatch_expressions = dispatch_result.get("expressions") if isinstance(dispatch_result, dict) else None
    assignment = dispatch_expressions[0] if type(dispatch_expressions) is list and len(dispatch_expressions) == 2 else None
    assignment_left = assignment.get("left") if isinstance(assignment, dict) else None
    dispatch_call = assignment.get("right") if isinstance(assignment, dict) else None
    dispatch_callee = dispatch_call.get("callee") if isinstance(dispatch_call, dict) else None
    dispatch_class_reference = dispatch_callee.get("object") if isinstance(dispatch_callee, dict) else None
    dispatch_arguments = dispatch_call.get("arguments") if isinstance(dispatch_call, dict) else None
    existing_slot = dispatch_arguments[0] if type(dispatch_arguments) is list and len(dispatch_arguments) == 2 else None
    dispatch_parameter_reference = dispatch_arguments[1] if type(dispatch_arguments) is list and len(dispatch_arguments) == 2 else None
    if (
        type(dispatch_params) is not list
        or len(dispatch_params) != 1
        or not isinstance(dispatch_parameter, dict)
        or dispatch_parameter.get("type") != "Identifier"
        or not isinstance(dispatch_binding, _Binding)
        or dispatch_binding.kind != "parameter"
        or dispatch_binding.scope_id != id(dispatch_function)
        or not isinstance(dispatch_result, dict)
        or dispatch_result.get("type") != "SequenceExpression"
        or type(dispatch_expressions) is not list
        or len(dispatch_expressions) != 2
        or not isinstance(assignment, dict)
        or assignment.get("type") != "AssignmentExpression"
        or assignment.get("operator") != "="
        or not _http_exact_direct_this_member(assignment_left, slot_name)
        or not isinstance(dispatch_call, dict)
        or dispatch_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(dispatch_call, "optional")
        or not isinstance(dispatch_callee, dict)
        or dispatch_callee.get("type") != "MemberExpression"
        or dispatch_callee.get("computed") is not False
        or not _http_optional_estree_false_or_null(dispatch_callee, "optional")
        or _http_member_name(dispatch_callee) != normalizer_name
        or not _http_binding_reference(dispatch_class_reference, class_binding, analyzer)
        or type(dispatch_arguments) is not list
        or len(dispatch_arguments) != 2
        or not _http_exact_direct_this_member(existing_slot, slot_name)
        or not _http_binding_reference(dispatch_parameter_reference, dispatch_binding, analyzer)
        or not isinstance(dispatch_expressions[1], dict)
        or dispatch_expressions[1].get("type") != "ThisExpression"
        or not _http_validate_exact_binding_reads(dispatch_binding, {id(dispatch_parameter_reference)}, analyzer)
    ):
        return False

    occurrences = _http_occurrences(analyzer, class_binding)
    _http_spend(analyzer, max(1, len(occurrences) * 2))
    for function, expected_reference in (
        (owner_function, owner_class_reference),
        (dispatch_function, dispatch_class_reference),
    ):
        function_range = analyzer._node_source_range(function)
        if function_range is None:
            return False
        contained: list[_ExactLexicalOccurrence] = []
        for node, kind in occurrences:
            node_range = analyzer._node_source_range(node)
            if node_range is None:
                return False
            if function_range[0] <= node_range[0] < node_range[1] <= function_range[1]:
                contained.append((node, kind))
        if len(contained) != 1 or contained[0] != (expected_reference, "read"):
            return False
    return (
        occurrence is owner_class_reference or occurrence is dispatch_class_reference
    ) and _http_binding_reference(occurrence, class_binding, analyzer)

MAX_HTTP_ENCODED_SELF_NORMALIZATION_NODES = 20


def _http_extra_class_read_is_encoded_self_normalization(
    occurrence: dict[str, Any],
    *,
    class_binding: _Binding,
    methods: dict[tuple[bool, str], tuple[dict[str, Any], dict[str, Any]]],
    normalizer_name: str,
    normalizer_record: tuple[dict[str, Any], dict[str, Any]],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    _http_spend(analyzer, 48)
    class_node = class_binding.node
    class_body = class_node.get("body") if isinstance(class_node, dict) else None
    elements = class_body.get("body") if isinstance(class_body, dict) else None
    owner_element = (
        elements[14] if type(elements) is list and len(elements) == 27 else None
    )
    owner_function = (
        owner_element.get("value") if isinstance(owner_element, dict) else None
    )
    owner_name = _safe_property_name(
        owner_element.get("key") if isinstance(owner_element, dict) else None
    )
    owner_record = methods.get((False, owner_name or ""))
    dispatch_record = methods.get((False, normalizer_name))
    dispatch_element = dispatch_record[0] if dispatch_record is not None else None
    dispatch_function = dispatch_record[1] if dispatch_record is not None else None
    if (
        class_binding.kind != "class"
        or not isinstance(class_node, dict)
        or class_node.get("type") != "ClassDeclaration"
        or not isinstance(class_body, dict)
        or class_body.get("type") != "ClassBody"
        or type(elements) is not list
        or len(elements) != 27
        or methods.get((True, normalizer_name)) is not normalizer_record
        or normalizer_record[0] is not elements[1]
        or owner_record is None
        or owner_record[0] is not owner_element
        or owner_record[1] is not owner_function
        or not isinstance(owner_element, dict)
        or owner_element.get("type") != "MethodDefinition"
        or owner_element.get("computed") is not False
        or owner_element.get("static") is not False
        or owner_element.get("kind") != "method"
        or owner_element.get("value") is not owner_function
        or not isinstance(owner_name, str)
        or not owner_name
        or owner_name == normalizer_name
        or methods.get((True, owner_name)) is not None
        or not isinstance(owner_function, dict)
        or owner_function.get("type") != "FunctionExpression"
        or owner_function.get("id") is not None
        or not _http_optional_estree_false_or_null(owner_function, "async")
        or not _http_optional_estree_false_or_null(owner_function, "generator")
        or id(owner_function) in analyzer.dynamic_scope_hazard_owners
        or analyzer._execution_owner(occurrence) != id(owner_function)
        or not _http_binding_reference(occurrence, class_binding, analyzer)
        or dispatch_record is None
        or dispatch_element is not elements[13]
        or not isinstance(dispatch_function, dict)
    ):
        return False

    dispatch_result = _http_single_function_result(dispatch_function)
    dispatch_expressions = (
        dispatch_result.get("expressions")
        if isinstance(dispatch_result, dict)
        else None
    )
    dispatch_assignment = (
        dispatch_expressions[0]
        if type(dispatch_expressions) is list and len(dispatch_expressions) == 2
        else None
    )
    dispatch_left = (
        dispatch_assignment.get("left")
        if isinstance(dispatch_assignment, dict)
        else None
    )
    slot_name = _http_member_name(dispatch_left)
    dispatch_call = (
        dispatch_assignment.get("right")
        if isinstance(dispatch_assignment, dict)
        else None
    )
    dispatch_callee = (
        dispatch_call.get("callee") if isinstance(dispatch_call, dict) else None
    )
    dispatch_class_reference = (
        dispatch_callee.get("object")
        if isinstance(dispatch_callee, dict)
        else None
    )
    if (
        not isinstance(slot_name, str)
        or not slot_name
        or owner_name == slot_name
        or not _http_extra_class_read_is_internal_instance_dispatch(
            dispatch_class_reference,
            class_binding=class_binding,
            methods=methods,
            normalizer_name=normalizer_name,
            normalizer_record=normalizer_record,
            analyzer=analyzer,
        )
    ):
        return False

    params = owner_function.get("params")
    parameter = params[0] if type(params) is list and len(params) == 1 else None
    parameter_binding = (
        analyzer.bindings_by_declaration.get(id(parameter))
        if isinstance(parameter, dict)
        else None
    )
    result = _http_single_function_result(owner_function)
    expressions = result.get("expressions") if isinstance(result, dict) else None
    assignment = (
        expressions[0]
        if type(expressions) is list and len(expressions) == 2
        else None
    )
    assignment_left = assignment.get("left") if isinstance(assignment, dict) else None
    normalizer_call = assignment.get("right") if isinstance(assignment, dict) else None
    normalizer_callee = (
        normalizer_call.get("callee")
        if isinstance(normalizer_call, dict)
        else None
    )
    class_reference = (
        normalizer_callee.get("object")
        if isinstance(normalizer_callee, dict)
        else None
    )
    normalizer_arguments = (
        normalizer_call.get("arguments")
        if isinstance(normalizer_call, dict)
        else None
    )
    existing_slot = (
        normalizer_arguments[0]
        if type(normalizer_arguments) is list and len(normalizer_arguments) == 2
        else None
    )
    encoder_call = (
        normalizer_arguments[1]
        if type(normalizer_arguments) is list and len(normalizer_arguments) == 2
        else None
    )
    encoder_callee = (
        encoder_call.get("callee") if isinstance(encoder_call, dict) else None
    )
    encoder_arguments = (
        encoder_call.get("arguments") if isinstance(encoder_call, dict) else None
    )
    parameter_reference = (
        encoder_arguments[0]
        if type(encoder_arguments) is list and len(encoder_arguments) == 1
        else None
    )
    encoder_writes = tuple(analyzer.identifier_writes.get("encodeURIComponent", ()))
    _http_spend(analyzer, max(1, len(encoder_writes)))
    if (
        type(params) is not list
        or len(params) != 1
        or not isinstance(parameter, dict)
        or parameter.get("type") != "Identifier"
        or not isinstance(parameter_binding, _Binding)
        or parameter_binding.kind != "parameter"
        or parameter_binding.scope_id != id(owner_function)
        or len(
            analyzer.bindings.get(
                (id(owner_function), parameter_binding.name),
                (),
            )
        )
        != 1
        or not isinstance(result, dict)
        or result.get("type") != "SequenceExpression"
        or type(expressions) is not list
        or len(expressions) != 2
        or not isinstance(assignment, dict)
        or assignment.get("type") != "AssignmentExpression"
        or assignment.get("operator") != "="
        or not _http_exact_direct_this_member(assignment_left, slot_name)
        or not isinstance(normalizer_call, dict)
        or normalizer_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(normalizer_call, "optional")
        or not isinstance(normalizer_callee, dict)
        or normalizer_callee.get("type") != "MemberExpression"
        or normalizer_callee.get("computed") is not False
        or not _http_optional_estree_false_or_null(normalizer_callee, "optional")
        or _http_member_name(normalizer_callee) != normalizer_name
        or class_reference is not occurrence
        or type(normalizer_arguments) is not list
        or len(normalizer_arguments) != 2
        or not _http_exact_direct_this_member(existing_slot, slot_name)
        or not isinstance(encoder_call, dict)
        or encoder_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(encoder_call, "optional")
        or _http_identifier_name(encoder_callee) != "encodeURIComponent"
        or analyzer.binding_by_reference.get(id(encoder_callee)) is not None
        or analyzer._binding_at("encodeURIComponent", encoder_callee) is not None
        or encoder_writes
        or analyzer._execution_owner(encoder_call) != id(owner_function)
        or type(encoder_arguments) is not list
        or len(encoder_arguments) != 1
        or not _http_binding_reference(
            parameter_reference,
            parameter_binding,
            analyzer,
        )
        or not isinstance(expressions[1], dict)
        or expressions[1].get("type") != "ThisExpression"
        or not _http_validate_exact_binding_reads(
            parameter_binding,
            {id(parameter_reference)},
            analyzer,
        )
    ):
        return False

    occurrences = _http_occurrences(analyzer, class_binding)
    function_range = analyzer._node_source_range(owner_function)
    _http_spend(analyzer, max(1, len(occurrences)))
    if function_range is None:
        return False
    contained: list[_ExactLexicalOccurrence] = []
    for node, kind in occurrences:
        node_range = analyzer._node_source_range(node)
        if node_range is None:
            return False
        if function_range[0] <= node_range[0] < node_range[1] <= function_range[1]:
            contained.append((node, kind))
    if contained != [(occurrence, "read")]:
        return False

    _http_spend(analyzer, MAX_HTTP_ENCODED_SELF_NORMALIZATION_NODES)
    pending = [owner_function]
    seen: set[int] = set()
    node_types: list[str] = []
    while pending:
        if len(seen) >= MAX_HTTP_ENCODED_SELF_NORMALIZATION_NODES:
            return False
        node = pending.pop()
        if id(node) in seen or not isinstance(node.get("type"), str):
            return False
        seen.add(id(node))
        node_types.append(node["type"])
        pending.extend(
            child for child, _field, _index in _http_ast_children(node)
        )
    return (
        len(seen) == MAX_HTTP_ENCODED_SELF_NORMALIZATION_NODES
        and node_types.count("CallExpression") == 2
        and node_types.count("AssignmentExpression") == 1
        and node_types.count("UpdateExpression") == 0
        and node_types.count("ReturnStatement") == 1
        and node_types.count("SequenceExpression") == 1
        and node_types.count("ThisExpression") == 3
    )


def _http_exact_static_padding_wrapper_method(
    target_name: str,
    target_record: tuple[dict[str, Any], dict[str, Any]],
    *,
    class_binding: _Binding,
    url_name: str,
    authoritative_static_names: frozenset[str],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    element, function = target_record
    rest = _http_rest_binding(function, analyzer)
    result = _http_single_function_result(function)
    callee = result.get("callee") if isinstance(result, dict) else None
    method_arguments = result.get("arguments") if isinstance(result, dict) else None
    method_literal = (
        method_arguments[0]
        if type(method_arguments) is list and len(method_arguments) == 1
        else None
    )
    method_value = (
        method_literal.get("value") if isinstance(method_literal, dict) else None
    )
    url_call = callee.get("object") if isinstance(callee, dict) else None
    url_callee = url_call.get("callee") if isinstance(url_call, dict) else None
    class_reference = (
        url_callee.get("object") if isinstance(url_callee, dict) else None
    )
    if (
        target_name in authoritative_static_names
        or target_name in _HTTP_CLASS_ADJUNCT_RESERVED_KEYS
        or _safe_is_credential_name(target_name)
        or element.get("type") != "MethodDefinition"
        or element.get("computed") is not False
        or element.get("static") is not True
        or element.get("kind") != "method"
        or element.get("value") is not function
        or function.get("type") != "FunctionExpression"
        or function.get("id") is not None
        or not _http_optional_estree_false_or_null(function, "async")
        or not _http_optional_estree_false_or_null(function, "generator")
        or rest is None
        or not isinstance(result, dict)
        or result.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(result, "optional")
        or _http_member_name(callee) != "method"
        or type(method_arguments) is not list
        or len(method_arguments) != 1
        or not isinstance(method_literal, dict)
        or method_literal.get("type") != "Literal"
        or type(method_value) is not str
        or not method_value
        or len(method_value) > 16
        or not method_value.isascii()
        or not method_value.isalpha()
        or method_value != method_value.upper()
        or method_value in {verb.value for verb in HttpMethod}
        or not isinstance(url_call, dict)
        or url_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(url_call, "optional")
        or _http_member_name(url_callee) != url_name
        or not _http_binding_reference(class_reference, class_binding, analyzer)
    ):
        return False
    rest_reference = _http_exact_spread_call(url_call, rest, analyzer)
    if rest_reference is None or not _http_validate_exact_binding_reads(
        rest,
        {id(rest_reference)},
        analyzer,
    ):
        return False
    function_range = analyzer._node_source_range(function)
    occurrences = _http_occurrences(analyzer, class_binding)
    _http_spend(analyzer, max(1, len(occurrences)))
    if function_range is None:
        return False
    contained: list[_ExactLexicalOccurrence] = []
    for node, kind in occurrences:
        node_range = analyzer._node_source_range(node)
        if node_range is None:
            return False
        if function_range[0] <= node_range[0] < node_range[1] <= function_range[1]:
            contained.append((node, kind))
    return contained == [(class_reference, "read")]


def _http_extra_class_read_is_foreign_static_wrapper(
    occurrence: dict[str, Any],
    *,
    class_binding: _Binding,
    methods: dict[tuple[bool, str], tuple[dict[str, Any], dict[str, Any]]],
    url_name: str,
    authoritative_static_names: frozenset[str],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    # Reserve the complete fixed owner-ancestry proof before following parent relations.
    _http_spend(analyzer, 12)
    member_edge = analyzer._parent_edge(occurrence)
    member = member_edge.parent if member_edge is not None else None
    target_name = _http_member_name(member)
    target_record = methods.get((True, target_name or ""))
    target_call_edge = analyzer._parent_edge(member) if isinstance(member, dict) else None
    target_call = target_call_edge.parent if target_call_edge is not None else None
    target_arguments = (
        target_call.get("arguments") if isinstance(target_call, dict) else None
    )
    spread = (
        target_arguments[0]
        if type(target_arguments) is list and len(target_arguments) == 1
        else None
    )
    spread_argument = spread.get("argument") if isinstance(spread, dict) else None
    terminal_edge = (
        analyzer._parent_edge(target_call) if isinstance(target_call, dict) else None
    )
    terminal_member = terminal_edge.parent if terminal_edge is not None else None
    terminal_name = _http_member_name(terminal_member)
    terminal_record = methods.get((False, terminal_name or ""))
    terminal_call_edge = (
        analyzer._parent_edge(terminal_member)
        if isinstance(terminal_member, dict)
        else None
    )
    terminal_call = terminal_call_edge.parent if terminal_call_edge is not None else None
    terminal_arguments = (
        terminal_call.get("arguments") if isinstance(terminal_call, dict) else None
    )
    return_edge = (
        analyzer._parent_edge(terminal_call) if isinstance(terminal_call, dict) else None
    )
    return_statement = return_edge.parent if return_edge is not None else None
    block_edge = (
        analyzer._parent_edge(return_statement)
        if isinstance(return_statement, dict)
        else None
    )
    block = block_edge.parent if block_edge is not None else None
    block_body = block.get("body") if isinstance(block, dict) else None
    function_edge = analyzer._parent_edge(block) if isinstance(block, dict) else None
    function = function_edge.parent if function_edge is not None else None
    params = function.get("params") if isinstance(function, dict) else None
    rest = params[0] if type(params) is list and len(params) == 1 else None
    rest_identifier = rest.get("argument") if isinstance(rest, dict) else None
    method_edge = analyzer._parent_edge(function) if isinstance(function, dict) else None
    foreign_method = method_edge.parent if method_edge is not None else None
    foreign_name = _safe_property_name(
        foreign_method.get("key") if isinstance(foreign_method, dict) else None
    )
    body_edge = (
        analyzer._parent_edge(foreign_method)
        if isinstance(foreign_method, dict)
        else None
    )
    foreign_body = body_edge.parent if body_edge is not None else None
    class_edge = (
        analyzer._parent_edge(foreign_body) if isinstance(foreign_body, dict) else None
    )
    foreign_class = class_edge.parent if class_edge is not None else None
    class_body = class_binding.node.get("body")
    class_elements = class_body.get("body") if isinstance(class_body, dict) else None
    core_target = target_name in {"get", "post", "put"}
    padding_target = bool(
        not core_target
        and isinstance(target_name, str)
        and target_record is not None
        and terminal_record is not None
        and type(class_elements) is list
        and len(class_elements) == 27
        and terminal_record[0] is class_elements[26]
        and _http_exact_static_padding_wrapper_method(
            target_name,
            target_record,
            class_binding=class_binding,
            url_name=url_name,
            authoritative_static_names=authoritative_static_names,
            analyzer=analyzer,
        )
    )
    if (
        member_edge is None
        or member_edge.field != "object"
        or not isinstance(member, dict)
        or member.get("type") != "MemberExpression"
        or member.get("computed") is not False
        or not _http_optional_estree_false_or_null(member, "optional")
        or not (core_target or padding_target)
        or target_record is None
        or target_call_edge is None
        or target_call_edge.field != "callee"
        or not isinstance(target_call, dict)
        or target_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(target_call, "optional")
        or type(target_arguments) is not list
        or len(target_arguments) != 1
        or not isinstance(spread, dict)
        or spread.get("type") != "SpreadElement"
        or terminal_edge is None
        or terminal_edge.field != "object"
        or not isinstance(terminal_member, dict)
        or terminal_member.get("type") != "MemberExpression"
        or terminal_member.get("computed") is not False
        or not _http_optional_estree_false_or_null(terminal_member, "optional")
        or not isinstance(terminal_name, str)
        or not terminal_name
        or terminal_name in {"constructor", "method"}
        or terminal_record is None
        or terminal_record[0].get("kind") != "method"
        or terminal_record[0].get("static") is not False
        or terminal_call_edge is None
        or terminal_call_edge.field != "callee"
        or not isinstance(terminal_call, dict)
        or terminal_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(terminal_call, "optional")
        or terminal_arguments != []
        or return_edge is None
        or return_edge.field != "argument"
        or not isinstance(return_statement, dict)
        or return_statement.get("type") != "ReturnStatement"
        or return_statement.get("argument") is not terminal_call
        or block_edge is None
        or block_edge.field != "body"
        or block_edge.index != 0
        or not isinstance(block, dict)
        or block.get("type") != "BlockStatement"
        or block_body != [return_statement]
        or function_edge is None
        or function_edge.field != "body"
        or not isinstance(function, dict)
        or function.get("type") != "FunctionExpression"
        or function.get("id") is not None
        or not _http_optional_estree_false_or_null(function, "async")
        or not _http_optional_estree_false_or_null(function, "generator")
        or type(params) is not list
        or len(params) != 1
        or not isinstance(rest, dict)
        or rest.get("type") != "RestElement"
        or not isinstance(rest_identifier, dict)
        or rest_identifier.get("type") != "Identifier"
        or method_edge is None
        or method_edge.field != "value"
        or not isinstance(foreign_method, dict)
        or foreign_method.get("type") != "MethodDefinition"
        or foreign_method.get("computed") is not False
        or foreign_method.get("static") is not True
        or foreign_method.get("kind") != "method"
        or foreign_method.get("value") is not function
        or foreign_name != target_name
        or body_edge is None
        or body_edge.field != "body"
        or not isinstance(foreign_body, dict)
        or foreign_body.get("type") != "ClassBody"
        or class_edge is None
        or class_edge.field != "body"
        or not isinstance(foreign_class, dict)
        or foreign_class.get("type") != "ClassDeclaration"
        or foreign_class is class_binding.node
        or foreign_class.get("superClass") is not None
        or analyzer._execution_owner(occurrence) != id(function)
        or not _http_binding_reference(occurrence, class_binding, analyzer)
    ):
        return False

    rest_binding = analyzer.bindings_by_declaration.get(id(rest_identifier))
    foreign_binding = analyzer.bindings_by_declaration.get(id(foreign_class))
    if (
        not isinstance(rest_binding, _Binding)
        or rest_binding.kind != "parameter"
        or rest_binding.scope_id != id(function)
        or not _http_binding_reference(spread_argument, rest_binding, analyzer)
        or not _http_validate_exact_binding_reads(
            rest_binding,
            {id(spread_argument)},
            analyzer,
        )
        or not isinstance(foreign_binding, _Binding)
        or foreign_binding.kind != "class"
        or foreign_binding.node is not foreign_class
    ):
        return False

    function_range = analyzer._node_source_range(function)
    class_occurrences = _http_occurrences(analyzer, class_binding)
    _http_spend(analyzer, max(1, len(class_occurrences)))
    if function_range is None:
        return False
    contained: list[_ExactLexicalOccurrence] = []
    for node, kind in class_occurrences:
        node_range = analyzer._node_source_range(node)
        if node_range is None:
            return False
        if function_range[0] <= node_range[0] < node_range[1] <= function_range[1]:
            contained.append((node, kind))
    return contained == [(occurrence, "read")]


def _http_extra_class_read_is_adjunct_deferred_call(
    occurrence: dict[str, Any],
    *,
    class_binding: _Binding,
    adjunct_keys: tuple[str, ...],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    if len(adjunct_keys) != 3:
        return False
    # Reserve the complete fixed ancestry proof before following any parent relation.
    _http_spend(analyzer, 16)
    alias_key, _member1_key, member2_key = adjunct_keys
    first_edge = analyzer._parent_edge(occurrence)
    first_member = first_edge.parent if first_edge is not None else None
    second_edge = (
        analyzer._parent_edge(first_member) if isinstance(first_member, dict) else None
    )
    second_member = second_edge.parent if second_edge is not None else None
    call_edge = (
        analyzer._parent_edge(second_member) if isinstance(second_member, dict) else None
    )
    call = call_edge.parent if call_edge is not None else None
    conditional_edge = analyzer._parent_edge(call) if isinstance(call, dict) else None
    conditional = conditional_edge.parent if conditional_edge is not None else None
    property_edge = (
        analyzer._parent_edge(conditional) if isinstance(conditional, dict) else None
    )
    property_node = property_edge.parent if property_edge is not None else None
    object_edge = (
        analyzer._parent_edge(property_node) if isinstance(property_node, dict) else None
    )
    object_node = object_edge.parent if object_edge is not None else None
    owner_edge = (
        analyzer._parent_edge(object_node) if isinstance(object_node, dict) else None
    )
    owner = owner_edge.parent if owner_edge is not None else None
    mapper_edge = analyzer._parent_edge(owner) if isinstance(owner, dict) else None
    mapper_call = mapper_edge.parent if mapper_edge is not None else None
    return_edge = (
        analyzer._parent_edge(mapper_call) if isinstance(mapper_call, dict) else None
    )
    return_statement = return_edge.parent if return_edge is not None else None
    block_edge = (
        analyzer._parent_edge(return_statement)
        if isinstance(return_statement, dict)
        else None
    )
    block = block_edge.parent if block_edge is not None else None
    function_edge = analyzer._parent_edge(block) if isinstance(block, dict) else None
    deferred_function = function_edge.parent if function_edge is not None else None
    assignment_edge = (
        analyzer._parent_edge(deferred_function)
        if isinstance(deferred_function, dict)
        else None
    )
    assignment = assignment_edge.parent if assignment_edge is not None else None

    call_arguments = call.get("arguments") if isinstance(call, dict) else None
    conditional_test = (
        conditional.get("test") if isinstance(conditional, dict) else None
    )
    conditional_alternate = (
        conditional.get("alternate") if isinstance(conditional, dict) else None
    )
    properties = object_node.get("properties") if isinstance(object_node, dict) else None
    spread = properties[0] if type(properties) is list and len(properties) == 2 else None
    owner_params = owner.get("params") if isinstance(owner, dict) else None
    owner_parameter = (
        owner_params[0] if type(owner_params) is list and len(owner_params) == 1 else None
    )
    mapper_arguments = (
        mapper_call.get("arguments") if isinstance(mapper_call, dict) else None
    )
    mapper_callee = mapper_call.get("callee") if isinstance(mapper_call, dict) else None
    mapper_receiver = (
        mapper_callee.get("object") if isinstance(mapper_callee, dict) else None
    )
    mapper_name = _http_member_name(mapper_callee)
    block_body = block.get("body") if isinstance(block, dict) else None
    function_params = (
        deferred_function.get("params") if isinstance(deferred_function, dict) else None
    )
    function_parameter = (
        function_params[0]
        if type(function_params) is list and len(function_params) == 1
        else None
    )
    assignment_left = assignment.get("left") if isinstance(assignment, dict) else None
    assignment_owner = (
        assignment_left.get("object") if isinstance(assignment_left, dict) else None
    )
    result_key = _safe_property_name(
        property_node.get("key") if isinstance(property_node, dict) else None
    )
    test_name = _http_member_name(conditional_test)
    second_argument = (
        call_arguments[1]
        if type(call_arguments) is list and len(call_arguments) == 2
        else None
    )
    second_argument_owner = (
        second_argument.get("object") if isinstance(second_argument, dict) else None
    )
    second_argument_name = _http_member_name(second_argument)
    if (
        first_edge is None
        or first_edge.field != "object"
        or not isinstance(first_member, dict)
        or first_member.get("type") != "MemberExpression"
        or first_member.get("computed") is not False
        or not _http_optional_estree_false_or_null(first_member, "optional")
        or _http_member_name(first_member) != alias_key
        or second_edge is None
        or second_edge.field != "object"
        or not isinstance(second_member, dict)
        or second_member.get("type") != "MemberExpression"
        or second_member.get("computed") is not False
        or not _http_optional_estree_false_or_null(second_member, "optional")
        or _http_member_name(second_member) != member2_key
        or call_edge is None
        or call_edge.field != "callee"
        or not isinstance(call, dict)
        or call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(call, "optional")
        or type(call_arguments) is not list
        or len(call_arguments) != 2
        or conditional_edge is None
        or conditional_edge.field != "consequent"
        or not isinstance(conditional, dict)
        or conditional.get("type") != "ConditionalExpression"
        or conditional.get("consequent") is not call
        or property_edge is None
        or property_edge.field != "value"
        or not isinstance(property_node, dict)
        or property_node.get("type") != "Property"
        or property_node.get("kind") != "init"
        or property_node.get("computed") is not False
        or not _http_optional_estree_false_or_null(property_node, "method")
        or not _http_optional_estree_false_or_null(property_node, "shorthand")
        or not isinstance(result_key, str)
        or not result_key
        or result_key in _HTTP_CLASS_ADJUNCT_RESERVED_KEYS
        or _safe_is_credential_name(result_key)
        or object_edge is None
        or object_edge.field != "properties"
        or object_edge.index != 1
        or not isinstance(object_node, dict)
        or object_node.get("type") != "ObjectExpression"
        or type(properties) is not list
        or len(properties) != 2
        or properties[1] is not property_node
        or not isinstance(spread, dict)
        or spread.get("type") != "SpreadElement"
        or owner_edge is None
        or owner_edge.field != "body"
        or not isinstance(owner, dict)
        or owner.get("type") != "ArrowFunctionExpression"
        or not _http_optional_estree_false_or_null(owner, "async")
        or not _http_optional_estree_false_or_null(owner, "generator")
        or owner.get("expression") is not True
        or type(owner_params) is not list
        or len(owner_params) != 1
        or not isinstance(owner_parameter, dict)
        or owner_parameter.get("type") != "Identifier"
        or owner.get("body") is not object_node
        or mapper_edge is None
        or mapper_edge.field != "arguments"
        or mapper_edge.index != 0
        or not isinstance(mapper_call, dict)
        or mapper_call.get("type") != "CallExpression"
        or not _http_optional_estree_false_or_null(mapper_call, "optional")
        or type(mapper_arguments) is not list
        or mapper_arguments != [owner]
        or not isinstance(mapper_callee, dict)
        or mapper_callee.get("type") != "MemberExpression"
        or mapper_callee.get("computed") is not False
        or not _http_optional_estree_false_or_null(mapper_callee, "optional")
        or not isinstance(mapper_name, str)
        or not mapper_name
        or mapper_name in _HTTP_CLASS_ADJUNCT_RESERVED_KEYS
        or _safe_is_credential_name(mapper_name)
        or not isinstance(mapper_receiver, dict)
        or mapper_receiver.get("type") != "Identifier"
        or not isinstance(analyzer.binding_by_reference.get(id(mapper_receiver)), _Binding)
        or return_edge is None
        or return_edge.field != "argument"
        or not isinstance(return_statement, dict)
        or return_statement.get("type") != "ReturnStatement"
        or return_statement.get("argument") is not mapper_call
        or block_edge is None
        or block_edge.field != "body"
        or block_edge.index != 0
        or not isinstance(block, dict)
        or block.get("type") != "BlockStatement"
        or type(block_body) is not list
        or block_body != [return_statement]
        or function_edge is None
        or function_edge.field != "body"
        or not isinstance(deferred_function, dict)
        or deferred_function.get("type") != "FunctionExpression"
        or deferred_function.get("id") is not None
        or not _http_optional_estree_false_or_null(deferred_function, "async")
        or not _http_optional_estree_false_or_null(deferred_function, "generator")
        or type(function_params) is not list
        or len(function_params) != 1
        or not isinstance(function_parameter, dict)
        or function_parameter.get("type") != "Identifier"
        or deferred_function.get("body") is not block
        or assignment_edge is None
        or assignment_edge.field != "right"
        or not isinstance(assignment, dict)
        or assignment.get("type") != "AssignmentExpression"
        or assignment.get("operator") != "="
        or assignment.get("right") is not deferred_function
        or not isinstance(assignment_left, dict)
        or assignment_left.get("type") != "MemberExpression"
        or assignment_left.get("computed") is not False
        or not _http_optional_estree_false_or_null(assignment_left, "optional")
        or _http_member_name(assignment_left) is None
        or not isinstance(assignment_owner, dict)
        or assignment_owner.get("type") != "Identifier"
        or not isinstance(analyzer.binding_by_reference.get(id(assignment_owner)), _Binding)
        or analyzer._execution_owner(occurrence) != id(owner)
        or not _http_binding_reference(occurrence, class_binding, analyzer)
    ):
        return False

    owner_binding = analyzer.bindings_by_declaration.get(id(owner_parameter))
    function_binding = analyzer.bindings_by_declaration.get(id(function_parameter))
    test_owner = (
        conditional_test.get("object") if isinstance(conditional_test, dict) else None
    )
    if (
        not isinstance(owner_binding, _Binding)
        or owner_binding.kind != "parameter"
        or owner_binding.scope_id != id(owner)
        or not isinstance(function_binding, _Binding)
        or function_binding.kind != "parameter"
        or function_binding.scope_id != id(deferred_function)
        or not isinstance(test_name, str)
        or not test_name
        or test_name != second_argument_name
        or test_name in _HTTP_CLASS_ADJUNCT_RESERVED_KEYS
        or _safe_is_credential_name(test_name)
        or not _http_binding_reference(spread.get("argument"), owner_binding, analyzer)
        or not _http_binding_reference(test_owner, owner_binding, analyzer)
        or not _http_binding_reference(second_argument_owner, owner_binding, analyzer)
        or not _http_binding_reference(call_arguments[0], function_binding, analyzer)
        or not _http_binding_reference(conditional_alternate, function_binding, analyzer)
        or not _http_validate_exact_binding_reads(
            owner_binding,
            {
                id(spread.get("argument")),
                id(test_owner),
                id(second_argument_owner),
            },
            analyzer,
        )
        or not _http_validate_exact_binding_reads(
            function_binding,
            {id(call_arguments[0]), id(conditional_alternate)},
            analyzer,
        )
    ):
        return False

    deferred_range = analyzer._node_source_range(deferred_function)
    class_occurrences = _http_occurrences(analyzer, class_binding)
    _http_spend(analyzer, max(1, len(class_occurrences)))
    if deferred_range is None:
        return False
    contained: list[_ExactLexicalOccurrence] = []
    for node, kind in class_occurrences:
        node_range = analyzer._node_source_range(node)
        if node_range is None:
            return False
        if deferred_range[0] <= node_range[0] < node_range[1] <= deferred_range[1]:
            contained.append((node, kind))
    return contained == [(occurrence, "read")]


def _http_class_fact(
    exported: _HttpExportedClass,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[tuple[HttpMethod, ...], tuple[dict[str, Any], ...]] | None:
    binding = exported.class_binding
    class_node = binding.node
    body = class_node.get("body")
    elements = body.get("body") if isinstance(body, dict) else None
    if (
        class_node.get("type") != "ClassDeclaration"
        or class_node.get("superClass") is not None
        or type(elements) is not list
        or len(elements) != 27
    ):
        return None
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer._binding_has_member_write(binding, occurrences):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    post_class = _http_post_class_proof(binding, analyzer)
    if post_class is None:
        return None
    post_class_read = post_class.class_read
    post_class_write = post_class.class_write
    class_read_ids = {
        id(occurrence)
        for occurrence, kind in occurrences
        if kind == "read"
    }
    getter_reference = exported.getter.get("body")
    if id(getter_reference) not in class_read_ids:
        return None
    if any(
        kind in {"write", "read_write"} and occurrence is not post_class_write
        for occurrence, kind in occurrences
    ):
        raise _HttpAuthorityConflict
    methods: dict[tuple[bool, str], tuple[dict[str, Any], dict[str, Any]]] = {}
    seen_names: set[tuple[bool, str]] = set()
    for element in elements:
        _http_spend(analyzer)
        if not isinstance(element, dict):
            raise _HttpAuthorityConflict
        if element.get("type") != "MethodDefinition":
            raise _HttpAuthorityConflict
        if element.get("computed") is not False:
            raise _HttpAuthorityConflict
        name = _safe_property_name(element.get("key"))
        function = element.get("value")
        static = element.get("static") is True
        identity = (static, name or "")
        if (
            not isinstance(name, str)
            or not name
            or (static and _safe_is_credential_name(name))
            or not isinstance(function, dict)
            or function.get("type") != "FunctionExpression"
            or function.get("async") is True
            or function.get("generator") is True
            or element.get("kind") not in {"constructor", "method"}
            or identity in seen_names
        ):
            raise _HttpAuthorityConflict
        seen_names.add(identity)
        methods[identity] = (element, function)
    if set(post_class.adjunct_keys) & {
        exported.export_name,
        *(name for _static, name in methods),
    }:
        raise _HttpAuthorityConflict
    constructor = methods.get((False, "constructor"))
    instance_method = methods.get((False, "method"))
    if constructor is None or instance_method is None:
        return None
    method_slot = _http_constructor_method_slot(constructor[1], analyzer)
    if method_slot is None or not _http_instance_method_shape(
        instance_method[1],
        method_slot=method_slot,
        analyzer=analyzer,
    ):
        return None
    expected = (
        ("get", HttpMethod.GET),
        ("post", HttpMethod.POST),
        ("put", HttpMethod.PUT),
    )
    allowed_class_reads = {id(getter_reference), id(post_class_read)}
    proof_nodes: list[dict[str, Any]] = [
        exported.registration,
        exported.getter,
        class_node,
    ]
    proof_nodes.extend(post_class.proof_nodes)
    url_names: set[str] = set()
    for method_name, verb in expected:
        record = methods.get((True, method_name))
        if record is None:
            return None
        element, function = record
        wrapper = _http_wrapper_method(function, verb, class_read_ids, analyzer)
        if wrapper is None:
            return None
        url_name, class_references = wrapper
        url_names.add(url_name)
        allowed_class_reads.update(class_references)
        proof_nodes.append(element)
    if len(url_names) != 1:
        return None
    url_name = next(iter(url_names))
    url_record = methods.get((True, url_name))
    if url_record is None or url_name in {name for name, _verb in expected}:
        return None
    url_element, url_function = url_record
    url_shape = _http_url_method(url_function, class_read_ids, analyzer)
    if url_shape is None:
        return None
    normalizer_name, url_class_references = url_shape
    allowed_class_reads.update(url_class_references)
    normalizer_record = methods.get((True, normalizer_name))
    if (
        normalizer_record is None
        or normalizer_name in {url_name, *(name for name, _verb in expected)}
    ):
        return None
    normalizer_element, normalizer_function = normalizer_record
    if not _http_normalizer_method(normalizer_function, analyzer):
        return None
    proof_nodes.extend((url_element, normalizer_element))
    _http_spend(
        analyzer,
        max(1, len(occurrences) * max(1, len(methods))),
    )
    extra_class_reads = [
        occurrence
        for occurrence, kind in occurrences
        if kind == "read" and id(occurrence) not in allowed_class_reads
    ]
    for occurrence in extra_class_reads:
        if not (
            _http_extra_class_read_is_static_internal_call(
                occurrence,
                methods=methods,
                analyzer=analyzer,
            )
            or _http_extra_class_read_is_adjunct_deferred_call(
                occurrence,
                class_binding=binding,
                adjunct_keys=post_class.adjunct_keys,
                analyzer=analyzer,
            )
            or _http_extra_class_read_is_internal_instance_dispatch(
                occurrence,
                class_binding=binding,
                methods=methods,
                normalizer_name=normalizer_name,
                normalizer_record=normalizer_record,
                analyzer=analyzer,
            )
            or _http_extra_class_read_is_encoded_self_normalization(
                occurrence,
                class_binding=binding,
                methods=methods,
                normalizer_name=normalizer_name,
                normalizer_record=normalizer_record,
                analyzer=analyzer,
            )
            or _http_extra_class_read_is_foreign_static_wrapper(
                occurrence,
                class_binding=binding,
                methods=methods,
                url_name=url_name,
                authoritative_static_names=frozenset(
                    {"get", "post", "put", url_name, normalizer_name}
                ),
                analyzer=analyzer,
            )
        ):
            raise _HttpAuthorityConflict
        allowed_class_reads.add(id(occurrence))
    if class_read_ids != allowed_class_reads:
        raise _HttpAuthorityConflict
    return tuple(verb for _name, verb in expected), tuple(proof_nodes)


def _http_authenticated_span(
    node: dict[str, Any],
    *,
    source_file_sha256: str,
    analyzer: _SemanticEvidenceAnalyzer,
) -> HttpAuthenticatedSpanV1:
    source_range = analyzer._node_source_range(node)
    if source_range is None or not (
        0 <= source_range[0] < source_range[1] <= len(analyzer.source_content)
    ):
        raise _HttpAuthorityConflict
    return HttpAuthenticatedSpanV1(
        source_file_sha256=source_file_sha256,
        source_start=source_range[0],
        source_end=source_range[1],
        span_ref_sha256=derive_http_span_ref_sha256(
            source_file_sha256,
            source_range[0],
            source_range[1],
        ),
    )


def _http_join_key(
    record: _HttpWebpackFactory,
    export_name: str,
    *,
    authority_binding_key: bytes,
) -> HttpAuthorityJoinKeyV1:
    return HttpAuthorityJoinKeyV1(
        realm_sha256=derive_http_realm_sha256(
            record.realm,
            authority_binding_key=authority_binding_key,
        ),
        module_sha256=derive_http_module_sha256(
            str(record.module),
            authority_binding_key=authority_binding_key,
        ),
        export_sha256=derive_http_export_sha256(
            export_name,
            authority_binding_key=authority_binding_key,
        ),
    )


def _http_producer_facts(
    contexts: tuple[_HttpFactoryContext, ...],
    *,
    source_file_sha256: str,
    authority_binding_key: bytes,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[HttpRestProducerFactV1, ...]:
    facts: list[HttpRestProducerFactV1] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for context in contexts:
        _http_spend(analyzer)
        for exported in _http_exported_classes(context, analyzer):
            _http_spend(analyzer)
            class_fact = _http_class_fact(exported, analyzer)
            if class_fact is None:
                continue
            methods, proof_nodes = class_fact
            key = _http_join_key(
                context.record,
                exported.export_name,
                authority_binding_key=authority_binding_key,
            )
            key_identity = (key.realm_sha256, key.module_sha256, key.export_sha256)
            if key_identity in seen_keys:
                raise _HttpAuthorityConflict
            seen_keys.add(key_identity)
            proof_spans = tuple(
                sorted(
                    {
                        _http_authenticated_span(
                            node,
                            source_file_sha256=source_file_sha256,
                            analyzer=analyzer,
                        )
                        for node in proof_nodes
                    },
                    key=lambda span: (
                        span.source_file_sha256,
                        span.source_start,
                        span.source_end,
                        span.span_ref_sha256,
                    ),
                )
            )
            if len(facts) >= MAX_SEMANTIC_PUBLIC_FACTS:
                raise _HttpAuthorityOutputCap
            facts.append(
                HttpRestProducerFactV1(
                    key=key,
                    methods=methods,
                    factory_span=_http_authenticated_span(
                        context.record.factory,
                        source_file_sha256=source_file_sha256,
                        analyzer=analyzer,
                    ),
                    proof_spans=proof_spans,
                )
            )
    facts.sort(
        key=lambda fact: (
            fact.key.realm_sha256,
            fact.key.module_sha256,
            fact.key.export_sha256,
        )
    )
    return tuple(facts)


def _http_finding_source_range(finding: Finding) -> tuple[int, int] | None:
    metadata = finding.metadata
    start = metadata.get("source_start") if type(metadata) is dict else None
    end = metadata.get("source_end") if type(metadata) is dict else None
    return (start, end) if type(start) is int and type(end) is int and start < end else None


def _http_authenticated_literal_findings(
    findings: list[Finding],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[dict[int, _PotentialAuthority], tuple[tuple[int, int], ...]]:
    if len(findings) > MAX_SEMANTIC_PUBLIC_FACTS:
        raise _HttpAuthorityOutputCap
    authorities: dict[int, _PotentialAuthority] = {}
    protected_ranges: set[tuple[int, int]] = set()
    for finding in findings:
        _http_spend(analyzer)
        if type(finding) is not Finding:
            continue
        source_range = _http_finding_source_range(finding)
        if (
            finding.category is Category.SECRET
            and finding.value_type != "potential_secret"
            and finding.evidence.file_hash == analyzer.ir.file_hash
            and source_range is not None
        ):
            protected_ranges.add(source_range)
        if (
            finding.category is not Category.SECRET
            or finding.value_type != "potential_secret"
            or "entropy" not in set(finding.tags or ())
        ):
            continue
        authority = analyzer._potential_authority(finding)
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        if authority is None or authority.source_node.get("type") != "Literal":
            continue
        node_id = id(authority.source_node)
        if node_id in authorities:
            raise _HttpAuthorityConflict
        authorities[node_id] = authority
    return authorities, tuple(sorted(protected_ranges))


def _http_target_like_literal_authorities(
    authenticated_literals: dict[int, _PotentialAuthority],
    analyzer: _SemanticEvidenceAnalyzer,
) -> dict[int, _PotentialAuthority]:
    selected: dict[int, _PotentialAuthority] = {}
    for node_id, authority in authenticated_literals.items():
        _http_spend(analyzer)
        literal = authority.source_node
        edge = analyzer._parent_edge(literal)
        call = edge.parent if edge is not None else None
        arguments = call.get("arguments") if isinstance(call, dict) else None
        callee = call.get("callee") if isinstance(call, dict) else None
        export_member = callee.get("object") if isinstance(callee, dict) else None
        imported_root = (
            export_member.get("object")
            if isinstance(export_member, dict)
            else None
        )
        export_name = _http_member_name(export_member)
        if (
            id(literal) != node_id
            or edge is None
            or not isinstance(call, dict)
            or call.get("type") != "CallExpression"
            or edge.field != "arguments"
            or type(arguments) is not list
            or len(arguments) != 2
            or arguments[1] is not literal
            or not isinstance(arguments[0], dict)
            or arguments[0].get("type") == "SpreadElement"
            or not _http_optional_estree_false_or_null(call, "optional")
            or not isinstance(callee, dict)
            or callee.get("computed") is not False
            or not _http_optional_estree_false_or_null(callee, "optional")
            or _http_member_name(callee) not in {"get", "post", "put"}
            or not isinstance(export_member, dict)
            or export_member.get("computed") is not False
            or not _http_optional_estree_false_or_null(export_member, "optional")
            or not isinstance(export_name, str)
            or _safe_is_credential_name(export_name)
            or _http_identifier_name(imported_root) is None
        ):
            continue
        selected[node_id] = authority
    return selected


def _http_consumer_owning_factory_ids(
    records: tuple[_HttpWebpackFactory, ...],
    candidate_factory_ids: frozenset[int],
    target_literals: dict[int, _PotentialAuthority],
    analyzer: _SemanticEvidenceAnalyzer,
) -> frozenset[int]:
    records_by_factory: dict[int, _HttpWebpackFactory] = {}
    for record in records:
        _http_spend(analyzer)
        factory_id = id(record.factory)
        if factory_id in records_by_factory:
            raise _HttpAuthorityConflict
        records_by_factory[factory_id] = record
    selected: set[int] = set()
    for authority in target_literals.values():
        literal = authority.source_node
        literal_range = analyzer._node_range(literal)
        if literal_range is None:
            raise _HttpAuthorityConflict
        owners: list[int] = []
        current: dict[str, Any] | None = literal
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            _http_spend(analyzer)
            current = analyzer._parent(current) if current is not None else None
            if current is None:
                break
            current_id = id(current)
            if current_id in records_by_factory and current_id in candidate_factory_ids:
                owners.append(current_id)
        else:
            raise _HttpAuthorityConflict
        if not owners:
            continue
        if len(owners) != 1:
            raise _HttpAuthorityConflict
        owner_id = owners[0]
        factory_range = analyzer._node_range(records_by_factory[owner_id].factory)
        if (
            factory_range is None
            or not factory_range[0]
            <= literal_range[0]
            < literal_range[1]
            <= factory_range[1]
        ):
            raise _HttpAuthorityConflict
        selected.add(owner_id)
    return frozenset(selected)


def _http_source_range_is_protected(
    source_range: tuple[int, int],
    protected_ranges: tuple[tuple[int, int], ...],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    _http_spend(analyzer, max(1, len(protected_ranges)))
    return any(
        max(source_range[0], protected[0]) < min(source_range[1], protected[1])
        for protected in protected_ranges
    )


def _http_enclosing_method_definition(
    node: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> dict[str, Any] | None:
    current: dict[str, Any] | None = node
    for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
        parent = analyzer._parent(current) if current is not None else None
        if parent is None:
            return None
        if parent.get("type") == "MethodDefinition":
            return parent
        current = parent
    return None


def _http_this_member_use_is_call_receiver(
    member: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    edge = analyzer._parent_edge(member)
    method_member = edge.parent if edge is not None else None
    call_edge = (
        analyzer._parent_edge(method_member)
        if isinstance(method_member, dict)
        else None
    )
    return bool(
        edge is not None
        and isinstance(method_member, dict)
        and method_member.get("type") == "MemberExpression"
        and edge.field == "object"
        and _http_member_name(method_member) is not None
        and call_edge is not None
        and call_edge.parent.get("type") == "CallExpression"
        and call_edge.field == "callee"
    )


def _http_executor_class_shape(
    method_definition: dict[str, Any],
    *,
    analyzer: _SemanticEvidenceAnalyzer,
) -> bool:
    class_body = analyzer._parent(method_definition)
    class_node = analyzer._parent(class_body) if isinstance(class_body, dict) else None
    elements = class_body.get("body") if isinstance(class_body, dict) else None
    if (
        not isinstance(class_node, dict)
        or class_node.get("type") not in {"ClassDeclaration", "ClassExpression"}
        or type(elements) is not list
    ):
        return False
    constructors = [
        element
        for element in elements
        if isinstance(element, dict)
        and element.get("type") == "MethodDefinition"
        and element.get("kind") == "constructor"
        and element.get("static") is not True
    ]
    if len(constructors) != 1:
        return False
    constructor_function = constructors[0].get("value")
    constructor_range = (
        analyzer._node_range(constructor_function)
        if isinstance(constructor_function, dict)
        else None
    )
    class_range = analyzer._node_range(class_node)
    if constructor_range is None or class_range is None:
        return False
    ajax_assignments: list[dict[str, Any]] = []
    ajax_factory_members: list[dict[str, Any]] = []
    ajax_members: list[dict[str, Any]] = []
    for node in analyzer.nodes:
        node_range = analyzer._node_range(node)
        if (
            node_range is None
            or not class_range[0] <= node_range[0] < node_range[1] <= class_range[1]
        ):
            continue
        if (
            node.get("type") == "MemberExpression"
            and node.get("computed") is True
            and isinstance(node.get("object"), dict)
            and node["object"].get("type") == "ThisExpression"
        ):
            return False
        name = _http_this_member_name(node)
        if name == "_ajax":
            ajax_members.append(node)
            edge = analyzer._parent_edge(node)
            if (
                edge is not None
                and edge.parent.get("type") == "AssignmentExpression"
                and edge.field == "left"
            ):
                ajax_assignments.append(edge.parent)
            elif not _http_this_member_use_is_call_receiver(node, analyzer):
                return False
        elif name == "_ajaxFactory":
            ajax_factory_members.append(node)
    if len(ajax_assignments) != 1 or len(ajax_factory_members) != 1:
        return False
    assignment = ajax_assignments[0]
    assignment_range = analyzer._node_range(assignment)
    right = assignment.get("right")
    callee = right.get("callee") if isinstance(right, dict) else None
    arguments = right.get("arguments") if isinstance(right, dict) else None
    if (
        assignment.get("operator") != "="
        or assignment_range is None
        or not constructor_range[0]
        <= assignment_range[0]
        < assignment_range[1]
        <= constructor_range[1]
        or not isinstance(right, dict)
        or right.get("type") != "CallExpression"
        or callee is not ajax_factory_members[0]
        or type(arguments) is not list
        or len(arguments) != 1
        or not isinstance(arguments[0], dict)
        or arguments[0].get("type") != "ObjectExpression"
    ):
        return False
    return bool(ajax_members)


def _http_external_executor_call(
    reference: dict[str, Any],
    *,
    declarator: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> dict[str, Any] | None:
    edge = analyzer._parent_edge(reference)
    call = edge.parent if edge is not None else None
    if (
        edge is None
        or not isinstance(call, dict)
        or call.get("type") != "CallExpression"
        or edge.field != "arguments"
        or edge.index != 0
        or call.get("optional") not in {None, False}
    ):
        return None
    callee = call.get("callee")
    name = _http_member_name(callee)
    receiver = callee.get("object") if isinstance(callee, dict) else None
    declaration_owner = _http_enclosing_method_definition(declarator, analyzer)
    call_owner = _http_enclosing_method_definition(call, analyzer)
    if (
        name not in {"file", "json"}
        or _http_this_member_name(receiver) != "_ajax"
        or declaration_owner is None
        or declaration_owner is not call_owner
        or not _http_executor_class_shape(call_owner, analyzer=analyzer)
    ):
        return None
    return call


def _http_consumer_disposition(
    builder_call: dict[str, Any],
    *,
    protected: bool,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[HttpConsumerDisposition, dict[str, Any]]:
    edge = analyzer._parent_edge(builder_call)
    if edge is not None and edge.parent.get("type") == "MemberExpression" and edge.field == "object":
        member = edge.parent
        terminal_edge = analyzer._parent_edge(member)
        terminal_call = terminal_edge.parent if terminal_edge is not None else None
        name = _http_member_name(member)
        if (
            terminal_edge is not None
            and isinstance(terminal_call, dict)
            and terminal_call.get("type") == "CallExpression"
            and terminal_edge.field == "callee"
        ):
            if name == "cookie":
                return HttpConsumerDisposition.COOKIE_ESCAPE, terminal_call
            if not protected and name in {"json", "multipartFormData", "queryParam"}:
                return HttpConsumerDisposition.DIRECT_REQUEST_MEMBER, terminal_call
            return HttpConsumerDisposition.UNPROVEN_ESCAPE, terminal_call
    if edge is not None and edge.parent.get("type") == "VariableDeclarator" and edge.field == "init":
        declarator = edge.parent
        binding = analyzer.bindings_by_declaration.get(id(declarator))
        if (
            isinstance(binding, _Binding)
            and binding.kind == "variable"
            and binding.value is builder_call
            and not analyzer._binding_is_directly_exported(binding)
            and analyzer._execution_owner(declarator) == analyzer._execution_owner(builder_call)
        ):
            occurrences = _http_occurrences(analyzer, binding)
            reads = [node for node, kind in occurrences if kind == "read"]
            has_write = bool(
                analyzer.writes_by_binding.get(id(binding))
                or any(kind in {"write", "read_write"} for _node, kind in occurrences)
                or analyzer._binding_has_member_write(binding, occurrences)
            )
            if analyzer.work_exhausted:
                raise _HttpAuthorityBudgetExhausted
            if not has_write and len(reads) == 1:
                external = _http_external_executor_call(
                    reads[0],
                    declarator=declarator,
                    analyzer=analyzer,
                )
                if external is not None and not protected:
                    return HttpConsumerDisposition.EXTERNAL_EXECUTOR_ARG0, external
                read_edge = analyzer._parent_edge(reads[0])
                read_parent = read_edge.parent if read_edge is not None else None
                if (
                    read_edge is not None
                    and isinstance(read_parent, dict)
                    and read_parent.get("type") == "CallExpression"
                    and read_edge.field == "arguments"
                ):
                    return HttpConsumerDisposition.CALLBACK_ESCAPE, read_parent
        return HttpConsumerDisposition.UNPROVEN_ESCAPE, builder_call
    if (
        edge is not None
        and edge.parent.get("type") in {"CallExpression", "NewExpression"}
        and edge.field == "arguments"
    ):
        return HttpConsumerDisposition.CALLBACK_ESCAPE, edge.parent
    return HttpConsumerDisposition.UNPROVEN_ESCAPE, builder_call


def _http_target_root_binding_ids(
    authenticated_literals: dict[int, _PotentialAuthority],
    analyzer: _SemanticEvidenceAnalyzer,
) -> frozenset[int]:
    binding_ids: set[int] = set()
    for literal_id, authority in authenticated_literals.items():
        _http_spend(analyzer)
        literal = authority.source_node
        if id(literal) != literal_id:
            raise _HttpAuthorityConflict
        edge = analyzer._parent_edge(literal)
        call = edge.parent if edge is not None else None
        arguments = call.get("arguments") if isinstance(call, dict) else None
        callee = call.get("callee") if isinstance(call, dict) else None
        method_name = _http_member_name(callee)
        export_member = callee.get("object") if isinstance(callee, dict) else None
        export_name = _http_member_name(export_member)
        root = export_member.get("object") if isinstance(export_member, dict) else None
        binding = (
            analyzer.binding_by_reference.get(id(root))
            if isinstance(root, dict)
            else None
        )
        if (
            edge is None
            or edge.field != "arguments"
            or edge.index != 1
            or not isinstance(call, dict)
            or call.get("type") != "CallExpression"
            or not _http_optional_estree_false_or_null(call, "optional")
            or type(arguments) is not list
            or len(arguments) != 2
            or arguments[1] is not literal
            or method_name not in {"get", "post", "put"}
            or not isinstance(export_name, str)
            or not export_name
            or _safe_is_credential_name(export_name)
            or not isinstance(root, dict)
            or root.get("type") != "Identifier"
            or not isinstance(binding, _Binding)
        ):
            continue
        binding_ids.add(id(binding))
    return frozenset(binding_ids)


def _http_root_calls(
    binding: _Binding,
    factory: dict[str, Any],
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[tuple[dict[str, Any], str, HttpMethod], ...]:
    occurrences = _http_occurrences(analyzer, binding)
    if analyzer.writes_by_binding.get(id(binding)) or analyzer._binding_has_member_write(
        binding,
        occurrences,
    ):
        if analyzer.work_exhausted:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthorityConflict
    calls: list[tuple[dict[str, Any], str, HttpMethod]] = []
    method_by_name = {
        "get": HttpMethod.GET,
        "post": HttpMethod.POST,
        "put": HttpMethod.PUT,
    }

    def within_factory(node: dict[str, Any]) -> bool:
        current: dict[str, Any] | None = node
        for _depth in range(MAX_SEMANTIC_RESOLVE_DEPTH + 1):
            if current is factory:
                return True
            current = analyzer._parent(current) if current is not None else None
            if current is None:
                return False
        return False

    for occurrence, kind in occurrences:
        _http_spend(analyzer)
        if occurrence is analyzer._binding_declaration_identifier(binding):
            if kind != "declaration":
                raise _HttpAuthorityConflict
            continue
        if kind != "read" or not within_factory(occurrence):
            raise _HttpAuthorityConflict
        export_edge = analyzer._parent_edge(occurrence)
        export_member = export_edge.parent if export_edge is not None else None
        if (
            export_edge is None
            or export_edge.index is not None
            or not isinstance(export_member, dict)
            or export_member.get("type") != "MemberExpression"
            or export_edge.field != "object"
            or export_member.get("object") is not occurrence
        ):
            raise _HttpAuthorityConflict
        export_name = _http_member_name(export_member)
        method_edge = analyzer._parent_edge(export_member)
        method_member = method_edge.parent if method_edge is not None else None
        if (
            not isinstance(export_name, str)
            or _safe_is_credential_name(export_name)
            or method_edge is None
            or method_edge.index is not None
            or not isinstance(method_member, dict)
            or method_member.get("type") != "MemberExpression"
            or method_edge.field != "object"
            or method_member.get("object") is not export_member
        ):
            raise _HttpAuthorityConflict
        method_name = _http_member_name(method_member)
        call_edge = analyzer._parent_edge(method_member)
        call = call_edge.parent if call_edge is not None else None
        if (
            not isinstance(method_name, str)
            or not method_name
            or _safe_is_credential_name(method_name)
            or call_edge is None
            or call_edge.index is not None
            or not isinstance(call, dict)
            or call.get("type") != "CallExpression"
            or call_edge.field != "callee"
            or call.get("callee") is not method_member
            or not _http_optional_estree_false_or_null(call, "optional")
        ):
            raise _HttpAuthorityConflict
        method = method_by_name.get(method_name)
        if method is None:
            continue
        calls.append((call, export_name, method))
    return tuple(calls)


def _http_consumer_claims(
    contexts: tuple[_HttpFactoryContext, ...],
    *,
    source_file_sha256: str,
    authenticated_literals: dict[int, _PotentialAuthority],
    protected_ranges: tuple[tuple[int, int], ...],
    authority_binding_key: bytes,
    analyzer: _SemanticEvidenceAnalyzer,
) -> tuple[HttpRestConsumerClaimV1, ...]:
    claims: list[HttpRestConsumerClaimV1] = []
    seen_claims: set[tuple[str, str, str, str, int, int]] = set()
    target_root_binding_ids = _http_target_root_binding_ids(
        authenticated_literals,
        analyzer,
    )
    for context in contexts:
        factory = context.record.factory
        for binding in analyzer.bindings_by_declaration.values():
            _http_spend(analyzer)
            if id(binding) not in target_root_binding_ids:
                continue
            initializer = binding.value
            if (
                binding.kind != "variable"
                or binding.declaration_kind != "var"
                or binding.scope_id != id(factory)
                or analyzer._execution_owner(binding.node) != id(factory)
                or not isinstance(initializer, dict)
                or initializer.get("type") != "CallExpression"
                or not _http_binding_reference(
                    initializer.get("callee"),
                    context.loader_binding,
                    analyzer,
                )
            ):
                continue
            arguments = initializer.get("arguments")
            module = (
                arguments[0].get("value")
                if type(arguments) is list
                and len(arguments) == 1
                and isinstance(arguments[0], dict)
                and arguments[0].get("type") == "Literal"
                else None
            )
            if type(module) is not int or module < 0:
                continue
            if analyzer.writes_by_binding.get(id(binding)) or analyzer._binding_is_directly_exported(
                binding
            ):
                raise _HttpAuthorityConflict
            imported_record = _HttpWebpackFactory(
                realm=context.record.realm,
                realm_root=context.record.realm_root,
                realm_members=context.record.realm_members,
                module=module,
                factory=factory,
            )
            for call, export_name, method in _http_root_calls(binding, factory, analyzer):
                _http_spend(analyzer)
                call_arguments = call.get("arguments")
                if type(call_arguments) is not list or len(call_arguments) != 2:
                    continue
                literal = call_arguments[1]
                if not isinstance(literal, dict) or id(literal) not in authenticated_literals:
                    continue
                occurrence_range = analyzer._node_source_range(literal)
                if occurrence_range is None:
                    raise _HttpAuthorityConflict
                protected = _http_source_range_is_protected(
                    occurrence_range,
                    protected_ranges,
                    analyzer,
                )
                disposition, terminal = _http_consumer_disposition(
                    call,
                    protected=protected,
                    analyzer=analyzer,
                )
                key = _http_join_key(
                    imported_record,
                    export_name,
                    authority_binding_key=authority_binding_key,
                )
                identity = (
                    key.realm_sha256,
                    key.module_sha256,
                    key.export_sha256,
                    method.value,
                    occurrence_range[0],
                    occurrence_range[1],
                )
                if identity in seen_claims:
                    raise _HttpAuthorityConflict
                seen_claims.add(identity)
                if len(claims) >= MAX_SEMANTIC_PUBLIC_FACTS:
                    raise _HttpAuthorityOutputCap
                claims.append(
                    HttpRestConsumerClaimV1(
                        key=key,
                        method=method,
                        occurrence=_http_authenticated_span(
                            literal,
                            source_file_sha256=source_file_sha256,
                            analyzer=analyzer,
                        ),
                        call_span=_http_authenticated_span(
                            call,
                            source_file_sha256=source_file_sha256,
                            analyzer=analyzer,
                        ),
                        terminal_span=_http_authenticated_span(
                            terminal,
                            source_file_sha256=source_file_sha256,
                            analyzer=analyzer,
                        ),
                        disposition=disposition,
                    )
                )
    claims.sort(
        key=lambda claim: (
            claim.key.realm_sha256,
            claim.key.module_sha256,
            claim.key.export_sha256,
            claim.method.value,
            claim.occurrence.source_file_sha256,
            claim.occurrence.source_start,
            claim.occurrence.source_end,
            claim.disposition.value,
        )
    )
    return tuple(claims)


def _http_authority_envelope(
    *,
    source_file_sha256: str,
    status: HttpAuthorityStatus,
    relation_work: int,
    module_observations: tuple[HttpModuleObservationV1, ...] = (),
    producer_facts: tuple[HttpRestProducerFactV1, ...] = (),
    consumer_claims: tuple[HttpRestConsumerClaimV1, ...] = (),
    realm_conflicts: tuple[HttpRealmConflictV1, ...] = (),
    incomplete_reasons: tuple[HttpAuthorityIncompleteReason, ...] = (),
) -> HttpAssetAuthorityEnvelopeV1:
    return HttpAssetAuthorityEnvelopeV1(
        schema_revision=HTTP_AUTHORITY_SCHEMA_REVISION,
        source_file_sha256=source_file_sha256,
        status=status,
        relation_work=relation_work,
        relation_work_limit=MAX_SEMANTIC_RELATION_WORK,
        module_observations=module_observations,
        producer_facts=producer_facts,
        consumer_claims=consumer_claims,
        realm_conflicts=realm_conflicts,
        incomplete_reasons=incomplete_reasons,
    )


def _http_output_units(
    module_observations: tuple[HttpModuleObservationV1, ...],
    producer_facts: tuple[HttpRestProducerFactV1, ...],
    consumer_claims: tuple[HttpRestConsumerClaimV1, ...],
    realm_conflicts: tuple[HttpRealmConflictV1, ...],
) -> int:
    units = (
        2 * len(module_observations)
        + 4 * len(consumer_claims)
        + 2 * len(realm_conflicts)
        + sum(2 + len(fact.proof_spans) for fact in producer_facts)
    )
    if units > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
        raise _HttpAuthorityOutputCap
    return units


def _http_record_maybe_producer(record: _HttpWebpackFactory) -> bool:
    params = record.factory.get("params")
    loader_name = (
        _http_identifier_name(params[2]) if type(params) is list and len(params) == 3 else None
    )
    body = record.factory.get("body")
    statements = body.get("body") if isinstance(body, dict) else None
    if loader_name is None or type(statements) is not list:
        return False
    saw_registration = False
    saw_surface = False
    pending = [record.factory]
    while pending:
        node = pending.pop()
        if node.get("type") == "ClassDeclaration":
            class_body = node.get("body")
            elements = class_body.get("body") if isinstance(class_body, dict) else None
            if type(elements) is list:
                static_names = {
                    _safe_property_name(element.get("key"))
                    for element in elements
                    if isinstance(element, dict)
                    and element.get("type") == "MethodDefinition"
                    and element.get("static") is True
                    and element.get("computed") is False
                }
                saw_surface = saw_surface or {"get", "post", "put"}.issubset(static_names)
        pending.extend(child for child, _field, _index in _http_ast_children(node))
    for statement in statements:
        expression = statement.get("expression") if isinstance(statement, dict) else None
        callee = expression.get("callee") if isinstance(expression, dict) else None
        if (
            isinstance(expression, dict)
            and expression.get("type") == "CallExpression"
            and _http_member_name(callee) == "d"
            and _http_identifier_name(callee.get("object") if isinstance(callee, dict) else None)
            == loader_name
        ):
            saw_registration = True
    return saw_registration and saw_surface


def _http_factory_subtree_analyzer(
    record: _HttpWebpackFactory,
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
) -> _SemanticEvidenceAnalyzer:
    root = ir.raw_ast
    if not isinstance(root, dict):
        raise _HttpAuthoritySourceRejected
    synthetic_root = dict(root)
    synthetic_root["body"] = [record.factory]
    synthetic_ir = ir.model_copy(update={"raw_ast": synthetic_root})
    analyzer = _SemanticEvidenceAnalyzer(
        findings=[],
        ir=synthetic_ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
    )
    if not analyzer.prepare():
        if analyzer.work_exhausted or not analyzer.authoritative:
            raise _HttpAuthorityBudgetExhausted
        raise _HttpAuthoritySourceRejected
    return analyzer


def _http_bounded_producer_facts(
    records: tuple[_HttpWebpackFactory, ...],
    *,
    ir: IntermediateRepresentation,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    source_file_sha256: str,
    authority_binding_key: bytes,
    relation_work_limit: int,
) -> tuple[tuple[HttpRestProducerFactV1, ...], int]:
    facts: list[HttpRestProducerFactV1] = []
    relation_work = 0
    seen_keys: set[HttpAuthorityJoinKeyV1] = set()
    for record in records:
        if not _http_record_maybe_producer(record):
            continue
        if len(source_content) > relation_work_limit - relation_work:
            raise _HttpAuthorityBudgetExhausted
        analyzer = _http_factory_subtree_analyzer(
            record,
            ir=ir,
            source_content=source_content,
            analysis_file_hash=analysis_file_hash,
            analysis_metadata=analysis_metadata,
        )
        context = _http_factory_context(record, analyzer)
        record_facts = _http_producer_facts(
            (context,),
            source_file_sha256=source_file_sha256,
            authority_binding_key=authority_binding_key,
            analyzer=analyzer,
        )
        relation_work += analyzer.relation_work
        if relation_work > relation_work_limit:
            raise _HttpAuthorityBudgetExhausted
        for fact in record_facts:
            if fact.key in seen_keys:
                raise _HttpAuthorityConflict
            seen_keys.add(fact.key)
            facts.append(fact)
            if len(facts) > MAX_HTTP_AUTHORITY_OUTPUT_UNITS:
                raise _HttpAuthorityOutputCap
    facts.sort(
        key=lambda fact: (
            fact.key.realm_sha256,
            fact.key.module_sha256,
            fact.key.export_sha256,
        )
    )
    return tuple(facts), relation_work


def authenticated_http_cross_asset_authority(
    findings: list[Finding],
    *,
    ir: IntermediateRepresentation | None,
    source_content: str,
    analysis_file_hash: str | None,
    analysis_metadata: dict[str, Any] | None,
    analysis_context: AnalysisContext | None = None,
    authority_binding_key: bytes,
) -> HttpAssetAuthorityEnvelopeV1:
    """Materialize raw-free facts using a shallow inventory and bounded factory indexes."""

    derive_http_unknown_realm_sha256(authority_binding_key)
    source_file_sha256 = hashlib.sha256(source_content.encode("utf-8")).hexdigest()
    if ir is None or not isinstance(ir.raw_ast, dict):
        return _http_authority_envelope(
            source_file_sha256=source_file_sha256,
            status=HttpAuthorityStatus.INCOMPLETE,
            relation_work=0,
            incomplete_reasons=(HttpAuthorityIncompleteReason.SOURCE_AUTHORITY_REJECTED,),
        )
    root = ir.raw_ast
    if ir.partial or any(
        marker in root and root.get(marker) is not False
        for marker in ("partial", "regex_fallback")
    ):
        return _http_authority_envelope(
            source_file_sha256=source_file_sha256,
            status=HttpAuthorityStatus.INCOMPLETE,
            relation_work=0,
            incomplete_reasons=(HttpAuthorityIncompleteReason.PARTIAL_AUTHORITY,),
        )
    if root.get(AST_SOURCE_SHA256_METADATA_KEY) != source_file_sha256:
        return _http_authority_envelope(
            source_file_sha256=source_file_sha256,
            status=HttpAuthorityStatus.INCOMPLETE,
            relation_work=0,
            incomplete_reasons=(HttpAuthorityIncompleteReason.SOURCE_AUTHORITY_REJECTED,),
        )
    shallow_analyzer = _SemanticEvidenceAnalyzer(
        findings=[],
        ir=ir,
        source_content=source_content,
        analysis_file_hash=analysis_file_hash,
        analysis_metadata=analysis_metadata,
    )
    if not shallow_analyzer._validate_authority():
        reason = (
            HttpAuthorityIncompleteReason.RELATION_WORK_CAP
            if shallow_analyzer.work_exhausted
            else HttpAuthorityIncompleteReason.SOURCE_AUTHORITY_REJECTED
        )
        return _http_authority_envelope(
            source_file_sha256=source_file_sha256,
            status=HttpAuthorityStatus.INCOMPLETE,
            relation_work=shallow_analyzer.relation_work,
            incomplete_reasons=(reason,),
        )
    try:
        inventory = _http_shallow_inventory(
            shallow_analyzer,
            source_file_sha256=source_file_sha256,
            authority_binding_key=authority_binding_key,
        )
        producer_facts, producer_work = _http_bounded_producer_facts(
            inventory.records,
            ir=ir,
            source_content=source_content,
            analysis_file_hash=analysis_file_hash,
            analysis_metadata=analysis_metadata,
            source_file_sha256=source_file_sha256,
            authority_binding_key=authority_binding_key,
            relation_work_limit=(
                MAX_SEMANTIC_RELATION_WORK - shallow_analyzer.relation_work
            ),
        )
        relation_work = shallow_analyzer.relation_work + producer_work
        if relation_work > MAX_SEMANTIC_RELATION_WORK:
            raise _HttpAuthorityBudgetExhausted
        consumer_claims: tuple[HttpRestConsumerClaimV1, ...] = ()
        potential_secret_findings = any(
            type(finding) is Finding
            and finding.category is Category.SECRET
            and finding.value_type == "potential_secret"
            and "entropy" in set(finding.tags or ())
            for finding in findings
        )
        if potential_secret_findings and inventory.records:
            if len(source_content) > MAX_SEMANTIC_RELATION_WORK - relation_work:
                raise _HttpAuthorityBudgetExhausted
            public_authority = _public_static_authority(
                ir=ir,
                source_content=source_content,
                analysis_file_hash=analysis_file_hash,
                analysis_metadata=analysis_metadata,
                analysis_context=analysis_context,
            )
            if public_authority is None:
                raise _HttpAuthoritySourceRejected
            _, public_analysis = public_authority
            consumer_analyzer = _SemanticEvidenceAnalyzer(
                findings=findings,
                ir=ir,
                source_content=source_content,
                analysis_file_hash=analysis_file_hash,
                analysis_metadata=analysis_metadata,
                static_atob_values=_exact_static_atob_values(public_analysis),
                public_static_analysis=public_analysis,
            )
            if not consumer_analyzer.prepare():
                if consumer_analyzer.work_exhausted or not consumer_analyzer.authoritative:
                    raise _HttpAuthorityBudgetExhausted
                raise _HttpAuthoritySourceRejected
            authenticated_literals, protected_ranges = _http_authenticated_literal_findings(
                findings,
                consumer_analyzer,
            )
            target_literals = _http_target_like_literal_authorities(
                authenticated_literals,
                consumer_analyzer,
            )
            contexts: tuple[_HttpFactoryContext, ...] = ()
            if target_literals:
                candidate_factory_ids = _http_candidate_factory_ids(
                    inventory.records,
                    consumer_analyzer,
                )
                selected_factory_ids = _http_consumer_owning_factory_ids(
                    inventory.records,
                    candidate_factory_ids,
                    target_literals,
                    consumer_analyzer,
                )
                contexts = tuple(
                    _http_factory_context(record, consumer_analyzer)
                    for record in inventory.records
                    if id(record.factory) in selected_factory_ids
                )
            consumer_claims = _http_consumer_claims(
                contexts,
                source_file_sha256=source_file_sha256,
                authenticated_literals=target_literals,
                protected_ranges=protected_ranges,
                authority_binding_key=authority_binding_key,
                analyzer=consumer_analyzer,
            )
            relation_work += consumer_analyzer.relation_work
            if relation_work > MAX_SEMANTIC_RELATION_WORK:
                raise _HttpAuthorityBudgetExhausted
        _http_output_units(
            inventory.module_observations,
            producer_facts,
            consumer_claims,
            inventory.realm_conflicts,
        )
        complete = _http_authority_envelope(
            source_file_sha256=source_file_sha256,
            status=HttpAuthorityStatus.COMPLETE,
            relation_work=relation_work,
            module_observations=inventory.module_observations,
            producer_facts=producer_facts,
            consumer_claims=consumer_claims,
            realm_conflicts=inventory.realm_conflicts,
        )
        encoded = encode_http_asset_authority_envelope(complete)
        if len(encoded) > MAX_HTTP_AUTHORITY_ENVELOPE_BYTES:
            raise _HttpAuthorityOutputCap
        return complete
    except _HttpAuthorityBudgetExhausted:
        reason = HttpAuthorityIncompleteReason.RELATION_WORK_CAP
    except _HttpAuthorityOutputCap:
        reason = HttpAuthorityIncompleteReason.OUTPUT_CAP
    except _HttpAuthoritySourceRejected:
        reason = HttpAuthorityIncompleteReason.SOURCE_AUTHORITY_REJECTED
    except _HttpAuthorityConflict:
        reason = (
            HttpAuthorityIncompleteReason.RELATION_WORK_CAP
            if shallow_analyzer.work_exhausted
            else HttpAuthorityIncompleteReason.CONFLICT
        )
    return _http_authority_envelope(
        source_file_sha256=source_file_sha256,
        status=HttpAuthorityStatus.INCOMPLETE,
        relation_work=min(shallow_analyzer.relation_work, MAX_SEMANTIC_RELATION_WORK),
        incomplete_reasons=(reason,),
    )
