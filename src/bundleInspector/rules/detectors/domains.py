"""
Internal domain detector.

Detects internal domains, IPs, and infrastructure hints.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
    StringLiteral,
)

if TYPE_CHECKING:
    from bundleInspector.rules.source_syntax import SourceSyntax

Site = tuple[int, int]

# Node kinds through which `_network_literal_sites()` forwards an operand to its parts.
_FORWARDING_WRAPPERS = frozenset(
    {"ChainExpression", "ParenthesizedExpression", "TSAsExpression", "TSNonNullExpression"}
)
_FUNCTION_KINDS = frozenset({"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"})
# A closure or class member body may run at any later time.
_DEFERRED_EXECUTION_KINDS = _FUNCTION_KINDS | {
    "ClassBody",
    "MethodDefinition",
    "PropertyDefinition",
    "StaticBlock",
}
_LOOP_KINDS = frozenset(
    {"ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement", "DoWhileStatement"}
)
_NETWORK_CALLEES = frozenset({"fetch", "request", "axios", "WebSocket", "EventSource", "Request", "URL"})
_AXIOS_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})
# Array methods that neither mutate the receiver nor hand it to caller-supplied code.
_NON_MUTATING_ARRAY_METHODS = frozenset(
    {
        "at",
        "concat",
        "entries",
        "flat",
        "includes",
        "indexOf",
        "join",
        "keys",
        "lastIndexOf",
        "slice",
        "toLocaleString",
        "toString",
        "values",
    }
)
_MUTATING_ARRAY_METHODS = frozenset(
    {"copyWithin", "fill", "pop", "push", "reverse", "shift", "sort", "splice", "unshift"}
)
# Bound for the per-file host-array reference index (identifier references inspected).
_MAX_HOST_ARRAY_REFERENCES = 200_000
# Bound for the network-operand pre-filter walk over the parser-owned AST.
_MAX_PREFILTER_NODES = 2_000_000


@dataclass(frozen=True, slots=True)
class _RecoveredHostSite:
    """A string element recovered from a stable host array, with the network use that read it."""

    binding: str
    use_line: int
    use_column: int


@dataclass(slots=True)
class _NetworkSites:
    """Literal coordinates that contribute to an address, plus array-recovery provenance."""

    sites: set[Site] = field(default_factory=set)
    recovered: dict[Site, _RecoveredHostSite] = field(default_factory=dict)


class _HostArrayRecovery:
    """DOM-05: recover elements of a host array passed to a network field through a binding.

    A recovery is admitted only for a block-scoped (or function-local ``var``) binding declared
    earlier in the same block as the network use, whose initializer is an array of plain string
    literals, and whose every other reference that can run before the use is a non-mutating,
    non-escaping read. References are indexed once per file and decisions are cached per use.
    """

    def __init__(self, syntax: SourceSyntax, holds_host: Callable[[str], bool]) -> None:
        self._syntax = syntax
        self._holds_host = holds_host
        self._references: dict[tuple[int, str], list[dict[str, Any]]] | None = None
        self._index_failed = False
        self._decisions: dict[int, bool] = {}
        # Withheld recoveries whose effect is unknown: (reason, host-bearing element sites).
        self.withheld: list[tuple[str, tuple[Site, ...]]] = []

    def elements(self, use: dict[str, Any], array: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the original element nodes when the use provably reads the initial array."""
        cached = self._decisions.get(id(use))
        if cached is None:
            elements = array.get("elements")
            if not isinstance(elements, list) or not elements or not all(
                _is_plain_string_element(element) for element in elements
            ):
                cached = False  # holes, spread or computed elements: not a literal host list
            else:
                verdict = self._admissible(use, array)
                cached = verdict == "admitted"
                if verdict in {"budget", "unresolved"}:
                    # Only elements that could carry a host make the withheld recovery a
                    # coverage question; the caller drops those reported through another path.
                    host_sites = tuple(
                        site
                        for element in elements
                        if self._holds_host(_plain_string_value(element))
                        for site in _element_sites(element)
                    )
                    if host_sites:
                        reason = (
                            "host_array_budget_exhausted"
                            if verdict == "budget"
                            else "host_array_alias_unresolved"
                        )
                        self.withheld.append((reason, host_sites))
            self._decisions[id(use)] = cached
        return list(array.get("elements") or []) if cached else []

    def _admissible(self, use: dict[str, Any], array: dict[str, Any]) -> str:
        """Return "admitted", "rejected" (not the supported shape / proven in-file mutation),
        "unresolved" (escape to code whose effect is unknown) or "budget"."""
        from bundleInspector.rules.source_syntax import SyntaxBudgetExceeded, name

        syntax = self._syntax
        declarator = syntax.parents.get(id(array))
        declaration = syntax.parents.get(id(declarator)) if declarator is not None else None
        block = syntax.parents.get(id(declaration)) if declaration is not None else None
        if block is not None and block.get("type") == "ExportNamedDeclaration":
            return "unresolved"  # an exported binding is handed to every importing module
        if (
            declarator is None
            or declarator.get("type") != "VariableDeclarator"
            or declarator.get("init") is not array
            or not isinstance(declarator.get("id"), dict)
            or declarator["id"].get("type") != "Identifier"
            or declaration is None
            or declaration.get("type") != "VariableDeclaration"
            or block is None
            or block.get("type") not in {"BlockStatement", "Program"}
        ):
            return "rejected"
        kind = declaration.get("kind")
        if kind == "var" and block.get("type") == "Program":
            # A script-level var is a property of the global object that any script can replace.
            return "unresolved"
        if kind not in {"const", "let", "var"}:
            return "rejected"
        identifier = name(use)
        if identifier != name(declarator["id"]):
            return "rejected"
        declaration_range = _node_range(declaration)
        use_range = _node_range(use)
        if declaration_range is None or use_range is None or declaration_range[1] > use_range[0]:
            return "rejected"
        try:
            owner = syntax.scopes[id(use)].owner(identifier)
            if owner is None or owner is not syntax.scopes[id(declarator["id"])].owner(identifier):
                return "rejected"
            region_end = self._use_region_end(use, block)
            if region_end is None:
                # The use runs inside a closure / class member, or outside the declaring block
                # (a conditionally declared var): the value at the use is not a single array.
                return "unresolved"
            references = self._binding_references(owner, identifier)
        except SyntaxBudgetExceeded:
            self._index_failed = True
            return "budget"
        if references is None:
            return "budget"
        for reference in references:
            if reference is use or reference is declarator["id"]:
                continue
            reference_range = _node_range(reference)
            if reference_range is None:
                return "unresolved"
            deferred = self._runs_deferred(reference, block)
            if not deferred and reference_range[0] >= region_end:
                continue  # a later change cannot alter the value read at the earlier use
            effect = self._reference_effect(reference)
            if effect == "read":
                continue
            return "unresolved" if effect == "escape" else "rejected"
        return "admitted"

    def _use_region_end(self, use: dict[str, Any], block: dict[str, Any]) -> int | None:
        """End offset of the code that may run before the use.

        None when the use is inside a closure / class member or not inside the declaring block.
        """
        syntax = self._syntax
        use_range = _node_range(use)
        if use_range is None:
            return None
        region_end = use_range[0]
        current: dict[str, Any] | None = use
        for _ in range(4_096):
            if current is None:
                return None
            if current is block:
                return region_end
            kind = current.get("type")
            if kind in _DEFERRED_EXECUTION_KINDS:
                return None
            if kind in _LOOP_KINDS:
                loop_range = _node_range(current)
                if loop_range is None:
                    return None
                # A later statement of an enclosing loop runs before the next iteration's use.
                region_end = max(region_end, loop_range[1])
            current = syntax.parents.get(id(current))
        return None

    def _runs_deferred(self, node: dict[str, Any], block: dict[str, Any]) -> bool:
        syntax = self._syntax
        current: dict[str, Any] | None = syntax.parents.get(id(node))
        for _ in range(4_096):
            if current is None or current is block:
                return False
            if current.get("type") in _DEFERRED_EXECUTION_KINDS:
                return True
            current = syntax.parents.get(id(current))
        return True

    def _binding_references(
        self, owner: Any, identifier: str,
    ) -> list[dict[str, Any]] | None:
        from bundleInspector.rules.source_syntax import name

        if self._index_failed:
            return None
        if self._references is None:
            syntax = self._syntax
            identifiers = syntax.nodes_by_type.get("Identifier", ())
            if len(identifiers) > _MAX_HOST_ARRAY_REFERENCES:
                self._index_failed = True
                return None
            index: dict[tuple[int, str], list[dict[str, Any]]] = {}
            for node in identifiers:
                if not _is_reference_position(node, syntax.parents.get(id(node))):
                    continue
                reference_name = name(node)
                reference_owner = syntax.scopes[id(node)].owner(reference_name)
                if reference_owner is not None:
                    index.setdefault((id(reference_owner), reference_name), []).append(node)
            self._references = index
        return self._references.get((id(owner), identifier), [])

    def _reference_effect(self, reference: dict[str, Any]) -> str:
        """Classify a reference as a harmless "read", an in-file "mutation" or an "escape"."""
        syntax = self._syntax
        parent = syntax.parents.get(id(reference)) or {}
        kind = parent.get("type")
        if kind == "MemberExpression" and parent.get("object") is reference:
            holder = syntax.parents.get(id(parent)) or {}
            holder_kind = holder.get("type")
            if (
                holder_kind in {"AssignmentExpression", "UpdateExpression"}
                and holder.get("left", holder.get("argument")) is parent
            ) or (holder_kind == "UnaryExpression" and holder.get("operator") == "delete"):
                return "mutation"  # entries[0] = ..., entries.length = 0, delete entries[0]
            if holder_kind in {"ForInStatement", "ForOfStatement"} and holder.get("left") is parent:
                return "mutation"
            prop = parent.get("property") or {}
            member = (
                prop.get("name")
                if not parent.get("computed") and prop.get("type") == "Identifier"
                else prop.get("value") if prop.get("type") == "Literal" else None
            )
            if holder_kind == "CallExpression" and holder.get("callee") is parent:
                if member in _MUTATING_ARRAY_METHODS:
                    return "mutation"
                if member in _NON_MUTATING_ARRAY_METHODS:
                    return "read"
                return "escape"  # callback-taking or unknown method receives the array
            # entries[0] / entries.length consumed as a value; a computed or unknown member that
            # is called, written or chained into a write hands the array to other code.
            return "read" if _is_pure_read_context(parent, syntax) else "escape"
        if kind == "SpreadElement" and (syntax.parents.get(id(parent)) or {}).get("type") == "ArrayExpression":
            return "read"  # [...entries] copies the elements
        if kind in {"ForOfStatement", "ForInStatement"} and parent.get("right") is reference:
            return "read"
        if kind == "BinaryExpression":
            return "read"  # comparison / coercion / `in` never mutates or aliases the array
        if kind == "UnaryExpression" and parent.get("operator") in {"typeof", "!", "void", "+", "-"}:
            return "read"
        if kind in {
            "IfStatement", "WhileStatement", "DoWhileStatement", "ForStatement", "ConditionalExpression",
        } and parent.get("test") is reference:
            return "read"
        return "escape"  # stored, passed, returned, exported, or otherwise aliased


def _is_pure_read_context(member: dict[str, Any], syntax: SourceSyntax) -> bool:
    """A member value that is consumed as a value, not called, written, or aliased."""
    holder = syntax.parents.get(id(member)) or {}
    kind = holder.get("type")
    if kind == "MemberExpression" and holder.get("object") is member:
        return _is_pure_read_context(holder, syntax)
    if kind in {"AssignmentExpression", "UpdateExpression"} and holder.get(
        "left", holder.get("argument")
    ) is member:
        return False
    if kind == "UnaryExpression" and holder.get("operator") == "delete":
        return False
    if kind in {"CallExpression", "NewExpression"} and holder.get("callee") is member:
        return False
    return True


def _is_plain_string_element(element: Any) -> bool:
    if not isinstance(element, dict):
        return False  # hole
    kind = element.get("type")
    if kind == "Literal":
        return isinstance(element.get("value"), str)
    if kind == "TemplateLiteral":
        return not element.get("expressions")
    return False


def _element_sites(element: dict[str, Any]) -> Iterator[Site]:
    """Coordinates `_network_literal_sites()` records for one plain string element."""
    parts = element.get("quasis") or [] if element.get("type") == "TemplateLiteral" else [element]
    for part in parts:
        start = (part.get("loc") or {}).get("start") or {} if isinstance(part, dict) else {}
        if "line" in start and "column" in start:
            yield start["line"], start["column"]


def _plain_string_value(element: dict[str, Any]) -> str:
    """The string a `_is_plain_string_element()` element evaluates to."""
    if element.get("type") == "Literal":
        return str(element.get("value"))
    return "".join(
        str((quasi.get("value") or {}).get("cooked") or "")
        for quasi in element.get("quasis") or []
        if isinstance(quasi, dict)
    )


def _is_reference_position(node: dict[str, Any], parent: dict[str, Any] | None) -> bool:
    """True when an Identifier node reads or writes a binding (not a key, label or member name)."""
    if parent is None:
        return True
    kind = parent.get("type")
    if kind == "MemberExpression" and parent.get("property") is node and not parent.get("computed"):
        return False
    if (
        kind in {"Property", "MethodDefinition", "PropertyDefinition"}
        and parent.get("key") is node
        and not parent.get("computed")
    ):
        # A shorthand property's value is the same binding read as its key.
        return bool(parent.get("shorthand")) and parent.get("value") is node
    if kind in {"LabeledStatement", "BreakStatement", "ContinueStatement"}:
        return False
    if kind in {"ImportSpecifier", "ExportSpecifier"} and parent.get("local") is not node:
        return False
    if kind == "MetaProperty":
        return False
    return True


def _node_range(node: Any) -> tuple[int, int] | None:
    value = node.get("range") if isinstance(node, dict) else None
    if isinstance(value, (list, tuple)) and len(value) == 2 and all(type(v) is int for v in value):
        return value[0], value[1]
    return None


class _NetworkOperandOracle:
    """Answer "is this literal a network operand?" without needless whole-file syntax work.

    The exact answer comes from `DomainDetector._network_literal_sites()`, which needs the
    source-authenticated syntax index (an expensive whole-file analysis). Before it is computed,
    a sound over-approximation (one cheap AST walk plus the lexical operand scan) rejects
    positions that no path of the exact computation can reach (PERF-03).
    """

    def __init__(
        self,
        detector: type[DomainDetector],
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> None:
        self._detector = detector
        self._ir = ir
        self._context = context
        self._possible: set[Site] | None = None
        self._possible_ready = False
        self._sites: _NetworkSites | None = None

    def provenance(self, site: Site) -> tuple[bool, _RecoveredHostSite | None]:
        if self._sites is None:
            if not self._may_be_operand(site):
                return False, None
            self._sites = self._detector._network_literal_sites(self._ir, self._context)
        if site not in self._sites.sites:
            return False, None
        return True, self._sites.recovered.get(site)

    def _may_be_operand(self, site: Site) -> bool:
        if not self._possible_ready:
            self._possible_ready = True
            ast_sites = self._detector._possible_ast_network_sites(self._ir.raw_ast)
            if ast_sites is not None:
                # The lexical fallback runs when no authenticated syntax exists; include every
                # literal it could report (its executable-context check only removes sites).
                source = self._context.source_content or ""
                lexical = self._detector._literal_site(
                    source,
                    [match.start("literal") for match in self._detector._lexical_operand_matches(source)],
                )
                self._possible = ast_sites | set(lexical)
        return self._possible is None or site in self._possible


class DomainDetector(BaseRule):
    """
    Detect internal domains and infrastructure references.

    Looks for:
    - Internal domain patterns (*.internal, *.local, staging.*, dev.*)
    - Private IP addresses
    - Cloud storage buckets (S3, GCS)
    - Internal service discovery URLs
    """

    id = "domain-detector"
    name = "Internal Domain Detector"
    description = "Detects internal domains and infrastructure references"
    category = Category.DOMAIN
    severity = Severity.MEDIUM

    # Internal domain patterns
    INTERNAL_PATTERNS = [
        # Environment prefixes
        (
            r"\b(?:dev|development|staging|stg|stage|test|qa|uat|preprod|pre-prod|sandbox)[-.]",
            "staging_domain",
        ),
        (
            r"[-.](?:dev|development|staging|stg|stage|test|qa|uat|preprod|pre-prod|sandbox)\.",
            "staging_domain",
        ),
        # Cloud metadata host (SSRF/IMDS) -- specific, before the broad `.internal` suffix
        (r"\bmetadata\.google\.internal\b", "gcp_metadata_host"),
        # Kubernetes/container patterns
        (r"\.(?:svc\.cluster\.local|pod\.cluster\.local)", "k8s_service"),
        (r"(?:kubernetes|k8s)[-.]", "k8s_reference"),
        # AWS internal
        (r"\.(?:compute\.internal|ec2\.internal)", "aws_internal"),
        (r"\.(?:amazonaws\.com/internal|aws\.internal)", "aws_internal"),
        # Internal suffixes (generic, after provider-specific forms)
        (r"\.(?:internal|local|localhost|corp|intranet|private|lan)$", "internal_domain"),
        # Docker
        (r"(?:docker|container)[-.](?:host|internal)", "docker_internal"),
    ]
    _INTERNAL_PATTERN_REGEXES = tuple(
        (re.compile(pattern, re.IGNORECASE), domain_type) for pattern, domain_type in INTERNAL_PATTERNS
    )

    # DOM-01/DOM-04: internal-network naming anywhere in a host, not only as its last label. A
    # zone label must be followed by a registrable <domain>.<tld> ("x.int.example.com" is an
    # internal sub-zone; "who.int" / "private.com" are public registrations); the hyphen token
    # ("umbrella-internal.net", "internal-api.acme.com") may sit in any non-TLD label.
    _INTERNAL_ZONE_LABELS = frozenset({"corp", "intranet", "internal", "int", "lan", "priv", "private"})
    _INTERNAL_HYPHEN_TOKEN = "internal"

    # DOM-02: a host-shaped run that starts after a replacement back-reference ("$1.", "$&.",
    # "$<name>.", "$`.", "$'.", "\1.") is a fragment of a dynamically built value, not a host.
    _BACKREFERENCE_PREFIX = re.compile(
        r"(?:\$(?:[0-9]{1,2}|[&`']|<[A-Za-z_$][\w$]{0,63}>)|\\[0-9]{1,2})\.\Z"
    )
    _REPLACEMENT_METHODS = frozenset({"replace", "replaceAll"})

    _NETWORK_WORDS = {"url", "uri", "host", "hostname", "domain", "origin", "endpoint", "server", "gateway", "dsn"}
    _WORD_PARTS = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^a-zA-Z]|$)|[A-Z]?[a-z]+")
    _DIRECT_OPERAND = re.compile(
        r"""(?x)(?<![\w$])(?:
            (?P<quoted>["'])(?P<property>[\w$]+)(?P=quoted)\s*:
            |(?P<field>[\w$]+)\s*(?::|=(?![=>]))
            |(?:fetch|request|axios(?:\s*\.\s*(?:get|post|put|patch|delete|head|options|request))?
              |WebSocket|EventSource|Request|URL)\s*\(
        )\s*(?P<literal>["'`])"""
    )
    _REFERENCE_TOKEN = re.compile(r"""[^\s<>"'`()\[\]{},;|]+""")
    _REFERENCE_LABEL = re.compile(r"^[\w.-]+(?:=|:(?=[a-z][\w+.-]*://))", re.IGNORECASE)
    _SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
    _CLOUD_HINT = re.compile(r"s3[.:]|gs://|storage\.googleapis\.com|\.blob\.core\.windows\.net", re.IGNORECASE)
    _RESERVED_EXAMPLE_SUFFIXES = ("example", "example.com", "example.net", "example.org")
    _DOCUMENTATION_EXAMPLE = re.compile(
        r"(?i)(?:\b(?:example|sample|placeholder)\b|\bfor\s+example\b|\be\.g\.)"
    )
    _IPV4_TOKEN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")

    # File extensions that mark a value as a filename/asset, not a hostname (DQ-D03).
    _NON_DOMAIN_EXTS = (
        ".csv",
        ".json",
        ".md",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".html",
        ".css",
        ".scss",
        ".less",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".txt",
        ".yml",
        ".yaml",
        ".map",
        ".xml",
        ".pdf",
        ".zip",
        ".woff",
        ".woff2",
        ".ttf",
        ".ico",
    )

    @classmethod
    def _looks_like_non_domain(cls, value: str) -> bool:
        """True when the value is a filename/identifier rather than a hostname (DQ-D03).

        The file-extension check applies to the extracted HOST only, NOT the whole URL path -- a real
        internal/staging host whose PATH ends in an asset extension (https://staging.example.com/main.js)
        must still be reported. A host ends in a TLD, never a file extension; a bare token with no
        dotted host is not a domain."""
        v = value.strip()
        if "://" in v:
            v = v.split("://", 1)[1]
        elif v.startswith("//"):
            v = v[2:]
        host = v.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip().lower()
        if not host or "." not in host:
            return True  # bare token / identifier, not a dotted host
        return host.endswith(cls._NON_DOMAIN_EXTS)  # host ending in a FILE extension is a filename

    # Private IP patterns
    PRIVATE_IP_PATTERNS = [
        # Cloud metadata (IMDS) -- the single highest-signal SSRF target. SPECIFIC before the broad
        # 169.254.0.0/16 link-local so the loop `break` dedups to one finding for 169.254.169.254.
        (r"\b169\.254\.169\.254\b", "cloud_metadata_ip"),
        # 169.254.0.0/16 link-local (also the base for GCP/Azure IMDS reachability)
        (r"\b169\.254\.(?:[0-9]{1,3}\.)[0-9]{1,3}\b", "link_local_ip"),
        # 10.0.0.0/8
        (r"\b10\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}\b", "private_ip_10"),
        # 172.16.0.0/12
        (r"\b172\.(?:1[6-9]|2[0-9]|3[01])\.(?:[0-9]{1,3}\.)[0-9]{1,3}\b", "private_ip_172"),
        # 192.168.0.0/16
        (r"\b192\.168\.(?:[0-9]{1,3}\.)[0-9]{1,3}\b", "private_ip_192"),
        # 127.0.0.0/8 (loopback)
        (r"\b127\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}\b", "loopback_ip"),
    ]
    _PRIVATE_IP_REGEXES = tuple((re.compile(pattern), ip_type) for pattern, ip_type in PRIVATE_IP_PATTERNS)

    # Cloud storage patterns
    CLOUD_STORAGE_PATTERNS = [
        # AWS S3
        # Bounded quantifiers ({1,253}/{1,63}) keep this linear: the unbounded `[a-z0-9.-]+`
        # before `.s3.` overlapped the following literal and backtracked O(n^2) on long dotted
        # literals. A real hostname is <=253 chars, so the match set is unchanged.
        (
            r"(?:https?://)?([a-z0-9.-]{1,253})\.s3\.(?:[a-z0-9-]{1,63}\.)?amazonaws\.com(?=/|$)",
            "s3_bucket",
        ),
        (r"(?:https?://)?s3\.(?:[a-z0-9-]+\.)?amazonaws\.com/([a-z0-9.-]+)", "s3_bucket"),
        (r"s3://([a-z0-9.-]+)(?=/|$)", "s3_bucket"),
        # GCS
        (r"(?:https?://)?storage\.googleapis\.com/([a-z0-9._-]+)", "gcs_bucket"),
        (r"gs://([a-z0-9._-]+)(?=/|$)", "gcs_bucket"),
        # Azure
        # Bounded ({1,63}) for the same ReDoS reason as the S3 pattern: the unbounded `[a-z0-9]+`
        # before `.blob.` backtracked O(n^2) on a long alnum literal. Storage account names are
        # <=24 chars (DNS label <=63), so the match set is unchanged.
        (r"(?:https?://)?([a-z0-9]{1,63})\.blob\.core\.windows\.net(?=/|$)", "azure_blob"),
    ]

    _HOST_CANDIDATE = re.compile(
        r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]{1,63}\.)+[A-Za-z][A-Za-z0-9_-]{1,62}(?![A-Za-z0-9_-])"
    )

    def _iter_hosts(self, value: str) -> Iterator[tuple[str, int]]:
        seen: set[str] = set()
        for match in self._HOST_CANDIDATE.finditer(value):
            host = match.group(0).lower().rstrip(".")
            if host in seen or self._looks_like_non_domain(host):
                continue
            seen.add(host)
            yield host, match.start()

    @classmethod
    def _holds_host_candidate(cls, value: str) -> bool:
        """True when a bare string carries a host that needs network-operand evidence."""
        reference = value.strip()
        if reference.startswith("//") or cls._SCHEME.match(reference):
            return False  # an explicit URL is reported without operand evidence
        return any(
            not cls._looks_like_non_domain(match.group(0).lower().rstrip("."))
            for match in cls._HOST_CANDIDATE.finditer(value)
        )

    @classmethod
    def _is_reserved_example_host(cls, host: str) -> bool:
        return any(
            host == suffix or host.endswith(f".{suffix}")
            for suffix in cls._RESERVED_EXAMPLE_SUFFIXES
        )

    @classmethod
    def _internal_naming(cls, host: str) -> str | None:
        """Kind of internal-network naming inside a (lower-case) host (DOM-01/DOM-04), if any."""
        labels = host.split(".")
        if len(labels) < 2:
            return None
        if any(label in cls._INTERNAL_ZONE_LABELS for label in labels[:-2]):
            return "zone_label"
        if any(
            "-" in label and cls._INTERNAL_HYPHEN_TOKEN in label.split("-") for label in labels[:-1]
        ):
            return "hyphen_token"
        return None

    @classmethod
    def _is_replacement_fragment(
        cls,
        value: str,
        offset: int,
        host: str,
        literal: StringLiteral,
        replacement_sites: Callable[[], frozenset[Site]],
    ) -> bool:
        """True when a host-shaped run is part of a replacement template, not a host (DOM-02)."""
        if offset > 0:
            if value[offset - 1] == "$":
                # Glued to "$": an identifier or back-reference continuation (`$1.internal`).
                return True
            if cls._BACKREFERENCE_PREFIX.search(value, max(0, offset - 72), offset):
                return True
        if not host.split(".", 1)[0].isdigit():
            return False
        if offset > 0 and value[offset - 1] == "\\":
            return True  # sed-style back-reference `\1.internal`
        return literal.context == "TemplateLiteral" or (literal.line, literal.column) in replacement_sites()

    @classmethod
    def _replacement_argument_sites(cls, ir: IntermediateRepresentation) -> frozenset[Site]:
        """Literal coordinates of `.replace()/.replaceAll()` replacement-pattern arguments."""
        sites: set[Site] = set()
        for call in ir.function_calls:
            if call.name not in cls._REPLACEMENT_METHODS or len(call.arguments) < 2:
                continue
            argument = call.arguments[1]
            if not isinstance(argument, dict):
                continue
            parts = (
                argument.get("quasis") or []
                if argument.get("type") == "TemplateLiteral"
                else [argument] if argument.get("type") == "Literal" else []
            )
            for part in parts:
                start = (part.get("loc") or {}).get("start") or {} if isinstance(part, dict) else {}
                if "line" in start and "column" in start:
                    sites.add((start["line"], start["column"]))
        return frozenset(sites)

    @classmethod
    def _private_ip_is_documentation_example(
        cls,
        value: str,
        start: int,
        end: int,
    ) -> bool:
        left = max(value.rfind(separator, 0, start) + 1 for separator in (";", "\n", "\r", "|"))
        right_candidates = [
            position
            for separator in (";", "\n", "\r", "|")
            for position in (value.find(separator, end),)
            if position >= 0
        ]
        right = min(right_candidates, default=len(value))

        previous_ip = None
        for candidate in cls._IPV4_TOKEN.finditer(value, left, start):
            previous_ip = candidate
        if previous_ip is not None:
            left = max(left, previous_ip.end())
        next_ip = cls._IPV4_TOKEN.search(value, end, right)
        if next_ip is not None:
            right = min(right, next_ip.start())

        left = max(left, start - 96)
        right = min(right, end + 96)
        return bool(cls._DOCUMENTATION_EXAMPLE.search(value[left:right]))

    @classmethod
    def _cloud_references(cls, value: str) -> Iterator[tuple[int, str, str, str]]:
        if not cls._CLOUD_HINT.search(value):
            return
        for token in cls._REFERENCE_TOKEN.finditer(value):
            reference = token[0]
            label = cls._REFERENCE_LABEL.match(reference)
            start = label.end() if label else 0
            reference = reference[start:]
            if not reference.startswith("//") and not cls._SCHEME.match(reference):
                reference = "//" + reference
            try:
                parsed = urlsplit(reference)
                host = (parsed.hostname or "").rstrip(".")
                if not host or parsed.scheme not in {"", "https", "http", "gs", "s3"}:
                    continue
                # Reading the port validates the entire authority, including a malformed suffix.
                _ = parsed.port
            except ValueError:
                continue
            address = f"{parsed.scheme or 'https'}://{host}{parsed.path}"
            for pattern, storage_type in cls.CLOUD_STORAGE_PATTERNS:
                match = re.match(pattern, address, re.IGNORECASE)
                if match:
                    yield token.start() + start, storage_type, match[1], match[0]
                    break

    @classmethod
    def _network_field(cls, field: str) -> bool:
        words = cls._WORD_PARTS.findall(field)
        if any(word.lower().removesuffix("s") in cls._NETWORK_WORDS for word in words):
            return True
        # Common compact forms such as apiurl and servicehostname have no camel-case boundary.
        return bool(re.fullmatch(
            r"(?:api|base|service|proxy|web|ws|backend|public|asset|cdn|auth|server|app)"
            r"(?:url|uri|host(?:name)?|domain|origin|endpoint|server|gateway|dsn)s?",
            field, re.IGNORECASE,
        ))

    @classmethod
    def _lexical_operand_matches(cls, source: str) -> list[re.Match[str]]:
        return [
            match for match in cls._DIRECT_OPERAND.finditer(source)
            if not (field := match["property"] or match["field"]) or cls._network_field(field)
        ]

    @staticmethod
    def _literal_site(source: str, offsets: list[int]) -> Iterator[Site]:
        starts = [0, *(m.end() for m in re.finditer(r"\r\n|[\r\n\u2028\u2029]", source))]
        for offset in offsets:
            line = bisect_right(starts, offset)
            yield line, offset - starts[line - 1]

    @classmethod
    def _lexical_network_sites(cls, source: str) -> set[tuple[int, int]]:
        from bundleInspector.parser.lexical_context import code_context_offsets

        # A partial parser can still establish a direct assignment/argument. Require the exact
        # literal opener and an executable context so a neighbouring string cannot borrow it.
        matches = cls._lexical_operand_matches(source)
        if not matches:
            return set()
        valid = code_context_offsets(source, {match.start() for match in matches})
        return set(cls._literal_site(
            source, [match.start("literal") for match in matches if match.start() in valid],
        ))

    @classmethod
    def _network_operand_forwards(
        cls, kind: Any, node: dict[str, Any], key: str, index: int, count: int,
    ) -> bool:
        """True when `_network_literal_sites()` forwards an operand from `node` to this child."""
        if kind == "ConditionalExpression":
            return key in {"consequent", "alternate"}
        if kind == "LogicalExpression" or (kind == "BinaryExpression" and node.get("operator") == "+"):
            return key in {"left", "right"}
        if kind == "TemplateLiteral":
            return key in {"quasis", "expressions"}
        if kind == "SequenceExpression":
            return key == "expressions" and index == count - 1
        if kind in _FORWARDING_WRAPPERS:
            return key == "expression"
        # Arrays: direct network-field arrays and DOM-05 stable host arrays.
        return kind == "ArrayExpression" and key == "elements"

    @classmethod
    def _network_operand_starts(cls, kind: Any, node: dict[str, Any], key: str) -> bool:
        """True when this child may start an operand walk in `_network_literal_sites()`.

        Every initializer / assignment value is admitted (it may be reached through a binding).
        """
        from bundleInspector.rules.source_syntax import name

        if kind == "VariableDeclarator":
            return key == "init"
        if kind == "AssignmentExpression":
            return key == "right"
        if kind == "Property":
            return key == "value" and cls._network_field(name(node.get("key")))
        if kind in {"CallExpression", "NewExpression"} and key == "arguments":
            callee = node.get("callee") or {}
            if not isinstance(callee, dict):
                return False
            receiver = name(callee.get("object"))
            member = (
                name(callee.get("property")) if callee.get("type") == "MemberExpression" else name(callee)
            )
            return member in _NETWORK_CALLEES or (receiver == "axios" and member in _AXIOS_METHODS)
        return False

    @classmethod
    def _possible_ast_network_sites(cls, root: Any) -> set[Site] | None:
        """Over-approximate the Literal/TemplateElement sites `_network_literal_sites()` can reach.

        One bounded pass over the parser-owned AST. Shadowing, projection and binding checks are
        deliberately ignored, so the result is a superset; None means the walk bound was hit.
        """
        possible: set[Site] = set()
        if not isinstance(root, dict):
            return possible
        stack: list[tuple[dict[str, Any], bool]] = [(root, False)]
        visited = 0
        while stack:
            node, reachable = stack.pop()
            visited += 1
            if visited > _MAX_PREFILTER_NODES:
                return None
            kind = node.get("type")
            if reachable and kind in {"Literal", "TemplateElement"}:
                start = (node.get("loc") or {}).get("start") or {}
                if "line" in start and "column" in start:
                    possible.add((start["line"], start["column"]))
            for key, value in node.items():
                if key in {"loc", "range", "raw"} or (kind == "JSXElement" and key == "securityProjections"):
                    continue
                if isinstance(value, dict):
                    if "type" in value:
                        stack.append((
                            value,
                            (reachable and cls._network_operand_forwards(kind, node, key, 0, 1))
                            or cls._network_operand_starts(kind, node, key),
                        ))
                elif isinstance(value, list):
                    count = len(value)
                    starts = cls._network_operand_starts(kind, node, key)
                    for index, child in enumerate(value):
                        if isinstance(child, dict) and "type" in child:
                            stack.append((
                                child,
                                (reachable and cls._network_operand_forwards(kind, node, key, index, count))
                                or starts,
                            ))
        return possible

    @classmethod
    def _network_literal_sites(
        cls, ir: IntermediateRepresentation, context: AnalysisContext,
    ) -> _NetworkSites:
        """Index only operands that contribute to an address, including stable local aliases."""
        from bundleInspector.rules.source_syntax import (
            SyntaxBudgetExceeded,
            name,
            record_syntax_incomplete,
            source_syntax,
        )

        syntax = source_syntax(ir, context)
        if syntax is None:
            return _NetworkSites(cls._lexical_network_sites(context.source_content or ""))
        direct: set[Site] = set()
        recovered: dict[Site, _RecoveredHostSite] = {}
        recovery = _HostArrayRecovery(syntax, cls._holds_host_candidate)
        pending: list[tuple[Any, _RecoveredHostSite | None]] = []
        try:
            for node in syntax.nodes:
                kind = node["type"]
                if kind in {"VariableDeclarator", "AssignmentExpression", "Property"}:
                    key = node.get("id") or node.get("left") or node.get("key")
                    field = node
                    if isinstance(key, dict) and key.get("type") == "MemberExpression":
                        field = key
                        key = key.get("property")
                    if not cls._network_field(name(key)):
                        continue
                    if field.get("computed") and isinstance(key, dict) and key.get("type") != "Literal":
                        # A computed key uses the value of its binding.
                        projected = None if syntax.dynamic_scope else syntax.project(key)
                        if projected is None or projected.conditional or not cls._network_field(projected.value):
                            continue
                    value = node.get("init") or node.get("right") or node.get("value")
                    if isinstance(value, dict) and value.get("type") == "ArrayExpression":
                        pending.extend((element, None) for element in value.get("elements") or [])
                    else:
                        pending.append((value, None))
                elif kind in {"CallExpression", "NewExpression"}:
                    callee = node.get("callee") or {}
                    receiver = name(callee.get("object"))
                    member = name(callee.get("property")) if callee.get("type") == "MemberExpression" else name(callee)
                    if callee.get("type") == "Identifier" and member == "fetch" and (
                        syntax.dynamic_scope or syntax.scopes[id(callee)].owner(member) is not None
                        or syntax.has_direct_write(callee)
                    ):
                        continue
                    arguments = node.get("arguments") or []
                    if receiver == "axios" and member in _AXIOS_METHODS:
                        pending.extend((argument, None) for argument in arguments[:1])
                    elif member in _NETWORK_CALLEES:
                        pending.extend((argument, None) for argument in arguments[:2 if member == "URL" else 1])

            # A node reached through a recovered array is revisited if it is also a direct operand,
            # so direct evidence always wins over recovery provenance.
            seen: set[tuple[int, bool]] = set()
            while pending:
                node, provenance = pending.pop()
                if not isinstance(node, dict) or (id(node), provenance is None) in seen:
                    continue
                seen.add((id(node), provenance is None))
                kind = node.get("type")
                if kind in {"Literal", "TemplateElement"}:
                    start = (node.get("loc") or {}).get("start") or {}
                    if "line" in start and "column" in start:
                        site = (start["line"], start["column"])
                        if provenance is None:
                            direct.add(site)
                        else:
                            recovered.setdefault(site, provenance)
                elif kind == "Identifier" and not syntax.dynamic_scope:
                    initializer = syntax.initializer(node)
                    if isinstance(initializer, dict) and initializer.get("type") == "ArrayExpression":
                        use = (node.get("loc") or {}).get("start") or {}
                        origin = provenance or _RecoveredHostSite(
                            binding=name(node),
                            use_line=int(use.get("line") or 0),
                            use_column=int(use.get("column") or 0),
                        )
                        pending.extend((element, origin) for element in recovery.elements(node, initializer))
                    else:
                        pending.append((initializer or syntax.straight_line_string(node), provenance))
                elif kind == "ConditionalExpression":
                    pending.extend(((node.get("consequent"), provenance), (node.get("alternate"), provenance)))
                elif kind == "LogicalExpression" or (kind == "BinaryExpression" and node.get("operator") == "+"):
                    pending.extend(((node.get("left"), provenance), (node.get("right"), provenance)))
                elif kind == "TemplateLiteral":
                    pending.extend((quasi, provenance) for quasi in node.get("quasis") or [])
                    pending.extend((expression, provenance) for expression in node.get("expressions") or [])
                elif kind == "SequenceExpression":
                    pending.extend((expression, provenance) for expression in (node.get("expressions") or [])[-1:])
                elif kind in _FORWARDING_WRAPPERS:
                    pending.append((node.get("expression"), provenance))
        except SyntaxBudgetExceeded as error:
            record_syntax_incomplete(context, str(error))
        sites = direct | set(recovered)
        cls._record_host_array_events(context, recovery, sites)
        return _NetworkSites(sites, {site: origin for site, origin in recovered.items() if site not in direct})

    @staticmethod
    def _record_host_array_events(
        context: AnalysisContext, recovery: _HostArrayRecovery, sites: set[Site],
    ) -> None:
        """Disclose a withheld host-array recovery that was not a proven in-file mutation.

        Budget exhaustion and an unresolved alias/escape are recorded under distinct reasons; a
        withheld element that is reported through another network operand is not a loss.
        """
        reasons = sorted({
            reason
            for reason, element_sites in recovery.withheld
            if any(site not in sites for site in element_sites)
        })
        if not reasons:
            return
        events = context.metadata.setdefault("analysis_incomplete", [])
        if not isinstance(events, list):
            return
        for reason in reasons:
            event = {
                "component": "domain_detector",
                "phase": "host_array_recovery",
                "reason": reason,
                "partial_results": True,
            }
            if event not in events:
                events.append(event)

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Match internal domains in IR."""
        seen_values: set[tuple[object, ...]] = set()
        oracle = _NetworkOperandOracle(type(self), ir, context)
        replacement_cache: list[frozenset[Site]] = []

        def replacement_sites() -> frozenset[Site]:
            if not replacement_cache:
                replacement_cache.append(self._replacement_argument_sites(ir))
            return replacement_cache[0]

        for literal in ir.string_literals:
            value = literal.value

            # Skip short strings
            if len(value) < 5:
                continue

            # Check internal domain patterns
            for domain, offset in self._iter_hosts(value):
                if self._is_reserved_example_host(domain):
                    continue
                if self._is_replacement_fragment(value, offset, domain, literal, replacement_sites):
                    continue
                handled = False
                for pattern, domain_type in self._INTERNAL_PATTERN_REGEXES:
                    if not pattern.search(domain):
                        continue
                    recovered: _RecoveredHostSite | None = None
                    if domain_type == "staging_domain":
                        admitted, recovered = self._address_provenance(value, domain, literal, oracle)
                        if not admitted:
                            continue
                    handled = True
                    result = self._domain_result(
                        seen_values, domain, domain_type, literal, offset, recovered, None,
                    )
                    if result is not None:
                        yield result
                    break
                internal_naming = None if handled else self._internal_naming(domain)
                if internal_naming is not None:
                    # Internal-network naming inside the host requires the same address provenance
                    # as an environment prefix: dotted keys such as "errors.internal.message" or
                    # "state.private.value" are not hosts.
                    admitted, recovered = self._address_provenance(value, domain, literal, oracle)
                    if admitted:
                        result = self._domain_result(
                            seen_values, domain, "internal_domain", literal, offset, recovered,
                            internal_naming,
                        )
                        if result is not None:
                            yield result

            # Check private IPs
            for pattern, ip_type in self._PRIVATE_IP_REGEXES:
                for match in pattern.finditer(value):
                    ip = match.group(0)

                    # A dotted numeric token surrounding the match means this is a sub-IP of an
                    # invalid larger value (e.g. 999.10.0.0.1), not a standalone address.
                    if (match.start() > 0 and value[match.start() - 1] in ".0123456789") or (
                        match.end() < len(value) and value[match.end()] in ".0123456789"
                    ):
                        continue

                    # Validate octets are <= 255
                    parts = ip.split(".")
                    if any(int(p) > 255 for p in parts):
                        continue
                    if ip_type.startswith(
                        "private_ip_"
                    ) and self._private_ip_is_documentation_example(
                        value,
                        match.start(),
                        match.end(),
                    ):
                        continue
                    sig: tuple[object, ...] = ("ip", ip, literal.line)
                    if sig in seen_values:
                        continue
                    seen_values.add(sig)

                    if ip_type == "cloud_metadata_ip":
                        sev = Severity.HIGH
                        title = "Cloud Metadata (IMDS) Endpoint"
                        desc = (
                            f"Reference to the cloud instance-metadata service {ip} -- a prime "
                            f"SSRF target (steals IAM/instance credentials)."
                        )
                        tags = ["ip", "ssrf", "cloud-metadata"]
                    elif ip_type == "link_local_ip":
                        sev = Severity.MEDIUM
                        title = "Link-Local Address"
                        desc = f"Reference to a link-local address {ip} (169.254.0.0/16) -- SSRF/IMDS reachable."
                        tags = ["ip", "link-local"]
                    else:
                        sev = Severity.LOW if ip_type == "loopback_ip" else Severity.MEDIUM
                        title = "Private IP Address"
                        desc = f"Found private IP address: {ip}"
                        tags = ["ip", "private"]
                    yield RuleResult(
                        rule_id=self.id,
                        category=self.category,
                        severity=sev,
                        confidence=Confidence.HIGH,
                        title=title,
                        description=desc,
                        extracted_value=ip,
                        value_type=ip_type,
                        line=literal.line,
                        column=literal.column + match.start(),
                        ast_node_type="Literal",
                        tags=tags,
                    )

            # Check cloud storage
            for offset, storage_type, bucket, address in self._cloud_references(value):
                sig = ("storage", storage_type, address, literal.line)
                if sig in seen_values:
                    continue
                seen_values.add(sig)
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    title=f"Cloud Storage: {storage_type.replace('_', ' ').upper()}",
                    description=f"Found cloud storage reference: {bucket}",
                    extracted_value=value,
                    value_type=storage_type,
                    line=literal.line,
                    column=literal.column + offset,
                    ast_node_type="Literal",
                    tags=["cloud", storage_type],
                    metadata={"bucket": bucket},
                )

    def _address_provenance(
        self,
        value: str,
        domain: str,
        literal: StringLiteral,
        oracle: _NetworkOperandOracle,
    ) -> tuple[bool, _RecoveredHostSite | None]:
        """Admit a host only when the literal is that URL/host and an address is evident.

        An explicit URL (scheme or `//`) is an address by syntax; a bare host must be an operand
        that contributes to a network address.
        """
        reference = value.strip()
        explicit = reference.startswith("//") or bool(self._SCHEME.match(reference))
        try:
            host = urlsplit(reference if explicit else "//" + reference).hostname
        except ValueError:
            return False, None
        if not host or domain != host.rstrip("."):
            return False, None
        if explicit:
            return True, None
        return oracle.provenance((literal.line, literal.column))

    def _domain_result(
        self,
        seen_values: set[tuple[object, ...]],
        domain: str,
        domain_type: str,
        literal: StringLiteral,
        offset: int,
        recovered: _RecoveredHostSite | None,
        internal_naming: str | None,
    ) -> RuleResult | None:
        sig: tuple[object, ...] = ("domain", domain, domain_type, literal.line)
        if sig in seen_values:
            return None
        seen_values.add(sig)
        metadata: dict[str, Any] = {}
        if internal_naming is not None:
            metadata["internal_naming"] = internal_naming
        if recovered is not None:
            metadata.update({
                "host_provenance": "indirect_host_array",
                "host_array_binding": recovered.binding,
                "network_use_line": recovered.use_line,
                "network_use_column": recovered.use_column,
            })
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=f"Internal Domain: {domain_type.replace('_', ' ').title()}",
            description=f"Found reference to internal/staging domain: {domain}",
            extracted_value=domain,
            value_type=domain_type,
            line=literal.line,
            column=literal.column + offset,
            ast_node_type="Literal",
            tags=["domain", domain_type],
            metadata=metadata,
        )

    def _extract_domain(self, value: str) -> str:
        """Extract domain from URL or string."""
        # Try to extract domain from URL. Bounded quantifiers ({1,253}/{2,63}) keep this linear --
        # the unbounded `[a-zA-Z0-9.-]+` overlapped the following `.[a-zA-Z]{2,}` literal and
        # backtracked O(n^2) on a long dotted/alnum literal with no letter-TLD (same ReDoS class the
        # S3 CLOUD_STORAGE pattern was already bounded for). A hostname is <=253 chars, a DNS/TLD
        # label <=63, so the match set is unchanged for real domains.
        match = re.search(r"(?:https?://)?([a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,63})", value)
        if match:
            return match.group(1)

        return value
