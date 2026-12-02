"""
enh1: client-side access-control gating detection.

Flags endpoint findings whose HTTP/WebSocket call is reachable ONLY behind a browser-side
authorization check (if(user.isAdmin), flags.canX && fetch(...), if(!hasRole(...)) return;).
These are the classic bypass surface -- replay the request with a normal session. Purely
additive: it tags + raises severity of gated endpoints and never drops any finding.

FLG-01: `role_check_atom()` / `role_check_condition()` classify standalone client-side role and
permission checks (`"admin"===e.role`, `e.isSuperuser ? ... : ...`, `hasRole("admin")`,
`roles.includes("admin")`) that gate UI rather than a request, for the flag detector.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from bundleInspector.core.finding_semantics import is_network_request_finding
from bundleInspector.storage.models import (
    Finding,
    GuardCondition,
    IntermediateRepresentation,
    Severity,
)

_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_AUTH_SUBJECT_ROOTS = frozenset(
    {
        "account",
        "auth",
        "authorization",
        "claims",
        "context",
        "ctx",
        "currentuser",
        "identity",
        "member",
        "principal",
        "session",
        "subject",
        "user",
    }
)
_BROWSER_PERMISSION_PATHS = (
    "navigator.permissions",
    "notification.permission",
    "permissionstatus.",
    "pushmanager.permission",
)


def _subtokens(tokens: Iterable[object] | None) -> set[str]:
    subs: set[str] = set()
    for tok in tokens or []:
        for part in re.split(r"[._]|(?<=[a-z0-9])(?=[A-Z])", str(tok)):
            if part:
                subs.add(part.lower())
        subs.add(str(tok).lower())
    return subs


def _raw_tokens(tokens: Iterable[object] | None) -> set[str]:
    return {str(token).strip() for token in tokens or () if str(token).strip()}


def _has_auth_subject_path(raw: set[str], names: set[str]) -> bool:
    for token in raw:
        lowered = token.lower()
        if "." not in lowered:
            continue
        root, leaf = lowered.split(".", 1)
        if root in _AUTH_SUBJECT_ROOTS and any(
            part in names for part in re.split(r"[._]", leaf) if part
        ):
            return True
    return False


def _has_compound_can_token(raw: set[str]) -> bool:
    for token in raw:
        for part in re.split(r"[._]", token):
            if re.fullmatch(r"(?:can|cant)(?:[A-Z][A-Za-z0-9]*|_[A-Za-z0-9_]+)", part):
                return True
    return False


def classify_guard(tokens: Iterable[object] | None) -> str | None:
    """Classify a guard's tokens into an access-control kind, or None (FP gate)."""
    raw = _raw_tokens(tokens)
    lowered_raw = {token.lower() for token in raw}
    subs = _subtokens(tokens)
    if subs & {"entitlement", "entitlements", "hasentitlement", "isentitled"}:
        return "entitlement"
    browser_permission = any(
        token == prefix.rstrip(".") or token.startswith(prefix)
        for token in lowered_raw
        for prefix in _BROWSER_PERMISSION_PATHS
    )
    if not browser_permission and (
        subs
        & {
        "permissions",
        "haspermission",
        "checkpermission",
        "perm",
        "perms",
        "acl",
        "grant",
        "grants",
        }
        or _has_auth_subject_path(raw, {"permission", "permissions", "perm", "perms"})
    ):
        return "permission"
    if subs & {
        "admin",
        "isadmin",
        "hasadmin",
        "administrator",
        "superadmin",
        "sysadmin",
        "superuser",
        "issuperuser",
        "isroot",
        "hasroot",
    }:
        return "role"
    if subs & {"role", "roles", "hasrole", "checkrole", "inrole"}:
        return "role"
    if subs & {
        "authorize",
        "authorized",
        "authorization",
        "isauthorized",
        "hasauthorization",
        "hasaccess",
        "checkaccess",
        "accesscontrol",
        "canaccess",
        "isallowed",
    }:
        return "generic-authz"
    if _has_auth_subject_path(raw, {"access", "allowed", "authorization"}):
        return "generic-authz"
    if _has_compound_can_token(raw):
        return "generic-authz"
    return None


def _slice_source(source: str, guard: GuardCondition) -> str:
    if not source or guard.test_start <= 0:
        return ""
    lines = source.split("\n")
    seg = lines[guard.test_start - 1 : (guard.test_end or guard.test_start)]
    return re.sub(r"\s+", " ", " ".join(s.strip() for s in seg)).strip()[:120]


def _line_start_offsets(source: str) -> list[int]:
    """Absolute char offset at which each 1-based line begins (index 0 => line 1)."""
    offsets = [0]
    for i, ch in enumerate(source):
        if ch == "\n":
            offsets.append(i + 1)
    return offsets


def _finding_offset(finding: Finding, line_starts: list[int]) -> int:
    """Absolute char offset of a finding's evidence anchor, or -1 if not derivable."""
    ev = getattr(finding, "evidence", None)
    if ev is None:
        return -1
    line = ev.line or 0
    if line <= 0 or line > len(line_starts):
        return -1
    col = ev.column or 0
    return line_starts[line - 1] + col


def _guard_has_offsets(guard: GuardCondition) -> bool:
    # Both bounds must be real. A guard with only an end offset (start == -1
    # sentinel) would otherwise gate everything from file start (off < -1 is
    # never true), mis-tagging endpoints that precede the guard.
    return (
        guard.guarded_end_off is not None
        and guard.guarded_end_off >= 0
        and guard.guarded_start_off is not None
        and guard.guarded_start_off >= 0
    )


def _guard_contains_offset(guard: GuardCondition, off: int) -> bool:
    """True if `off` lies in the guarded body but NOT inside the test expression."""
    if off < guard.guarded_start_off or off >= guard.guarded_end_off:
        return False
    if (
        guard.test_end_off is not None
        and guard.test_end_off >= 0
        and guard.test_start_off <= off < guard.test_end_off
    ):
        return False
    return True


def _guard_contains_line(guard: GuardCondition, line: int) -> bool:
    """Line-based fallback containment (used only when offsets are unavailable)."""
    if not (guard.guarded_start <= line <= guard.guarded_end):
        return False
    if guard.test_start <= line <= guard.test_end:
        return False
    return True


def _severity_from_str(name: str) -> Severity:
    try:
        return Severity(str(name).lower())
    except ValueError:
        return Severity.MEDIUM


def annotate_client_side_gating(
    findings: list[Finding],
    ir: IntermediateRepresentation | None,
    source_content: str = "",
    config: Any | None = None,
) -> None:
    """Tag + raise severity of endpoint findings sitting inside a client-side authz guard."""
    enabled = getattr(config, "client_side_gating_enabled", True) if config is not None else True
    if not enabled or ir is None or not getattr(ir, "guard_conditions", None):
        return

    guards = []
    for g in ir.guard_conditions:
        if g.guarded_start <= 0:
            continue
        kind = classify_guard(g.tokens)
        if kind is None:
            continue
        g.kind = kind
        guards.append(g)
    if not guards:
        return

    target = _severity_from_str(
        getattr(config, "client_side_gating_severity", "medium") if config is not None else "medium"
    )

    line_starts = _line_start_offsets(source_content or "")
    # Precompute each guard's source-expr ONCE (there are few guards). _slice_source splits the whole
    # source, and it was called per guarded finding -> O(guarded_findings x source_len), quadratic on a
    # single-line minified bundle with many endpoints inside one guard. Keyed by guard identity.
    guard_exprs = {
        id(g): (_slice_source(source_content, g) or " ".join(sorted(g.tokens))) for g in guards
    }

    for finding in findings:
        if not is_network_request_finding(finding):
            continue
        if "client_side_gated_endpoint" in finding.tags:
            continue
        line = finding.evidence.line if finding.evidence else 0
        raw_sites = (finding.metadata or {}).get("call_sites") or [
            (line, finding.evidence.column if finding.evidence else 0)
        ]
        sites = [
            (int(site[0]), int(site[1]))
            for site in raw_sites
            if isinstance(site, (tuple, list)) and len(site) >= 2 and int(site[0]) > 0
        ]
        if not sites:
            continue
        candidates_by_site = []
        for site_line, site_column in sites:
            # Preserve the finding object while computing the precise callsite offset.
            off = (
                line_starts[site_line - 1] + site_column
                if 0 < site_line <= len(line_starts)
                else -1
            )
            candidates = []
            for g in guards:
                if _guard_has_offsets(g) and off >= 0:
                    if _guard_contains_offset(g, off):
                        candidates.append(g)
                elif _guard_contains_line(g, site_line):
                    candidates.append(g)
            candidates_by_site.append(candidates)
        # The merged endpoint is guard-only only when EVERY observed callsite is guarded.
        if not candidates_by_site or any(not candidates for candidates in candidates_by_site):
            continue
        candidates = [candidate for group in candidates_by_site for candidate in group]
        off = -1
        inner = min(
            candidates,
            key=lambda g: (
                (g.guarded_end_off - g.guarded_start_off)
                if (_guard_has_offsets(g) and off >= 0)
                else (g.guarded_end - g.guarded_start) * 10_000,
                g.guarded_start_off if _guard_has_offsets(g) else g.guarded_start,
            ),
        )
        guard_expr = guard_exprs[id(inner)]

        finding.tags.append("client_side_gated_endpoint")
        finding.tags.append("access-control")
        finding.metadata["client_side_gated"] = True
        finding.metadata["guard_kind"] = inner.kind
        finding.metadata["guard_expr"] = guard_expr
        finding.metadata["guard_source"] = inner.node_kind
        finding.metadata["guard_polarity"] = inner.polarity
        finding.metadata["guard_scope"] = inner.scope
        finding.metadata["guard_line"] = inner.test_start_line

        tgt = target
        conf = getattr(finding.confidence, "value", finding.confidence)
        if inner.kind in ("role", "permission", "entitlement") and str(conf).lower() == "high":
            tgt = Severity.HIGH
        if _SEVERITY_RANK.get(finding.severity, 0) < _SEVERITY_RANK.get(tgt, 2):
            finding.severity = tgt


# --------------------------------------------------------------------------- FLG-01 role checks

ParentOf = Callable[[Mapping[str, Any]], Mapping[str, Any] | None]

_ROLE_WRAPPER_KINDS = frozenset(
    {"ChainExpression", "ParenthesizedExpression", "TSNonNullExpression", "TSAsExpression"}
)
_ROLE_EQUALITY_OPERATORS = frozenset({"===", "!==", "==", "!="})
_ROLE_ORDER_OPERATORS = _ROLE_EQUALITY_OPERATORS | {"<", "<=", ">", ">="}
_ROLE_TEST_KINDS = frozenset(
    {"IfStatement", "WhileStatement", "DoWhileStatement", "ForStatement", "ConditionalExpression"}
)
# Privileged role vocabulary of a compared literal ("admin", "ROLE_ADMIN", "super_admin", "org:owner").
_PRIVILEGED_ROLE_TOKENS = frozenset(
    {
        "admin",
        "admins",
        "administrator",
        "administrators",
        "superadmin",
        "superuser",
        "sysadmin",
        "root",
        "staff",
        "owner",
        "internal",
        "moderator",
        "employee",
    }
)
_PRIVILEGED_ROLE_PAIRS = frozenset({("super", "admin"), ("super", "user"), ("sys", "admin")})
_NEGATING_ROLE_TOKENS = frozenset({"non", "not", "no", "un"})
_ROLE_LITERAL_SHAPE = re.compile(r"[A-Za-z][A-Za-z0-9_.:\- ]{0,63}")
_PERMISSION_LITERAL_SHAPE = re.compile(r"[A-Za-z][A-Za-z0-9_.:\-/*]{0,63}")
_NAME_TOKEN_SPLIT = re.compile(r"[_.:\-\s]+|(?<=[a-z0-9])(?=[A-Z])")
# Owners whose bare type/kind/level/group field names the authenticated subject's role.
_ROLE_SUBJECT_OWNERS = frozenset(
    {
        "user",
        "currentuser",
        "account",
        "member",
        "principal",
        "session",
        "identity",
        "profile",
        "me",
        "viewer",
        "auth",
        "claims",
    }
)
_ROLE_FIELD_TOKENS = frozenset(
    {"role", "roles", "permission", "permissions", "privilege", "privileges", "authority", "authorities"}
)
_ROLE_CATEGORY_TOKENS = frozenset({"type", "kind", "level", "group", "tier"})
_ROLE_CATEGORY_QUALIFIERS = frozenset({"user", "account", "member", "access", "customer"})
_ROLE_GETTERS = frozenset({"getrole", "getuserrole", "getcurrentrole", "getrolename", "getroles"})
# Boolean names: is<Core>[<Suffix>] (is_staff, isSuperUser, isAdminUser) and has<StrongCore>[<Suffix>].
_PRIVILEGED_BOOLEAN_CORES = frozenset(
    {"admin", "administrator", "superadmin", "superuser", "sysadmin", "staff", "owner", "moderator", "employee"}
)
_PRIVILEGED_HAS_CORES = frozenset({"admin", "administrator", "superadmin", "superuser", "sysadmin", "staff"})
_PRIVILEGED_BOOLEAN_SUFFIXES = ("user", "role", "account", "access", "rights", "privileges", "member")
_ROLE_CHECK_FUNCTIONS = frozenset(
    {
        "hasrole",
        "hasanyrole",
        "hasanyroles",
        "hasallroles",
        "hasroles",
        "isinrole",
        "inrole",
        "checkrole",
        "userhasrole",
    }
)
_PERMISSION_CHECK_FUNCTIONS = frozenset(
    {
        "haspermission",
        "hasanypermission",
        "hasallpermissions",
        "haspermissions",
        "checkpermission",
        "userhaspermission",
        "hasprivilege",
        "isgranted",
        "hasauthority",
        "hasanyauthority",
        "hasentitlement",
    }
)
_MEMBERSHIP_METHODS = frozenset({"includes", "indexOf", "has", "contains"})
_ROLE_COLLECTIONS = frozenset(
    {"roles", "userroles", "rolenames", "rolelist", "groups", "usergroups", "scopes"}
)
_PERMISSION_COLLECTIONS = frozenset(
    {"permissions", "userpermissions", "perms", "privileges", "authorities", "grants", "entitlements"}
)
_MAX_ROLE_RENDER = 160
_ELLIPSIS = "…"


@dataclass(frozen=True, slots=True)
class RoleCheckAtom:
    """One syntactic client-side role/permission check."""

    kind: str  # comparison | switch_case | privileged_flag | role_call | permission_call | *_membership
    subject: str  # rendered role subject (member path or call)
    value: str | None  # privileged role / permission literal, when the check names one
    boolean_name: str | None  # name of a privileged boolean, for de-duplication with admin_flag


@dataclass(frozen=True, slots=True)
class RoleCheckCondition:
    """The boolean condition that a role-check atom belongs to."""

    anchor: Mapping[str, Any]
    guard_source: str  # if | ternary | loop | logical | switch | expression
    expression: str


def _name_tokens(name: str) -> list[str]:
    return [part.lower() for part in _NAME_TOKEN_SPLIT.split(name) if part]


def _normalized(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _may_be_privileged_boolean(name: str) -> bool:
    """Cheap pre-check before tokenizing an identifier / property name."""
    lowered = name.lower()
    return lowered.startswith(("is", "has")) or lowered in _PRIVILEGED_BOOLEAN_CORES


def _unwrap(node: Any) -> Any:
    for _ in range(64):
        if not isinstance(node, Mapping):
            return node
        kind = node.get("type")
        if kind in _ROLE_WRAPPER_KINDS:
            node = node.get("expression")
        elif kind == "SequenceExpression":
            expressions = node.get("expressions") or []
            node = expressions[-1] if expressions else None
        else:
            return node
    return node


def _string_value(node: Any) -> str | None:
    node = _unwrap(node)
    if not isinstance(node, Mapping):
        return None
    if node.get("type") == "Literal" and isinstance(node.get("value"), str):
        return str(node["value"])
    if node.get("type") == "TemplateLiteral" and not node.get("expressions"):
        quasis = node.get("quasis") or []
        return "".join(
            str((quasi.get("value") or {}).get("cooked") or "")
            for quasi in quasis
            if isinstance(quasi, Mapping)
        )
    return None


def _property_name(member: Mapping[str, Any]) -> str | None:
    prop = member.get("property")
    if not isinstance(prop, Mapping):
        return None
    if not member.get("computed") and prop.get("type") in {"Identifier", "PrivateIdentifier"}:
        value = prop.get("name")
        return value if isinstance(value, str) else None
    if member.get("computed"):
        return _string_value(prop)
    return None


def static_member_path(node: Any) -> list[str] | None:
    """`a.b["c"].d` -> ["a", "b", "c", "d"]; None for a computed or call-rooted chain."""
    parts: list[str] = []
    current = _unwrap(node)
    for _ in range(64):
        if not isinstance(current, Mapping):
            return None
        kind = current.get("type")
        if kind == "Identifier" and isinstance(current.get("name"), str):
            parts.append(current["name"])
            return parts[::-1]
        if kind == "ThisExpression":
            parts.append("this")
            return parts[::-1]
        if kind != "MemberExpression":
            return None
        prop = _property_name(current)
        if prop is None:
            return None
        parts.append(prop)
        current = _unwrap(current.get("object"))
    return None


def terminal_name(node: Any) -> str | None:
    """Last static name of an identifier / member / call callee (`(0,o.useFlags)` -> useFlags)."""
    node = _unwrap(node)
    if not isinstance(node, Mapping):
        return None
    if node.get("type") == "Identifier":
        value = node.get("name")
        return value if isinstance(value, str) else None
    if node.get("type") == "MemberExpression":
        return _property_name(node)
    return None


def _is_privileged_role_value(text: str) -> bool:
    if not _ROLE_LITERAL_SHAPE.fullmatch(text):
        return False
    tokens = _name_tokens(text)
    if not tokens or any(token in _NEGATING_ROLE_TOKENS for token in tokens):
        return False
    return any(token in _PRIVILEGED_ROLE_TOKENS for token in tokens) or any(
        pair in _PRIVILEGED_ROLE_PAIRS for pair in zip(tokens, tokens[1:], strict=False)
    )


def _is_role_subject_path(path: list[str]) -> bool:
    tokens = _name_tokens(path[-1])
    if not tokens:
        return False
    if any(token in _ROLE_FIELD_TOKENS for token in tokens):
        return True
    if tokens[-1] in _ROLE_CATEGORY_TOKENS:
        if len(tokens) >= 2:
            return tokens[-2] in _ROLE_CATEGORY_QUALIFIERS
        return len(path) >= 2 and _normalized(path[-2]) in _ROLE_SUBJECT_OWNERS
    return False


def _role_subject(node: Any) -> str | None:
    """Rendered subject when `node` reads a role/permission field (or a role getter)."""
    node = _unwrap(node)
    if not isinstance(node, Mapping):
        return None
    if node.get("type") == "CallExpression":
        name = terminal_name(node.get("callee"))
        arguments = node.get("arguments") or []
        if name is None:
            return None
        if _normalized(name) in _ROLE_GETTERS and not arguments:
            return render_expression(node)
        if name == "get" and len(arguments) == 1:
            key = _string_value(arguments[0])
            if key and _is_role_subject_path([key]):
                return render_expression(node)
        return None
    path = static_member_path(node)
    if path is None or not _is_role_subject_path(path):
        return None
    return ".".join(path)


def _privileged_boolean(path: list[str]) -> bool:
    tokens = _name_tokens(path[-1])
    if len(tokens) >= 2 and tokens[0] in {"is", "has"}:
        cores = _PRIVILEGED_BOOLEAN_CORES if tokens[0] == "is" else _PRIVILEGED_HAS_CORES
        core = "".join(tokens[1:])
        return core in cores or any(
            core == f"{base}{suffix}" for base in cores for suffix in _PRIVILEGED_BOOLEAN_SUFFIXES
        )
    # A bare privileged field of the authenticated subject (`user.admin`, `currentUser.staff`).
    return (
        bool(tokens)
        and "".join(tokens) in _PRIVILEGED_BOOLEAN_CORES
        and len(path) >= 2
        and _normalized(path[-2]) in _ROLE_SUBJECT_OWNERS
    )


def in_boolean_context(node: Mapping[str, Any], parent_of: ParentOf) -> bool:
    """True when the value of `node` is consumed as a condition (test, `!` or a logical guard)."""
    current: Mapping[str, Any] = node
    for _ in range(64):
        parent = parent_of(current)
        if parent is None:
            return False
        kind = parent.get("type")
        if kind in _ROLE_WRAPPER_KINDS or (kind == "UnaryExpression" and parent.get("operator") == "!"):
            current = parent
            continue
        if kind == "LogicalExpression":
            return parent.get("operator") in {"&&", "||"}
        return kind in _ROLE_TEST_KINDS and parent.get("test") is current
    return False


def _literal_arguments(node: Any) -> list[str]:
    node = _unwrap(node)
    if isinstance(node, Mapping) and node.get("type") == "ArrayExpression":
        values = [_string_value(element) for element in node.get("elements") or []]
        return [value for value in values if value is not None]
    value = _string_value(node)
    return [value] if value is not None else []


def role_check_atom(node: Mapping[str, Any], parent_of: ParentOf) -> RoleCheckAtom | None:
    """Classify one AST node as a client-side role / permission check (FLG-01), or None.

    Benign look-alikes stay silent: `e.type==="admin"` (no role field / subject),
    `className==="admin"`, ARIA `role:"button"` / `e.role==="presentation"` (not a privileged
    literal), `classList.contains("admin")` (not a role collection), `node.isRoot`.
    """
    kind = node.get("type")
    if kind == "BinaryExpression" and node.get("operator") in _ROLE_EQUALITY_OPERATORS:
        for literal_side, subject_side in (("left", "right"), ("right", "left")):
            value = _string_value(node.get(literal_side))
            if value is None or not _is_privileged_role_value(value):
                continue
            subject = _role_subject(node.get(subject_side))
            if subject is not None:
                return RoleCheckAtom("comparison", subject, value, None)
        return None
    if kind == "SwitchCase":
        value = _string_value(node.get("test"))
        switch = parent_of(node)
        if value is None or switch is None or switch.get("type") != "SwitchStatement":
            return None
        subject = _role_subject(switch.get("discriminant"))
        if subject is not None and _is_privileged_role_value(value):
            return RoleCheckAtom("switch_case", subject, value, None)
        return None
    if kind in {"Identifier", "MemberExpression"}:
        name = terminal_name(node)
        if name is None or not _may_be_privileged_boolean(name):
            return None
        path = static_member_path(node)
        if path is None or not _privileged_boolean(path) or not in_boolean_context(node, parent_of):
            return None
        return RoleCheckAtom("privileged_flag", ".".join(path), None, path[-1])
    if kind != "CallExpression":
        return None
    callee = _unwrap(node.get("callee"))
    name = terminal_name(callee)
    if name is None:
        return None
    arguments = node.get("arguments") or []
    normalized = name.lower().replace("_", "").replace("$", "")
    if not arguments:
        if not _may_be_privileged_boolean(name):
            return None
        path = static_member_path(callee)
        if path is not None and _privileged_boolean(path) and in_boolean_context(node, parent_of):
            return RoleCheckAtom("privileged_flag", f"{'.'.join(path)}()", None, path[-1])
        return None
    if normalized in _ROLE_CHECK_FUNCTIONS:
        privileged = [
            value for value in _literal_arguments(arguments[0]) if _is_privileged_role_value(value)
        ]
        if privileged:
            return RoleCheckAtom("role_call", render_expression(callee), privileged[0], None)
        return None
    if normalized in _PERMISSION_CHECK_FUNCTIONS:
        permissions = [
            value
            for value in _literal_arguments(arguments[0])
            if _PERMISSION_LITERAL_SHAPE.fullmatch(value)
        ]
        if permissions:
            return RoleCheckAtom("permission_call", render_expression(callee), permissions[0], None)
        return None
    if (
        name in _MEMBERSHIP_METHODS
        and isinstance(callee, Mapping)
        and callee.get("type") == "MemberExpression"
        and len(arguments) == 1
    ):
        collection = terminal_name(callee.get("object"))
        value = _string_value(arguments[0])
        if collection is None or value is None:
            return None
        receiver = render_expression(callee.get("object"))
        if _normalized(collection) in _ROLE_COLLECTIONS and _is_privileged_role_value(value):
            return RoleCheckAtom("role_membership", receiver, value, None)
        if _normalized(collection) in _PERMISSION_COLLECTIONS and _PERMISSION_LITERAL_SHAPE.fullmatch(
            value
        ):
            return RoleCheckAtom("permission_membership", receiver, value, None)
    return None


def _is_constant_operand(node: Any) -> bool:
    node = _unwrap(node)
    if not isinstance(node, Mapping):
        return False
    value = node.get("value")
    if node.get("type") == "Literal" and "regex" not in node and (
        value is None or isinstance(value, (bool, int, float))
    ):
        return True
    return (
        node.get("type") == "UnaryExpression"
        and node.get("operator") in {"-", "!"}
        and _is_constant_operand(node.get("argument"))
    )


def role_check_condition(node: Mapping[str, Any], parent_of: ParentOf) -> RoleCheckCondition:
    """The enclosing boolean condition of an atom and how it gates code."""
    if node.get("type") == "SwitchCase":
        switch = parent_of(node) or {}
        subject = render_expression(switch.get("discriminant"))
        return RoleCheckCondition(
            node, "switch", f"{subject} case {render_expression(node.get('test'))}"
        )
    current: Mapping[str, Any] = node
    for _ in range(256):
        parent = parent_of(current)
        if parent is None:
            break
        kind = parent.get("type")
        if (
            kind in _ROLE_WRAPPER_KINDS
            or kind == "LogicalExpression"
            or (kind == "UnaryExpression" and parent.get("operator") == "!")
            or (
                kind == "BinaryExpression"
                and parent.get("operator") in _ROLE_ORDER_OPERATORS
                and current.get("type") == "CallExpression"
                and _is_constant_operand(
                    parent.get("right") if parent.get("left") is current else parent.get("left")
                )
            )
        ):
            current = parent
            continue
        break
    parent = parent_of(current)
    source = "expression"
    if parent is not None and parent.get("test") is current:
        if parent.get("type") == "IfStatement":
            source = "if"
        elif parent.get("type") == "ConditionalExpression":
            source = "ternary"
        elif parent.get("type") in {"WhileStatement", "DoWhileStatement", "ForStatement"}:
            source = "loop"
    elif current.get("type") == "LogicalExpression":
        source = "logical"
    return RoleCheckCondition(current, source, render_expression(current))


def render_expression(node: Any, limit: int = _MAX_ROLE_RENDER) -> str:
    """Deterministic, bounded source-like rendering of a condition (no source offsets)."""
    text = _render(node, 0)
    return text if len(text) <= limit else f"{text[: limit - 1]}{_ELLIPSIS}"


def _render(node: Any, depth: int) -> str:
    if depth > 12 or not isinstance(node, Mapping):
        return _ELLIPSIS
    kind = node.get("type")
    if kind in _ROLE_WRAPPER_KINDS:
        return _render(node.get("expression"), depth + 1)
    if kind == "SequenceExpression":
        expressions = node.get("expressions") or []
        return _render(expressions[-1], depth + 1) if expressions else _ELLIPSIS
    if kind == "Identifier":
        return str(node.get("name") or _ELLIPSIS)
    if kind == "ThisExpression":
        return "this"
    if kind == "Literal":
        value = node.get("value")
        if isinstance(value, str):
            return f'"{value}"'
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None and "regex" not in node:
            return "null"
        return str(node.get("raw") or value)
    if kind == "TemplateLiteral":
        value = _string_value(node)
        return f'"{value}"' if value is not None else f"`{_ELLIPSIS}`"
    if kind == "MemberExpression":
        target = _render(node.get("object"), depth + 1)
        prop = node.get("property")
        if not node.get("computed") and isinstance(prop, Mapping):
            joiner = "?." if node.get("optional") else "."
            return f"{target}{joiner}{prop.get('name') or _ELLIPSIS}"
        opener = "?.[" if node.get("optional") else "["
        return f"{target}{opener}{_render(prop, depth + 1)}]"
    if kind == "CallExpression":
        arguments = node.get("arguments") or []
        rendered = [
            _render(argument, depth + 1)
            if isinstance(argument, Mapping)
            and argument.get("type") in {"Literal", "Identifier", "TemplateLiteral"}
            else _ELLIPSIS
            for argument in arguments[:3]
        ]
        if len(arguments) > 3:
            rendered.append(_ELLIPSIS)
        return f"{_render(node.get('callee'), depth + 1)}({', '.join(rendered)})"
    if kind == "UnaryExpression":
        operator = str(node.get("operator") or "")
        spacer = " " if operator.isalpha() else ""
        return f"{operator}{spacer}{_render_operand(node.get('argument'), depth)}"
    if kind in {"BinaryExpression", "LogicalExpression"}:
        return (
            f"{_render_operand(node.get('left'), depth)} {node.get('operator')} "
            f"{_render_operand(node.get('right'), depth)}"
        )
    if kind == "ConditionalExpression":
        return (
            f"{_render_operand(node.get('test'), depth)} ? "
            f"{_render_operand(node.get('consequent'), depth)} : "
            f"{_render_operand(node.get('alternate'), depth)}"
        )
    return _ELLIPSIS


def _render_operand(node: Any, depth: int) -> str:
    text = _render(node, depth + 1)
    inner = _unwrap(node)
    if isinstance(inner, Mapping) and inner.get("type") in {
        "BinaryExpression",
        "LogicalExpression",
        "ConditionalExpression",
    }:
        return f"({text})"
    return text
