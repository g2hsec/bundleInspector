"""Request-shaped syntax retained when execution or native-call proof is unavailable.

The inventory is the never-erase lane of endpoint detection. It recognizes the request
syntax of the common browser client families, projects each request target, and
classifies every site by the in-file evidence about its callee:

* a lexically shadowed or explicitly replaced callee, and syntactically dead code, is a
  proven negative and is dropped;
* a callee that in-file code may replace, and every client identified only by a naming or
  shape convention, stays an unverified candidate;
* a browser network global without any in-file evidence against it is marked assumable,
  so the endpoint detector may publish it under the documented external-code assumption.

One site is not request syntax: an address of the page's own origin that the file builds
with `new URL(<relative reference>, <page location>)` and keeps as a value. It is a
candidate without a method, reported only while no request site reports the same text.

Nothing here executes code, proves reachability, or produces a replayable contract.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any, NamedTuple

from bundleInspector.reporter.redaction import redact_url_query_values
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.client_urls import (
    DYNAMIC_TEXT,
    ky_join_text,
    ufo_has_protocol,
    ufo_with_base,
)
from bundleInspector.rules.request_trace import Node, RequestRelations, trace_description
from bundleInspector.rules.source_syntax import (
    LIBERAL_ONLY_ASSUMPTIONS,
    MAX_VALUE_ALTERNATIVES,
    NOT_GIVEN,
    UNKNOWN_STRING,
    SourceSyntax,
    StringProjection,
    SyntaxBudgetExceeded,
    name,
    record_syntax_incomplete,
    syntax_index,
)
from bundleInspector.rules.string_ops import js_array_index
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)

_MAX_SITES = 2_000
_HOSTS = {"globalThis", "window", "self"}
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_VERBS = {
    "get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE",
    "head": "HEAD", "options": "OPTIONS", "postForm": "POST", "putForm": "PUT", "patchForm": "PATCH",
}
_BODY_VERBS = frozenset({"post", "put", "patch", "postForm", "putForm", "patchForm"})
# Member names that the endpoint detector's name-only fallback reads as a request.
_NAME_ONLY_MEMBERS = frozenset(_VERBS) | {"request", "fetch", "ajax"}
_CONDITIONAL_ASSUMPTIONS = ("declared_table_and_decoder", "native_operations", "runtime_state_unverified")
# Receiver names whose request methods are an HTTP client by wide convention.
_STRONG_CLIENTS = frozenset({
    "http", "$http", "httpclient", "$axios", "axios", "ky", "superagent", "httpservice",
    "apiclient", "restclient",
})
_CLIENT_SUFFIXES = ("httpclient", "apiclient", "restclient", "axios")
_JQUERY_NAMES = frozenset({"$", "jQuery"})
_JQUERY_MODULES = frozenset({"jquery", "jquery/slim"})
# jQuery's Ajax shorthands; `get`/`post` are also every HTTP client's verbs.
_JQUERY_ONLY_MEMBERS = frozenset({"ajax", "getJSON", "getScript"})
# A webpack module factory is called as `(module, exports, require)`; minifiers rename the three
# parameters but keep their positions. Its require takes a module id: a number or a request path.
_BUNDLER_REQUIRE_POSITION = 2
_BUNDLER_REQUIRE_NAMES = frozenset({"__webpack_require__"})
# Keys of an axios-style request config besides `url` (compared in lower case); `type` counts
# only with an HTTP verb (jQuery settings).
_REQUEST_CONFIG_KEYS = frozenset({
    "method", "verb", "httpmethod", "data", "params", "headers", "body", "baseurl",
    "responsetype", "withcredentials", "timeout", "datatype", "contenttype", "credentials",
})
_FUNCTION_NODES = frozenset({"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"})
# Names axios's own code carries in every build (the instance's static members and its error and
# configuration vocabulary); minification keeps property names and string literals. A webpack module
# factory of this file whose body (or the module it re-exports) carries at least
# `_MIN_AXIOS_SIGNATURES` distinct ones is axios under `BUNDLED_MODULE_IDENTITY_ASSUMPTION`.
_AXIOS_SIGNATURES = frozenset({
    "AxiosError", "isAxiosError", "CanceledError", "AxiosHeaders", "CancelToken", "isCancel",
    "toFormData", "formToJSON", "getAdapter", "HttpStatusCode", "xsrfCookieName", "xsrfHeaderName",
    "XSRF-TOKEN", "X-XSRF-TOKEN", "ERR_BAD_REQUEST", "ERR_BAD_RESPONSE", "clarifyTimeoutError",
    "forcedJSONParsing", "silentJSONParsing",
})
_MIN_AXIOS_SIGNATURES = 3
# Nodes of one module factory searched for the signatures, and `module.exports = require(id)`
# re-exports followed (axios 0.x's `index.js` only re-exports `lib/axios.js`).
_MAX_AXIOS_SCAN_NODES = 250_000
_MAX_MODULE_REEXPORTS = 4
_MAX_MODULE_ID_LENGTH = 512
# `Object` / `Reflect` calls that write the object of their first argument; the keyed ones name
# the written key in their second.
_OBJECT_WRITERS = {
    "Object": frozenset({"assign", "defineProperty", "defineProperties", "setPrototypeOf"}),
    "Reflect": frozenset({"defineProperty", "deleteProperty", "set", "setPrototypeOf"}),
}
_KEYED_OBJECT_WRITERS = frozenset({"defineProperty", "deleteProperty", "set"})
BUNDLED_MODULE_BASIS = "bundled_module_signatures"
BUNDLED_MODULE_IDENTITY_ASSUMPTION = "bundled_module_identity_by_signatures"
_FETCH_PONYFILLS = frozenset({
    "cross-fetch", "isomorphic-fetch", "isomorphic-unfetch", "node-fetch", "unfetch", "whatwg-fetch",
})
_SWR_HOOKS = {
    "useSWR": "GET", "useSWRImmutable": "GET", "useSWRInfinite": "GET", "useSWRMutation": "UNKNOWN",
}
_NUXT_FETCH = frozenset({"useFetch", "useLazyFetch"})
# A call of a client that an import from the library's own module binds (`import ky from "ky"`).
MODULE_IMPORT_BASIS = "module_import"
_OFETCH_MODULES = frozenset({"ofetch", "ohmyfetch"})
_OFETCH_EXPORTS = frozenset({"ofetch", "$fetch"})
_KY_MODULES = frozenset({"ky", "ky-universal"})
# Modules Nuxt's `useFetch`/`useLazyFetch` are imported from.
_NUXT_APP_MODULES = frozenset({"#app", "#imports", "nuxt/app"})
# The module newer Nuxt client code imports `$fetch` from (its client build sets no global).
_NUXT_FETCH_MODULES = frozenset({"#build/fetch"})
# Nuxt creates its `$fetch` with `defaults: {baseURL: app.baseURL}`: a target without a scheme is
# joined with the app base URL, which code outside the file configures (`/` by default).
NUXT_APP_BASE_ASSUMPTION = "nuxt_app_base_url_is_root"
# `create` / `extend` calls between an instance and its client that the analysis follows.
_MAX_CLIENT_CHAIN = 8
# ky's body shortcuts. Each sets the request's `Accept` header (unless it is set) before ky
# sends the request; `bytes` exists only where the runtime has `Response.prototype.bytes`.
_KY_RESPONSE_SHORTCUTS = frozenset({"json", "text", "formData", "arrayBuffer", "blob", "bytes"})
# ky's verb shortcuts (`ky.query`, the QUERY method, is no verb the request lanes report).
_KY_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "head": "HEAD"}
# Verbs fetch refuses to send with a body.
_BODYLESS_METHODS = frozenset({"GET", "HEAD"})
# How a client joins its base option with the call's target: ``(target, base is unknown)`` to
# ``(joined text, base text applied)``, or None when the client's versions join them differently
# or the client refuses the pair.
ClientJoin = Callable[[str, bool], "tuple[str, str] | None"]
_GRAPHQL_HTTP_CLIENTS = frozenset({
    "ApolloClient", "HttpLink", "BatchHttpLink", "GraphQLClient", "createHttpLink", "createUploadLink",
})
_GRAPHQL_SOCKET_CLIENTS = frozenset({"WebSocketLink", "GraphQLWsLink", "SubscriptionClient"})
_SOCKET_CONSTRUCTORS = frozenset({"WebSocket", "SockJS", "ReconnectingWebSocket"})
# `new URL(<relative reference>, <one of these>)` builds an address of the page's own origin.
_PAGE_LOCATIONS = frozenset({
    "location", "location.href", "location.origin", "document.location",
    "document.location.href", "document.location.origin", "document.baseURI", "document.URL",
})
# Family of a same-origin address that the file builds and keeps as a value.
_ADDRESS_FAMILY = "url_construction"
_ADDRESS_DESCRIPTION = (
    "An address of the page's own origin, built from a relative reference and the page location and kept "
    "as a value. No request syntax in this file reports it: whether, how and with which method it is "
    "requested or navigated to is unverified."
)
_URL_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}:")
# Built-in constructors whose instances are plain values, never an HTTP client.
_PLAIN_CONSTRUCTORS = frozenset({
    "Map", "Set", "WeakMap", "WeakSet", "Array", "Object", "Date", "RegExp", "Promise", "Error",
    "URL", "URLSearchParams", "Headers", "FormData", "Blob", "Proxy",
})
# Server and mock-server routers: `router.get(path, handler)` registers a route that this
# program answers; it requests nothing. Factories (called or constructed) and modules.
_ROUTER_FACTORIES = frozenset({
    "Router", "express", "Hono", "Koa", "KoaRouter", "fastify", "Fastify", "Elysia",
    "createRouter", "AutoRouter", "IttyRouter", "polka", "Polka", "restify", "createServer",
})
_ROUTER_MODULES = frozenset({
    "msw", "express", "koa-router", "@koa/router", "hono", "fastify", "itty-router", "polka",
    "restify", "elysia", "@hapi/hapi", "router",
})
_SOCKET_IO_OPTIONS = frozenset({
    "path", "transports", "query", "auth", "reconnection", "autoConnect", "withCredentials", "forceNew",
})
_RELATIVE_TARGET = re.compile(r"[A-Za-z0-9_.~%:@!$&'()*+,;=\-/?#\[\]{}]{1,2048}")
_NOT_A_TARGET = re.compile(r"[\s<>|^`\\\"]")
# Order of the in-file evidence classes of `SourceSyntax.callee_evidence`: when several
# references decide one site (the instance member, its constructor, the prototype method),
# the strongest one classifies it.
_EVIDENCE_ORDER = ("none", "guarded", "ambiguous", "explicit")
# Prototype methods whose in-file replacement replaces what a native request site calls:
# an XHR request needs `open` and `send`, a beacon is `Navigator.prototype.sendBeacon`.
_XHR_PROTOTYPE_METHODS = ("open", "send")


FETCH_GLOBALS = frozenset({"fetch", "$fetch", "ofetch"})
# Values that never give way to the other side of `||` and `??`.
_ALWAYS_TRUTHY = frozenset({
    "ArrayExpression", "ArrowFunctionExpression", "ClassDeclaration", "ClassExpression",
    "FunctionDeclaration", "FunctionExpression", "NewExpression", "ObjectExpression",
})


def _strongest_evidence(*classes: str) -> str:
    return max(classes, key=lambda item: _EVIDENCE_ORDER.index(item) if item in _EVIDENCE_ORDER else 2)


@dataclass(eq=False)
class RequestSite:
    """One request-shaped call or construction and the syntax evidence around it."""

    node: Node
    line: int
    column: int
    family: str
    method: str
    target: Node
    projection: StringProjection
    value: str
    # The target and base that hold whatever code outside this file does: text read from
    # reachable object state, or taken from the argument of a URL builder, stays an
    # unresolved slot. Authenticated lanes use these.
    stable_value: str = ""
    stable_base: str = ""
    transport: str = "http"
    base: str = ""
    callee_basis: str = "library_convention"
    assumable: bool = False
    assumed_kind: str = ""
    assumptions: tuple[str, ...] = ()
    conditional: bool = False
    guarded_factory: bool = False
    options: Node | None = None
    body: Node | None = None
    # Headers of the header-setting calls linked to this request: literal names with the
    # value text this file fixes (`${...}` otherwise). Unnamed headers only set the flag.
    headers: tuple[tuple[str, str], ...] = ()
    headers_incomplete: bool = False
    constructed: bool = False
    name: str = ""
    full_name: str = ""
    # How many targets and verbs the call's arguments expand into (`value_alternatives`):
    # one site is recorded per combination, all at this call's location.
    target_alternatives: int = 1
    method_alternatives: int = 1
    # A call of the Fetch API (the global `fetch`, a ponyfill): its init object has no member
    # that adds to the query.
    fetch_api: bool = False
    # Defaults of the client instance the call goes through (`ky.create(d)`, `$fetch.create(d)`,
    # `axios.create(d)`), oldest layer first: the static objects of the `create` / `extend` calls
    # that apply.
    client_defaults: tuple[Node, ...] = ()
    # axios: the expression of the base URL the target is joined to (None when it is not one
    # expression), whether that base is not fixed by this file, and what gives it: `create` (the
    # instance's config), `assigned` (`<client>.defaults.baseURL = ...`) or `call` (the call's config).
    base_node: Node | None = None
    base_unresolved: bool = False
    base_origin: str = ""
    # Callee bases whose identity the request rests on when there are several (`useFetch` sending
    # through an instance of Nuxt's global `$fetch`) or when the global `fetch` is read from a
    # library (`ofetch.native`); empty: `callee_basis` alone.
    identity_bases: tuple[str, ...] = ()
    # The body shortcut called on a ky request (`ky.get(u).json()`): ky sets its `Accept` header
    # before the request is sent (`_KY_RESPONSE_SHORTCUTS`); empty for none.
    response_type: str = ""

    @property
    def location(self) -> tuple[int, int]:
        return self.line, self.column

    @property
    def key(self) -> tuple[Any, ...]:
        """Provenance key: constructions use a key space disjoint from calls."""
        return ("new", self.line, self.column) if self.constructed else (self.line, self.column)

    @property
    def candidate_only_text(self) -> bool:
        """Whether the target text rests on an assumption that only the candidate lane accepts."""
        return bool(LIBERAL_ONLY_ASSUMPTIONS.intersection(self.assumptions))


class _FetchClient(NamedTuple):
    """The global fetch client behind a value (`_fetch_global`); no ``reference``: another value."""

    name: str = ""
    conditional: bool = False
    reference: Node | None = None
    # In-file evidence that the value is, or is not, that client.
    evidence: str = "none"
    # What names the library the global was read from (`ofetch.native`); empty: the global itself.
    identity: str = ""


@dataclass(frozen=True)
class _ClientChain:
    """A ky or ofetch instance: its client and the defaults its calls merge (`_client_chain`)."""

    kind: str
    # The client is established and every reference and layer on the way is modeled.
    established: bool
    basis: str
    evidence: str
    layers: tuple[Node, ...]
    # The client is Nuxt's `$fetch`, which joins a target with the app base URL.
    nuxt: bool


@dataclass(frozen=True)
class _AxiosDefaults:
    """What applies to a request of axios or of one of its instances before the call's own config."""

    # The base URL's text as far as this file fixes it, and the expression that gives it.
    base: StringProjection | None = None
    node: Node | None = None
    # A base URL applies (or may apply) whose text this file does not fix.
    unresolved: bool = False
    # What gives the base URL (`RequestSite.base_origin`).
    origin: str = ""
    # The static object the instance was created with.
    config: Node | None = None


@dataclass(eq=False)
class RequestSiteInventory:
    facts: SourceSyntax
    relations: RequestRelations
    sites: list[RequestSite] = field(default_factory=list)
    # False when a budget ended the inventory before every site was indexed.
    complete: bool = True
    # True when the candidate lane dropped sites beyond its output cap.
    truncated: bool = False
    # Calls `<receiver>.<verb|fetch|request|ajax>(...)` whose receiver this file defines as a
    # value that is not an HTTP client (a literal, a built-in container, an object literal
    # holding the member, a class that defines the method): provably no request.
    plain_receiver_calls: frozenset[tuple[int, int]] = frozenset()


def _position(node: Node) -> tuple[int, int]:
    start = (node.get("loc") or {}).get("start") or {}
    return int(start.get("line") or 0), int(start.get("column") or 0)


def _order(node: Node) -> tuple[int, int, int]:
    span = node.get("range")
    line, column = _position(node)
    offset = span[0] if isinstance(span, (list, tuple)) and span and type(span[0]) is int else 0
    return offset, line, column


def _is_undefined(node: Any) -> bool:
    """`undefined` or `void <expr>`: an option axios reads as not given."""
    return isinstance(node, dict) and (
        node.get("type") == "Identifier" and name(node) == "undefined"
        or node.get("type") == "UnaryExpression" and node.get("operator") == "void"
    )


def _join(base: str, path: str) -> str:
    if not base or path.startswith(("http://", "https://", "ws://", "wss://", "//")):
        return path
    if not path:
        return base
    return f"{base.rstrip('/')}/{path.lstrip('/')}"


def _exact_text(projection: StringProjection) -> bool:
    """A literal text that relies on nothing: no fallback, branch, object state or assumption."""
    return (
        projection.shape_kind == "literal" and not projection.fallback and not projection.conditional
        and not projection.heap_state and not projection.builtins and not projection.assumptions
    )


def _ofetch_join(base: StringProjection | None) -> ClientJoin | None:
    """ofetch's `baseURL` join (`ufo_with_base`); an unresolved base is a leading slot."""
    if base is None:
        return None

    def join(path: str, unknown_base: bool) -> tuple[str, str] | None:
        text = DYNAMIC_TEXT if unknown_base or base.shape_kind == "dynamic" else base.value
        return ufo_with_base(path, text)

    return join


def _ky_join(
    prefix_url: StringProjection | None, prefix: StringProjection | None,
    base_url: StringProjection | None,
) -> ClientJoin | None:
    """ky's base options (`ky_join_text`): `prefixUrl` (ky 1), `prefix` and `baseUrl` (ky 2)."""
    if prefix_url is None and prefix is None and base_url is None:
        return None

    def text(projection: StringProjection | None, unknown: bool) -> str | None:
        if projection is None:
            return None
        return DYNAMIC_TEXT if unknown or projection.shape_kind == "dynamic" else projection.value

    def join(path: str, unknown_base: bool) -> tuple[str, str] | None:
        return ky_join_text(
            path, text(prefix_url, unknown_base), text(prefix, unknown_base), text(base_url, unknown_base),
            exact=(
                not unknown_base and (base_url is None or _exact_text(base_url))
                and (prefix is None or _exact_text(prefix))
            ),
        )

    return join


def _path_prefix(written: tuple[str, ...], read: tuple[str, ...]) -> bool:
    """Whether a write of `written` replaces what `read` reads (`*` matches any key)."""
    return len(written) <= len(read) and all(
        w == r or "*" in (w, r) for w, r in zip(written, read, strict=False)
    )


class _Builder:
    def __init__(self, facts: SourceSyntax, context: AnalysisContext):
        # Imported lazily: the detector module imports this one while matching.
        from bundleInspector.parser.chunk_analyzer import SPECIFIC_SOCKET_IO_OPTION_KEYS
        from bundleInspector.rules.detectors.endpoints import EndpointDetector

        self.facts = facts
        self.context = context
        self.relations = RequestRelations(facts)
        self.sites: list[RequestSite] = []
        self.legacy_clients = frozenset(EndpointDetector.HTTP_RECEIVER_HINTS)
        self.weak_clients = self.legacy_clients | {"agent", "fetcher"}
        self.non_clients = frozenset(EndpointDetector.NON_HTTP_RECEIVERS)
        self.legacy_verbs = frozenset(EndpointDetector.HTTP_METHOD_FUNCTIONS)
        self.asset_extensions = tuple(EndpointDetector.STATIC_ASSET_EXTENSIONS)
        # Option names only a socket.io / engine.io client or server uses (shared with the
        # chunk analyzer, which leaves the `path` of such a bag to this lane).
        self.socket_option_keys = SPECIFIC_SOCKET_IO_OPTION_KEYS
        # This session's projections serve the request lanes, which drop asset requests.
        facts.asset_suffixes = self.asset_extensions
        # Assignments to `defaults.baseURL`: of axios itself, and of each instance by the id of
        # the `create` call that made it.
        self._axios_base_writes: tuple[list[Node], dict[int, list[Node]]] | None = None
        # Module factories of this file by module id, and the axios identity of each module id.
        self._module_factories: dict[str, list[Node]] | None = None
        self._module_scans: dict[str, tuple[bool, str | None] | None] = {}
        self._module_writes: dict[str, set[tuple[str, ...]]] | None = None
        self._module_assignments: dict[str, list[tuple[tuple[str, ...], Node]]] = {}
        self.plain_receiver_calls: set[tuple[int, int]] = set()

    # ---- shared syntax helpers -----------------------------------------------------------

    def _global(self, node: Any) -> tuple[str, bool, Node | None]:
        """Name of an unshadowed global, also spelled as a member of the global object."""
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict):
            return "", False, None
        if node.get("type") == "Identifier":
            identifier = name(node)
            scope = facts.scopes.get(id(node))
            if identifier and scope is not None and scope.owner(identifier) is None:
                return identifier, False, node
            return "", False, None
        if node.get("type") == "MemberExpression":
            owner, member, conditional = facts.member(node)
            owner = facts.unwrap(owner)
            if isinstance(owner, dict) and owner.get("type") == "Identifier" and name(owner) in _HOSTS:
                scope = facts.scopes.get(id(owner))
                if member and scope is not None and scope.owner(name(owner)) is None:
                    return member, conditional, node
        return "", False, None

    def _fetch_global(self, node: Any, *, depth: int = 0) -> _FetchClient:
        """The global fetch client behind a value and the evidence that the value is that client.

        A stand-in for a missing one leaves it "guarded": `window.fetch || polyfill`,
        `typeof fetch === "function" ? fetch : polyfill`. Where something else comes first or
        decides (`options.fetch || fetch`), the value may be another function: "ambiguous".
        """
        facts = self.facts
        node = facts.declaration_origin(node)
        global_name, conditional, reference = self._global(node)
        nothing = _FetchClient()
        if reference is not None or depth > 3:
            if global_name in FETCH_GLOBALS:
                return _FetchClient(global_name, conditional, reference)
            value = facts.undeclared_value(node) if depth <= 3 else None
            return self._fetch_global(value, depth=depth + 1) if value is not None else nothing
        kind = node.get("type")
        if kind in {"Identifier", "MemberExpression"}:
            return self._ofetch_native(node) or nothing

        def client(part: Any) -> _FetchClient:
            return self._fetch_global(part, depth=depth + 1)

        def weakened(found: _FetchClient, evidence: str) -> _FetchClient:
            return found._replace(evidence=_strongest_evidence(found.evidence, evidence))

        if kind == "CallExpression":
            owner, member, _ = facts.member(node.get("callee") or {})
            if member == "bind" and isinstance(owner, dict) and len(node.get("arguments") or []) == 1:
                return client(owner)
        elif kind == "LogicalExpression":
            left, right = node.get("left"), node.get("right")
            if node.get("operator") == "&&":
                found = client(right)
                if found.reference is None:
                    return nothing
                return weakened(found, "guarded" if facts.existence_test(left, found.reference) else "ambiguous")
            found = client(left)
            if found.reference is not None:
                return weakened(found, "guarded")
            if facts.value_node(left).get("type") not in _ALWAYS_TRUTHY:
                return weakened(client(right), "ambiguous")
        elif kind == "ConditionalExpression":
            chosen, other = client(node.get("consequent")), client(node.get("alternate"))
            present = chosen.reference is not None
            if not present:
                chosen, other = other, chosen
            if chosen.reference is None:
                return nothing
            decided = (
                other.reference is not None and other.name == chosen.name
                or facts.existence_test(node.get("test"), chosen.reference) is present
            )
            return weakened(chosen, "guarded" if decided else "ambiguous")
        return nothing

    def _ofetch_native(self, node: Node) -> _FetchClient | None:
        """The global fetch read from ofetch; None for any other value.

        ofetch exports it as `fetch`, and a client's `native` calls it: with the arguments of the
        call alone, not with the `baseURL`, headers or other defaults of the client.
        """
        facts = self.facts
        module, export = self._library_export(node)
        identity = MODULE_IMPORT_BASIS
        if module in _OFETCH_MODULES and export == "fetch":
            evidence = self._export_evidence(node)
        else:
            owner, member, _ = facts.member(node)
            if member != "native" or owner is None:
                return None
            client = self._library_client(owner)
            if client is not None:
                if client[0] != "ofetch":
                    return None
                evidence = self._export_evidence(owner)
            else:
                chain = self._client_chain(owner, root_only=True)
                if chain is None or chain.kind != "ofetch":
                    return None
                evidence = _strongest_evidence(chain.evidence, "none" if chain.established else "ambiguous")
                identity = chain.basis
            evidence = _strongest_evidence(evidence, facts.callee_evidence(node)[0])
        evidence = _strongest_evidence(evidence, facts.global_path_evidence(("fetch",)))
        return _FetchClient("fetch", False, node, evidence, identity)

    def _fetch_global_call(
        self, node: Node, callee: Node, arguments: list[Any], *, alias_evidence: str = "none", call_name: str = "",
        projected: bool = False,
    ) -> bool:
        """A call of the global fetch client through an alias or an expression that yields it."""
        global_name, conditional, reference, evidence, identity = self._fetch_global(callee)
        if reference is None:
            return False
        evidence = _strongest_evidence(evidence, alias_evidence)
        conditional = conditional or projected
        if global_name == "fetch":
            self._fetch(
                node, reference, arguments, conditional=conditional, alias_evidence=evidence, identity=identity,
            )
        else:
            self._ofetch(
                node, reference, arguments, conditional=conditional, global_name=global_name,
                call_name=call_name or global_name, extra_evidence=evidence,
            )
        return True

    def _import(self, node: Any) -> tuple[str, str]:
        """Module and imported name behind an identifier bound by an import declaration."""
        facts = self.facts
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return "", ""
        scope = facts.scopes.get(id(node))
        owner = scope.owner(name(node)) if scope is not None else None
        if owner is None:
            return "", ""
        return facts.import_sources.get((id(owner), name(node)), ("", ""))

    def _required_module(self, node: Any) -> str:
        """Literal specifier of `require("x")`, through unique declarations."""
        return self._require_specifier(self.facts.declaration_origin(node))

    def _require_specifier(self, call: Any) -> str:
        """Literal specifier of a call of the unshadowed `require` with one string argument."""
        facts = self.facts
        if not isinstance(call, dict) or call.get("type") != "CallExpression":
            return ""
        callee = facts.unwrap(call.get("callee"))
        arguments = call.get("arguments") or []
        if (
            isinstance(callee, dict) and callee.get("type") == "Identifier" and name(callee) == "require"
            and facts.scopes[id(callee)].owner("require") is None and len(arguments) == 1
            and isinstance(arguments[0], dict) and arguments[0].get("type") == "Literal"
            and isinstance(arguments[0].get("value"), str)
        ):
            return str(arguments[0]["value"])
        return ""

    def _library_export(self, node: Any, depth: int = 0) -> tuple[str, str]:
        """(module, export) of a value read from a library module, else ("", "").

        An import binding gives its own pair (`import ky from "ky"`: ("ky", "default"); a
        namespace: "*"); `require("m")` gives ("m", "*"), its module object (for ky, ESM-only,
        the namespace); a member of a module object gives that export (`require("ky").default`,
        `m.ofetch`); a binding destructured from a module object (`const {ofetch} =
        require("ofetch")`) or declared with one of these, unwritten, gives what it holds.
        """
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict) or depth > _MAX_CLIENT_CHAIN:
            return "", ""
        kind = node.get("type")
        if kind == "Identifier":
            module, imported = self._import(node)
            if module:
                return module, imported
            destructured = facts.destructured_source(node)
            if destructured is not None:
                key, source = destructured
                module, export = self._library_export(source, depth + 1)
                return (module, key) if module and export == "*" else ("", "")
            origin = facts.declaration_origin(node)
            if not origin or origin is node:
                return "", ""
            return self._library_export(origin, depth + 1)
        if kind == "CallExpression":
            module = self._require_specifier(node)
            return (module, "*") if module else ("", "")
        if kind == "MemberExpression":
            owner, member, conditional = facts.member(node)
            if not member or conditional:
                return "", ""
            module, export = self._library_export(owner, depth + 1)
            return (module, member) if module and export == "*" else ("", "")
        return "", ""

    def _export_evidence(self, node: Any) -> str:
        """In-file evidence about a client read from a library module (`_library_export`): the
        writes of the bindings and members it is read through. A member chain read straight off
        `require(...)` goes through no binding: no write of this file reaches it."""
        facts = self.facts
        root = facts.unwrap(node)
        for _ in range(_MAX_CLIENT_CHAIN + 1):
            if not isinstance(root, dict) or root.get("type") != "MemberExpression":
                break
            root = facts.unwrap(root.get("object"))
        if isinstance(root, dict) and root.get("type") == "CallExpression":
            return "none"
        return facts.callee_evidence(node)[0]

    def _library_client(self, node: Any) -> tuple[str, bool] | None:
        """(kind, nuxt) of an ofetch or ky client read from its library (`_library_export`)."""
        module, export = self._library_export(node)
        if module in _KY_MODULES and export == "default":
            return "ky", False
        if module in _OFETCH_MODULES and export in _OFETCH_EXPORTS:
            return "ofetch", False
        if module in _NUXT_FETCH_MODULES and export == "$fetch":
            return "ofetch", True
        if module in _NUXT_APP_MODULES and export in _NUXT_FETCH:
            return "nuxt_fetch", False
        return None

    def _bundler_require(self, node: Any) -> bool:
        """`n` of a webpack module factory, or `__webpack_require__`.

        A factory is a function in a module table: the value of a property of an object
        literal (`{8120: (e, t, n) => {...}}`, a chunk's `push([[id], {...}])`) or an element
        of an array literal (webpack 4's `[function(e, t, n){...}]`); its require is the
        unwritten third parameter.
        """
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        identifier = name(node)
        if identifier in _BUNDLER_REQUIRE_NAMES:
            scope = facts.scopes.get(id(node))
            owner = scope.owner(identifier) if scope is not None else None
            return (id(owner or facts.root_scope), identifier) not in facts.writes
        position = facts.parameter_position(node)
        if position is None or position[1] != _BUNDLER_REQUIRE_POSITION:
            return False
        holder = facts.parents.get(id(position[0]))
        if not isinstance(holder, dict):
            return False
        if holder.get("type") == "Property" and holder.get("value") is position[0]:
            return (facts.parents.get(id(holder)) or {}).get("type") == "ObjectExpression"
        return holder.get("type") == "ArrayExpression"

    def _bundler_require_call(self, node: Any) -> bool:
        """`n(4569)` / `n("./src/api.js")`: what a module factory's require returns."""
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict) or node.get("type") != "CallExpression" or node.get("optional"):
            return False
        arguments = node.get("arguments") or []
        if len(arguments) != 1 or not isinstance(arguments[0], dict) or arguments[0].get("type") != "Literal":
            return False
        module_id = arguments[0].get("value")
        if isinstance(module_id, bool) or not isinstance(module_id, (int, float, str)) or module_id == "":
            return False
        return self._bundler_require(node.get("callee"))

    def _module_object(self, node: Any) -> bool:
        """Another module's exports object: `r` of `var r = n(4569)`, `require("x")`, `import * as r`."""
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Identifier" and self._import(node)[1] == "*":
            return True
        if self._required_module(node):
            return True
        return self._bundler_require_call(facts.declaration_origin(node))

    def _default_getter(self, node: Any) -> bool:
        """`o` of `o = n.n(r)`: webpack's compat getter of a module's default export."""
        facts = self.facts
        origin = facts.declaration_origin(node)
        if origin.get("type") != "CallExpression":
            return False
        owner, member, _ = facts.member(facts.unwrap(origin.get("callee")))
        arguments = origin.get("arguments") or []
        return (
            member == "n" and self._bundler_require(owner)
            and len(arguments) == 1 and self._module_object(arguments[0])
        )

    def _module_export(self, node: Any) -> bool:
        """Whether an expression is an export of another module, reached through bundler
        interop or an import binding.

        `r.Z` / `r.default` / `r.h` of `var r = n(4569)` (webpack mangles export names),
        `o()` and `o.a` of `o = n.n(r)` (the default-export getter), the module object itself
        (`var r = n(9669)`, `require("x")`, `import * as r`), and a default or named import
        (`import {a as h} from "./index-1b2c3d4e.js"`, Rollup/Vite renaming).
        """
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict):
            return False
        kind = node.get("type")
        if kind == "Identifier":
            return bool(self._import(node)[0]) or self._module_object(node)
        if kind == "CallExpression":
            if node.get("arguments") or node.get("optional"):
                return self._bundler_require_call(node) or bool(self._required_module(node))
            return self._default_getter(node.get("callee"))
        if kind == "MemberExpression" and not node.get("computed"):
            owner = facts.unwrap(node.get("object"))
            if self._module_object(owner):
                return True
            return name(node.get("property")) == "a" and self._default_getter(owner)
        return False

    def _jquery_binding(self, node: Any, *, depth: int = 0) -> Node | None:
        """The jQuery global an expression is bound to (its reference node), or None.

        The unshadowed `$` / `jQuery` (also `window.jQuery`), an unwritten alias of one
        (`var e = jQuery`, `jQuery.noConflict()`), a parameter that an immediately invoked
        function binds to one (`!function(e){...}(jQuery)`, `(function($){...}).call(this, jQuery)`),
        and the first parameter of a ready callback, which jQuery calls with itself
        (`jQuery(function(e){...})`, `$(document).ready(function(e){...})`).
        """
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict) or depth > 8:
            return None
        facts.spend()
        global_name, _, reference = self._global(node)
        if global_name:
            return reference if global_name in _JQUERY_NAMES else None
        kind = node.get("type")
        if kind == "CallExpression":
            owner, member, _ = facts.member(facts.unwrap(node.get("callee")))
            if member == "noConflict" and isinstance(owner, dict) and len(node.get("arguments") or []) <= 1:
                return self._jquery_binding(owner, depth=depth + 1)
            return None
        if kind != "Identifier":
            return None
        initial = facts.initializer(node)
        if initial is not None:
            return self._jquery_binding(initial, depth=depth + 1)
        position = facts.parameter_position(node)
        if position is None:
            return None
        function, index = position
        argument = facts.invocation_argument(function, index)
        if argument is not None:
            return self._jquery_binding(argument, depth=depth + 1)
        holder = facts.sole_callback_call(function) if index == 0 else None
        if holder is None:
            return None
        callee = facts.unwrap(holder.get("callee"))
        bound = self._jquery_binding(callee, depth=depth + 1)
        if bound is not None:
            return bound
        owner, member, _ = facts.member(callee)
        target = facts.unwrap(owner)
        if member == "ready" and isinstance(target, dict) and target.get("type") == "CallExpression":
            return self._jquery_binding(target.get("callee"), depth=depth + 1)
        return None

    def _is_jquery(self, node: Any) -> bool:
        """Whether a receiver is jQuery itself, not only named like it.

        jQuery resolves any text against the page: `$.post("getUserList")` is a request. `$` is
        also a name minifiers give to a `Map` or a `URLSearchParams`, whose `get("theme")` is none.
        """
        return self._jquery_binding(node) is not None or self._library_export(node)[0] in _JQUERY_MODULES

    def _request_config(self, node: Any) -> bool:
        """An axios-style request config: a `url` and a key that only a request carries."""
        if node is None or self.facts.value_node(node).get("type") != "ObjectExpression":
            return False
        fields, _ = self._fields(node)
        if "url" not in fields:
            return False
        for key, value in fields.items():
            lowered = key.lower()
            if lowered in _REQUEST_CONFIG_KEYS:
                return True
            if lowered == "type" and self._method(value)[0] != "UNKNOWN":
                return True
        return False

    def _module_export_config_call(
        self, node: Node, callee: Node, call_name: str, arguments: list[Any], *, conditional: bool,
    ) -> bool:
        """`(0, r.Z)({url, method})`: another module's export called with one request config.

        The axios default instance is called this way through webpack interop. Only the config
        shape says it requests: an unverified candidate whose `url` must be path- or URL-shaped.
        """
        if len(arguments) != 1 or not self._request_config(arguments[0]):
            return False
        bundled = self._bundled_axios_evidence(callee)
        if bundled is not None:
            # The module this file bundles carries axios's own signatures: axios's config call.
            self._config_request(
                node, "axios", arguments[0], basis=BUNDLED_MODULE_BASIS,
                evidence=bundled, assumed_kind="axios", base=self._bundled_axios_base(callee),
                conditional=conditional, default="GET", strong=True, relative=True,
                call_name=call_name,
            )
            return True
        self._config_request(
            node, "http_client", arguments[0], basis="module_binding_convention",
            evidence=self.facts.callee_evidence(callee)[0], assumed_kind="", base=None,
            conditional=conditional, default="GET", strong=False, relative=False,
            call_name=call_name,
        )
        return True

    def _module_paths(self, node: Any) -> tuple[str, tuple[tuple[str, ...], ...]] | None:
        """The bundler module an expression reads, and its paths in that module's exports object.

        `r.Z.get` of `var r = n(4569)` is `("4569", (("Z", "get"),))`. Webpack's compat getter
        (`o()` / `o.a` of `o = n.n(r)`) returns the module's `default` export or, for a CommonJS
        module, the exports object itself, so `o().post` is both `("post",)` and
        `("default", "post")`. Keys are resolved only once the root is a module.
        """
        facts = self.facts
        members: list[Node] = []
        current = facts.unwrap(node)
        while isinstance(current, dict) and current.get("type") == "MemberExpression" and len(members) < 16:
            members.append(current)
            current = facts.unwrap(current.get("object"))
        if not isinstance(current, dict):
            return None
        roots: tuple[tuple[str, ...], ...] = ((),)
        if current.get("type") == "CallExpression" and not current.get("arguments"):
            module_id = self._getter_module_id(current.get("callee"))
            roots = ((), ("default",))
        else:
            module_id = self._required_module_id(current)
            if (
                module_id is None and members and not members[-1].get("computed")
                and name(members[-1].get("property")) == "a"
            ):
                # `o.a` of `o = n.n(r)`: the webpack 4 spelling of the default-export getter.
                module_id = self._getter_module_id(current)
                roots = ((), ("default",))
                members.pop()
        if module_id is None:
            return None
        keys = tuple(self._member_key(member) for member in reversed(members))
        return module_id, tuple((*root, *keys) for root in roots)

    def _member_key(self, member: Node) -> str:
        """The static key a member expression reads; `*` for any other."""
        _, key, conditional = self.facts.member(member)
        return "*" if not key or conditional else key

    def _required_module_id(self, node: Any) -> str | None:
        """`4569` of `r` (`var r = n(4569)`) or of `n(4569)` itself."""
        facts = self.facts
        origin = facts.declaration_origin(facts.unwrap(node))
        if not self._bundler_require_call(origin):
            return None
        return str((origin.get("arguments") or [{}])[0].get("value"))

    def _getter_module_id(self, node: Any) -> str | None:
        """The module id behind `o` of `o = n.n(r)`."""
        if not self._default_getter(node):
            return None
        origin = self.facts.declaration_origin(node)
        return self._required_module_id((origin.get("arguments") or [None])[0])

    def _bundled_axios_evidence(self, callee: Any) -> str | None:
        """In-file replacement evidence of a call of an export of a module this file bundles as
        axios (`BUNDLED_MODULE_IDENTITY_ASSUMPTION`); None for any other callee.

        The callee's own binding decides as for any callee (`r.Z.get`; for `o().post` the getter
        binding `o`). A write of the called export, or of a prefix of it, through ANY binding of
        the module (or of a module re-exporting it) is unverified replacement evidence.
        """
        located = self._module_paths(callee)
        if located is None:
            return None
        module_id, paths = located
        chain = self._axios_chain(module_id)
        if chain is None:
            return None
        evidence = self.facts.callee_evidence(self._binding_reference(callee))[0]
        if evidence in {"explicit", "ambiguous"}:
            return evidence
        writes = self._module_write_index()
        replaced = any(
            _path_prefix(written, path)
            for member_id in chain for written in writes.get(member_id, ()) for path in paths
        )
        return _strongest_evidence(evidence, "ambiguous" if replaced else "none")

    def _binding_reference(self, callee: Any) -> Any:
        """What callee evidence can follow: the callee itself, or the binding of the getter
        (`o` of `o().post`) or of the require (`n` of `n(4569).Z.get`) the callee is read through."""
        facts = self.facts
        current = facts.unwrap(callee)
        while isinstance(current, dict) and current.get("type") == "MemberExpression":
            current = facts.unwrap(current.get("object"))
        if isinstance(current, dict) and current.get("type") == "CallExpression":
            return current.get("callee")
        return callee

    def _bundled_axios_base(self, instance: Any) -> _AxiosDefaults:
        """The base URL this file assigns to `<instance>.defaults.baseURL` of a bundled axios
        export, through any binding of the module (as `_axios_module_defaults` for named axios)."""
        located = self._module_paths(instance)
        chain = self._axios_chain(located[0]) if located is not None else None
        if located is None or chain is None:
            return _AxiosDefaults()
        self._module_write_index()
        targets = {(*path, "defaults", key) for path in located[1] for key in ("baseURL", "baseUrl")}
        found = {
            id(assignment): assignment
            for member_id in chain
            for path, assignment in self._module_assignments.get(member_id, ())
            if path in targets
        }
        return self._written_axios_base(list(found.values())) or _AxiosDefaults()

    def _module_write_index(self) -> dict[str, set[tuple[str, ...]]]:
        """Paths of bundler modules' exports objects this file writes, by module id, through any
        binding: assignments, updates, `delete`, for-in/of targets, destructuring targets, and
        `Object` / `Reflect` writers; plain member assignments are also kept with their node.
        One pass, cached per file."""
        if self._module_writes is None:
            facts = self.facts
            writes: dict[str, set[tuple[str, ...]]] = {}

            def record(target: Any, tail: tuple[str, ...] = ()) -> None:
                located = self._module_paths(target)
                if located is not None:
                    writes.setdefault(located[0], set()).update((*path, *tail) for path in located[1])

            def record_pattern(target: Any) -> None:
                pending = [target]
                while pending:
                    current = facts.unwrap(pending.pop())
                    if not isinstance(current, dict):
                        continue
                    kind = current.get("type")
                    if kind == "MemberExpression":
                        record(current)
                    elif kind == "ArrayPattern":
                        pending.extend(current.get("elements") or [])
                    elif kind == "ObjectPattern":
                        for prop in current.get("properties") or []:
                            if isinstance(prop, dict):
                                pending.append(prop.get("argument") if prop.get("type") == "RestElement" else prop.get("value"))
                    elif kind in {"AssignmentPattern", "RestElement"}:
                        pending.append(current.get("left") if kind == "AssignmentPattern" else current.get("argument"))

            for node in facts.nodes_by_type.get("AssignmentExpression", ()):
                left = facts.unwrap(node.get("left"))
                if not isinstance(left, dict) or left.get("type") != "MemberExpression":
                    record_pattern(left)
                    continue
                located = self._module_paths(left)
                if located is not None:
                    writes.setdefault(located[0], set()).update(located[1])
                    self._module_assignments.setdefault(located[0], []).extend((path, node) for path in located[1])
            for node in facts.nodes_by_type.get("UpdateExpression", ()):
                record_pattern(node.get("argument"))
            for node in facts.nodes_by_type.get("UnaryExpression", ()):
                if node.get("operator") == "delete":
                    record_pattern(node.get("argument"))
            for kind in ("ForInStatement", "ForOfStatement"):
                for node in facts.nodes_by_type.get(kind, ()):
                    record_pattern(node.get("left"))
            for node in facts.nodes_by_type.get("CallExpression", ()):
                callee = facts.unwrap(node.get("callee"))
                if not isinstance(callee, dict) or callee.get("type") != "MemberExpression" or callee.get("computed"):
                    continue
                member = name(callee.get("property"))
                arguments = node.get("arguments") or []
                if member not in _OBJECT_WRITERS.get(name(callee.get("object")), ()) or not arguments:
                    continue
                key = "*"
                if member in _KEYED_OBJECT_WRITERS and len(arguments) > 1:
                    projected = facts.project(arguments[1])
                    if projected is not None and projected.value and not projected.conditional:
                        key = projected.value
                record(arguments[0], (key,))
            self._module_writes = writes
        return self._module_writes

    def _factories(self) -> dict[str, list[Node]]:
        """Module factories of this file by module id: function values of object-literal
        properties keyed by a number, a string or a name (`{4569: function(e, t, n){...}}`,
        webpack 4's hashed `{vDqi: function(e, t, n){...}}`). One pass, cached."""
        if self._module_factories is None:
            factories: dict[str, list[Node]] = {}
            for table in self.facts.nodes_by_type.get("ObjectExpression", ()):
                for prop in table.get("properties") or []:
                    if not isinstance(prop, dict) or prop.get("type") != "Property" or prop.get("computed"):
                        continue
                    key, value = prop.get("key"), prop.get("value")
                    if not isinstance(key, dict) or not isinstance(value, dict) or value.get("type") not in _FUNCTION_NODES:
                        continue
                    module_id = key.get("name") if key.get("type") == "Identifier" else (
                        key.get("value") if key.get("type") == "Literal" else None
                    )
                    if (
                        isinstance(module_id, bool) or not isinstance(module_id, (int, str))
                        or module_id == "" or (isinstance(module_id, int) and module_id < 0)
                        or (isinstance(module_id, str) and len(module_id) > _MAX_MODULE_ID_LENGTH)
                    ):
                        continue
                    factories.setdefault(str(module_id), []).append(value)
            self._module_factories = factories
        return self._module_factories

    def _axios_chain(self, module_id: str) -> tuple[str, ...] | None:
        """`module_id` and the modules it re-exports, down to the one whose factory carries
        axios's own signatures; None when the module is not axios in this file."""
        chain: list[str] = []
        current: str | None = module_id
        while current is not None and current not in chain and len(chain) <= _MAX_MODULE_REEXPORTS:
            chain.append(current)
            scanned = self._module_scan(current)
            if scanned is None:
                return None
            identified, current = scanned
            if identified:
                return tuple(chain)
        return None

    def _module_scan(self, module_id: str) -> tuple[bool, str | None] | None:
        """(carries at least `_MIN_AXIOS_SIGNATURES` of axios's signatures, the one module it
        re-exports with `e.exports = n(id)`) of this file's only factory of `module_id`; None
        without exactly one factory. Bounded by `_MAX_AXIOS_SCAN_NODES`, cached per file."""
        if module_id in self._module_scans:
            return self._module_scans[module_id]
        factories = self._factories().get(module_id, [])
        result: tuple[bool, str | None] | None = None
        if len(factories) == 1:
            found: set[str] = set()
            reexports: set[str] = set()
            stack: list[Any] = [factories[0].get("body")]
            visited = 0
            while stack and visited < _MAX_AXIOS_SCAN_NODES and len(found) < _MIN_AXIOS_SIGNATURES:
                current = stack.pop()
                visited += 1
                if isinstance(current, list):
                    stack.extend(item for item in current if isinstance(item, (dict, list)))
                    continue
                if not isinstance(current, dict):
                    continue
                kind = current.get("type")
                candidate = (
                    current.get("value") if kind == "Literal"
                    else current.get("name") if kind == "Identifier" else None
                )
                if isinstance(candidate, str) and candidate in _AXIOS_SIGNATURES:
                    found.add(candidate)
                elif (
                    kind == "AssignmentExpression" and current.get("operator") == "="
                    and name((current.get("left") or {}).get("property")) == "exports"
                    and self._bundler_require_call(current.get("right"))
                ):
                    # `e.exports = n(5113)`: the module re-exports another one.
                    reexports.add(str(((current.get("right") or {}).get("arguments") or [{}])[0].get("value")))
                stack.extend(
                    value for key, value in current.items()
                    if key not in {"loc", "range", "raw"} and isinstance(value, (dict, list))
                )
            identified = len(found) >= _MIN_AXIOS_SIGNATURES
            reexport = next(iter(reexports)) if len(reexports) == 1 and not identified else None
            result = (identified, reexport)
        self._module_scans[module_id] = result
        return result

    def _is_function_value(self, node: Any) -> bool:
        facts = self.facts
        unwrapped = facts.unwrap(node)
        return isinstance(unwrapped, dict) and (
            unwrapped.get("type") in _FUNCTION_NODES
            or facts.value_node(unwrapped).get("type") in _FUNCTION_NODES
        )

    def _tail(self, node: Any) -> str:
        """Last statically named component of a receiver expression."""
        node = self.facts.unwrap(node)
        if not isinstance(node, dict):
            return ""
        if node.get("type") == "Identifier":
            return name(node)
        if node.get("type") == "MemberExpression" and not node.get("computed"):
            return name(node.get("property"))
        return ""

    def _root(self, node: Any) -> Node | None:
        """Leftmost identifier of a static member chain."""
        facts = self.facts
        current = facts.unwrap(node)
        for _ in range(16):
            facts.spend()
            if not isinstance(current, dict):
                return None
            if current.get("type") == "Identifier":
                return current
            if current.get("type") != "MemberExpression" or current.get("computed"):
                return None
            current = facts.unwrap(current.get("object"))
        return None

    def _path(self, node: Any) -> str:
        parts: list[str] = []
        current = self.facts.unwrap(node)
        for _ in range(16):
            if not isinstance(current, dict):
                break
            if current.get("type") == "Identifier":
                parts.append(name(current))
                break
            if current.get("type") == "ThisExpression":
                parts.append("this")
                break
            if current.get("type") != "MemberExpression" or current.get("computed"):
                parts.append("?")
                break
            parts.append(name(current.get("property")) or "?")
            current = self.facts.unwrap(current.get("object"))
        return ".".join(reversed(parts))

    def _fields(self, node: Any) -> tuple[dict[str, Node], bool]:
        if not isinstance(node, dict) or node.get("type") == "SpreadElement":
            return {}, True
        return self.facts.object_fields(node)

    def _method(self, value: Any) -> tuple[str, bool]:
        facts = self.facts
        projected = facts.project(value)
        if projected is None:
            # `const {write: method} = VERBS`: the verb of a destructured constant table.
            member = facts.destructured_member(facts.unwrap(value))
            projected = facts.project(member) if member is not None else None
        if projected is not None and projected.value.upper() in _METHODS:
            return projected.value.upper(), projected.conditional
        return "UNKNOWN", False

    def _methods(self, value: Any) -> tuple[tuple[str, ...], bool]:
        """The verbs a method expression may evaluate to, one per alternative of its value.

        `c ? "PUT" : "POST"` gives both verbs; a variable that the code rewrites gives the
        verb of every definition that reaches the read (`SourceSyntax.value_alternatives`).
        An alternative that is not a verb literal is `UNKNOWN`.
        """
        whole, whole_conditional = self._method(value)
        if whole != "UNKNOWN":
            # The expression already projects to one verb.
            return (whole,), whole_conditional
        methods: list[str] = []
        conditional = False
        for alternative in self.facts.value_alternatives(value) or [value]:
            method, method_conditional = self._method(alternative)
            conditional = conditional or method_conditional
            if method not in methods:
                methods.append(method)
        return tuple(methods) or ("UNKNOWN",), conditional

    def _options_method(
        self, options: Node | None, default: str, keys: tuple[str, ...] = ("method",),
    ) -> tuple[tuple[str, ...], bool, dict[str, Node]]:
        """Verbs of a request options object; a documented default only when it is provable."""
        if options is None:
            return (default,), False, {}
        fields, uncertain = self._fields(options)
        for key in keys:
            if key in fields:
                methods, conditional = self._methods(fields[key])
                return methods, conditional, fields
        return (("UNKNOWN",) if uncertain else (default,)), False, fields

    def _argument(self, arguments: list[Any], index: int) -> Node | None:
        if index >= len(arguments):
            return None
        if any(isinstance(arg, dict) and arg.get("type") == "SpreadElement" for arg in arguments[:index + 1]):
            return None
        value = arguments[index]
        return value if isinstance(value, dict) else None

    def _is_asset(self, value: str) -> bool:
        path = value.split("?", 1)[0].split("#", 1)[0].lower()
        return path.endswith(self.asset_extensions)

    @staticmethod
    def _request_shaped(projection: StringProjection, value: str, *, strong: bool, relative: bool) -> bool:
        """Whether a projected argument is URL-shaped enough for a convention-only client."""
        if projection.shape_kind == "dynamic" and value == "${dynamic}":
            return strong
        text = value.replace("${dynamic}", "x")
        if _NOT_A_TARGET.search(text):
            return False
        if value.startswith(("/", "http://", "https://", "ws://", "wss://", "./", "../")):
            return True
        if value.startswith("${dynamic}"):
            rest = value[len("${dynamic}"):]
            return rest.startswith(("/", "?")) or (strong and bool(rest))
        if not _RELATIVE_TARGET.fullmatch(value):
            return False
        return relative or (strong and "/" in value)

    def _add(
        self,
        node: Node,
        family: str,
        method: str | tuple[str, ...],
        target: Node | None,
        *,
        evidence: str = "none",
        basis: str = "library_convention",
        assumed_kind: str = "",
        projection: StringProjection | None = None,
        base: StringProjection | _AxiosDefaults | None = None,
        transport: str = "http",
        conditional: bool = False,
        guarded_factory: bool = False,
        options: Node | None = None,
        body: Node | None = None,
        headers: tuple[tuple[str, str], ...] = (),
        headers_incomplete: bool = False,
        strong: bool = True,
        relative: bool = False,
        constructed: bool = False,
        call_name: str = "",
        fetch_api: bool = False,
        client_join: ClientJoin | None = None,
        client_defaults: tuple[Node, ...] = (),
        identity_bases: tuple[str, ...] = (),
        relative_assumption: str = "",
        response_type: str = "",
    ) -> None:
        """Record one site per target expression and verb.

        ``client_join`` joins the client's base option with the target the way the client does
        (``base`` then only carries the base's assumptions); a pair the client does not join
        uniformly keeps the target as written and the site is not assumable.
        """
        facts = self.facts
        if evidence == "explicit" or target is None or target.get("type") == "SpreadElement":
            return
        axios = base if isinstance(base, _AxiosDefaults) else _AxiosDefaults()
        if isinstance(base, _AxiosDefaults):
            base = base.base
            client_defaults = (axios.config,) if axios.config is not None else ()
        if facts.is_dead(node):
            return
        methods = (method,) if isinstance(method, str) else (tuple(method) or ("UNKNOWN",))
        # A target whose value is one of several expressions (a conditional, a variable the
        # code rewrites) is one site per expression, as the provenance walk reports it. Only
        # a target that does not project to one text as a whole is expanded: branches with
        # the same text stay one site that relies on what either branch relies on.
        targets: list[Node] = [target]
        whole: StringProjection | None = projection
        if projection is None:
            whole = facts.request_shape(target)
            if whole.shape_kind == "dynamic":
                expanded = facts.value_alternatives(target)
                if len(expanded) > 1 or (expanded and expanded[0] is not facts.unwrap(target)):
                    targets, whole = expanded, None
        if len(targets) * len(methods) > MAX_VALUE_ALTERNATIVES:
            # Every verb stays possible; the target expressions keep their own rows.
            methods = ("UNKNOWN",)
        rows: list[RequestSite] = []
        seen: set[tuple[str, str, str]] = set()
        native = basis == "native_global"
        line, column = _position(node)
        full_name = self._path(node.get("callee"))
        for alternative in targets:
            projected = whole if whole is not None else facts.request_shape(alternative)
            if projected.shape_kind == "dynamic" and facts.reads_replaced_decode(alternative):
                # The whole target is read from a base64 decode whose decoder or storage this
                # file itself replaces: an explicit in-file replacement of what is sent. The
                # walk withholds such a request; the syntax lanes publish nothing for it either.
                continue
            value = projected.value
            base_value = ""
            joined_uniformly = True
            if client_join is not None:
                joined = client_join(value, False)
                if joined is None:
                    joined_uniformly = False
                else:
                    value, base_value = joined
            elif base is not None and base.shape_kind != "dynamic" and base.value:
                base_value = base.value
                value = _join(base_value, value)
            if not value:
                continue
            if not native and not self._request_shaped(
                projected, value, strong=strong, relative=relative or bool(base_value),
            ):
                continue
            if self._is_asset(value):
                continue
            assumptions: list[str] = []
            site_conditional = (
                conditional or projected.conditional or bool(base is not None and base.conditional)
            )
            if site_conditional:
                assumptions.extend(_CONDITIONAL_ASSUMPTIONS)
            if evidence == "ambiguous":
                assumptions.append(
                    "dynamic_scope_unverified" if facts.dynamic_scope else "callee_replacement_unverified"
                )
            if projected.fallback or bool(base is not None and base.fallback):
                assumptions.append("env_override_possible")
            if projected.builtins or bool(base is not None and base.builtins):
                assumptions.append("builtin_operations_unmodified")
            assumptions.extend(sorted(
                projected.assumptions | (base.assumptions if base is not None else frozenset())
            ))
            if relative_assumption and not ufo_has_protocol(value):
                # A base that code outside the file sets is joined with a target without a scheme.
                assumptions.append(relative_assumption)
            stable_value, stable_base = value, base_value
            heap_state = projected.heap_state or bool(base is not None and base.heap_state)
            if heap_state:
                assumptions.append("object_state_unmodified")
            base_liberal = base is not None and (
                base.heap_state or bool(base.assumptions & LIBERAL_ONLY_ASSUMPTIONS)
            )
            if heap_state or base_liberal or projected.assumptions & LIBERAL_ONLY_ASSUMPTIONS:
                # The request lanes rely on the stable projection only.
                stable_target = (
                    facts.request_shape(alternative, stable=True) if projection is None
                    else UNKNOWN_STRING
                )
                if client_join is not None:
                    # A base the request lanes cannot rely on is an unresolved slot, not dropped.
                    stable_joined = client_join(stable_target.value, base_liberal)
                    if stable_joined is None:
                        joined_uniformly = False
                        stable_value, stable_base = stable_target.value, ""
                    else:
                        stable_value, stable_base = stable_joined
                else:
                    stable_base = "" if base_liberal else base_value
                    stable_value = (
                        _join(stable_base, stable_target.value) if stable_base else stable_target.value
                    )
            for verb in methods:
                identity = (verb, value, stable_value)
                if identity in seen:
                    continue
                seen.add(identity)
                rows.append(RequestSite(
                    node=node, line=line, column=column, family=family, method=verb,
                    target=alternative, projection=projected, value=value,
                    stable_value=stable_value, stable_base=stable_base,
                    transport=transport, base=base_value,
                    callee_basis=basis,
                    assumable=(
                        bool(assumed_kind) and evidence in {"none", "guarded"} and not site_conditional
                        and not facts.dynamic_scope and joined_uniformly
                    ),
                    assumed_kind=assumed_kind, assumptions=tuple(assumptions),
                    conditional=site_conditional,
                    guarded_factory=guarded_factory, options=options, body=body,
                    headers=headers, headers_incomplete=headers_incomplete, constructed=constructed,
                    name=call_name, full_name=full_name, fetch_api=fetch_api,
                    client_defaults=client_defaults, identity_bases=identity_bases,
                    response_type=response_type,
                    base_node=axios.node, base_unresolved=axios.unresolved, base_origin=axios.origin,
                ))
        target_count = len({row.value for row in rows})
        method_count = len({row.method for row in rows})
        for row in rows:
            row.target_alternatives = target_count
            row.method_alternatives = method_count
        self.sites.extend(rows)

    # ---- families --------------------------------------------------------------------------

    def _fetch(
        self, node: Node, reference: Node, arguments: list[Any], *, conditional: bool,
        basis: str = "native_global", strong: bool = True, fetch_api: bool = True,
        alias_evidence: str = "none", identity: str = "",
    ) -> None:
        """A `fetch(target, init)` call; ``fetch_api`` unless some object's `fetch` member.

        ``alias_evidence``: in-file evidence about the binding the call goes through when it is
        an alias of the global (`var f = fetch; f(u)`). ``identity``: what names the library the
        global was read from (`ofetch.native`).
        """
        facts = self.facts
        evidence = alias_evidence
        if basis == "native_global":
            evidence = _strongest_evidence(evidence, facts.callee_evidence(reference, absence_guards=True)[0])
        target = self._argument(arguments, 0)
        options = self._argument(arguments, 1)
        if target is None:
            return
        request = facts.value_node(target)
        if request.get("type") == "NewExpression":
            wrapper, _, wrapper_reference = self._global(request.get("callee"))
            wrapper_evidence = (
                facts.callee_evidence(wrapper_reference, absence_guards=True)[0]
                if wrapper == "Request" and wrapper_reference is not None else "explicit"
            )
            # A replaced `Request` is some other object: its argument is not the target.
            if wrapper_evidence != "explicit":
                request_arguments = request.get("arguments") or []
                target = self._argument(request_arguments, 0)
                if options is None:
                    options = self._argument(request_arguments, 1)
                if target is None:
                    return
                if wrapper_evidence == "ambiguous" and evidence != "explicit":
                    evidence = "ambiguous"
        method, method_conditional, fields = self._options_method(options, "GET")
        self._add(
            node, "fetch", method, target, evidence=evidence, basis=basis,
            assumed_kind="fetch" if basis == "native_global" else "",
            conditional=conditional or method_conditional, options=options, body=fields.get("body"),
            strong=strong, call_name="fetch", fetch_api=fetch_api,
            identity_bases=(identity,) if identity else (),
        )

    def _axios_writes(self) -> tuple[list[Node], dict[int, list[Node]]]:
        """The assignments to `axios.defaults.baseURL`, and those of each instance's defaults."""
        if self._axios_base_writes is None:
            facts = self.facts
            module: list[Node] = []
            instances: dict[int, list[Node]] = {}
            self._axios_base_writes = module, instances
            for assignment in facts.nodes_by_type.get("AssignmentExpression", ()):
                facts.spend()
                left = facts.unwrap(assignment.get("left"))
                if not isinstance(left, dict) or left.get("type") != "MemberExpression":
                    continue
                if name(left.get("property")) not in {"baseURL", "baseUrl"} or left.get("computed"):
                    continue
                defaults = facts.unwrap(left.get("object"))
                if (
                    not isinstance(defaults, dict) or defaults.get("type") != "MemberExpression"
                    or name(defaults.get("property")) != "defaults"
                ):
                    continue
                # `window.api.defaults`, and an alias (`const a = axios; a.defaults`).
                owner = facts.declaration_origin(defaults.get("object"))
                if self._axios_module(owner)[0]:
                    module.append(assignment)
                elif (created := self._create_call(owner)) is not None:
                    instances.setdefault(id(created[0]), []).append(assignment)
        return self._axios_base_writes

    def _written_axios_base(self, writes: list[Node]) -> _AxiosDefaults | None:
        """The base URL the assignments, each of which can run, give; None without one."""
        if not writes:
            return None
        if len(writes) != 1 or writes[0].get("operator") != "=":
            return _AxiosDefaults(unresolved=True, origin="assigned")
        return replace(self._axios_base_value(writes[0].get("right")), origin="assigned")

    def _axios_base_value(self, node: Any) -> _AxiosDefaults:
        """The base URL an expression gives; axios joins nothing to a falsy one."""
        value = self.facts.unwrap(node)
        projected = self.facts.request_shape(value)
        if projected.shape_kind == "dynamic":
            absent = isinstance(value, dict) and value.get("type") == "Literal" and not value.get("value")
            return _AxiosDefaults() if absent else _AxiosDefaults(node=value, unresolved=True)
        return _AxiosDefaults(base=projected, node=value, unresolved="${" in projected.value)

    def _axios_module_defaults(self) -> _AxiosDefaults:
        """The base URL `axios.defaults.baseURL = ...` gives the requests of axios itself."""
        writes = [write for write in self._axios_writes()[0] if not self.facts.is_dead(write)]
        return self._written_axios_base(writes) or _AxiosDefaults()

    def _axios_instance_defaults(self, origin: Node, config: Node | None, receiver: Any) -> _AxiosDefaults:
        """What an instance's `create` call and the assignments to its `defaults.baseURL` give.

        An assignment is what a request sends from then on. When the instance was created with
        another base URL, which of the two the request on ``receiver`` uses is known only where
        straight-line code fixes the order.
        """
        fields, incomplete = self._fields(config) if config is not None else ({}, bool(origin.get("arguments")))
        static = None if incomplete or config is None else self.facts.value_node(config)
        own = fields.get("baseURL", fields.get("baseUrl"))
        if own is not None and not _is_undefined(self.facts.unwrap(own)):
            created = replace(self._axios_base_value(own), origin="create")
        elif incomplete:
            created = _AxiosDefaults(unresolved=True, origin="create")
        else:
            created = self._axios_module_defaults()
        writes = [write for write in self._axios_writes()[1].get(id(origin), []) if not self.facts.is_dead(write)]
        written = self._written_axios_base(writes)
        if written is not None and (own is not None or incomplete):
            applied = self.facts.runs_before(writes[0], origin, receiver) if len(writes) == 1 else None
            if applied is None:
                written = _AxiosDefaults(unresolved=True, origin="assigned")
            elif not applied:
                written = None
        if written is not None:
            created = written
        return replace(created, config=static)

    def _axios_call_defaults(self, options: Node | None, defaults: _AxiosDefaults) -> _AxiosDefaults:
        """``defaults`` with the `baseURL` of the call's own config, which replaces theirs."""
        own = self._fields(options)[0].get("baseURL") if options is not None else None
        if own is None or _is_undefined(self.facts.unwrap(own)):
            return defaults
        return replace(self._axios_base_value(own), config=defaults.config, origin="call")

    def _axios_module(self, node: Any) -> tuple[bool, str, Node | None]:
        """(is axios module, callee basis, global reference node)."""
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict):
            return False, "", None
        if node.get("type") == "MemberExpression" and not node.get("computed"):
            if name(node.get("property")) == "default":
                return self._axios_module(node.get("object"))
            global_name, conditional, reference = self._global(node)
            if global_name == "axios" and not conditional:
                return True, "native_global", reference
            return False, "", None
        if node.get("type") != "Identifier":
            return False, "", None
        global_name, _, reference = self._global(node)
        if global_name:
            return (global_name == "axios"), "native_global", reference
        module, imported = self._import(node)
        if module == "axios" and imported in {"default", "*"}:
            return True, "native_global", None
        if self._required_module(node) == "axios":
            return True, "native_global", None
        return False, "", None

    def _create_call(self, node: Any) -> tuple[Node, Node] | None:
        """A `<factory>.create(config)` / `.extend(config)` call behind a client expression."""
        facts = self.facts
        origin = facts.value_node(node)
        if origin.get("type") != "CallExpression":
            return None
        callee = facts.unwrap(origin.get("callee"))
        owner, member, conditional = facts.member(callee)
        if member not in {"create", "extend"} or conditional or not isinstance(owner, dict):
            return None
        return origin, owner

    def _client_instance(
        self, receiver: Any,
    ) -> tuple[str, str, Node | None, StringProjection | _AxiosDefaults | None, str] | None:
        """(family, basis, reference, base, evidence) of a created HTTP client instance."""
        facts = self.facts
        created = self._create_call(receiver)
        if created is None:
            return None
        origin, factory = created
        config = self._argument(origin.get("arguments") or [], 0)
        fields, _ = self._fields(config) if config is not None else ({}, True)
        factory_node = facts.unwrap(factory)
        is_axios, basis, reference = self._axios_module(factory_node)
        base_key = next((key for key in ("baseURL", "baseUrl") if key in fields), "")
        prefix_key = "prefixUrl" if "prefixUrl" in fields else ""
        factory_tail = self._tail(factory_node)
        if is_axios:
            evidence = "none"
            if reference is not None:
                evidence = facts.callee_evidence(reference)[0]
            return "axios", basis, reference, self._axios_instance_defaults(origin, config, receiver), evidence
        if factory_tail == "ky" or prefix_key:
            base = facts.request_shape(fields[prefix_key]) if prefix_key else None
            return "ky", "library_convention", None, base, "none"
        if factory_tail in {"$fetch", "ofetch"}:
            # An ofetch instance (`ofetch.create`, `$fetch.create`) that `_client_chain` does not model.
            base = facts.request_shape(fields[base_key]) if base_key else None
            return "ofetch", "library_convention", None, base, "none"
        # Compiled interop hides the module identity: `o().create`, `o.a.create`,
        # `(0, o.default).create`. A base-URL config or an axios-named factory keeps the
        # client shape as a convention, never as an authenticated transport.
        interop = isinstance(factory_node, dict) and (
            factory_node.get("type") == "CallExpression" and not factory_node.get("arguments")
            or factory_tail in {"a", "default"}
        )
        if base_key and (interop or factory_tail) or "axios" in factory_tail.lower():
            base = facts.request_shape(fields[base_key]) if base_key else None
            return "axios", "library_convention", None, base, "none"
        return None

    def _client_request(
        self, node: Node, family: str, member: str, arguments: list[Any], *, basis: str,
        evidence: str, assumed_kind: str, base: StringProjection | _AxiosDefaults | None, conditional: bool,
        strong: bool, relative: bool,
    ) -> None:
        """`client.get(url, config)`, `client.post(url, body, config)`, `client.request(...)`."""
        facts = self.facts
        if member == "request":
            first = self._argument(arguments, 0)
            if first is None:
                return
            verbs, verb_conditional = self._methods(first)
            if verbs != ("UNKNOWN",):
                # Angular HttpClient: request(method, url, options).
                self._add(
                    node, family, verbs, self._argument(arguments, 1), evidence=evidence, basis=basis,
                    assumed_kind=assumed_kind, base=base, conditional=conditional or verb_conditional,
                    options=self._argument(arguments, 2), strong=strong, relative=relative,
                    call_name=member,
                )
                return
            fields, _ = self._fields(first)
            if "url" in fields:
                self._config_request(
                    node, family, first, basis=basis, evidence=evidence, assumed_kind=assumed_kind,
                    base=base, conditional=conditional, default="GET", strong=strong, relative=relative,
                    call_name=member,
                )
            return
        verb = _VERBS.get(member, "")
        if not verb:
            return
        target = self._argument(arguments, 0)
        if target is None:
            return
        body = self._argument(arguments, 1) if member in _BODY_VERBS else None
        options = self._argument(arguments, 2 if member in _BODY_VERBS else 1)
        if facts.value_node(target).get("type") == "ObjectExpression":
            # jQuery and ky accept a settings object in the URL position.
            self._config_request(
                node, family, target, basis=basis, evidence=evidence, assumed_kind=assumed_kind,
                base=base, conditional=conditional, default=verb, strong=strong, relative=relative,
                call_name=member, forced=verb,
            )
            return
        if isinstance(base, _AxiosDefaults):
            base = self._axios_call_defaults(options, base)
        self._add(
            node, family, verb, target, evidence=evidence, basis=basis, assumed_kind=assumed_kind,
            base=base, conditional=conditional, options=options, body=body, strong=strong,
            relative=relative, call_name=member,
        )

    def _config_request(
        self, node: Node, family: str, config: Node, *, basis: str, evidence: str,
        assumed_kind: str, base: StringProjection | _AxiosDefaults | None, conditional: bool, default: str,
        strong: bool, relative: bool, call_name: str, forced: str = "",
        url_argument: Node | None = None,
    ) -> None:
        """A request described by one settings object: `{url, method|type, data, baseURL}`."""
        facts = self.facts
        method, method_conditional, fields = self._options_method(config, default, ("method", "type"))
        target = url_argument if url_argument is not None else next(
            (fields[key] for key in ("url", "uri", "endpoint", "path") if key in fields), None,
        )
        own_base = next((fields[key] for key in ("baseURL", "baseUrl", "prefixUrl") if key in fields), None)
        if isinstance(base, _AxiosDefaults):
            base = self._axios_call_defaults(config, base)
        elif own_base is not None:
            base = facts.request_shape(own_base)
        body = next((fields[key] for key in ("data", "body", "json", "form") if key in fields), None)
        self._add(
            node, family, forced or method, target, evidence=evidence, basis=basis,
            assumed_kind=assumed_kind, base=base, conditional=conditional or method_conditional,
            options=config, body=body, strong=strong, relative=relative, call_name=call_name,
        )

    def _receiver_hint(self, owner: Node, member: str) -> tuple[str, bool, str, Node | None] | None:
        """(basis, strong, assumed kind, global reference) of a name-hinted client receiver."""
        tail = self._tail(owner).lower()
        if not tail or tail in self.non_clients:
            return None
        strong = tail in _STRONG_CLIENTS or tail.endswith(_CLIENT_SUFFIXES)
        if not strong and tail not in self.weak_clients:
            return None
        if self._is_in_file_plain_value(owner):
            return None
        root = self._root(owner)
        if root is not None and member in self.legacy_verbs:
            root_name, _, reference = self._global(root)
            lowered = root_name.lower()
            if root_name and lowered not in self.non_clients and (
                lowered in self.legacy_clients or lowered.endswith(("httpclient", "apiclient", "restclient"))
            ):
                # The detector already publishes this spelling for an unshadowed global.
                return "receiver_name_hint", strong, "hint", reference
        return "library_convention", strong, "", None

    def _is_own_method(self, callee: Node) -> bool:
        """`this.<m>(...)` inside a class that defines method or field `<m>`: an in-file call."""
        facts = self.facts
        if callee.get("type") != "MemberExpression" or callee.get("computed"):
            return False
        receiver = facts.unwrap(callee.get("object"))
        if not isinstance(receiver, dict) or receiver.get("type") != "ThisExpression":
            return False
        method = name(callee.get("property"))
        class_body = facts._enclosing_class_body(callee)
        if not method or class_body is None:
            return False
        for member in class_body.get("body") or []:
            facts.spend()
            if (
                isinstance(member, dict) and not member.get("computed")
                and member.get("type") in {"MethodDefinition", "PropertyDefinition", "ClassProperty"}
                and name(member.get("key")) == method
            ):
                return True
        return False

    def _is_route_registration(self, receiver: Node, arguments: list[Any]) -> bool:
        """Whether a verb call registers a server (or mock-server) route instead of requesting.

        `router.get("/users", handler)` on a router this file creates (`new Router()`,
        `express.Router()`, `new Hono()`, `express()`) or imports from a server / mock-server
        module (`import { http } from "msw"`) answers requests to the path (or, without a
        handler, reads a setting: `app.get("env")`). Such a receiver is never an HTTP client,
        so its path is left to the literal lanes.
        """
        facts = self.facts
        if not arguments:
            return False
        root = self._root(receiver)
        if root is not None:
            module = self._import(root)[0] or self._required_module(root)
            if module in _ROUTER_MODULES:
                return True
        origin = facts.value_node(receiver)
        if origin.get("type") not in {"NewExpression", "CallExpression"}:
            return False
        factory = facts.unwrap(origin.get("callee"))
        return self._tail(factory) in _ROUTER_FACTORIES

    def _is_in_file_plain_value(self, receiver: Node, *, functions: bool = True) -> bool:
        """Whether this file defines the receiver as a value that is not an HTTP client.

        A client is named by convention only when nothing in the file says otherwise:
        a receiver declared here as a literal, a function, a class or a built-in
        container (`this.http = new Map`) is that value, whatever its name. A library
        that is itself a function (`ky`, jQuery's `$`) is judged with ``functions=False``:
        only a literal or a built-in container rules it out.
        """
        facts = self.facts
        origin = facts.value_node(receiver)
        if origin is facts.unwrap(receiver):
            return False
        kind = origin.get("type")
        if kind in {"ObjectExpression", "ArrayExpression", "Literal", "TemplateLiteral"}:
            return True
        if kind in {"FunctionExpression", "ArrowFunctionExpression", "ClassExpression"}:
            return functions
        if kind == "NewExpression":
            constructor, _, reference = self._global(origin.get("callee"))
            return reference is not None and constructor in _PLAIN_CONSTRUCTORS
        return False

    def _member_call(
        self, node: Node, callee: Node, owner: Node, member: str, projected: bool, arguments: list[Any],
    ) -> None:
        facts = self.facts
        owner_node = facts.unwrap(owner)
        if not isinstance(owner_node, dict):
            return
        owner_name = name(owner_node) if owner_node.get("type") == "Identifier" else ""
        scope = facts.scopes[id(node)]
        plain_receiver = member in _NAME_ONLY_MEMBERS and (
            self._is_in_file_plain_value(owner_node, functions=False) or self._is_own_method(callee)
        )
        if plain_receiver:
            self.plain_receiver_calls.add(_position(node))
        if member == "open":
            origin = self.relations.xhr_origin(owner_node) if owner_name else None
            if origin is None:
                return
            constructor = self.relations.xhr_constructor(origin)
            evidence = facts.callee_evidence(callee)[0]
            if evidence != "explicit" and constructor is not None:
                # The request goes through the constructor and the prototype methods every
                # instance shares (`XMLHttpRequest.prototype.open = ...`, through any alias
                # or definer): a write to either is evidence about this site too.
                evidence = _strongest_evidence(
                    evidence,
                    facts.callee_evidence(constructor, absence_guards=True)[0],
                    *(
                        facts.global_path_evidence(("XMLHttpRequest", "prototype", method), minimum=2)
                        for method in _XHR_PROTOTYPE_METHODS
                    ),
                )
            methods, method_conditional = self._methods(arguments[0]) if arguments else (("UNKNOWN",), False)
            self._add(
                node, "xhr", methods, self._argument(arguments, 1), evidence=evidence,
                basis="native_global", assumed_kind="xhr",
                conditional=projected or self.relations.xhr_conditional(origin) or method_conditional,
                call_name="open",
            )
            return
        if member == "sendBeacon":
            browser, property_name, projected_owner = facts.member(owner_node)
            navigator_global = owner_name == "navigator" and scope.owner("navigator") is None
            navigator_member = (
                property_name == "navigator" and name(browser) in _HOSTS
                and scope.owner(name(browser)) is None
            )
            if navigator_global or navigator_member:
                evidence = _strongest_evidence(
                    facts.callee_evidence(callee)[0],
                    facts.global_path_evidence(("Navigator", "prototype", "sendBeacon"), minimum=2),
                )
                self._add(
                    node, "beacon", "POST", self._argument(arguments, 0),
                    evidence=evidence, basis="native_global",
                    conditional=projected or projected_owner, body=self._argument(arguments, 1),
                    call_name="sendBeacon",
                )
            return
        if member == "raw" and self._ofetch_raw(node, callee, owner_node, arguments, conditional=projected):
            return
        if member in {"native", "fetch"} and self._fetch_global_call(node, callee, arguments, projected=projected):
            return
        if member in _OFETCH_EXPORTS or member in _NUXT_FETCH:
            client = self._library_client(callee)
            if client is not None:
                # `require("ofetch").$fetch(u)`, `m.ofetch(u)` on a module object of the library.
                kind, nuxt = client
                self._ofetch(
                    node, callee, arguments, conditional=projected, imported=True, call_name=member,
                    family="nuxt_fetch" if kind == "nuxt_fetch" else "ofetch", nuxt=nuxt,
                    extra_evidence=self._export_evidence(callee),
                )
                return
        if member == "$fetch":
            if owner_name in _HOSTS and scope.owner(owner_name) is None:
                self._ofetch(node, callee, arguments, conditional=projected)
            return
        if member == "fetch":
            if (
                not plain_receiver and owner_node.get("type") != "ThisExpression"
                and self._tail(owner_node).lower() not in self.non_clients
            ):
                # `repo.fetch(url)`, `n.g.fetch(url)`, Backbone `model.fetch({url})`: some
                # object's `fetch` member may be a transport (a bound native fetch, a client) or
                # not: an unverified candidate for a URL-shaped target, never the native fetch.
                # (`this.fetch(url)` is a method of the class or one it inherits: its target
                # stays a literal clue.)
                first = self._argument(arguments, 0)
                if first is not None and facts.value_node(first).get("type") == "ObjectExpression":
                    self._config_request(
                        node, "fetch", first, basis="library_convention", evidence="none",
                        assumed_kind="", base=None, conditional=projected, default="GET",
                        strong=False, relative=False, call_name="fetch",
                    )
                else:
                    self._fetch(
                        node, callee, arguments, conditional=projected, basis="library_convention",
                        strong=False, fetch_api=False,
                    )
            return
        if member in _JQUERY_ONLY_MEMBERS or (member in {"get", "post"} and owner_name in _JQUERY_NAMES):
            if owner_name in _JQUERY_NAMES:
                if not self._is_in_file_plain_value(owner_node, functions=False):
                    self._jquery(node, callee, owner_node, member, arguments, conditional=projected)
            elif not self._is_in_file_plain_value(owner_node, functions=False):
                bound = self._jquery_binding(owner_node)
                if bound is not None:
                    self._jquery(
                        node, callee, owner_node, member, arguments, conditional=projected,
                        bound_reference=bound, bound_basis="library_global_binding",
                    )
                elif self._module_export(owner_node):
                    # `o().getJSON(url)`: a member only jQuery has, on a bundled module's export.
                    self._jquery(
                        node, callee, owner_node, member, arguments, conditional=projected,
                        bound_reference=None, bound_basis="module_binding_convention",
                    )
            return
        if member in {"get", "post"} and not self._is_in_file_plain_value(owner_node, functions=False):
            # `!function(e){e.post(url, data)}(jQuery)`: terser renames the plugin's `$`.
            bound = self._jquery_binding(owner_node)
            if bound is not None:
                self._jquery(
                    node, callee, owner_node, member, arguments, conditional=projected,
                    bound_reference=bound, bound_basis="library_global_binding",
                )
                return
        if member == "connect" and owner_name in {"io", "socketio"}:
            self._socket_io(node, owner_node, arguments)
            return
        if member == "io":
            # A socket.io factory read from a module object: `r.io(...)`, `(0, r.io)(...)`.
            self._socket_io(node, callee, arguments)
            return
        if member in {"query", "mutation"} and len(arguments) == 1:
            self._rtk_endpoint(node, owner_node, member, arguments[0])
            return
        if member not in _VERBS and member != "request":
            if self._has_socket_io_options(arguments):
                # Any callee (`a.default(url, {...})`, `r.lookup(...)`) configured with an
                # option only socket.io uses is a socket.io connection by convention.
                self._socket_io(node, callee, arguments)
            elif self._module_export(callee):
                self._module_export_config_call(node, callee, member, arguments, conditional=projected)
            return
        is_axios, basis, reference = self._axios_module(owner_node)
        if is_axios:
            evidence = facts.callee_evidence(callee)[0]
            if reference is not None and evidence != "explicit":
                rooted = facts.callee_evidence(reference)[0]
                evidence = rooted if rooted in {"explicit", "ambiguous"} else evidence
            self._client_request(
                node, "axios", member, arguments, basis=basis, evidence=evidence,
                assumed_kind="axios", base=self._axios_module_defaults(), conditional=projected, strong=True,
                relative=True,
            )
            return
        chain = self._client_chain(owner_node)
        if chain is not None and chain.kind == "ky" and self._ky(
            node, member, arguments, evidence=facts.callee_evidence(callee)[0], conditional=projected,
            chain=chain, response_type=self._response_shortcut(node),
        ):
            return
        instance = self._client_instance(owner_node)
        if instance is not None:
            family, basis, reference, base, evidence = instance
            if evidence != "explicit" and (facts.unwrap(owner_node) or {}).get("type") != "CallExpression":
                # `axios.create(d).get(url)` calls a method of an instance nothing else holds.
                own = facts.callee_evidence(callee)[0]
                evidence = own if own in {"explicit", "ambiguous"} else evidence
            self._client_request(
                node, family, member, arguments, basis=basis, evidence=evidence,
                assumed_kind="axios" if basis == "native_global" else "", base=base,
                conditional=projected, strong=True, relative=True,
            )
            return
        # ky's default export, also required (`require("ky").default`), read off a namespace or
        # through an alias; `require("ky")` itself is ky's namespace in ESM interop.
        ky_module, ky_imported = self._library_export(owner_node)
        ky_evidence = self._export_evidence(callee)
        if ky_module in _KY_MODULES and ky_imported == "default" and self._ky(
            node, member, arguments, evidence=ky_evidence, conditional=projected,
            established=ky_evidence == "none", response_type=self._response_shortcut(node),
        ):
            return
        if (
            owner_name == "ky" and not self._is_in_file_plain_value(owner_node, functions=False)
        ) or ky_module in _KY_MODULES:
            # An in-file write of the called member itself (`ky.get = ...`) decides the call.
            self._client_request(
                node, "ky", member, arguments, basis="library_convention",
                evidence=ky_evidence,
                assumed_kind="", base=None, conditional=projected, strong=True, relative=True,
            )
            return
        if self._is_route_registration(owner_node, arguments):
            return
        hint = self._receiver_hint(owner_node, member)
        if hint is None:
            if self._module_export(owner_node) and not any(
                self._is_function_value(argument) for argument in arguments[1:]
            ):
                # `r.Z.get(url)`, `o().post(url, body)`, `h.delete(url)`: an HTTP verb on another
                # module's export (bundler interop, an import binding). Only the axios-style
                # verb convention says it requests; a handler argument registers a route. When the
                # module is bundled in this file with axios's own signatures, the call is axios's,
                # assumable under the module-identity assumption (Lane A, P3).
                bundled = self._bundled_axios_evidence(callee)
                if bundled is not None:
                    self._client_request(
                        node, "axios", member, arguments, basis=BUNDLED_MODULE_BASIS,
                        evidence=bundled, assumed_kind="axios", base=self._bundled_axios_base(owner_node),
                        conditional=projected, strong=True, relative=True,
                    )
                else:
                    self._client_request(
                        node, "http_client", member, arguments, basis="module_binding_convention",
                        evidence=facts.callee_evidence(callee)[0], assumed_kind="", base=None,
                        conditional=projected, strong=False, relative=False,
                    )
            return
        basis, strong, assumed_kind, reference = hint
        evidence = "none"
        if reference is not None:
            evidence = facts.callee_evidence(reference)[0]
        self._client_request(
            node, "http_client", member, arguments, basis=basis, evidence=evidence,
            assumed_kind=assumed_kind, base=None, conditional=projected, strong=strong, relative=False,
        )

    def _ofetch(
        self, node: Node, reference: Node, arguments: list[Any], *, conditional: bool,
        global_name: str = "$fetch", imported: bool = False, family: str = "ofetch",
        call_name: str = "$fetch", chain: _ClientChain | None = None, nuxt: bool = False,
        extra_evidence: str = "none",
    ) -> None:
        """An ofetch call: the global `$fetch`/`ofetch`, an imported `ofetch`/`$fetch`, Nuxt's
        imported `useFetch`/`useLazyFetch` (which pass their options to Nuxt's `$fetch`, or to the
        client of their `$fetch` option), or an instance (``chain``).

        Assumable (kind `ofetch`) only for an established client: the unbound `$fetch` global
        Nuxt installs, with no in-file evidence against it, an import from the library's own
        module (``nuxt``: Nuxt's `#build/fetch`), or an instance created from one with static
        defaults. ofetch sends `{...defaults, ...options}`: a call that fetch refuses (GET or HEAD
        with a body), whose `baseURL` join differs between ufo versions, or whose merge with the
        defaults differs between ofetch versions (defaults that set a body; default `query` with
        a call's `params`; a call's `undefined` or `null` for an option the defaults set) stays a
        candidate. Nuxt's `$fetch` joins a target without a scheme with the app base URL: unless
        the defaults or the call set `baseURL`, an assumable site states `NUXT_APP_BASE_ASSUMPTION`.
        ``extra_evidence``: in-file evidence about the binding or member the client is called
        through (an alias, a required module object, `$fetch.raw`).
        """
        facts = self.facts
        layers: tuple[Node, ...] = ()
        identity_bases: tuple[str, ...] = ()
        guarded_factory = False
        if chain is not None:
            evidence, basis, established = chain.evidence, chain.basis, chain.established
            layers, nuxt = chain.layers, chain.nuxt
        elif imported:
            evidence, basis, established = "none", MODULE_IMPORT_BASIS, True
            nuxt = nuxt or family == "nuxt_fetch"
        else:
            evidence, guarded_factory = facts.callee_evidence(reference, factory_guards=True)
            basis = "native_global"
            established = global_name == "$fetch" and evidence == "none"
            nuxt = global_name == "$fetch"
        if extra_evidence != "none":
            evidence = _strongest_evidence(evidence, extra_evidence)
            established = False
        options = self._argument(arguments, 1)
        fields, uncertain = self._fields(options) if options is not None else ({}, False)
        modeled = True
        if family == "nuxt_fetch" and "$fetch" in fields:
            # `useFetch(url, {$fetch: client})` sends through `client`.
            sender = self._client_chain(fields["$fetch"], root_only=True)
            if sender is None or sender.kind != "ofetch" or not sender.established:
                modeled = False
            else:
                layers, nuxt = sender.layers, sender.nuxt
                evidence = _strongest_evidence(evidence, sender.evidence)
                identity_bases = tuple(dict.fromkeys((basis, sender.basis)))
        defaults: dict[str, Node] = {}
        for layer in layers:
            # A later layer's option replaces the earlier one (ofetch merges defaults one level deep).
            defaults.update(self._fields(layer)[0])
        method, method_conditional = self._merged_method(options, fields, uncertain, defaults.get("method"))
        target = self._argument(arguments, 0)
        if family == "nuxt_fetch" and target is not None:
            # `useFetch(() => url)`: the URL the function returns.
            target = facts.function_return(target) or target
        base_node = fields["baseURL"] if "baseURL" in fields else defaults.get("baseURL")
        base = facts.request_shape(base_node) if base_node is not None else None
        body = fields.get("body")
        if "body" in defaults or ("query" in defaults and "params" in fields) or any(
            key in defaults and not self._carries_body(node, null_is_body=False) for key, node in fields.items()
        ):
            # ofetch 1.3 and 1.4 merge these differently (an `undefined` or `null` option drops the
            # default in one and keeps it in the other for headers and the query).
            modeled = False
        sends = not (
            _BODYLESS_METHODS.intersection(method) and self._carries_body(body, null_is_body=False)
        )
        assumed = established and modeled and sends
        self._add(
            node, family, method, target, evidence=evidence, basis=basis,
            assumed_kind="ofetch" if assumed else "",
            base=base, client_join=_ofetch_join(base),
            conditional=conditional or method_conditional,
            guarded_factory=guarded_factory, options=options, body=body,
            relative=imported or chain is not None, call_name=call_name,
            client_defaults=layers, identity_bases=identity_bases,
            # Only a request published as Nuxt's own `$fetch` rests on its app base URL.
            relative_assumption=NUXT_APP_BASE_ASSUMPTION if assumed and nuxt and base_node is None else "",
        )

    def _ky(
        self, node: Node, member: str, arguments: list[Any], *, evidence: str, conditional: bool,
        chain: _ClientChain | None = None, call_name: str = "", established: bool = True,
        response_type: str = "",
    ) -> bool:
        """A call of ky's default import or of a ky instance (``chain``): `ky(input, options)` or
        a verb shortcut.

        ky's own option set decides the request: `json` (else `body`) is the body, and
        `prefixUrl`/`prefix`/`baseUrl` the base (`_ky_join`). An instance's defaults are
        deep-merged under the call's options (a scalar option is the call's, else the last
        layer's). The call is assumable (kind `ky`) unless the client is not established, ky or
        fetch refuses it (a body with GET or HEAD, a leading `/` under `prefixUrl`) or ky's
        versions write it differently (`searchParams` with a query the input spells: ky 1
        replaces it, ky 2 merges; `searchParams` of several layers that are not static objects
        with distinct names; defaults that set a body; an option a later layer or the call
        spells `undefined` or `null` over an earlier one). Returns False for a call this does not
        describe (another member, an object input), which the convention handlers keep describing.
        """
        facts = self.facts
        verb = _KY_VERBS.get(member, "") if member else ""
        if member and not verb:
            return False
        target = self._argument(arguments, 0)
        if target is None:
            return True
        if facts.value_node(target).get("type") == "ObjectExpression":
            return False
        options = self._argument(arguments, 1)
        fields, uncertain = self._fields(options) if options is not None else ({}, False)
        layers = [self._fields(layer)[0] for layer in chain.layers] if chain is not None else []
        if chain is not None:
            evidence = _strongest_evidence(evidence, chain.evidence)
        merged: dict[str, Node] = {}
        for layer in layers:
            merged.update(layer)
        merged.update(fields)
        if verb:
            methods: tuple[str, ...] = (verb,)
            method_conditional = False
        else:
            default_method = next((layer["method"] for layer in reversed(layers) if "method" in layer), None)
            methods, method_conditional = self._merged_method(options, fields, uncertain, default_method)
        json_body = fields.get("json")
        body = json_body if "json" in fields else fields.get("body")
        carries = self._carries_body(json_body, null_is_body=True) or self._carries_body(
            fields.get("body"), null_is_body=False,
        )
        sends = not (_BODYLESS_METHODS.intersection(methods) and carries)
        search = [layer["searchParams"] for layer in layers if "searchParams" in layer]
        if "searchParams" in fields:
            search.append(fields["searchParams"])
        if search and "?" in facts.request_shape(target).value.replace(DYNAMIC_TEXT, ""):
            sends = False
        # ky replaces an option that a later layer or the call spells `undefined` or `null` (and
        # drops merged headers that way, until a later layer sets headers again).
        overridden = False
        spelled: set[str] = set()
        for layer in [*layers, fields]:
            overridden = overridden or any(
                key in spelled and not self._carries_body(node, null_is_body=False) for key, node in layer.items()
            )
            spelled.update(layer)
        modeled = not overridden and not any("json" in layer or "body" in layer for layer in layers) and (
            len(search) < 2 or self._distinct_search_params(search)
        )
        established = chain.established if chain is not None else established
        bases = [
            facts.request_shape(merged[key]) if key in merged else None
            for key in ("prefixUrl", "prefix", "baseUrl")
        ]
        primary = next((item for item in bases if item is not None), None)
        self._add(
            node, "ky", methods, target, evidence=evidence,
            basis=chain.basis if chain is not None else MODULE_IMPORT_BASIS,
            assumed_kind="ky" if sends and modeled and established else "", base=primary,
            client_join=_ky_join(*bases), conditional=conditional or method_conditional, options=options,
            body=body, relative=True, call_name=call_name or member or "ky",
            client_defaults=chain.layers if chain is not None else (),
            response_type=response_type,
        )
        return True

    def _response_shortcut(self, call: Node) -> str:
        """The ky body shortcut called directly on this request (`ky.get(u).json()`), else "".

        ky sets the shortcut's `Accept` header before it sends the request. Only a shortcut
        called on the call itself counts (through parentheses, a type assertion and optional
        chaining): one called later on a stored promise, or on the awaited response, may not
        run before the request leaves.
        """
        facts = self.facts
        current, parent = facts.outer_parent(call)
        if (
            parent is None or parent.get("type") != "MemberExpression"
            or parent.get("object") is not current or parent.get("computed")
        ):
            return ""
        shortcut = name(parent.get("property"))
        if shortcut not in _KY_RESPONSE_SHORTCUTS:
            return ""
        member, invoked = facts.outer_parent(parent)
        if invoked is None or invoked.get("type") != "CallExpression" or invoked.get("callee") is not member:
            return ""
        return shortcut

    def _ofetch_raw(
        self, node: Node, callee: Node, owner: Node, arguments: list[Any], *, conditional: bool,
    ) -> bool:
        """`$fetch.raw(url, options)`: ofetch's call that resolves to the whole response sends the
        request the plain call sends. False for the `raw` member of anything but an ofetch client.
        """
        own = self._export_evidence(callee)
        global_name, global_conditional, reference = self._global(owner)
        if reference is not None:
            if global_name not in {"$fetch", "ofetch"}:
                return False
            self._ofetch(
                node, reference, arguments, conditional=conditional or global_conditional,
                global_name=global_name, call_name=f"{global_name}.raw", extra_evidence=own,
            )
            return True
        client = self._library_client(owner)
        if client is not None:
            kind, nuxt = client
            if kind != "ofetch":
                return False
            self._ofetch(
                node, callee, arguments, conditional=conditional, imported=True,
                call_name=f"{self._tail(owner) or 'ofetch'}.raw", nuxt=nuxt,
                extra_evidence=_strongest_evidence(own, self._export_evidence(owner)),
            )
            return True
        chain = self._client_chain(owner, root_only=True)
        if chain is None or chain.kind != "ofetch":
            return False
        self._ofetch(
            node, callee, arguments, conditional=conditional, chain=chain,
            call_name=f"{self._tail(owner) or 'ofetch'}.raw", extra_evidence=own,
        )
        return True

    def _merged_method(
        self, options: Node | None, fields: dict[str, Node], uncertain: bool, default: Node | None,
    ) -> tuple[tuple[str, ...], bool]:
        """The verbs of a client call: its options' `method`, else the defaults' (``default``), else GET.

        Options the analysis cannot read completely may set a method: UNKNOWN.
        """
        if "method" in fields:
            return self._methods(fields["method"])
        if options is not None and uncertain:
            return ("UNKNOWN",), False
        if default is not None:
            return self._methods(default)
        return ("GET",), False

    def _distinct_search_params(self, nodes: list[Node]) -> bool:
        """Whether ky's versions write the `searchParams` of several layers alike.

        ky 1 merges the objects (a later name replaces the earlier one, array-index names first),
        ky 2 accumulates the pairs: only static objects with distinct names that are no array
        index give one query.
        """
        seen: set[str] = set()
        for node in nodes:
            value = self.facts.value_node(node)
            if value.get("type") != "ObjectExpression":
                return False
            fields, uncertain = self._fields(value)
            if uncertain:
                return False
            for key in fields:
                if key in seen or js_array_index(key) is not None:
                    return False
                seen.add(key)
        return True

    def _client_root(self, node: Any) -> tuple[str, bool, str, str, bool] | None:
        """(kind, established, basis, evidence, nuxt) of a ky or ofetch client expression.

        Established: the default import of `ky`/`ky-universal`, an `ofetch`/`$fetch` import from
        the library's own module or from Nuxt's `#build/fetch`, and the unbound `$fetch` global
        with no in-file evidence against it. The unbound `ky` and `ofetch` are names only.
        """
        facts = self.facts
        node = facts.unwrap(node)
        if not isinstance(node, dict):
            return None
        module, imported = self._import(node)
        if module:
            if module in _KY_MODULES and imported == "default":
                return "ky", True, MODULE_IMPORT_BASIS, "none", False
            if module in _OFETCH_MODULES and imported in _OFETCH_EXPORTS:
                return "ofetch", True, MODULE_IMPORT_BASIS, "none", False
            if module in _NUXT_FETCH_MODULES and imported == "$fetch":
                return "ofetch", True, MODULE_IMPORT_BASIS, "none", True
            return None
        global_name, _, reference = self._global(node)
        alias_evidence = "none"
        if reference is None and node.get("type") == "Identifier":
            client = self._library_client(node)
            if client is not None and client[0] != "nuxt_fetch":
                # A required, namespace-member or aliased client: the binding's own writes decide.
                kind, nuxt = client
                evidence = self._export_evidence(node)
                return kind, evidence == "none", MODULE_IMPORT_BASIS, evidence, nuxt
            origin = facts.declaration_origin(node)
            if origin is not node:
                # `const f = $fetch`: an alias of the global client.
                global_name, _, reference = self._global(origin)
                alias_evidence = facts.callee_evidence(node)[0]
        if reference is None:
            return None
        if global_name == "ky":
            evidence = _strongest_evidence(alias_evidence, facts.callee_evidence(reference)[0])
            return "ky", False, "library_convention", evidence, False
        if global_name in {"$fetch", "ofetch"}:
            evidence, guarded = facts.callee_evidence(reference, factory_guards=True)
            evidence = _strongest_evidence(evidence, alias_evidence)
            nuxt = global_name == "$fetch"
            return "ofetch", nuxt and evidence == "none" and not guarded, "native_global", evidence, nuxt
        return None

    def _client_chain(self, receiver: Any, *, root_only: bool = False) -> _ClientChain | None:
        """The ky or ofetch instance a receiver is: its client and the defaults that apply.

        Follows `create` / `extend` calls (`const api = ky.create(d)`, `api.extend(d2)`,
        `$fetch.create(d)`) back to the client, at most `_MAX_CLIENT_CHAIN` deep. None when the
        receiver is no instance of ky or ofetch (with ``root_only`` the client itself is a chain
        without layers). The chain is established only when its client is (`_client_root`), every
        reference on the way is an in-file binding nothing rewrites (or the call itself), no
        `create` / `extend` member is written and every layer is a static object: ky's `extend`
        may not take a function, ofetch's `create` no global options. ky's `create` on an
        instance starts over; ofetch keeps every `create` layer (merged one level deep).
        """
        facts = self.facts
        # (reference, create call, its callee, static layer, layer modeled, argument count)
        hops: list[tuple[Any, Node, Node, Node | None, bool, int]] = []
        current: Any = receiver
        while True:
            reference = facts.unwrap(current)
            created = self._create_call(reference)
            if created is None:
                break
            if len(hops) == _MAX_CLIENT_CHAIN:
                return None
            origin, factory = created
            arguments = origin.get("arguments") or []
            config = self._argument(arguments, 0)
            layer: Node | None = None
            modeled = not arguments
            if config is not None:
                value = facts.value_node(config)
                if value.get("type") == "ObjectExpression" and not self._fields(value)[1]:
                    layer, modeled = value, True
            hops.append((reference, origin, facts.unwrap(origin.get("callee")), layer, modeled, len(arguments)))
            current = factory
        if not hops and not root_only:
            return None
        root = self._client_root(current)
        if root is None:
            return None
        kind, established, basis, evidence, nuxt = root
        # In-file writes are looked up only for a ky or ofetch chain (an axios instance is far more
        # common): of every reference on the way and of every `create` / `extend` member.
        bound = True
        layers: list[Node] = []
        modeled = True
        for reference, origin, callee, layer, layer_modeled, count in reversed(hops):
            if isinstance(reference, dict) and reference.get("type") == "Identifier":
                evidence = _strongest_evidence(evidence, facts.callee_evidence(reference)[0])
            elif reference is not origin:
                bound = False
            evidence = _strongest_evidence(evidence, facts.callee_evidence(callee)[0])
            member = facts.member(callee)[1]
            if kind == "ofetch" and (member != "create" or count > 1):
                layer_modeled = False
            modeled = modeled and layer_modeled
            if kind == "ky" and member == "create":
                layers = []
            if layer is not None:
                layers.append(layer)
        return _ClientChain(
            kind=kind, established=established and modeled and bound and evidence == "none",
            basis=basis, evidence=evidence, layers=tuple(layers), nuxt=nuxt,
        )

    def _carries_body(self, node: Node | None, *, null_is_body: bool) -> bool:
        """Whether an option gives fetch a body: anything but `undefined` (and, unless
        ``null_is_body``, `null`)."""
        if node is None:
            return False
        value = self.facts.unwrap(node)
        if not isinstance(value, dict):
            return True
        kind = value.get("type")
        if kind == "Identifier" and name(value) == "undefined":
            return False
        if kind == "UnaryExpression" and value.get("operator") == "void":
            return False
        return not (kind == "Literal" and value.get("raw") == "null" and not null_is_body)

    def _jquery(
        self, node: Node, callee: Node, owner: Node, member: str, arguments: list[Any], *,
        conditional: bool, bound_reference: Node | None = None, bound_basis: str = "",
    ) -> None:
        """jQuery's Ajax calls on `$`/`jQuery`, or (``bound_basis``) on a receiver bound to it.

        ``bound_reference`` is the jQuery global a renamed receiver is bound to
        (`_jquery_binding`); in-file writes to it decide the site like writes to `$` do.
        """
        facts = self.facts
        reference = bound_reference if bound_basis else self._global(owner)[2]
        # The receiver and the called member itself (`$.get = function(k){...}`) both decide.
        evidence = _strongest_evidence(
            facts.callee_evidence(reference)[0] if reference is not None else "none",
            facts.callee_evidence(callee)[0],
        )
        # `$.ajax` is the spelling the detector already publishes for an unshadowed `$`.
        assumed_kind = "hint" if member == "ajax" and reference is not None and not bound_basis else ""
        basis = bound_basis or ("receiver_name_hint" if assumed_kind else "library_convention")
        shorthand_basis = bound_basis or "library_convention"
        relative = self._is_jquery(owner)
        if member == "ajax":
            first = self._argument(arguments, 0)
            if first is None:
                return
            if facts.value_node(first).get("type") == "ObjectExpression":
                self._config_request(
                    node, "jquery", first, basis=basis, evidence=evidence, assumed_kind=assumed_kind,
                    base=None, conditional=conditional, default="GET", strong=True, relative=relative,
                    call_name=member,
                )
                return
            settings = self._argument(arguments, 1)
            if settings is None:
                self._add(
                    node, "jquery", "GET", first, evidence=evidence, basis=basis,
                    assumed_kind=assumed_kind, conditional=conditional, relative=relative, call_name=member,
                )
                return
            self._config_request(
                node, "jquery", settings, basis=basis, evidence=evidence, assumed_kind=assumed_kind,
                base=None, conditional=conditional, default="GET", strong=True, relative=relative,
                call_name=member, url_argument=first,
            )
            return
        verb = "POST" if member == "post" else "GET"
        first = self._argument(arguments, 0)
        if first is not None and facts.value_node(first).get("type") == "ObjectExpression":
            self._config_request(
                node, "jquery", first, basis=shorthand_basis, evidence=evidence, assumed_kind="",
                base=None, conditional=conditional, default=verb, strong=True, relative=relative,
                call_name=member, forced=verb,
            )
            return
        self._add(
            node, "jquery", verb, first, evidence=evidence, basis=shorthand_basis,
            conditional=conditional, body=self._argument(arguments, 1) if member == "post" else None,
            strong=False, relative=relative, call_name=member,
        )

    def _has_socket_io_options(self, arguments: list[Any]) -> bool:
        """Whether a call is `<f>(url, {<option only socket.io / engine.io uses>, ...})`.

        Without a socket.io factory name the options alone are the evidence, so they must
        follow a target argument: a bare options bag (`setOptions({path, transports})`)
        configures something, it does not connect.
        """
        first, bag = self._argument(arguments, 0), self._argument(arguments, 1)
        if first is None or bag is None or self.facts.value_node(first).get("type") == "ObjectExpression":
            return False
        if self.facts.value_node(bag).get("type") != "ObjectExpression":
            return False
        fields, _ = self._fields(bag)
        return bool(set(fields) & self.socket_option_keys)

    def _socket_io(
        self, node: Node, reference: Node, arguments: list[Any], *, constructed: bool = False,
    ) -> None:
        facts = self.facts
        first = self._argument(arguments, 0)
        if first is None:
            return
        options: Node | None = self._argument(arguments, 1)
        target: Node | None = first
        projection = facts.request_shape(first)
        if projection.shape_kind == "dynamic" and facts.value_node(first).get("type") == "ObjectExpression":
            options, target, projection = first, None, UNKNOWN_STRING
        fields, _ = self._fields(options) if options is not None else ({}, False)
        if (target is None or projection.shape_kind == "dynamic") and not (set(fields) & _SOCKET_IO_OPTIONS):
            # A bare `io(value)` without a URL or a socket option names no request target.
            return
        path = facts.request_shape(fields["path"]) if "path" in fields else None
        global_name, _, global_reference = self._global(reference)
        evidence = facts.callee_evidence(global_reference)[0] if global_reference is not None else "none"
        engine_path = path.value if path is not None and path.shape_kind != "dynamic" else "/socket.io/"
        # The published text also relies on what its operands rely on; only an operand
        # that contributes text counts.
        textual = [item for item in (projection, path) if item is not None and item.shape_kind != "dynamic"]
        builtins = any(item.builtins for item in textual)
        relied_on = frozenset().union(*(item.assumptions for item in textual))
        if target is None:
            anchor = fields.get("path") or options
            self._add(
                node, "socket.io", "GET", anchor, evidence=evidence,
                projection=StringProjection(
                    engine_path, path.origins if path is not None else (),
                    heap_state=bool(path is not None and path.heap_state),
                    builtins=builtins, assumptions=relied_on,
                ),
                transport="socket.io", options=options, call_name=global_name or "io",
                constructed=constructed,
            )
            return
        value = projection.value
        absolute = re.match(r"^((?:https?|wss?)://[^/?#]+)", value)
        if absolute and projection.shape_kind != "dynamic":
            # The URL path names a namespace; the transport endpoint is origin + engine path.
            joined = _join(absolute.group(1), engine_path)
        elif projection.shape_kind == "dynamic":
            joined = _join("${dynamic}", engine_path) if path is not None else "${dynamic}"
        else:
            joined = value if path is None else _join(value, engine_path)
        origins = projection.origins + (path.origins if path is not None else ())
        self._add(
            node, "socket.io", "GET", target, evidence=evidence,
            projection=StringProjection(
                joined, origins, projection.conditional,
                "template" if "${dynamic}" in joined else "literal", projection.fallback,
                projection.heap_state or bool(path is not None and path.heap_state),
                builtins, relied_on,
            ),
            transport="socket.io", options=options, call_name=global_name or "io",
            constructed=constructed,
        )

    def _enclosing_create_api(self, node: Node, builder: Node) -> Node | None:
        """The API configuration object whose `endpoints` builder function contains a call.

        `createApi({baseQuery, endpoints: b => ({...})})` and `api.injectEndpoints(...)`
        survive minification only as a shape: an object argument with an `endpoints`
        function whose first parameter is the receiver of the builder call.
        """
        facts = self.facts
        builder = facts.unwrap(builder)
        if not isinstance(builder, dict) or builder.get("type") != "Identifier":
            return None
        current = node
        for _ in range(24):
            facts.spend()
            parent = facts.parents.get(id(current))
            if parent is None:
                return None
            if (
                parent.get("type") == "CallExpression" and current.get("type") == "ObjectExpression"
                and current in (parent.get("arguments") or [])
            ):
                fields, _ = self._fields(current)
                endpoints = facts.unwrap(fields.get("endpoints"))
                named = self._tail(parent.get("callee")) in {"createApi", "injectEndpoints"}
                if (
                    isinstance(endpoints, dict)
                    and endpoints.get("type") in {"ArrowFunctionExpression", "FunctionExpression"}
                    and (named or "baseQuery" in fields or "reducerPath" in fields)
                ):
                    params = endpoints.get("params") or []
                    if params and isinstance(params[0], dict) and name(params[0]) == name(builder):
                        return current
                    return None
            current = parent
        return None

    def _rtk_endpoint(self, node: Node, builder: Node, member: str, definition: Any) -> None:
        facts = self.facts
        fields, _ = self._fields(definition)
        query = fields.get("query")
        if query is None:
            return
        api = self._enclosing_create_api(node, builder)
        if api is None:
            return
        returned = facts.function_return(query)
        if returned is None:
            return
        base: StringProjection | None = None
        api_fields, _ = self._fields(api)
        base_query = facts.value_node(api_fields.get("baseQuery")) if "baseQuery" in api_fields else {}
        if base_query.get("type") == "CallExpression":
            base_fields, _ = self._fields(self._argument(base_query.get("arguments") or [], 0))
            base_key = next((key for key in ("baseUrl", "baseURL") if key in base_fields), "")
            if base_key:
                base = facts.request_shape(base_fields[base_key])
        if facts.value_node(returned).get("type") == "ObjectExpression":
            self._config_request(
                node, "rtk_query", returned, basis="library_convention", evidence="none",
                assumed_kind="", base=base, conditional=False, default="GET", strong=True,
                relative=True, call_name=member,
            )
            return
        self._add(
            node, "rtk_query", "GET", returned, base=base, relative=True, call_name=member,
        )

    def _identifier_call(self, node: Node, callee: Node, arguments: list[Any]) -> None:
        facts = self.facts
        identifier = name(callee)
        scope = facts.scopes[id(callee)]
        owner_scope = scope.owner(identifier)
        if owner_scope is None:
            if identifier in {"$fetch", "ofetch"}:
                self._ofetch(node, callee, arguments, conditional=False, global_name=identifier)
            elif identifier == "fetch":
                self._fetch(node, callee, arguments, conditional=False)
            elif identifier == "axios":
                self._callable_client(
                    node, "axios", arguments, basis="native_global",
                    evidence=facts.callee_evidence(callee)[0], assumed_kind="axios",
                    base=self._axios_module_defaults(),
                )
            elif identifier == "ky":
                self._callable_client(
                    node, "ky", arguments, basis="library_convention", evidence="none",
                    assumed_kind="", base=None,
                )
            elif identifier == "io" or self._has_socket_io_options(arguments):
                self._socket_io(node, callee, arguments)
            elif not (
                # `f = fetch; f(url)` without a declaration.
                facts.undeclared_value(callee) is not None
                and self._fetch_global_call(
                    node, callee, arguments, alias_evidence=facts.alias_evidence(callee), call_name=identifier,
                )
            ):
                self._convention_call(node, identifier, arguments)
            return
        module, imported = facts.import_sources.get((id(owner_scope), identifier), ("", ""))
        if module:
            if module == "axios" and imported in {"default", "*"}:
                self._callable_client(
                    node, "axios", arguments, basis="native_global", evidence="none",
                    assumed_kind="axios", base=self._axios_module_defaults(),
                )
            elif module in _KY_MODULES and imported == "default":
                if not self._ky(node, "", arguments, evidence="none", conditional=False):
                    self._callable_client(
                        node, "ky", arguments, basis="library_convention", evidence="none",
                        assumed_kind="", base=None,
                    )
            elif module == "socket.io-client" and imported in {"default", "io", "connect"}:
                self._socket_io(node, callee, arguments)
            elif module in _FETCH_PONYFILLS and imported in {"default", "fetch"}:
                self._fetch(node, callee, arguments, conditional=False, basis="library_convention")
            elif module in _OFETCH_MODULES and imported == "fetch":
                self._fetch_global_call(node, callee, arguments)
            elif module in _OFETCH_MODULES and imported in _OFETCH_EXPORTS:
                self._ofetch(node, callee, arguments, conditional=False, imported=True, call_name=identifier)
            elif module in _NUXT_FETCH_MODULES and imported == "$fetch":
                self._ofetch(
                    node, callee, arguments, conditional=False, imported=True, call_name=identifier, nuxt=True,
                )
            elif module in _NUXT_APP_MODULES and imported in _NUXT_FETCH:
                self._ofetch(
                    node, callee, arguments, conditional=False, imported=True, family="nuxt_fetch",
                    call_name=identifier,
                )
            else:
                convention = imported if imported not in {"default", "*"} else identifier
                if not self._is_convention_name(convention):
                    # `import {a as h} from "./index-1b2c3d4e.js"; h({url, method})`.
                    self._module_export_config_call(node, callee, convention, arguments, conditional=False)
                else:
                    self._convention_call(node, convention, arguments)
            return
        origin = facts.declaration_origin(callee)
        if (origin is not callee or self._library_export(callee)[1] == "fetch") and self._fetch_global_call(
            # An alias of the global: the alias's own writes are evidence too.
            node, origin, arguments, alias_evidence=facts.alias_evidence(callee), call_name=identifier,
        ):
            return
        client = self._library_client(callee)
        if client is not None:
            # A client required, destructured, read off a namespace or aliased (`_library_export`).
            kind, nuxt = client
            evidence = self._export_evidence(callee)
            if kind == "ky":
                if not self._ky(
                    node, "", arguments, evidence=evidence, conditional=False, call_name=identifier,
                    established=evidence == "none", response_type=self._response_shortcut(node),
                ):
                    self._callable_client(
                        node, "ky", arguments, basis="library_convention", evidence=evidence,
                        assumed_kind="", base=None,
                    )
            else:
                self._ofetch(
                    node, callee, arguments, conditional=False, imported=True, call_name=identifier,
                    family=kind, nuxt=nuxt, extra_evidence=evidence,
                )
            return
        if origin is not callee:
            if self._required_module(callee) == "axios":
                self._callable_client(
                    node, "axios", arguments, basis="native_global", evidence="none",
                    assumed_kind="axios", base=self._axios_module_defaults(),
                )
                return
            if self._required_module(callee) == "socket.io-client":
                self._socket_io(node, callee, arguments)
                return
            chain = self._client_chain(callee)
            if chain is not None:
                if chain.kind == "ofetch":
                    self._ofetch(node, callee, arguments, conditional=False, chain=chain, call_name=identifier)
                    return
                if self._ky(node, "", arguments, evidence="none", conditional=False, chain=chain, call_name=identifier):
                    return
            instance = self._client_instance(callee)
            if instance is not None:
                family, basis, _, base, evidence = instance
                # The instance's own binding decides as for a member call (`api.get` below).
                evidence = _strongest_evidence(evidence, facts.callee_evidence(callee)[0])
                self._callable_client(
                    node, family, arguments, basis=basis, evidence=evidence,
                    assumed_kind="axios" if basis == "native_global" else "", base=base,
                )
                return
            if self._module_object(callee) and self._module_export_config_call(
                node, callee, identifier, arguments, conditional=False,
            ):
                # `var r = n(9669); r({url, method})`: a CommonJS module that is itself callable.
                return
        if identifier in {"$http", "$resource"} or identifier in _NUXT_FETCH or identifier in _SWR_HOOKS:
            self._convention_call(node, identifier, arguments)
        elif self._has_socket_io_options(arguments):
            # A minified callee configured with an option only socket.io uses: a socket.io
            # connection by convention. (A declared `io` alone is some binding of this file:
            # lexical shadowing; its `path` option stays a clue.)
            self._socket_io(node, callee, arguments)

    def _callable_client(
        self, node: Node, family: str, arguments: list[Any], *, basis: str, evidence: str,
        assumed_kind: str, base: StringProjection | _AxiosDefaults | None,
    ) -> None:
        """`axios(config)`, `axios(url, config)`, `ky(url, options)` and created instances."""
        facts = self.facts
        first = self._argument(arguments, 0)
        if first is None:
            return
        if facts.value_node(first).get("type") == "ObjectExpression":
            self._config_request(
                node, family, first, basis=basis, evidence=evidence, assumed_kind=assumed_kind,
                base=base, conditional=False, default="GET", strong=True, relative=True,
                call_name=family,
            )
            return
        settings = self._argument(arguments, 1)
        if settings is None:
            self._add(
                node, family, "GET", first, evidence=evidence, basis=basis,
                assumed_kind=assumed_kind, base=base, relative=True, call_name=family,
            )
            return
        self._config_request(
            node, family, settings, basis=basis, evidence=evidence, assumed_kind=assumed_kind,
            base=base, conditional=False, default="GET", strong=True, relative=True,
            call_name=family, url_argument=first,
        )

    @staticmethod
    def _is_convention_name(identifier: str) -> bool:
        """Names `_convention_call` recognizes."""
        return (
            identifier in {"$http", "$resource"} or identifier in _NUXT_FETCH
            or identifier in _SWR_HOOKS or identifier in _GRAPHQL_HTTP_CLIENTS
        )

    def _convention_call(self, node: Node, identifier: str, arguments: list[Any]) -> None:
        """Framework call names that carry a request target by convention."""
        facts = self.facts
        first = self._argument(arguments, 0)
        if first is None:
            return
        if identifier == "$http":
            if facts.value_node(first).get("type") == "ObjectExpression":
                self._config_request(
                    node, "http_client", first, basis="library_convention", evidence="none",
                    assumed_kind="", base=None, conditional=False, default="GET", strong=True,
                    relative=False, call_name=identifier,
                )
        elif identifier == "$resource":
            self._add(node, "angularjs_resource", "UNKNOWN", first, strong=False, call_name=identifier)
        elif identifier in _NUXT_FETCH:
            options = self._argument(arguments, 1)
            method, method_conditional, fields = self._options_method(options, "GET")
            target = facts.function_return(first) or first
            self._add(
                node, "nuxt_fetch", method, target, conditional=method_conditional, options=options,
                body=fields.get("body"), strong=False, call_name=identifier,
            )
        elif identifier in _SWR_HOOKS:
            target = facts.function_return(first) or first
            self._add(
                node, "swr", _SWR_HOOKS[identifier], target, strong=False, call_name=identifier,
            )
        elif identifier in _GRAPHQL_HTTP_CLIENTS:
            self._graphql_client(node, identifier, arguments, constructed=False)

    def _graphql_client(
        self, node: Node, constructor: str, arguments: list[Any], *, constructed: bool,
    ) -> None:
        facts = self.facts
        first = self._argument(arguments, 0)
        if first is None:
            return
        fields, _ = self._fields(first) if facts.value_node(first).get("type") == "ObjectExpression" else ({}, False)
        target = next((fields[key] for key in ("uri", "url") if key in fields), None)
        if target is None and not fields:
            target = first
        socket = constructor in _GRAPHQL_SOCKET_CLIENTS
        self._add(
            node, "graphql_client", "GET" if socket else "POST", target,
            transport="websocket" if socket else "graphql", options=first if fields else None,
            strong=False, constructed=constructed, call_name=constructor,
        )

    def _call(self, node: Node) -> None:
        facts = self.facts
        raw_callee = node.get("callee") or {}
        owner, member, projected = facts.member(raw_callee)
        if isinstance(owner, dict):
            self.relations.add_operation(node, owner, member, projected)
        callee = facts.unwrap(raw_callee)
        if isinstance(callee, dict) and callee.get("type") == "AwaitExpression":
            # The TypeScript backend attaches `await` to the callee of a generic call
            # (`await client.post<T>(url)`); the awaited operand is the called member.
            callee = facts.unwrap(callee.get("argument"))
        if (
            isinstance(callee, dict) and callee.get("type") == "CallExpression"
            and not callee.get("optional") and len(callee.get("arguments") or []) == 1
            and self._global(callee.get("callee"))[0] == "Object"
        ):
            # webpack 4 interop: `Object(r.io)(url, opts)` calls the imported binding itself.
            callee = facts.unwrap((callee.get("arguments") or [None])[0])
        if not isinstance(callee, dict):
            return
        arguments = node.get("arguments") or []
        if callee.get("type") == "Identifier":
            self._identifier_call(node, callee, arguments)
        elif callee.get("type") == "MemberExpression":
            owner, member, projected = facts.member(callee)
            if member and isinstance(owner, dict):
                self._member_call(node, callee, owner, member, projected, arguments)
        elif callee.get("type") in {"LogicalExpression", "ConditionalExpression"}:
            # `(window.fetch || polyfill)(url)`
            self._fetch_global_call(node, callee, arguments)
        elif callee.get("type") == "CallExpression" and self._module_export(callee):
            # `o()({url, method})`: the default export behind webpack 4's compat getter.
            self._module_export_config_call(node, callee, "default", arguments, conditional=False)

    def _construction(self, node: Node) -> None:
        facts = self.facts
        callee = facts.unwrap(node.get("callee"))
        if not isinstance(callee, dict):
            return
        arguments = node.get("arguments") or []
        global_name, conditional, reference = self._global(callee)
        if global_name in _SOCKET_CONSTRUCTORS and reference is not None:
            self._add(
                node, "websocket", "GET", self._argument(arguments, 0),
                evidence=facts.callee_evidence(reference, absence_guards=True)[0],
                basis="native_global", assumed_kind="websocket", transport="websocket",
                conditional=conditional, constructed=True, call_name=global_name,
            )
        elif global_name == "EventSource" and reference is not None:
            self._add(
                node, "eventsource", "GET", self._argument(arguments, 0),
                evidence=facts.callee_evidence(reference, absence_guards=True)[0],
                basis="native_global", assumed_kind="eventsource", transport="sse",
                conditional=conditional, options=self._argument(arguments, 1), constructed=True,
                call_name=global_name,
            )
        elif global_name == "URL" and reference is not None:
            self._address_construction(node, arguments, conditional, reference)
        else:
            tail = self._tail(callee)
            if tail in _GRAPHQL_HTTP_CLIENTS or tail in _GRAPHQL_SOCKET_CLIENTS:
                self._graphql_client(node, tail, arguments, constructed=True)
            elif tail == "Manager" or (
                tail != "Server" and self._has_socket_io_options(arguments)
            ):
                # A socket.io client `Manager`, or a construction configured with an option
                # only socket.io uses; a server (`new Server(httpServer, {path})`) answers
                # connections and leaves its path to the clues.
                self._socket_io(node, callee, arguments, constructed=True)

    def _page_location(self, node: Node) -> bool:
        """Whether an expression reads the page address: `location.href`, `document.baseURI`, ..."""
        root = self._root(node)
        if root is None:
            return False
        scope = self.facts.scopes.get(id(root))
        if scope is None or scope.owner(name(root)) is not None:
            return False
        path = self._path(node)
        host, _, rest = path.partition(".")
        return (rest if host in _HOSTS else path) in _PAGE_LOCATIONS

    def _address_construction(
        self, node: Node, arguments: list[Any], conditional: bool, reference: Node,
    ) -> None:
        """`new URL(<relative reference>, <page location>)` kept as a value.

        A page builds an address of its own origin to request it or to navigate to it,
        but nothing here shows a request. It is a candidate without a method, never a
        request, and only while no request site reports the same text (see `build`). A
        construction passed straight to a call is that call's argument: the call is a
        request site or it is not one.
        """
        facts = self.facts
        if len(arguments) != 2:
            return
        target, base = self._argument(arguments, 0), self._argument(arguments, 1)
        if target is None or base is None or not self._page_location(base) or facts.passed_as_argument(node):
            return
        projection = facts.request_shape(target)
        value = projection.value
        text = value.replace("${dynamic}", "")
        if (
            projection.shape_kind == "dynamic" or value.startswith(("//", "${dynamic}"))
            or _URL_SCHEME.match(value) or not ("/" in text or "?" in text)
            or not any(character.isalnum() for character in text)
        ):
            # Unresolved, absolute, or without a path or a query: not an address of this origin
            # that says anything.
            return
        self._add(
            node, _ADDRESS_FAMILY, "UNKNOWN", target,
            evidence=facts.callee_evidence(reference, absence_guards=True)[0], basis=_ADDRESS_FAMILY,
            projection=replace(
                projection, assumptions=projection.assumptions | {"constructed_address_request_unverified"},
            ),
            conditional=conditional, relative=True, constructed=True, call_name="URL",
        )

    def _link_xhr_request(self, site: RequestSite) -> None:
        """Attach the same-object `setRequestHeader` / `send` syntax that follows an `open`.

        Runs after every call was indexed: the linked calls come later in the source.
        """
        facts = self.facts
        headers: dict[str, str] = {}
        for call, operation, _ in self.relations.xhr_request_operations(site.node):
            call_arguments = call.get("arguments") or []
            if operation == "setRequestHeader":
                header_name = self._argument(call_arguments, 0)
                header_value = self._argument(call_arguments, 1)
                named = facts.request_shape(header_name, stable=True) if header_name is not None else UNKNOWN_STRING
                if named.shape_kind != "literal" or not named.value or header_value is None:
                    site.headers_incomplete = True
                    continue
                valued = facts.request_shape(header_value, stable=True)
                headers[named.value] = valued.value if valued.shape_kind == "literal" else "${...}"
            elif operation == "send" and site.body is None:
                site.body = self._argument(call_arguments, 0)
        site.headers = tuple(headers.items())

    def build(self) -> RequestSiteInventory:
        facts = self.facts
        complete = True
        try:
            for kind, visit in (("CallExpression", self._call), ("NewExpression", self._construction)):
                for node in facts.nodes_by_type.get(kind, ()):
                    facts.spend()
                    try:
                        visit(node)
                    except SyntaxBudgetExceeded as error:
                        if str(error) != "syntax_value_length":
                            raise
                        # One oversized value withholds its own site, not the inventory.
                        record_syntax_incomplete(self.context, str(error))
                        complete = False
        except SyntaxBudgetExceeded as error:
            record_syntax_incomplete(self.context, str(error))
            complete = False
        try:
            for site in self.sites:
                if site.family == "xhr":
                    self._link_xhr_request(site)
        except SyntaxBudgetExceeded as error:
            record_syntax_incomplete(self.context, str(error))
            complete = False
        # An address construction is reported only while no request site reports its text:
        # the stable text of a site that a request lane may publish, else the candidate text.
        reported: set[str] = set()
        for site in self.sites:
            if site.family != _ADDRESS_FAMILY:
                reported.add(site.stable_value)
                if not site.assumable:
                    reported.add(site.value)
        self.sites = [
            site for site in self.sites if site.family != _ADDRESS_FAMILY or site.value not in reported
        ]
        self.sites.sort(key=lambda site: _order(site.node))
        return RequestSiteInventory(
            facts, self.relations, self.sites, complete,
            plain_receiver_calls=frozenset(self.plain_receiver_calls),
        )


def request_site_inventory(
    ir: IntermediateRepresentation, context: AnalysisContext, *,
    analysis: Any = None, view: Any = NOT_GIVEN,
) -> RequestSiteInventory | None:
    """Build (once per analysis context) the source-ordered request-site inventory.

    A caller that already holds the static analysis and the source-bound view of this
    input passes them in; see `syntax_index`.

    The inventory queries the shared syntax index through a session of its own, so its
    sites do not depend on what any other consumer of the index spent before it.
    """
    if ir.file_hash != context.file_hash:
        # The tree is not attributed to the file this context analyzes: no request is
        # reconstructed from it (the detector keeps to its direct literals there).
        return None
    index = syntax_index(ir, context, analysis=analysis, view=view)
    if index is None:
        return None
    cache = context.__dict__.get("_request_site_inventory")
    if isinstance(cache, tuple) and len(cache) == 2 and cache[0] is index:
        cached = cache[1]
        if isinstance(cached, RequestSiteInventory):
            return cached
    facts = index.session(index.request_work_allowance())
    try:
        with facts.request_allowance():
            inventory = _Builder(facts, context).build()
    except SyntaxBudgetExceeded as error:
        # A bound that the builder did not absorb must not reach the detector: without an
        # inventory it still publishes its authenticated requests and literal clues.
        record_syntax_incomplete(context, str(error))
        return None
    context.__dict__["_request_site_inventory"] = (index, inventory)
    return inventory


# Header, query and body field names kept in a request shape (F02-7 §12.2.5).
_SHAPE_NAME_LIMIT = 64


def _body_shape(facts: SourceSyntax, node: Node) -> dict[str, object]:
    """Kind and key names of a request body expression, never its values."""
    value = facts.unwrap(node)
    if isinstance(value, dict) and value.get("type") == "CallExpression":
        owner, member, _ = facts.member(facts.unwrap(value.get("callee")))
        arguments = value.get("arguments") or []
        if member == "stringify" and name(facts.unwrap(owner)) == "JSON" and arguments:
            fields, uncertain = facts.object_fields(arguments[0])
            shape: dict[str, object] = {"kind": "json", "keys": sorted(fields)[:_SHAPE_NAME_LIMIT]}
            if uncertain:
                shape["incomplete"] = True
            return shape
    origin = facts.value_node(node)
    kind = origin.get("type")
    if kind == "ObjectExpression":
        fields, uncertain = facts.object_fields(node)
        shape = {"kind": "json", "keys": sorted(fields)[:_SHAPE_NAME_LIMIT]}
        if uncertain:
            shape["incomplete"] = True
        return shape
    if kind == "NewExpression":
        constructor = name(facts.unwrap(origin.get("callee")))
        if constructor == "FormData":
            return {"kind": "form"}
        if constructor == "URLSearchParams":
            return {"kind": "urlencoded"}
    if facts.request_shape(node).shape_kind != "dynamic":
        return {"kind": "raw"}
    return {"kind": "unknown"}


def request_shape(inventory: RequestSiteInventory, site: RequestSite) -> dict[str, object]:
    """Source-shaped request reconstruction: method, target, and field names only.

    This is deliberately not a replay contract. Header and body values are never copied.
    """
    facts = inventory.facts
    shape: dict[str, object] = {
        "method": site.method, "url": redact_url_query_values(site.value),
        "transport": site.transport,
    }
    if site.base:
        shape["base_url"] = redact_url_query_values(site.base)
    body = site.body
    if site.headers:
        shape["headers"] = sorted(header_name for header_name, _ in site.headers)[:_SHAPE_NAME_LIMIT]
    if site.headers_incomplete:
        shape["headers_incomplete"] = True
    if site.options is not None:
        fields, uncertain = facts.object_fields(site.options)
        if "headers" in fields:
            header_fields, header_uncertain = facts.object_fields(fields["headers"])
            shape["headers"] = sorted(header_fields)[:_SHAPE_NAME_LIMIT]
            if header_uncertain:
                shape["headers_incomplete"] = True
        # The Fetch API's init object has no `params`, `query` or `searchParams`: none is sent.
        query = None if site.fetch_api else next(
            (fields[key] for key in ("params", "query", "searchParams") if key in fields), None,
        )
        if query is not None:
            query_fields, query_uncertain = facts.object_fields(query)
            shape["query_params"] = sorted(query_fields)[:_SHAPE_NAME_LIMIT]
            if query_uncertain:
                shape["query_params_incomplete"] = True
        if body is None:
            body = next((fields[key] for key in ("body", "data", "json", "form") if key in fields), None)
        if uncertain:
            shape["options_incomplete"] = True
    if body is not None:
        shape["body"] = _body_shape(facts, body)
    return shape


def _candidate(inventory: RequestSiteInventory, site: RequestSite) -> RuleResult:
    value = redact_url_query_values(site.value)
    label = site.family if site.method == "UNKNOWN" else f"{site.family} {site.method}"
    metadata: dict[str, Any] = {
        "request_family": site.family, "expected_method": site.method,
        "evidence_basis": "conditional_table_projection" if site.conditional else "syntax",
        "request_target_status": "unresolved",
        "request_callee_basis": site.callee_basis,
    }
    if site.transport != "http":
        metadata["transport"] = site.transport
    if site.base:
        metadata["base_url"] = redact_url_query_values(site.base)
    if site.guarded_factory:
        metadata["initialization_basis"] = "guarded_factory_syntax"
    if site.assumptions:
        metadata["projection_assumptions"] = list(site.assumptions)
    title = f"Unverified request site: {label} {value[:80]}"
    description = (
        "Request-shaped source syntax. The called implementation, runtime execution, and network delivery are unverified."
    )
    if site.family == _ADDRESS_FAMILY:
        title = f"Unverified same-origin address: {value[:80]}"
        description = _ADDRESS_DESCRIPTION
    return RuleResult(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.INFO,
        confidence=Confidence.LOW, title=title, description=description,
        extracted_value=value, value_type="request_site_candidate", line=site.line, column=site.column,
        ast_node_type="NewExpression" if site.constructed else "CallExpression",
        tags=["request-site", "unverified"], metadata=metadata,
    )


def _pending(
    inventory: RequestSiteInventory, covered: set[tuple[int, int]],
    proven: frozenset[tuple[Any, ...]],
) -> tuple[list[RequestSite], bool]:
    pending: list[RequestSite] = []
    for site in inventory.sites:
        if site.location in covered or site.key in proven:
            continue
        if len(pending) >= _MAX_SITES:
            return pending, True
        pending.append(site)
    return pending, False


def pending_candidate_sites(
    inventory: RequestSiteInventory, covered: set[tuple[int, int]],
    proven: frozenset[tuple[Any, ...]],
) -> list[RequestSite]:
    """Sites that the candidate lane reports: not owned by a request, not proven negative."""
    return _pending(inventory, covered, proven)[0]


def _candidates(
    inventory: RequestSiteInventory, context: AnalysisContext, covered: set[tuple[int, int]],
    proven: frozenset[tuple[Any, ...]],
) -> list[RuleResult]:
    relations = inventory.relations
    results: list[RuleResult] = []
    trace_budget_exceeded = False
    pending, truncated = _pending(inventory, covered, proven)
    # The state of this rendering: a cached inventory may be rendered again.
    inventory.truncated = truncated
    if truncated:
        record_syntax_incomplete(context, "request_site_inventory_limit")
    for site in pending:
        result = _candidate(inventory, site)
        try:
            result.metadata["request_shape"] = request_shape(inventory, site)
        except SyntaxBudgetExceeded as error:
            record_syntax_incomplete(context, str(error))
        if not trace_budget_exceeded:
            try:
                trace, steps = relations.trace(
                    site.node, site.family, site.target, site.conditional, site.projection,
                    options_node=site.options, body_node=site.body,
                )
                result.metadata["request_trace"] = trace
                result.metadata["flow_path"] = steps
                result.metadata["evidence"] = "source_syntax"
                result.metadata["source_kind"] = "request_target_expression"
                result.metadata["source_line"] = (
                    (site.target.get("loc") or {}).get("start") or {}
                ).get("line", result.line)
                result.metadata["sink"] = f"{site.family}_call_syntax"
                result.metadata["sink_line"] = result.line
                if site.family != _ADDRESS_FAMILY:
                    result.description = trace_description(site.family, trace)
                if trace.get("conditional"):
                    result.metadata["evidence_basis"] = "conditional_table_projection"
                    assumptions = list(result.metadata.get("projection_assumptions") or [])
                    for assumption in _CONDITIONAL_ASSUMPTIONS:
                        if assumption not in assumptions:
                            assumptions.append(assumption)
                    result.metadata["projection_assumptions"] = assumptions
            except SyntaxBudgetExceeded as error:
                trace_budget_exceeded = True
                record_syntax_incomplete(context, str(error))
        if trace_budget_exceeded:
            result.metadata["request_trace_incomplete"] = True
        results.append(result)
    return results


def request_site_candidates(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    covered: set[tuple[int, int]],
    *,
    proven: frozenset[tuple[Any, ...]] = frozenset(),
    inventory: Any = NOT_GIVEN,
) -> Iterator[RuleResult]:
    """Yield unverified candidates for request syntax no stronger lane already owns.

    ``covered`` holds the sites published as authenticated or assumed requests. ``proven``
    holds the sites the provenance walk proved unreachable or non-network. ``inventory``
    is the caller's inventory of this input, when it already built one.
    """
    if inventory is NOT_GIVEN:
        inventory = request_site_inventory(ir, context)
    if not isinstance(inventory, RequestSiteInventory):
        return
    with inventory.facts.request_allowance():
        results = _candidates(inventory, context, covered, proven)
    yield from results
