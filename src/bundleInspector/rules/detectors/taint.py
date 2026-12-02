"""
Intra-file dataflow taint engine (flow-sensitive, context-sensitive, closure-aware).

Emits a CONFIRMED source->sink finding only when a real def-use chain connects an ENUMERATED
source (FileReader result, an AJAX/fetch response, a DOM input) to a DOM/HTML/code SINK -- the
client half of a DOM/stored XSS -- with the reconstructed source->...->sink path attached.

Precision is the whole point. The analysis is:
- FLOW-SENSITIVE: statements are processed in source order over a per-function environment;
  `x = source; x = "safe"; sink(x)` does NOT flag (a clean reassignment kills prior taint, and
  a sink only sees taint that reached it *before* it, in order) -- no impossible backward flows.
- CONTEXT-SENSITIVE: a called local function is re-analyzed with THIS call site's argument taints,
  so f(userInput) is tainted while f("safe") is clean.
- CLOSURE-AWARE: a nested callback inherits the enclosing environment (outer tainted vars visible).
- BINDING-KEYED: state is keyed by resolved (scope, name); sibling same-name vars never alias.
- A value is tainted ONLY if its chain reaches an enumerated source; a name that merely looks like
  data is never a source. A bare parameter is not a source. Sanitizers and `.text()` stop taint.
  A call on an arbitrary object (not this/self, not a unique free function) is not resolved -> abstain.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, NamedTuple, TypeVar

from bundleInspector.core.analysis_deadline import deadline_checkpoint, soft_deadline_passed
from bundleInspector.parser.eval_scope import (
    DirectEvalVarBindingAnalysis,
    analyze_sloppy_direct_eval_var_bindings,
)
from bundleInspector.parser.js_string_codec import MAX_JS_LITERAL_SOURCE_CHARACTERS
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.public_config import (
    PublicStaticAnalysis,
    _static_atob_values_from_analysis,
    public_static_analysis,
)
from bundleInspector.rules.detectors.sinks import (
    _BROWSER_HOST_GLOBALS,
    _DANGEROUS_ATTRS,
    _MODULE_INTEROP_HELPERS,
    _REACT_SHAPE_FACTORY_NAMES,
    _VUE_FACTORY_EXPORTS,
    _VUE_FACTORY_NAMES,
    _VUE_SOURCES,
    _expr_source,
    _flatten_concat,
    _is_dangerous_attr,
    _literal_str,
    _opaque_module_id,
    _shape_identified_import_source,
    _unwrap_bundler_callee,
    _vue_runtime_hyperscript_locals,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    Severity,
)

# ---------------------------------------------------------------- source / sink / sanitizer tables

_JQUERY_AJAX_METHODS = {
    "ajax",
    "get",
    "post",
    "getjson",
}
_AXIOS_METHODS = {
    "delete",
    "get",
    "head",
    "options",
    "patch",
    "patchform",
    "post",
    "postform",
    "put",
    "putform",
    "request",
}
# jQuery `load` is excluded because it injects into an element / event-binds rather than
# returning the response shape modeled here.
_FETCH_NAMES = {"fetch"}
_RESPONSE_MEMBERS = {"response", "responsejson", "responsetext", "responsexml"}
_RESP_CALLBACK_METHODS = {"done", "then", "success", "complete"}
_PROMISE_CALLBACK_METHODS = {"then", "catch", "finally"}
_ITERATOR_METHODS = {"map", "foreach", "filter", "some", "every", "find", "flatmap", "each"}
_DOM_GETTER_0 = {"val"}  # 0-arg jQuery getter -> form input (user-controlled)
# 1-arg getter -> DOM input. `.attr(k)`/`.prop(k)` are excluded: reading an element's own
# attribute (esp. src/href in lazy-load `attr('src') -> attr('src')` patterns) is app/server-set,
# not user input, and produced only low-value self-referential noise. `.data()` is kept (data-*
# attributes commonly carry dynamic/user content).
_DOM_GETTER_1 = {"data"}
_SANITIZERS = {
    "encodeuricomponent",
    "encodeuri",
    "escape",
    "sanitize",
    "purify",
    "number",
    "parseint",
    "parsefloat",
    "formatnumberwithcommas",
    "tofixed",
    "gettime",
    "btoa",
}
# NB: JSON.stringify is intentionally NOT here -- it does not HTML-escape (`<`/`>`/`&` survive), so
# stringifying a tainted value into an HTML sink is still XSS; it is handled as taint-preserving.
_THIS_ALIASES = {"this", "self", "_self", "that", "_this", "me", "_me"}
# DQ-T02: `<x>.target.value|files` is DOM input only when <x> roots at an event object; the common
# handler-parameter spellings. Without this guard, `model.target.value` etc. were treated as sources.
_EVENT_NAMES = {"e", "ev", "evt", "event", "$event", "nativeevent", "domevent"}
# DQ-T02: jQuery-cache property names (this.$el.val()), a DOM-element convention -- distinct from
# framework-service $-properties ($q/$http/$scope/$store/$route/$refs/$timeout) which are NOT jQuery.
_JQUERY_CACHE_PROPS = {
    "$el",
    "$ele",
    "$elem",
    "$element",
    "$node",
    "$dom",
    "$container",
    "$wrapper",
    "$wrap",
    "$input",
    "$form",
    "$field",
    "$btn",
    "$button",
    "$target",
    "$modal",
    "$dialog",
    "$list",
    "$body",
    "$content",
    "$header",
    "$footer",
    "$link",
    "$img",
    "$icon",
    "$menu",
    "$nav",
    "$panel",
    "$box",
    "$table",
    "$row",
    "$cell",
    "$item",
    "$tab",
    "$this",
    "$root",
    "$view",
}
_TRANSFORMS = {
    "map",
    "filter",
    "slice",
    "concat",
    "find",
    "join",
    "trim",
    "tolowercase",
    "touppercase",
    "substring",
    "substr",
    "split",
    "pop",
    "reverse",
    "flat",
    "flatmap",
    "replace",  # non-numeric .replace() preserves taint (numeric-strip is caught as a sanitizer)
}
_GLOBAL_TAINT_TRANSFORMS = {"atob", "decodeuri", "decodeuricomponent"}
_HTML_CALL_SINKS = {"html", "append", "prepend", "after", "before", "replacewith", "wrap"}
_ATTR_SINK_CALLS = {"attr", "prop", "setattribute"}
# jQuery reverse-insertion: the built HTML is the RECEIVER, the target is the arg
# (`$('<div>'+x).appendTo(t)`) -- the mirror of _HTML_CALL_SINKS.
_REVERSE_INSERT_METHODS = {"appendto", "prependto", "insertafter", "insertbefore", "replaceall"}
_GLOBAL_HOSTS = {"window", "self", "globalthis"}
_DOM_QUERY_METHODS = {
    "createelement",
    "getelementbyid",
    "queryselector",
}
# Element/collection producers on a DOM element receiver (`el.querySelector(...)`).
_ELEMENT_QUERY_METHODS = {
    "getelementsbyclassname",
    "getelementsbytagname",
    "queryselector",
    "queryselectorall",
}
# Live collections exposed by `document`, with the element type of their members.
_DOCUMENT_COLLECTION_TAGS = {
    "anchors": "a",
    "embeds": "embed",
    "forms": "form",
    "images": "img",
    "links": "a",
    "plugins": "embed",
    "scripts": "script",
}
# Collection members that are not elements.
_DOM_COLLECTION_MEMBERS = {"entries", "foreach", "item", "keys", "length", "nameditem", "values"}
# URL-valued element properties that load/execute (script/iframe/embed/object/base/link) or
# navigate including `javascript:` URLs (a/area/form/formAction), keyed by element type. Media
# elements (img/video/audio/source/track) only fetch and are not code-execution sinks.
_URL_PROPERTY_SINKS_BY_TAG: dict[str, frozenset[str]] = {
    "a": frozenset({"href"}),
    "area": frozenset({"href"}),
    "base": frozenset({"href"}),
    "button": frozenset({"formAction"}),
    "embed": frozenset({"src"}),
    "form": frozenset({"action"}),
    "frame": frozenset({"src"}),
    "iframe": frozenset({"src"}),
    "input": frozenset({"formAction"}),
    "link": frozenset({"href"}),
    "object": frozenset({"data"}),
    "script": frozenset({"src"}),
}
# For an element of statically unknown type only the unambiguous URL properties are considered.
_UNKNOWN_ELEMENT_URL_PROPERTIES = frozenset({"action", "formAction", "href", "src"})
_DOM_HTML_PROPERTIES = ("innerHTML", "outerHTML", "srcdoc")
_DOM_RECEIVER_NAMES = {
    "__bundleinspector_jsx_element__",
    "a",
    "body",
    "box",
    "el",
    "element",
    "frame",
    "iframe",
    "inner",
    "input",
    "node",
    "out",
    "output",
    "outer",
    "target",
}
_REACT_ELEMENT_CALLS = {
    "createelement",
    "jsx",
    "jsxs",
    "jsxdev",
    "_jsx",
    "_jsxs",
    "_jsxdev",
}
_REACT_MEMBER_ROOTS = {
    "react",
    "jsxruntime",
    "_jsxruntime",
    "jsx_runtime",
    "reactjsxruntime",
}
_WEB_INTRINSIC_CONSTRUCTORS = {
    "CustomEvent",
    "Event",
    "Function",
    "HTMLIFrameElement",
    "HTMLElement",
    "Image",
    "InputEvent",
    "KeyboardEvent",
    "Map",
    "MessageEvent",
    "MouseEvent",
    "PointerEvent",
    "Range",
    "URL",
    "URLSearchParams",
    "XDomainRequest",
    "XMLHttpRequest",
}

_SOURCE_SEVERITY = {
    "ajax_response": (Severity.HIGH, Confidence.HIGH, "server response"),
    "dom_input": (Severity.HIGH, Confidence.MEDIUM, "DOM input"),
    "location": (Severity.HIGH, Confidence.MEDIUM, "URL/location"),
    "filereader": (Severity.MEDIUM, Confidence.MEDIUM, "uploaded file (FileReader)"),
    "postmessage": (Severity.HIGH, Confidence.HIGH, "cross-origin message"),
    "browser_storage": (Severity.MEDIUM, Confidence.MEDIUM, "browser storage"),
    # A referring page chooses its own Referrer-Policy (e.g. `unsafe-url`), so the full referring
    # URL -- path and query included -- is attacker-chosen for any cross-site navigation.
    "referrer": (Severity.HIGH, Confidence.MEDIUM, "document.referrer"),
    # Cookies are attacker-influenced only indirectly (cookie tossing from a sibling subdomain,
    # injected Set-Cookie, or values the application itself copies from the URL).
    "cookie": (Severity.MEDIUM, Confidence.MEDIUM, "document.cookie"),
    # `window.name` survives cross-origin navigations: any site that opens or navigates the
    # browsing context chooses it.
    "window_name": (Severity.HIGH, Confidence.MEDIUM, "window.name"),
    # `history.state` is written only by same-origin script (pushState/replaceState); it carries
    # attacker data only when the application stored such data there first.
    "history_state": (Severity.LOW, Confidence.LOW, "history.state"),
}
# String-valued browser sources whose value is preserved by `String(x)` / `x.toString()`.
_STRING_SOURCE_LABELS = frozenset({"location", "referrer", "cookie", "window_name"})
# Exact (case-sensitive) `document` properties that are browser sources, and their kinds.
_DOCUMENT_SOURCE_PROPERTIES = {
    "URL": "location",
    "baseURI": "location",
    "cookie": "cookie",
    "documentURI": "location",
    "location": "location",
    "referrer": "referrer",
}

_READER_OBJ = "__filereader_object__"  # env marker: a var bound to new FileReader()
_JQUERY_OBJ = "__jquery_object__"  # DQ-T02: env marker: a var bound to $(...) / jQuery(...)
_OBJECT_REF = "__object_reference__"  # env marker: object/array identity for heap-member state
_FUNCTION_REF = "__function_reference__"  # env marker: exact callable + captured lexical state
_EVENT_CONSTRUCTOR_REF = "__event_constructor_reference__"
_XHR_CONSTRUCTOR_REF = "__xhr_constructor_reference__"
_XHR_METHOD_REF = "__xhr_method_reference__"
_BROWSER_GLOBAL_REF = "__browser_global_reference__"
_DOCUMENT_REF = "__document_reference__"
_AJAX_CALLABLE_REF = "__ajax_callable_reference__"
_CONST_VALUE = "__constant_value__"  # env marker: proven literal for a computed member key
_CLEAN_VALUE = "__clean_value__"  # env marker: explicit clean overwrite/member presence
_PROMISE_REF = "__promise_reference__"  # env marker: fulfilled/rejected abstract state
_PROMISE_RESOLVE_FN = "__promise_resolve_function__"
_PROMISE_REJECT_FN = "__promise_reject_function__"
_SANITIZER_REF = "__sanitizer_reference__"
_GENERATOR_REF = "__generator_reference__"
_ITERATOR_RESULT_REF = "__iterator_result_reference__"
_PATH_CONDITION = "__path_condition__"  # env marker: predicate required to reach this state
_PATH_INVALIDATED = "__path_invalidated__"  # assigned predicate no longer constrains the path
_EXCEPTION_VALUE_KEY = ("control", "exception-value")
_STATIC_EVAL_THROW_KEY = ("control", "static-eval-throw")
_STATIC_EVAL_NO_NORMAL_KEY = ("control", "static-eval-no-normal")
_STATIC_EVAL_ABSTAIN_KEY = ("control", "static-eval-abstain")
_MAX_WORK = 400000
# The node-step budget does not bound wall time on large bundles: one join, path-condition
# invalidation, conditional fork or call/callback effect merge-back walks every env entry, and a
# bundle env holds thousands of bindings (2026-11-30 probe: 30M entry visits / 80 s on a 316 KB
# bundle). These O(env) loops are charged here, deterministically (largest fully analyzed bench
# bundle: 3.2M); spending the budget is a work-cap hit.
_MAX_ENV_WORK = 8_000_000
# After a budget is exhausted, every entry the budget cut or never reached (remaining top-level
# statements, dormant functions) is re-analyzed on its own with a fresh, bounded budget instead
# of being erased: each entry gets 1/_DEGRADED_ENTRY_BUDGET_DIVISOR of the step and env budgets,
# and all degraded entries together at most one more full step and env budget. Entry costs are
# heavy-tailed (316-415 KB bundles: median 33 steps, p90 ~1.5k, ~6% inline whole module graphs),
# so a small per-entry share reaches nearly every entry instead of a few heavy ones.
_DEGRADED_ENTRY_BUDGET_DIVISOR = 200
# The scope pre-pass is one linear walk; it registers every scope, binding and function entry.
# Sharing the 400k evaluation step budget truncated it on large bundles, so functions past the
# cut were never registered and no degraded entry could reach them. Its own bound only stops
# pathological inputs (same scale as the DOM sink direct-syntax bound).
_MAX_SCOPE_PREPASS_NODES = 3_000_000
# The work deadline (core.analysis_deadline) is read once per 4,096 evaluation steps, once per
# 2**16 units of O(env) work and once per 4,096 scope pre-pass nodes. At its soft instant the
# analysis stops through the step cap (the existing budget path: flows found so far are kept,
# probable, and no degraded entry starts); the pre-pass stops only at the finish instant.
_DEADLINE_SAMPLE_MASK = 4095
_ENV_DEADLINE_SHIFT = 16
_MAX_DEPTH = 60
_MAX_EXCEPTION_STATES = 1024
_MAX_LOOP_ITERATIONS = 16
_MAX_DIRECT_EVAL_SOURCE_CHARS = 8_192
_MAX_DIRECT_EVAL_AST_NODES = 1_024
_DIRECT_EVAL_SHADOW = "__direct_eval_shadow__"
_NONREPLACEABLE_BROWSER_GLOBAL_WRITES = {"document", "location"}
# Assumption identifiers carried by flows whose source->sink chain is sound only if an in-file
# construct the analysis cannot resolve behaves as assumed (WORKPLAN 2.1 P2/P3). Such flows are
# never `confirmed`, carry tag `provenance-assumed` and metadata `provenance_assumptions`, and
# their confidence is capped at MEDIUM.
_EVAL_BINDINGS_ASSUMPTION = "eval_preserves_bindings"
_JSX_FACTORY_ASSUMPTION = "jsx_factory_shape_is_react"
_VNODE_FACTORY_ASSUMPTION = "vnode_factory_shape_is_vue"
_VUE2_RENDER_DATA_ASSUMPTION = "vue2_render_data_shape"
_ROUTER_HOOK_ASSUMPTION = "router_hook_shape"
_MODULE_ORDER_ASSUMPTION = "module_evaluation_order"
_MODULE_STATE_ASSUMPTION = "module_state_unchanged_until_call"
_SANITIZE_METHOD_ASSUMPTION = "sanitize_method_identity_unknown"
_DOMPURIFY_IDENTITY_ASSUMPTION = "dompurify_identity_by_module_evidence"
_PROVENANCE_ASSUMPTION_NOTES = {
    _EVAL_BINDINGS_ASSUMPTION: (
        "an earlier eval() on this path executes code the analysis could not resolve; the flow "
        "assumes that code does not rebind or replace the values and sinks it uses"
    ),
    _JSX_FACTORY_ASSUMPTION: (
        "the JSX factory is identified by its call shape on a bundler module value "
        "(e.g. `(0, r.jsx)(...)`), assumed to be React/Preact"
    ),
    _VNODE_FACTORY_ASSUMPTION: (
        "the virtual-node factory is identified by its call shape (factory name or the compiled "
        "dynamic-props signature), assumed to be Vue's"
    ),
    _VUE2_RENDER_DATA_ASSUMPTION: (
        "the `domProps` render data object is assumed to be consumed by Vue 2's createElement"
    ),
    _ROUTER_HOOK_ASSUMPTION: (
        "the router hook is identified by its name on a bundler module value, assumed to return "
        "the current URL location"
    ),
    _MODULE_ORDER_ASSUMPTION: (
        "the exporting module imports the importing module back (an import cycle); the flow "
        "assumes the exporting module body has run before the sink"
    ),
    _MODULE_STATE_ASSUMPTION: (
        "the function is not called by the module body itself; the flow assumes it runs after "
        "the module body, while the writable module-level binding it reads still holds the value "
        "the module body left"
    ),
    _SANITIZE_METHOD_ASSUMPTION: (
        "the value passes through `.sanitize()` of a bundler module whose identity is not "
        "established; the flow assumes that method does not neutralize markup (DOMPurify's would)"
    ),
    _DOMPURIFY_IDENTITY_ASSUMPTION: (
        "the value passes through `.sanitize()` of a bundler module identified as DOMPurify by "
        "its module name or signatures; the flow assumes it is DOMPurify, whose output is still "
        "dangerous at this sink"
    ),
}
# R3-08: `<binding>.sanitize(dirty[, config])` on a bundler interop binding (a webpack registry
# value `r.Z` / `o()` of `o = n.n(r)`, a renamed ES import `d` of `import {p as d} from
# "./purify.es-2b3c.js"`, a `require` result). DOMPurify's identity is ESTABLISHED by evidence when
# the module specifier names DOMPurify (a `dompurify` / `isomorphic-dompurify` path segment, or a
# file / chunk whose name starts with `purify` / `dompurify`), when the webpack module the request
# names is in this file and its factory carries DOMPurify's signatures, or when the binding holds
# the result of an in-file function -- named or called in place -- whose body carries them (an
# inlined, scope-hoisted DOMPurify).
# Such a call is an HTML sanitizer like the typed `import DOMPurify from "dompurify"`, under the
# identity assumption `_DOMPURIFY_IDENTITY_ASSUMPTION`: named in the value's step and carried by
# every flow the value still reaches (a code or URL sink, where DOMPurify does not neutralize;
# never `confirmed`). Without such evidence the identity is only NAME-shaped: the flow is kept
# (never erased) and, at a sink an HTML sanitizer would neutralize, carries
# `_SANITIZE_METHOD_ASSUMPTION`, tag `sanitizer_possible`, metadata `sanitizer_possible` (call and
# reason) and confidence LOW. Receivers that are not bundler bindings (locals, parameters,
# `this.x`, free globals other than `DOMPurify`) and calls with more than two arguments keep the
# generic rule.
_SANITIZER_POSSIBLE_KEY = "sanitizer_possible"
_SANITIZER_POSSIBLE_TAG = "sanitizer_possible"
_DOMPURIFY_PACKAGE_NAMES = frozenset({"dompurify", "isomorphic-dompurify"})
_DOMPURIFY_FILE_NAME_RE = re.compile(r"(?:dom)?purify(?:[._-][a-z0-9_.-]{0,96})?")
# Names DOMPurify's own code carries in every build (hook names, configuration keys, the trusted
# types policy attribute); minification keeps string literals and property names.
_DOMPURIFY_SIGNATURES = frozenset(
    {
        "afterSanitizeAttributes",
        "afterSanitizeElements",
        "afterSanitizeShadowDOM",
        "beforeSanitizeAttributes",
        "beforeSanitizeElements",
        "beforeSanitizeShadowDOM",
        "uponSanitizeAttribute",
        "uponSanitizeElement",
        "uponSanitizeShadowNode",
        "ALLOWED_URI_REGEXP",
        "RETURN_TRUSTED_TYPE",
        "SAFE_FOR_TEMPLATES",
        "SANITIZE_NAMED_PROPS",
        "data-tt-policy-suffix",
    }
)
_MIN_DOMPURIFY_SIGNATURES = 3
# Nodes of one function body searched for the signatures (DOMPurify's factory has ~20,000).
_MAX_DOMPURIFY_SCAN_NODES = 250_000
# Members, zero-argument getter calls and wrappers between `.sanitize` and the binding.
_MAX_SANITIZE_RECEIVER_DEPTH = 8
_MAX_REQUEST_TEXT = 120
# Module-level bindings holding a source value when the module body has completed are seeded into
# the entry analysis of every external entry point the module body never ran (it can only run when
# external code invokes it) -- only those such a run can read (`_module_state_readable_names`).
# Real modules hold a handful; omitting a readable one at the bound is disclosed.
_MAX_MODULE_STATE_BINDINGS = 256
# Function and class bodies: what runs after the module body, when something calls into them.
_MODULE_STATE_DEFERRED_BODIES = frozenset(
    {"ArrowFunctionExpression", "ClassBody", "FunctionDeclaration", "FunctionExpression"}
)
# Nodes whose non-computed `property` / `key` child names a property, never a binding.
_MODULE_STATE_PROPERTY_NAME_KEYS = {
    "MemberExpression": "property",
    "MethodDefinition": "key",
    "Property": "key",
    "PropertyDefinition": "key",
}
# Key of a seeded module-level value: the unresolved module-level eval its assumption stems from.
_MODULE_STATE_EVAL_REASON_KEY = "module_state_eval_reason"
# Nesting of class bodies / object literals followed below an exported value (`export default
# {methods: {render() {}}}`) when collecting the functions external code can call.
_MAX_ENTRY_VALUE_DEPTH = 16
# Router hooks returning the current URL location / its search parameters.
_ROUTER_HOOK_SOURCES = {
    "useLocation": frozenset(
        {"@reach/router", "@remix-run/react", "react-router", "react-router-dom", "react-use"}
    ),
    "useSearchParams": frozenset(
        {"@remix-run/react", "next/navigation", "react-router", "react-router-dom"}
    ),
}

_STATE_LABELS = {
    _READER_OBJ,
    _JQUERY_OBJ,
    _OBJECT_REF,
    _FUNCTION_REF,
    _EVENT_CONSTRUCTOR_REF,
    _XHR_CONSTRUCTOR_REF,
    _XHR_METHOD_REF,
    _BROWSER_GLOBAL_REF,
    _DOCUMENT_REF,
    _AJAX_CALLABLE_REF,
    _CONST_VALUE,
    _CLEAN_VALUE,
    _PROMISE_REF,
    _PROMISE_RESOLVE_FN,
    _PROMISE_REJECT_FN,
    _SANITIZER_REF,
    _GENERATOR_REF,
    _ITERATOR_RESULT_REF,
    _PATH_CONDITION,
    _PATH_INVALIDATED,
}
_EVENT_CONSTRUCTOR_NAMES = {
    "CustomEvent",
    "Event",
    "InputEvent",
    "KeyboardEvent",
    "MessageEvent",
    "MouseEvent",
    "PointerEvent",
}

# Callee node types that can wrap or be the result of another call: `f()()`, `new F()()`,
# `(f())()`, `(0, f())()`.
_CALL_RESULT_CALLEE_TYPES = frozenset(
    {
        "CallExpression",
        "ChainExpression",
        "NewExpression",
        "ParenthesizedExpression",
        "SequenceExpression",
    }
)

# ---------------------------------------------------------------- cross-module (ES module) facts
# A DOM source read in one ES module and written to a sink in another is connected after every
# file was analyzed (correlator.cross_module_taint). This detector contributes the per-file facts:
# exported bindings that hold a source value, and sinks reached by a relatively imported binding.
# They are stored under this `AnalysisContext.metadata` key; no finding is created for them.
MODULE_FACTS_METADATA_KEY = "cross_module_taint"
MODULE_FACTS_VERSION = 1
# Value kind of a relatively imported named binding. It exists only in the import replay (see
# `_ModuleReplay`), never in the analysis that produces this file's own flows.
_MODULE_IMPORT_LABEL = "module_import"
_RELATIVE_SPECIFIER_PREFIXES = ("./", "../")
# Exported / relatively imported bindings considered per file, and records kept per file. Real
# modules stay far below both; reaching a bound is disclosed (`incomplete`).
_MAX_MODULE_BINDINGS = 4096
_MAX_MODULE_RECORDS = 64
# The replays repeat the top-level program run and the entry analysis of the external entry points
# the module body never ran that read the followed import, with this share of the step and env
# budgets.
_MODULE_REPLAY_BUDGET_DIVISOR = 4
# `String(x)` / `x.toString()` / `x.valueOf()` keep the taint of a string-valued browser source.
# An imported value is coerced provisionally: whether it survives depends on the exported kind.
_STRING_COERCIBLE_LABELS = _STRING_SOURCE_LABELS | {_MODULE_IMPORT_LABEL}

_PathAtom = tuple[Any, ...]
_AbruptState = tuple[str, dict, dict | None]
_SourcePosition = tuple[int, int]


def _prop_name(node: Any) -> str:
    if not isinstance(node, dict):
        return ""
    prop = node.get("property", node)
    if isinstance(prop, dict):
        return (
            prop.get("name")
            or (prop.get("value") if isinstance(prop.get("value"), str) else "")
            or ""
        ).lower()
    return ""


def _exact_prop_name(node: Any) -> str:
    if not isinstance(node, dict):
        return ""
    prop = node.get("property", node)
    if not isinstance(prop, dict):
        return ""
    value = prop.get("name")
    if isinstance(value, str):
        return value
    value = prop.get("value")
    return value if isinstance(value, str) else ""


def _member_root_name(node: Any) -> str:
    cur = node
    for _ in range(16):
        if not isinstance(cur, dict):
            return ""
        t = cur.get("type")
        if t == "Identifier":
            return (cur.get("name") or "").lower()
        if t == "ThisExpression":
            return "this"
        cur = (
            cur.get("object")
            if t == "MemberExpression"
            else (cur.get("callee") if t == "CallExpression" else None)
        )
    return ""


# Exact JavaScript identifiers whose real browser objects expose ``location``.  Keep these
# case-sensitive: ``Window`` and ``Location`` are ordinary lexical identifiers, not aliases for
# ``window`` and ``location``.
_LOCATION_GLOBAL_HOSTS = {"window", "self", "top", "parent", "globalThis"}
_BROWSER_GLOBAL_IDENTIFIERS = {"window", "self", "globalThis"}
# location components that carry ONLY same-origin data (not attacker-controllable) -- a redirect to
# location.pathname / .origin is safe, so the navigation sink must ignore them.
_SAFE_LOC_PROPS = {"origin", "protocol", "host", "hostname", "port", "pathname"}
_LOCATION_DATA_PROPS = {
    "hash",
    "host",
    "hostname",
    "href",
    "origin",
    "pathname",
    "port",
    "protocol",
    "search",
}


# Content attributes whose value is a URL the element loads, executes or navigates to.
_URL_ATTRIBUTE_NAMES = frozenset({"href", "src", "action", "formaction", "xlink:href"})
# Steps of a `location` value that is the current document's URL as a string.
_CURRENT_DOCUMENT_URL_STEPS = frozenset(
    {"document.URL", "document.documentURI", "document.baseURI"}
)
# A literal that fixes the scheme AND the authority of the URL it starts: `scheme://host` followed
# by a path, query or fragment delimiter. Bounded quantifiers over disjoint classes: linear.
_FIXED_AUTHORITY_URL_PREFIX_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9+.\-]{0,31}://[^/?#\\\s@]{1,253}[/?#]"
)


def _location_value_kind(info: Any) -> str | None:
    """What an unmodified `location`-derived value is: the Location object itself (`object`), the
    current document URL string (`document_url`), its fragment (`fragment`, "" or "#..."), its
    query (`query`, "" or "?..."), its `origin`, `pathname` or another same-origin `component`;
    None for anything else, including any transformed value."""
    if (
        not isinstance(info, dict)
        or info.get("label") != "location"
        or info.get("router_location")
    ):
        return None
    step = info.get("step")
    loc_prop = info.get("loc_prop")
    if not isinstance(step, str):
        return None
    if loc_prop is None:
        if step == "location" or step.endswith(".location"):
            return "object"
        return "document_url" if step in _CURRENT_DOCUMENT_URL_STEPS else None
    if step != f".{loc_prop}":
        return None
    return {
        "href": "document_url",
        "hash": "fragment",
        "search": "query",
        "origin": "origin",
        "pathname": "pathname",
        "protocol": "component",
        "host": "component",
        "hostname": "component",
        "port": "component",
    }.get(str(loc_prop))


def _is_url_value_sink(sink_label: str, attr: str) -> bool:
    """A URL-valued element sink: a URL property write (`a.href=`, `element.src=`, ...) or a URL
    attribute written through `setAttribute()` / `.attr()` (not a navigation sink)."""
    if attr not in _URL_ATTRIBUTE_NAMES or sink_label.startswith("location"):
        return False
    return sink_label.endswith("=") or sink_label in {
        f".setattribute({attr})",
        f".attr({attr})",
    }


def _is_plain_read(node: Any) -> bool:
    """An identifier or a chain of plain member reads on one (no call, no computed key)."""
    while isinstance(node, dict) and node.get("type") in {
        "ParenthesizedExpression",
        "ChainExpression",
    }:
        node = node.get("expression")
    while isinstance(node, dict) and node.get("type") == "MemberExpression":
        if node.get("computed") and (node.get("property") or {}).get("type") != "Literal":
            return False
        node = node.get("object")
    return isinstance(node, dict) and node.get("type") == "Identifier"


def _fixed_url_prefix(text: str) -> bool:
    """Whether a URL that starts with the literal `text` has a scheme and an origin `text` alone
    decides, whatever follows: a fragment-, query- or dot-relative reference, a path-absolute
    reference (`/x`, never `//`), or an absolute URL whose authority is closed by `/`, `?`, `#`."""
    if text.startswith(("#", "?", "./", "../")):
        return True
    if text.startswith("/"):
        # `//host` (and `/\host`, or a tab/newline the URL parser drops) would let the next
        # part choose the host.
        return len(text) >= 2 and text[1] not in "/\\\t\r\n"
    return _FIXED_AUTHORITY_URL_PREFIX_RE.match(text) is not None


def _nav_fp_safe(info: Any) -> bool:
    """A location source reading a same-origin component (pathname/origin/...) is not attacker-
    controllable -- navigating to it is not an open redirect."""
    return (
        isinstance(info, dict)
        and info.get("label") == "location"
        and info.get("loc_prop") in _SAFE_LOC_PROPS
    )


def _is_built_html(arg: Any) -> bool:
    """True if the arg is an HTML string being CONSTRUCTED (template/concat whose literal part
    contains `<`) -- distinguishes `$('<div>'+u)` (HTML sink) from `$('#'+id)` (selector, safe)."""
    if not isinstance(arg, dict):
        return False
    if arg.get("type") == "TemplateLiteral":
        return any(
            "<" in ((q.get("value") or {}).get("raw") or "") for q in arg.get("quasis") or []
        )
    if arg.get("type") == "BinaryExpression" and arg.get("operator") == "+":
        parts: list = []
        _flatten_concat(arg, parts)
        return any("<" in _literal_str(p) for p in parts)
    return False


_TAG_NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,63}")
# Leading type selector of a compound selector ("script", "a.cta", "iframe#x", "a:hover").
_SELECTOR_TAG_RE = re.compile(r"([a-z][a-z0-9-]{0,63})(?:[#.:]|$)")
_SELECTOR_COMBINATOR_RE = re.compile(r"[\s>+~]+")


def _selector_tag(selector: Any) -> str | None:
    """Element type a querySelector(All) result is guaranteed to have, from the LAST compound of
    a simple selector; None when it cannot be decided (lists, attribute/functional selectors)."""
    if not isinstance(selector, str) or not selector or len(selector) > 512:
        return None
    if any(character in selector for character in ",[]()\"'\\"):
        return None
    compounds = [part for part in _SELECTOR_COMBINATOR_RE.split(selector.strip()) if part]
    if not compounds:
        return None
    match = _SELECTOR_TAG_RE.match(compounds[-1].lower())
    return match.group(1) if match else None


def _is_selector_building(arg: Any) -> bool:
    """A string built with a leading literal that does not start with "<" (`"#" + id`,
    `` `.item-${x}` ``): jQuery can only ever treat it as a selector, never as HTML."""
    if not isinstance(arg, dict):
        return False
    leading = ""
    if arg.get("type") == "TemplateLiteral":
        quasis = arg.get("quasis") or []
        if not arg.get("expressions") or not quasis or not isinstance(quasis[0], dict):
            return False
        leading = (quasis[0].get("value") or {}).get("raw") or ""
    elif arg.get("type") == "BinaryExpression" and arg.get("operator") == "+":
        parts: list = []
        _flatten_concat(arg, parts)
        leading = _literal_str(parts[0]) if parts else ""
    else:
        return False
    stripped = leading.lstrip()
    return bool(stripped) and not stripped.startswith("<")


def _callee_last_name(callee: Any) -> str:
    if not isinstance(callee, dict):
        return ""
    if callee.get("type") == "Identifier":
        return (callee.get("name") or "").lower()
    if callee.get("type") == "MemberExpression":
        return _prop_name(callee)
    return ""


def _line_of(node: Any) -> int:
    if isinstance(node, dict):
        line = ((node.get("loc") or {}).get("start") or {}).get("line", 0)
        return line if isinstance(line, int) else 0
    return 0


def _position_of(node: Any) -> _SourcePosition:
    if not isinstance(node, dict):
        return (0, 0)
    start = (node.get("loc") or {}).get("start") or {}
    line = start.get("line", 0)
    column = start.get("column", 0)
    return (
        line if isinstance(line, int) else 0,
        column if isinstance(column, int) else 0,
    )


def _member_value(info: dict[str, Any], member: str | None, step: str) -> dict[str, Any]:
    """A member of the tainted value `info`: a property read or a destructured field.

    Whether a member of an imported value is tainted depends on the kind of the exported value
    (a `location` value keeps only its URL components), which only the cross-module linker
    knows. A module-import value therefore also records the member path it was read through.
    """
    derived = {**info, "step": step}
    derived.pop(_MESSAGE_EVENT_KEY, None)
    derived.pop(_MESSAGE_ORIGIN_KEY, None)
    event = info.get(_MESSAGE_EVENT_KEY)
    if member == "origin" and isinstance(event, int):
        derived[_MESSAGE_ORIGIN_KEY] = event
    if info.get("label") == _MODULE_IMPORT_LABEL:
        derived["member_path"] = (*info.get("member_path", ()), member or "*")
    return derived


def _string_coerced_value(info: dict[str, Any], line: int, step: str) -> dict[str, Any]:
    """Result of `String(x)` / `x.toString()` / `x.valueOf()` for a string-coercible value."""
    coerced = {**info, "line": line, "step": step}
    if info.get("label") == _MODULE_IMPORT_LABEL:
        coerced["string_coerced"] = True
    return coerced


def _module_binding_name(node: Any) -> str:
    """Exported/imported name of an import or export specifier side: an identifier, or the string
    literal of `export {a as "x-y"}` / `import {"x-y" as a}`."""
    if not isinstance(node, dict):
        return ""
    name = node.get("name") if node.get("type") == "Identifier" else node.get("value")
    return name if isinstance(name, str) else ""


class _ModuleImport(NamedTuple):
    """One relatively imported named binding: `import {imported as local} from "<specifier>"`."""

    specifier: str
    imported: str
    local: str
    line: int
    column: int


class _ModuleInterface(NamedTuple):
    """ES module interface of one file, read from its top-level statements only."""

    # (exported name, local binding, export line, export column) of `export const x`, `export {x}`
    exports: tuple[tuple[str, str, int, int], ...]
    imports: tuple[_ModuleImport, ...]
    # Names this module exports without owning their value: `export {x} from`, or an imported
    # binding exported again. A link through them would be a multi-hop chain (not followed).
    indirect_exports: frozenset[str]
    export_all: bool
    # Relative specifiers of the static imports and re-exports, in source order: the modules
    # evaluated before this one. An import cycle makes that order depend on the entry module.
    relative_specifiers: tuple[str, ...]
    truncated: bool

    @property
    def has_bindings(self) -> bool:
        return bool(self.exports or self.imports or self.indirect_exports or self.export_all)


class _ModuleProgram(NamedTuple):
    """What a file's own program-level run established for its cross-module facts."""

    interface: _ModuleInterface
    # Exported bindings that hold a source value once the module body has run.
    exports: tuple[dict[str, Any], ...]
    # Relatively imported bindings whose value the module body read.
    import_reads: frozenset[tuple[int, str]]
    budget_exhausted: bool
    # State the scope pre-pass left behind; every replay restarts from it.
    prepass_caps: tuple[bool, bool]
    callable_property_names: dict[int, str]
    # Relatively imported bindings read inside external entry points the module body never ran ->
    # those functions, in analysis order (filled once their entries have run).
    entry_import_readers: Mapping[tuple[int, str], tuple[dict, ...]] = {}


def _pattern_identifiers(pattern: Any) -> Iterator[dict]:
    """Identifier nodes a declaration pattern binds (`x`, `{a, b: [c]}`, `[d = 1, ...e]`)."""
    stack = [pattern]
    steps = 0
    while stack and steps < _MAX_MODULE_BINDINGS:
        steps += 1
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if kind == "Identifier":
            yield node
        elif kind == "ObjectPattern":
            for prop in node.get("properties") or ():
                if isinstance(prop, dict):
                    stack.append(
                        prop.get("value") if prop.get("type") == "Property" else prop.get("argument")
                    )
        elif kind == "ArrayPattern":
            stack.extend(node.get("elements") or ())
        elif kind == "RestElement":
            stack.append(node.get("argument"))
        elif kind == "AssignmentPattern":
            stack.append(node.get("left"))


def _module_interface(ast: dict) -> _ModuleInterface:
    """Named exports of local bindings and relative named imports of an ES module.

    Out of scope, and therefore never linked: default and namespace imports, package specifiers,
    dynamic `import()`, type-only bindings and names the module only passes on (re-exports).
    """
    exports: dict[str, tuple[str, int, int]] = {}
    imports: list[_ModuleImport] = []
    indirect: set[str] = set()
    import_locals: set[str] = set()
    relative_specifiers: dict[str, None] = {}
    export_all = False
    truncated = False
    body = ast.get("body")
    for statement in body if isinstance(body, list) else ():
        if not isinstance(statement, dict):
            continue
        if len(exports) + len(imports) + len(indirect) >= _MAX_MODULE_BINDINGS:
            truncated = True
            break
        kind = statement.get("type")
        if kind in {"ExportAllDeclaration", "ExportNamedDeclaration", "ImportDeclaration"}:
            module_source = statement.get("source")
            module_specifier = (
                module_source.get("value") if isinstance(module_source, dict) else None
            )
            if (
                isinstance(module_specifier, str)
                and module_specifier.startswith(_RELATIVE_SPECIFIER_PREFIXES)
                and statement.get("importKind") != "type"
                and statement.get("exportKind") != "type"
                and len(relative_specifiers) < _MAX_MODULE_BINDINGS
            ):
                relative_specifiers[module_specifier] = None
        if kind == "ImportDeclaration":
            source = statement.get("source")
            specifier = source.get("value") if isinstance(source, dict) else None
            followed = (
                isinstance(specifier, str)
                and specifier.startswith(_RELATIVE_SPECIFIER_PREFIXES)
                and statement.get("importKind") != "type"
            )
            for item in statement.get("specifiers") or ():
                if not isinstance(item, dict):
                    continue
                local = _module_binding_name(item.get("local"))
                if not local:
                    continue
                import_locals.add(local)
                imported = _module_binding_name(item.get("imported"))
                if (
                    followed
                    and isinstance(specifier, str)
                    and item.get("type") == "ImportSpecifier"
                    and item.get("importKind") != "type"
                    and imported
                    and imported != "default"
                ):
                    imports.append(_ModuleImport(specifier, imported, local, *_position_of(item)))
        elif kind == "ExportAllDeclaration":
            namespace = _module_binding_name(statement.get("exported"))
            if namespace:
                indirect.add(namespace)
            else:
                export_all = True
        elif kind == "ExportNamedDeclaration" and statement.get("exportKind") != "type":
            declaration = statement.get("declaration")
            if isinstance(declaration, dict):
                declared = (
                    [
                        identifier
                        for declarator in declaration.get("declarations") or ()
                        if isinstance(declarator, dict)
                        for identifier in _pattern_identifiers(declarator.get("id"))
                    ]
                    if declaration.get("type") == "VariableDeclaration"
                    else [declaration.get("id")]
                    if declaration.get("type") in {"ClassDeclaration", "FunctionDeclaration"}
                    else []
                )
                for identifier in declared:
                    name = _module_binding_name(identifier)
                    if name:
                        exports.setdefault(name, (name, *_position_of(identifier)))
                continue
            re_exported = isinstance(statement.get("source"), dict)
            for item in statement.get("specifiers") or ():
                if not isinstance(item, dict) or item.get("exportKind") == "type":
                    continue
                local = _module_binding_name(item.get("local"))
                exported = _module_binding_name(item.get("exported")) or local
                if not exported:
                    continue
                if re_exported or not local:
                    indirect.add(exported)
                else:
                    exports.setdefault(exported, (local, *_position_of(item)))
    for name, (local, _line, _column) in tuple(exports.items()):
        if local in import_locals:
            # An imported binding exported again: this module does not own the value.
            del exports[name]
            indirect.add(name)
    # The default export is not a named binding.
    exports.pop("default", None)
    indirect.discard("default")
    return _ModuleInterface(
        exports=tuple((name, *exports[name]) for name in sorted(exports)),
        imports=tuple(imports),
        indirect_exports=frozenset(indirect),
        export_all=export_all,
        relative_specifiers=tuple(relative_specifiers),
        truncated=truncated,
    )


_SEVERITY_ORDER = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
_CONFIDENCE_ORDER = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)


def _cap_severity(value: Severity, cap: Severity | None) -> Severity:
    if cap is None or _SEVERITY_ORDER.index(value) <= _SEVERITY_ORDER.index(cap):
        return value
    return cap


def _dompurify_module_specifier(specifier: str) -> bool:
    """Whether a module specifier names DOMPurify: a `dompurify` / `isomorphic-dompurify` path
    segment (`dompurify`, `dompurify/dist/purify.es.mjs`, `./node_modules/dompurify/...`), or a
    file / chunk named `purify` / `dompurify` with optional suffixes (`./purify.es-2b3c.js`)."""
    path = specifier.split("?", 1)[0].split("#", 1)[0].replace("\\", "/")
    segments = [segment.lower() for segment in path.split("/") if segment not in {"", ".", ".."}]
    if not segments:
        return False
    if any(segment in _DOMPURIFY_PACKAGE_NAMES for segment in segments):
        return True
    return _DOMPURIFY_FILE_NAME_RE.fullmatch(segments[-1]) is not None


def _module_request_value(node: Any) -> str | int | None:
    """The literal a module request names: a non-negative integer id or a non-empty string."""
    if not isinstance(node, dict) or node.get("type") != "Literal":
        return None
    value = node.get("value")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value and len(value) <= 512:
        return value
    return None


def _cap_confidence(value: Confidence, cap: Confidence | None) -> Confidence:
    if cap is None or _CONFIDENCE_ORDER.index(value) <= _CONFIDENCE_ORDER.index(cap):
        return value
    return cap


class _SinkProfile(NamedTuple):
    """Sink-specific evidence limits applied by `TaintFlowDetector._emit`.

    `probable` marks a sink whose danger is conditional (unknown element type, library-version
    dependent parsing) so the flow cannot be `confirmed`; `assumptions` names in-file identities
    the sink recognition relies on (they also force `probable`).
    """

    severity_cap: Severity | None = None
    confidence_cap: Confidence | None = None
    probable: bool = False
    assumptions: tuple[str, ...] = ()
    note: str = ""
    metadata: tuple[tuple[str, Any], ...] = ()


_JQUERY_SELECTOR_SINK_PROFILE = _SinkProfile(
    severity_cap=Severity.MEDIUM,
    confidence_cap=Confidence.LOW,
    probable=True,
    note=(
        "jQuery parses the argument as HTML only when it starts with '<' (anywhere in the string "
        "before jQuery 1.9); otherwise it is used as a selector."
    ),
    metadata=(("sink_semantics", "jquery_selector_or_html"),),
)
_UNKNOWN_ELEMENT_URL_SINK_PROFILE = _SinkProfile(
    severity_cap=Severity.MEDIUM,
    confidence_cap=Confidence.LOW,
    probable=True,
    note=(
        "The element type is not known statically: the property loads or executes the URL only "
        "for script/iframe/embed/object/link/base elements and navigates (javascript: URLs "
        "included) for a/area/form elements."
    ),
    metadata=(("sink_semantics", "element_url_property"),),
)
_REACT_SHAPE_SINK_PROFILE = _SinkProfile(
    assumptions=(_JSX_FACTORY_ASSUMPTION,),
    metadata=(("sink_evidence", "factory_shape"),),
)
_VNODE_SHAPE_SINK_PROFILE = _SinkProfile(
    assumptions=(_VNODE_FACTORY_ASSUMPTION,),
    metadata=(("sink_evidence", "factory_shape"),),
)
_VUE2_DOMPROPS_SINK_PROFILE = _SinkProfile(
    assumptions=(_VUE2_RENDER_DATA_ASSUMPTION,),
    metadata=(("sink_evidence", "render_data_shape"),),
)
_LINK_HREF_SINK_PROFILE = _SinkProfile(
    severity_cap=Severity.MEDIUM,
    note="A <link> href loads an attacker-chosen stylesheet/resource (style injection).",
    metadata=(("sink_semantics", "linked_resource_url"),),
)
# A cross-module record names the profile of its sink; the profile itself is never serialized.
_SINK_PROFILE_NAMES: dict[str, _SinkProfile] = {
    "jquery_selector": _JQUERY_SELECTOR_SINK_PROFILE,
    "link_href": _LINK_HREF_SINK_PROFILE,
    "react_shape": _REACT_SHAPE_SINK_PROFILE,
    "unknown_element_url": _UNKNOWN_ELEMENT_URL_SINK_PROFILE,
    "vnode_shape": _VNODE_SHAPE_SINK_PROFILE,
    "vue2_domprops": _VUE2_DOMPROPS_SINK_PROFILE,
}
# env key family: an exact origin guard for the message event identified by the token passed.
_ORIGIN_CHECKED_KEY = "postmessage-origin-checked"
# Keys of the MessageEvent a registered handler receives, both holding its event token: the event
# object itself (and its exact aliases), and the value of that event's own `origin` property. A
# value read through the event (`e.data`, a field of the payload, a parsed copy) carries neither,
# so a sender-supplied `origin` field is never taken for `MessageEvent.origin` (`_member_value`).
_MESSAGE_EVENT_KEY = "message_event"
_MESSAGE_ORIGIN_KEY = "message_event_origin"
# A serialized tuple origin as `MessageEvent.origin` reports it: lowercase scheme, "://", host
# with optional port, and nothing else (no path/query/fragment/userinfo). "null" never matches.
# Bounded quantifiers over disjoint character classes: linear, no backtracking blow-up.
_TRUSTED_ORIGIN_RE = re.compile(r"[a-z][a-z0-9+.\-]{0,31}://[^/?#\s\\@]{1,253}")


class _Scope:
    __slots__ = ("dynamic", "id", "parent", "names")

    def __init__(
        self,
        sid: int,
        parent: _Scope | None,
        *,
        dynamic: bool = False,
    ):
        self.id = sid
        self.parent = parent
        self.names: set[str] = set()
        self.dynamic = dynamic

    def resolve(self, name: str) -> int | None:
        s: _Scope | None = self
        while s is not None:
            if name in s.names:
                return s.id
            if s.dynamic:
                return s.id
            s = s.parent
        return None


class _ResolvedWriteTarget(NamedTuple):
    node: dict[str, Any]
    member: str
    property_value: str | int | None
    owner_value: dict[str, Any] | None
    owner_marker: dict[str, Any] | None
    heap_key: tuple[Any, ...] | None
    global_event_constructor: str
    ajax_global_name: str
    ajax_method_root: tuple[int, str] | None
    ajax_method_members: tuple[str, ...]
    xhr_global_name: str
    xhr_method_root: tuple[int, str] | None
    xhr_method: str
    owner_is_dom_target: bool
    owner_is_dom_target_allow_global: bool
    array_root: tuple[int, str] | None


class TaintFlowDetector(BaseRule):
    """Confirmed source->sink dataflow (DOM/stored XSS) via flow-sensitive intra-file taint."""

    id = "taint-flow-detector"
    name = "Dataflow Taint (DOM/stored-XSS chain) Detector"
    description = "Confirms a source->sink dataflow reaching a DOM/HTML/code sink"
    category = Category.SINK
    severity = Severity.HIGH

    # Instance state that describes one file only: every attribute `match` and the passes it runs
    # assign (scope and execution tables, the file's AST graph, results, caches). One detector
    # serves every file of its engine (`RuleEngine.register_defaults`), of a worker process or of a
    # validation run; `_forget_previous_file` removes all of it when the next `match` begins, so a
    # file this detector abstains on (a partial or regex-fallback AST, no raw AST, a context not
    # bound to the IR) never keeps the previous file's graph alive (review R4 S-1).
    _PER_FILE_STATE: tuple[str, ...] = (
        "_abrupt_frames", "_ajax_client_bindings", "_all_funcs", "_allocation_seq",
        "_analyzing", "_approx", "_break_frames", "_callable_property_names",
        "_class_constructors", "_class_getters", "_class_methods", "_class_owner_by_scope",
        "_class_setters", "_class_supers", "_collect_direct_invocations",
        "_deadline_reached", "_depth_cap_hit", "_direct_invocation_overrides",
        "_dompurify_evidence_cache", "_dynamic_with_scope_unresolved",
        "_entry_import_readers", "_env_cap_hit", "_env_work", "_env_work_limit",
        "_es_import_bindings", "_eval_ambiguous_findings", "_eval_incomplete_reasons",
        "_event_object_bindings", "_event_param_bindings", "_exception_cap_hit",
        "_exception_frames", "_execution_context_stack", "_external_entries",
        "_factory_call_bindings", "_factory_call_functions", "_findings",
        "_func_by_binding", "_func_by_name", "_func_scope", "_function_class_owner",
        "_function_scope_ids", "_global_event_write_scopes", "_import_sources",
        "_instance_getters", "_instance_methods", "_instance_setters", "_loop_cap_hit",
        "_module_import_bindings", "_module_import_reads", "_module_requests",
        "_module_state_complete", "_module_state_entry", "_module_state_names",
        "_module_state_program", "_module_state_seed", "_node_scope",
        "_opaque_module_bindings", "_parameter_bindings", "_path_conditions",
        "_path_state_seen", "_program_const_names", "_program_cursor",
        "_program_diverged_index", "_program_executed_functions", "_program_lexical_names",
        "_program_root_id", "_program_var_names", "_program_writable_names",
        "_promise_settlement_frames", "_prototype_methods", "_provenance_origins",
        "_provenance_reassignments", "_react_direct_factory_bindings",
        "_react_namespace_bindings", "_recursion_hit", "_router_hook_import_bindings",
        "_router_namespace_import_sources", "_sanitizer_function_bindings",
        "_sanitizer_namespace_bindings", "_scope_prepass_cap_hit", "_scopes", "_seen",
        "_shape_import_bindings", "_static_class_getters", "_static_class_methods",
        "_static_class_setters", "_static_intrinsic_values", "_static_string_arrays",
        "_strict_scope_ids", "_this_alias_bindings", "_var_scope_ids",
        "_vue_factory_import_bindings", "_vue_namespace_import_bindings",
        "_vue_runtime_hyperscript_bindings", "_work", "_work_cap_hit", "_work_limit",
        "_yield_frames",
    )

    def _forget_previous_file(self) -> None:
        """Start a `match` from a fresh detector's state.

        Only the names are removed: containers are never mutated, because results of the earlier
        file may still hold them, and the state of a file stays readable after its `match` until
        the next `match` begins.
        """
        state = object.__getattribute__(self, "__dict__")
        for name in TaintFlowDetector._PER_FILE_STATE:
            if name in state:
                object.__delattr__(self, name)

    def match(
        self, ir: IntermediateRepresentation, context: AnalysisContext
    ) -> Iterator[RuleResult]:
        TaintFlowDetector._forget_previous_file(self)
        analyzable = self._analyzable_ast(ir, context)
        if analyzable is None:
            return
        ast, analysis = analyzable
        module_program: _ModuleProgram | None = None
        try:
            self._reset_scope_state(analysis)
            self._build_scopes(ast)
            self._external_entries: set[int] = self._external_entry_functions(ast)
            module_prepass = self._module_prepass(ast)
            self._reset_execution_state(ast)

            # Program top-level + every function as an entry point, with explicit parameter
            # defaults evaluated but ordinary parameters untainted. This finds dormant
            # intra-function flows without turning a plain-object default into event provenance.
            # Callees are additionally re-analyzed context-sensitively at call sites.
            program_env: dict = {}
            self._run_function(
                ast,
                0,
                program_env,
                0,
                effect_env=program_env,
            )
            if module_prepass is not None:
                module_program = self._module_program(module_prepass, program_env)
            remaining_statements: list[dict] = []
            program_body = ast.get("body")
            if self._work > self._work_limit and isinstance(program_body, list):
                # The budget stopped the top level: statements it never started are degraded
                # entries (the one it stopped in had its nested functions as their own entries),
                # up to and including a statement proven to always diverge.
                reachable_end = (
                    len(program_body)
                    if self._program_diverged_index is None
                    else self._program_diverged_index + 1
                )
                remaining_statements = [
                    statement
                    for statement in program_body[self._program_cursor + 1 : reachable_end]
                    if isinstance(statement, dict)
                ]
            stable_event_env = self._stable_event_env(program_env)
            omitted_module_state = self._enter_module_state(program_env)
            if omitted_module_state:
                self._note_incomplete(
                    context,
                    "taint_module_state_binding_limit",
                    bindings_omitted=omitted_module_state,
                    max_module_state_bindings=_MAX_MODULE_STATE_BINDINGS,
                )
            self._collect_direct_invocations = False
            pending_functions: list[dict] = []
            for fnode in self._all_funcs:
                if self._work > self._work_limit:
                    pending_functions.append(fnode)
                    continue
                self._run_dormant_entry(fnode, stable_event_env)
                if self._work > self._work_limit:
                    pending_functions.append(fnode)
            primary_work = self._work
            primary_env_work = self._env_work
            primary_env_cap_hit = self._env_cap_hit
            primary_deadline_reached = self._deadline_reached
            degraded_details = (
                self._run_degraded_entries(
                    remaining_statements,
                    pending_functions,
                    stable_event_env,
                )
                if remaining_statements or pending_functions
                else None
            )
            budget_incomplete = (
                self._work_cap_hit
                or self._depth_cap_hit
                or self._exception_cap_hit
                or self._loop_cap_hit
            )
            if budget_incomplete:
                self._note_incomplete(
                    context,
                    "taint_analysis_budget_exhausted",
                    work=primary_work,
                    max_work=_MAX_WORK,
                    env_work=primary_env_work,
                    max_env_work=_MAX_ENV_WORK,
                    env_work_cap_hit=primary_env_cap_hit,
                    max_depth=_MAX_DEPTH,
                    work_cap_hit=self._work_cap_hit,
                    depth_cap_hit=self._depth_cap_hit,
                    exception_cap_hit=self._exception_cap_hit,
                    max_exception_states=_MAX_EXCEPTION_STATES,
                    loop_cap_hit=self._loop_cap_hit,
                    max_loop_iterations=_MAX_LOOP_ITERATIONS,
                    scope_prepass_cap_hit=self._scope_prepass_cap_hit,
                    max_scope_prepass_nodes=_MAX_SCOPE_PREPASS_NODES,
                    **({"deadline_reached": True} if primary_deadline_reached else {}),
                )
            if degraded_details is not None:
                # Budget exhaustion degrades to per-entry analysis instead of erasing the rest of
                # the file; the entries stay surfaced (probable) unless a bound was reached.
                self._note_incomplete(
                    context,
                    "taint_budget_degraded_entry_analysis",
                    **degraded_details,
                )
            if self._recursion_hit:
                self._note_incomplete(
                    context,
                    "taint_recursive_summary_incomplete",
                    max_call_depth=30,
                )
            for reason in sorted(self._eval_incomplete_reasons):
                # Flows behind the unresolved eval are surfaced as PROBABLE (never erased), and
                # the DOM sink indicators stay reported: a precision note, not lost coverage
                # (WORKPLAN 2.2).
                self._note_incomplete(
                    context,
                    reason,
                    max_source_chars=_MAX_DIRECT_EVAL_SOURCE_CHARS,
                    max_ast_nodes=_MAX_DIRECT_EVAL_AST_NODES,
                    coverage_preserved=True,
                )
            if self._dynamic_with_scope_unresolved:
                self._note_incomplete(
                    context,
                    "dynamic_with_scope_unresolved",
                    max_ast_nodes=_MAX_DIRECT_EVAL_AST_NODES,
                )
            if budget_incomplete or self._recursion_hit:
                self._downgrade_incomplete_findings()
            yield from self._findings
        except RecursionError:
            self._note_incomplete(context, "taint_analysis_recursion_error")
            return
        if module_program is not None:
            if self._entry_import_readers:
                module_program = module_program._replace(
                    entry_import_readers={
                        binding: tuple(readers.values())
                        for binding, readers in self._entry_import_readers.items()
                    }
                )
            # After every finding of this file was delivered: the facts are derived by separate
            # replays and can neither change nor withhold the file's own flows.
            facts = self._module_facts(ast, context, module_program)
            if facts is not None:
                context.metadata[MODULE_FACTS_METADATA_KEY] = facts

    def _analyzable_ast(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> tuple[dict, PublicStaticAnalysis] | None:
        """The AST this detector may analyze with its source binding, or None to abstain."""
        ast = ir.raw_ast or {}
        if not isinstance(ast, dict) or not ast:
            return None
        analysis = public_static_analysis(ir, context)
        if not analysis.source_binding_valid or context.file_hash != ir.file_hash:
            # The public verifier is the single source-binding authority: a budget-capped binding
            # it could still seal to this source arrives here as valid (degraded, disclosed by its
            # own event), so an invalid verdict is always a binding it refused.
            return None
        # A "confirmed" verdict asserts a COMPLETE def-use chain -- every sanitizer/kill on the
        # path was seen in source order. A degraded parse breaks that precondition and can turn a
        # neutralized flow into a FALSE source->sink: the esprima chunk-fallback
        # (_partial_parse_esprima) silently DROPS statements that fail to parse (a dropped
        # `x = "safe"` kill leaves earlier taint live to the sink), and the regex fallback has no
        # real AST at all; both also carry chunk-relative (wrong) line numbers. A false "confirmed"
        # is the worst outcome here -- fp_annotate never demotes it and the report badges it as a
        # proven vulnerability. Precision is the whole point of this detector, so ABSTAIN on a
        # degraded parse (consistent with the RecursionError abstention in `match`) rather than assert
        # an unsound confirmation. The DOM-sink INDICATOR (DomSinkDetector) still surfaces the
        # sink, unconfirmed, so the sink surface is not lost.
        #
        # Abstain ONLY on a degraded PARSE (regex/chunk fallback), i.e. when the raw AST -- this
        # detector's own input (`ir.raw_ast`) -- is incomplete/unsound. Do NOT abstain
        # merely because `ir.partial` was set by an IR-BUILD cap (DQ-C04 `_note_truncation`): that
        # truncates the IR's DERIVED node lists (identifiers/function_calls) while `ir.raw_ast` stays
        # complete, so abstaining there would suppress every SOUND confirmation in the whole file over
        # one unrelated deep construct. `ir.partial` from a real degraded parse is set (ir_builder)
        # only when these same ast flags are present, so this remains equivalent for that case.
        if ast.get("partial") or ast.get("regex_fallback"):
            return None
        return ast, analysis

    # ------------------------------------------------------------ cross-module (ES module) facts

    def _module_prepass(
        self,
        ast: dict,
    ) -> tuple[_ModuleInterface, tuple[bool, bool], dict[int, str]] | None:
        """Interface of an ES module plus the pre-pass state its replays restart from.

        None for a file without module bindings: it has no cross-module facts and pays nothing.
        """
        interface = _module_interface(ast)
        if not interface.has_bindings:
            return None
        self._module_import_bindings.update(((0, item.local), None) for item in interface.imports)
        return (
            interface,
            (self._work_cap_hit, self._depth_cap_hit),
            dict(self._callable_property_names),
        )

    def _module_program(
        self,
        module_prepass: tuple[_ModuleInterface, tuple[bool, bool], dict[int, str]],
        program_env: dict,
    ) -> _ModuleProgram:
        """Cross-module state of the program-level run that just ended in `program_env`."""
        interface, prepass_caps, callable_property_names = module_prepass
        budget_exhausted = self._work > self._work_limit
        incomplete = (
            budget_exhausted
            or self._work_cap_hit
            or self._depth_cap_hit
            or self._exception_cap_hit
            or self._loop_cap_hit
            or self._recursion_hit
        )
        # A module body that never completes normally exports nothing an importer can observe.
        completes = (
            self._program_diverged_index is None
            and _STATIC_EVAL_THROW_KEY not in program_env
            and _STATIC_EVAL_NO_NORMAL_KEY not in program_env
        )
        eval_abstention = program_env.get(_STATIC_EVAL_ABSTAIN_KEY)
        eval_assumption = (
            eval_abstention.get("assumption") if isinstance(eval_abstention, dict) else None
        )
        exports: list[dict[str, Any]] = []
        for name, local, export_line, export_column in interface.exports if completes else ():
            binding = (0, local)
            info = program_env.get(binding)
            if (
                not isinstance(info, dict)
                or info.get("label") not in _SOURCE_SEVERITY
                # A FileReader event value: only its `.result` is data.
                or info.get("reader")
            ):
                continue
            source_assumptions = info.get("provenance_assumptions")
            assumptions = [
                item
                for item in (
                    *(source_assumptions if isinstance(source_assumptions, (list, tuple)) else ()),
                    eval_assumption,
                    # The importer's sink decides whether it applies (`cross_module_flow`).
                    _SANITIZE_METHOD_ASSUMPTION
                    if isinstance(info.get(_SANITIZER_POSSIBLE_KEY), dict)
                    else None,
                )
                if isinstance(item, str)
            ]
            source_line = info.get("line")
            located = isinstance(source_line, int) and source_line > 0
            loc_prop = info.get("loc_prop")
            exports.append(
                {
                    "name": name,
                    "local": local,
                    "kind": info["label"],
                    "step": str(info.get("step", "input")),
                    # The source read; the export itself when the read has no position.
                    "source_line": source_line if located else export_line,
                    "source_column": None if located else export_column,
                    "export_line": export_line,
                    "export_column": export_column,
                    "loc_prop": loc_prop if isinstance(loc_prop, str) else None,
                    "sanitizers": sorted(str(item) for item in info.get("sanitizers") or ()),
                    # `confirmed` needs the value the importer observes to be exactly this one:
                    # a complete straight-line module body, and no assignment from a function
                    # (a live binding can change after the module body has run).
                    "approximate": bool(
                        incomplete
                        or info.get("approx")
                        or self._info_conditions(info)
                        or assumptions
                        or any(
                            execution_scope != 0
                            for execution_scope in self._provenance_reassignments.get(binding, ())
                        )
                    ),
                    "assumptions": list(dict.fromkeys(assumptions)),
                }
            )
        return _ModuleProgram(
            interface=interface,
            exports=tuple(exports),
            import_reads=frozenset(self._module_import_reads),
            budget_exhausted=budget_exhausted,
            prepass_caps=prepass_caps,
            callable_property_names=callable_property_names,
        )

    def _module_facts(
        self,
        ast: dict,
        context: AnalysisContext,
        program: _ModuleProgram,
    ) -> dict[str, Any] | None:
        """Facts of this file for the cross-module linker (`correlator.cross_module_taint`).

        Every relatively imported binding the module body read is followed by one replay of the
        program-level run in which that binding alone is a module-import value, so each import is
        analyzed exactly as the file itself analyzes a tainted variable: all other imports stay
        unknown, as they are in the file's own analysis. An external entry point the module body
        never ran (an exported function, see `_external_entry_functions`) that reads the import
        is followed too: the replay runs its entry after the module body, as the file's own
        analysis does with its module-level state (an imported binding is immutable in the
        importing module; whether the exporter's value can change is part of the export fact).
        """
        interface = program.interface
        exports = [dict(record) for record in program.exports]
        import_sinks: list[dict[str, Any]] = []
        incomplete: set[str] = set()
        eval_reasons: set[str] = set()
        if interface.truncated:
            incomplete.add("module_binding_limit")
        work_left = _MAX_WORK // _MODULE_REPLAY_BUDGET_DIVISOR
        env_work_left = _MAX_ENV_WORK // _MODULE_REPLAY_BUDGET_DIVISOR
        followed = [
            item
            for item in interface.imports
            if (0, item.local) in program.import_reads
            or (0, item.local) in program.entry_import_readers
        ]
        if followed and program.budget_exhausted:
            # The module body did not fit the full budget: no replay can cover it.
            incomplete.add("program_budget_exhausted")
            followed = []
        try:
            for item in followed:
                if work_left <= 0 or env_work_left <= 0:
                    incomplete.add("replay_budget_exhausted")
                    break
                if soft_deadline_passed():
                    # Past the work deadline's soft instant no replay starts.
                    incomplete.add("analysis_deadline")
                    break
                if len(import_sinks) >= _MAX_MODULE_RECORDS:
                    incomplete.add("record_limit")
                    break
                replay = _ModuleReplay.fork(
                    self,
                    program,
                    ast,
                    work_limit=work_left,
                    env_work_limit=env_work_left,
                    follow=item,
                )
                entries = program.entry_import_readers.get((0, item.local), ())
                replay_env = replay.run(ast)
                if entries:
                    replay.run_entries(replay_env, entries)
                work_left -= min(replay._work, replay._work_limit)
                env_work_left -= min(replay._env_work, replay._env_work_limit)
                eval_reasons.update(replay._eval_incomplete_reasons)
                if replay._unnamed_sink_profile:
                    incomplete.add("sink_profile_unsupported")
                bounded = replay.bounded
                if bounded:
                    incomplete.add(
                        "replay_budget_exhausted"
                        if replay._work > replay._work_limit
                        else "replay_bounds_reached"
                    )
                if replay._deadline_reached:
                    incomplete.add("analysis_deadline")
                records = replay.sink_records
                allowed = _MAX_MODULE_RECORDS - len(import_sinks)
                if len(records) > allowed:
                    incomplete.add("record_limit")
                for record in records[:allowed]:
                    import_sinks.append(
                        {
                            "specifier": item.specifier,
                            "imported": item.imported,
                            "local": item.local,
                            "import_line": item.line,
                            "import_column": item.column,
                            **record,
                            # A cut replay may have missed a later overwrite or sanitizer.
                            "approximate": bool(record["approximate"] or bounded),
                        }
                    )
            unlocated = [record for record in exports if record["source_column"] is None]
            if unlocated and work_left > 0 and env_work_left > 0 and soft_deadline_passed():
                # Past the work deadline's soft instant: the columns stay unresolved (0).
                incomplete.add("analysis_deadline")
            elif unlocated and work_left > 0 and env_work_left > 0:
                column_replay = _ModuleColumnReplay.fork(
                    self,
                    program,
                    ast,
                    work_limit=work_left,
                    env_work_limit=env_work_left,
                )
                replay_env = column_replay.run(ast)
                if column_replay._deadline_reached:
                    incomplete.add("analysis_deadline")
                for record in unlocated:
                    record["source_column"] = column_replay.source_column(
                        replay_env.get((0, record["local"])),
                        record["kind"],
                        record["source_line"],
                    )
        except RecursionError:
            incomplete.add("replay_recursion_error")
        for record in exports:
            if record["source_column"] is None:
                record["source_column"] = 0
        for reason in sorted(eval_reasons):
            # Same disclosure as for the file's own flows behind an unresolved eval: the sinks
            # stay recorded (probable), nothing is erased.
            self._note_incomplete(
                context,
                reason,
                max_source_chars=_MAX_DIRECT_EVAL_SOURCE_CHARS,
                max_ast_nodes=_MAX_DIRECT_EVAL_AST_NODES,
                coverage_preserved=True,
            )
        if incomplete:
            # Flows of this file are unaffected; a source->sink link to another module may be
            # missing.
            self._note_incomplete(
                context,
                "cross_module_facts_incomplete",
                limits=sorted(incomplete),
                max_work=_MAX_WORK // _MODULE_REPLAY_BUDGET_DIVISOR,
                max_env_work=_MAX_ENV_WORK // _MODULE_REPLAY_BUDGET_DIVISOR,
                max_module_bindings=_MAX_MODULE_BINDINGS,
                max_module_records=_MAX_MODULE_RECORDS,
            )
        facts: dict[str, Any] = {"version": MODULE_FACTS_VERSION}
        if exports:
            facts["exports"] = exports
            if interface.relative_specifiers:
                facts["relative_imports"] = list(interface.relative_specifiers)
        if import_sinks:
            facts["import_sinks"] = import_sinks
        if interface.indirect_exports:
            facts["indirect_exports"] = sorted(interface.indirect_exports)
        if interface.export_all:
            facts["export_all"] = True
        return facts if len(facts) > 1 else None

    @classmethod
    def cross_module_flow(
        cls,
        exported: Mapping[str, Any],
        sink: Mapping[str, Any],
        *,
        source_module: str,
        circular: bool = False,
    ) -> RuleResult | None:
        """Verdict for one exported source value reaching one sink through a relative named import.

        `exported` and `sink` are an `exports` and an `import_sinks` record of the facts `match`
        stores for the exporting and for the importing file. That file could not apply the rules
        that depend on the kind of the imported value; they are applied here, with the semantics
        the file's own analysis uses: member reads of a `location` value, string coercion,
        same-origin navigation components and the sanitizers of both files. None: no flow.
        `circular`: the exporting module imports the importing one back, so which module body
        runs first depends on the entry module; such a flow is never `confirmed`.
        """
        label = exported["kind"]
        info: dict[str, Any] = {
            "label": label,
            "line": exported["source_line"],
            "step": exported["step"],
        }
        if isinstance(exported.get("loc_prop"), str):
            info["loc_prop"] = exported["loc_prop"]
        if label == "location":
            for member in sink["member_path"]:
                # Only the URL components of a location value are data (see `_eval_member`).
                if member not in _LOCATION_DATA_PROPS:
                    return None
                info["loc_prop"] = member
        if sink["string_coerced"] and label not in _STRING_SOURCE_LABELS:
            return None
        sanitizers = {*exported["sanitizers"], *sink["sanitizers"]}
        if sanitizers:
            info["sanitizers"] = tuple(sorted(sanitizers))
        sink_label = sink["sink"]
        attr = sink["sink_attr"]
        if sink["nav_filtered"] and _nav_fp_safe(info):
            return None
        if cls._sanitizer_safe_for_sink(info, sink_label, attr):
            return None
        profile_name = sink["sink_profile"]
        profile = _SINK_PROFILE_NAMES.get(profile_name) if profile_name is not None else None
        if profile_name is not None and profile is None:
            return None
        if exported["approximate"] or sink["approximate"]:
            info["approx"] = True
        current_document_url = False
        whole_value = sink.get("value_form") == "whole"
        if (
            whole_value
            and sink_label == "$() selector"
            and not sink["member_path"]
            and _location_value_kind(
                {"label": label, "step": exported["step"], "loc_prop": exported.get("loc_prop")}
            )
            == "object"
        ):
            # `$(location)`: jQuery wraps the Location object; only a string is parsed.
            return None
        if whole_value and _is_url_value_sink(sink_label, attr):
            # The same URL-sink rule as inside one file (`_url_value_control`) for a URL that is
            # exactly the exported value, or one member of an exported Location object.
            kind = _location_value_kind(
                {"label": label, "step": exported["step"], "loc_prop": exported.get("loc_prop")}
            )
            members = sink["member_path"]
            if members:
                kind = (
                    _location_value_kind(
                        {"label": label, "step": f".{members[0]}", "loc_prop": members[0]}
                    )
                    if kind == "object" and len(members) == 1
                    else None
                )
            if kind in {"fragment", "query", "origin", "pathname", "component"}:
                return None
            current_document_url = kind in {"object", "document_url"}
        result = cls()._emit(
            {"loc": {"start": {"line": sink["sink_line"], "column": sink["sink_column"]}}},
            attr,
            sink_label,
            info,
            sink["sink_source"],
            provenance_assumptions=tuple(
                dict.fromkeys(
                    (
                        *(
                            assumption
                            for assumption in exported["assumptions"]
                            # An exported value's `.sanitize()` matters only where DOMPurify
                            # would neutralize the importer's sink.
                            if assumption != _SANITIZE_METHOD_ASSUMPTION
                            or cls._html_sanitizer_neutralizes(sink_label, attr)
                        ),
                        *sink["assumptions"],
                        *((_MODULE_ORDER_ASSUMPTION,) if circular else ()),
                    )
                )
            ),
            sink_profile=profile,
            current_document_navigation=current_document_url,
            source_module=source_module,
            module_link=(
                f"module link: export `{exported['name']}` -> import `{sink['local']}` "
                f"from \"{sink['specifier']}\""
            ),
        )
        result.tags.append("cross_module")
        result.metadata["cross_module"] = True
        return result

    def _reset_scope_state(self, analysis: PublicStaticAnalysis) -> None:
        """Empty tables of the scope pre-pass (`_build_scopes`); read-only once it has run."""
        self._static_intrinsic_values = _static_atob_values_from_analysis(analysis)
        self._scopes: list[_Scope] = []
        self._func_scope: dict[int, int] = {}
        self._node_scope: dict[int, int] = {}
        self._function_scope_ids: set[int] = {0}
        self._var_scope_ids: set[int] = {0}
        self._strict_scope_ids: set[int] = set()
        self._func_by_name: dict[str, list[dict]] = {}
        self._func_by_binding: dict[tuple[int, str], list[dict]] = {}
        self._all_funcs: list[dict] = []
        self._class_methods: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._class_getters: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._class_setters: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._class_constructors: dict[tuple[int, str], list[dict]] = {}
        self._static_class_methods: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._static_class_getters: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._static_class_setters: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._function_class_owner: dict[int, tuple[tuple[int, str], bool]] = {}
        self._class_owner_by_scope: dict[int, tuple[tuple[int, str], bool]] = {}
        self._class_supers: dict[tuple[int, str], tuple[int, str]] = {}
        self._callable_property_names: dict[int, str] = {}
        self._work_cap_hit = False
        self._scope_prepass_cap_hit = False
        self._depth_cap_hit = False
        self._dynamic_with_scope_unresolved = False
        # Bindings destructured from an event-handler param as `target`/`currentTarget`
        # (`({target}) => target.value`) -> keyed (scope_id, local_name); a DOM-input root.
        self._event_param_bindings: set[tuple[int, str]] = set()
        self._event_object_bindings: set[tuple[int, str]] = set()
        self._react_direct_factory_bindings: set[tuple[int, str]] = set()
        self._react_namespace_bindings: set[tuple[int, str]] = set()
        self._ajax_client_bindings: dict[tuple[int, str], str] = {}
        self._sanitizer_function_bindings: set[tuple[int, str]] = set()
        self._sanitizer_namespace_bindings: set[tuple[int, str]] = set()
        self._provenance_origins: dict[
            tuple[int, str],
            dict[int, list[_SourcePosition]],
        ] = {}
        self._provenance_reassignments: dict[
            tuple[int, str],
            dict[int, list[_SourcePosition]],
        ] = {}
        self._global_event_write_scopes: dict[int, set[str]] = {}
        # Program-level declarations split by whether they create global-object properties
        # (`var`/function declarations in a classic script) or lexical bindings (`let`,
        # `const`, `class`, imports). Only the former can replace a browser global such as
        # `window.name`.
        self._program_var_names: set[str] = set()
        self._program_lexical_names: set[str] = set()
        # Program-level `const` declarations (their value never changes after the initializer)
        # and the other program-level variable declarations (`var`, `let`, `using`).
        self._program_const_names: set[str] = set()
        self._program_writable_names: set[str] = set()
        # Ids of the functions external code can call by contract (`_external_entry_functions`).
        self._external_entries = set()
        # `_module_state_readable_names` of this file's AST by node id: computed once, shared with
        # the file's import replays (they copy this state).
        self._module_state_names: dict[int, tuple[dict, frozenset[str] | None]] = {}
        # Bindings of ES `import` declarations: hoisted, initialized before any code of the module
        # runs and read-only to it (an assignment throws), so they hold their imported value at
        # every use, in every function (`_provenance_binding_active`, `_external_import_root`).
        self._es_import_bindings: set[tuple[int, str]] = set()
        # The subset from modules other than React's and Vue's own (`_external_import_root`).
        self._shape_import_bindings: set[tuple[int, str]] = set()
        # R3-08 (`_bundler_sanitize_identity`): the specifier of every ES import binding, the module
        # request a single-definition binding holds (`n(7856)`, `require("./purify.js")`, followed
        # over aliases such as `o = n.n(r)`), single-definition bindings holding the result of a
        # call of a named function (`const purify = createDOMPurify()`), and a cache of the
        # in-file webpack module factories and of DOMPurify signature scans (shared with the
        # file's import replays, which copy this state). `_factory_call_functions`: the same for an
        # inline function called in place (`var pi = function t() {...}()`, an inlined DOMPurify).
        self._import_sources: dict[tuple[int, str], str] = {}
        self._module_requests: dict[tuple[int, str], str | int] = {}
        self._factory_call_bindings: dict[tuple[int, str], tuple[str, int]] = {}
        self._factory_call_functions: dict[tuple[int, str], dict] = {}
        self._dompurify_evidence_cache: dict[Any, Any] = {}
        # Function parameters (caller-supplied, never typed by themselves) and single-
        # definition bindings whose value only a module registry outside this file determines
        # (`var r = n(85893)`, `o = n.n(r)`): see `_compute_declarator_facts`.
        self._parameter_bindings: set[tuple[int, str]] = set()
        self._opaque_module_bindings: set[tuple[int, str]] = set()
        self._this_alias_bindings: set[tuple[int, str]] = set()
        self._static_string_arrays: dict[tuple[int, str], frozenset[str]] = {}
        # Exact framework imports (import bindings are immutable, so no temporal provenance
        # is needed): Vue virtual-node factories and router hooks.
        self._vue_factory_import_bindings: set[tuple[int, str]] = set()
        self._vue_namespace_import_bindings: set[tuple[int, str]] = set()
        # `h` imported next to Vue-only runtime helpers from a module that is not named `vue`
        # (a hashed runtime chunk): Vue's hyperscript by co-import evidence, never typed.
        self._vue_runtime_hyperscript_bindings: set[tuple[int, str]] = set()
        self._router_hook_import_bindings: dict[tuple[int, str], str] = {}
        self._router_namespace_import_sources: dict[tuple[int, str], str] = {}
        # Relatively imported named bindings (cross-module facts): binding -> the module-import
        # value an import replay follows, None in the file's own analysis.
        self._module_import_bindings: dict[tuple[int, str], dict[str, Any] | None] = {}

    def _reset_execution_state(
        self,
        ast: dict,
        *,
        work_limit: int | None = None,
        env_work_limit: int | None = None,
    ) -> None:
        """Fresh evaluation state for one analysis of `ast` over the pre-pass tables.

        The budgets default to the module limits read at call time.
        """
        self._prototype_methods: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._instance_methods: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._instance_getters: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._instance_setters: dict[tuple[int, str], dict[str, list[dict]]] = {}
        self._exception_cap_hit = False
        self._loop_cap_hit = False
        self._recursion_hit = False
        self._allocation_seq = 0
        self._eval_incomplete_reasons: set[str] = set()
        self._module_import_reads: set[tuple[int, str]] = set()
        # Each direct synchronous local call records the source position at which its caller
        # entered the callee. Provenance in an enclosing execution scope must be evaluated at
        # that call position, never at the callee body's lexical line. An empty context is
        # intentional for independently analyzed/dormant functions: without a known call,
        # enclosing import/require/global state is not strong enough for a confirmed flow.
        self._execution_context_stack: list[dict[int, _SourcePosition]] = [{}]

        self._findings: list[RuleResult] = []
        self._seen: set[tuple] = set()
        # Flow keys recorded only under eval ambiguity -> index in `_findings`, so that an
        # eval-free derivation of the same flow can supersede the probable record.
        self._eval_ambiguous_findings: dict[tuple, int] = {}
        self._analyzing: set[int] = set()
        self._exception_frames: list[list[dict]] = []
        self._break_frames: list[list[dict]] = []
        self._abrupt_frames: list[list[_AbruptState] | None] = []
        self._path_conditions: list[dict[_PathAtom, bool]] = []
        self._path_state_seen = False
        self._promise_settlement_frames: list[
            list[tuple[str, dict | None, dict[_PathAtom, bool]]]
        ] = []
        self._yield_frames: list[list[dict | None]] = []
        self._work = 0
        # Step and O(env) budgets of the entry currently analyzed (the whole primary pass, then
        # each degraded entry); see _MAX_ENV_WORK / _run_degraded_entries.
        self._work_limit = _MAX_WORK if work_limit is None else work_limit
        self._env_work = 0
        self._env_work_limit = _MAX_ENV_WORK if env_work_limit is None else env_work_limit
        self._env_cap_hit = False
        # Set once the work deadline's soft instant stopped this analysis; see `_deadline_cut`.
        self._deadline_reached = False
        # Index of the last top-level statement the primary pass started within budget.
        self._program_root_id = id(ast)
        self._program_cursor = -1
        self._program_diverged_index: int | None = None
        self._collect_direct_invocations = True
        # Functions whose body the program-level run executed (called, run as a callback or
        # run inside such a call): they are never seeded with the completed module state.
        self._program_executed_functions: set[int] = set()
        # See `_enter_module_state`; set once the program-level run has ended.
        self._module_state_complete = False
        self._module_state_seed: dict[tuple[int, str], dict[str, Any]] = {}
        # The program whose function / class bodies bound what that state may hold.
        self._module_state_program = ast
        # The function whose module-state entry is running, and the relatively imported bindings
        # such entries read -> the reading functions (by id, in analysis order).
        self._module_state_entry: dict | None = None
        self._entry_import_readers: dict[tuple[int, str], dict[int, dict]] = {}
        self._direct_invocation_overrides: dict[
            int,
            list[frozenset[int]],
        ] = {}
        # >0 while executing a construct the intra-file evaluator cannot model soundly (loop
        # body: first-iteration order / backedges / multi-iteration are approximated). A sink
        # recorded while this is set is `probable`, never `confirmed` (DQ-C03 / INV-05).
        self._approx = 0

    @staticmethod
    def _stable_event_env(program_env: dict) -> dict:
        """Event-constructor state of a completed program run that every entry starts from."""
        return {
            key: dict(value)
            for key, value in program_env.items()
            if isinstance(value, dict)
            and (
                value.get("label") == _EVENT_CONSTRUCTOR_REF
                or (
                    isinstance(key, tuple)
                    and len(key) == 2
                    and key[0] == "web-global-event-constructor"
                )
            )
        }

    def _external_entry_functions(self, ast: dict) -> set[int]:
        """Functions that code outside this file can call by contract, as node ids.

        These are the functions the module declares for external use: exported functions (ES
        `export` forms, CommonJS `module.exports` / `exports.x`), methods and function-valued
        properties of an exported class or object literal, functions stored directly on a
        browser global host (`window.x = function () {}`), and -- in a classic script, where they
        become globals -- top-level function declarations. A function value that only lives in a
        local binding, is handed to another function as a callback, or is returned from a call is
        not one: whether anything ever runs it is not stated by this file, and the analysis keeps
        treating such closures as it did before (no flow from enclosing state).
        """
        body = ast.get("body") if isinstance(ast, dict) else None
        if not isinstance(body, list):
            return set()
        module = any(
            isinstance(statement, dict)
            and statement.get("type")
            in {
                "ExportAllDeclaration",
                "ExportDefaultDeclaration",
                "ExportNamedDeclaration",
                "ImportDeclaration",
            }
            for statement in body
        )
        program_scope = self._scopes[0]
        # Top-level declarations by name, for `export {x}` / `export default x` / `exports.x = x`.
        declared: dict[str, list[Any]] = {}
        exported: list[Any] = []
        exported_names: list[str] = []

        def note_declaration(node: Any) -> list[Any]:
            if not isinstance(node, dict):
                return []
            node_type = node.get("type")
            if node_type in {"FunctionDeclaration", "ClassDeclaration"}:
                name = (node.get("id") or {}).get("name")
                if isinstance(name, str):
                    declared.setdefault(name, []).append(node)
                return [node]
            if node_type == "VariableDeclaration":
                values = []
                for declarator in node.get("declarations") or []:
                    if not isinstance(declarator, dict):
                        continue
                    name = (declarator.get("id") or {}).get("name")
                    init = declarator.get("init")
                    if isinstance(name, str) and isinstance(init, dict):
                        declared.setdefault(name, []).append(init)
                        values.append(init)
                return values
            return []

        def external_value(node: Any) -> None:
            if isinstance(node, dict) and node.get("type") == "Identifier":
                name = node.get("name")
                if isinstance(name, str):
                    exported_names.append(name)
            else:
                exported.append(node)

        for statement in body:
            if not isinstance(statement, dict):
                continue
            statement_type = statement.get("type")
            if statement_type == "FunctionDeclaration" and not module:
                exported.append(statement)
            if statement_type == "ExportNamedDeclaration":
                exported.extend(note_declaration(statement.get("declaration")))
                if statement.get("source") is None:
                    for specifier in statement.get("specifiers") or []:
                        local = specifier.get("local") if isinstance(specifier, dict) else None
                        external_value(local)
                continue
            if statement_type == "ExportDefaultDeclaration":
                declaration = statement.get("declaration")
                note_declaration(declaration)
                external_value(declaration)
                continue
            note_declaration(statement)
            expression = (
                statement.get("expression") if statement_type == "ExpressionStatement" else None
            )
            if not (
                isinstance(expression, dict)
                and expression.get("type") == "AssignmentExpression"
                and expression.get("operator") == "="
            ):
                continue
            target = expression.get("left")
            root = target
            while isinstance(root, dict) and root.get("type") == "MemberExpression":
                root = root.get("object")
            root_name = (
                root.get("name")
                if isinstance(root, dict) and root.get("type") == "Identifier"
                else None
            )
            if (
                isinstance(target, dict)
                and target.get("type") == "MemberExpression"
                and isinstance(root_name, str)
                and (
                    root_name in _LOCATION_GLOBAL_HOSTS
                    or root_name in {"module", "exports"}
                )
                and self._global_identifier(root_name, program_scope)
            ):
                external_value(expression.get("right"))

        for name in exported_names:
            exported.extend(declared.get(name, ()))
        entries: set[int] = set()
        pending = [(node, 0) for node in exported]
        while pending:
            node, depth = pending.pop()
            if not isinstance(node, dict) or depth > _MAX_ENTRY_VALUE_DEPTH:
                continue
            node_type = node.get("type")
            if node_type in {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}:
                entries.add(id(node))
            elif node_type in {"ClassDeclaration", "ClassExpression"}:
                for member in (node.get("body") or {}).get("body") or []:
                    if isinstance(member, dict):
                        pending.append((member.get("value"), depth + 1))
            elif node_type == "ObjectExpression":
                for prop in node.get("properties") or []:
                    if isinstance(prop, dict) and prop.get("type") == "Property":
                        pending.append((prop.get("value"), depth + 1))
        return entries

    def _enter_module_state(self, program_env: dict) -> int:
        """Prepare the module-level state for the external entry points the module body never ran.

        Called once, right after the program-level run, whose final env is `program_env`. An
        external entry point (`_external_entry_functions`) that the module body neither called nor
        registered (directly, as a callback, or inside any call the run analyzed) runs only when
        code outside that run invokes it: after the module body has completed, i.e. with the
        module-level values `program_env` holds. Only a complete run qualifies; a cut, diverging
        or throwing module body leaves that state unknown, and such entries keep starting from an
        empty enclosing env.

        A `const` binding cannot change after its initializer, so a sink reached straight-line
        from it is as proven as one reached from a direct source read in the function. Any other
        module-level binding can be rewritten later (by another call, or by another script for
        a global), so its value carries `_MODULE_STATE_ASSUMPTION` and its flows are probable.
        Proven negatives stay negative: a value the module body overwrote or sanitized is no
        source value here, and a parameter or local of the same name is a different binding.

        Only what such a run can read is seeded: nothing when no external entry point is left for
        after the module body, otherwise the source-holding bindings whose name a function or
        class body references (`_module_state_readable_names`). Returns how many of those
        `_MAX_MODULE_STATE_BINDINGS` left out; a binding no entry run can read is never counted.
        """
        self._module_state_seed = {}
        self._module_state_complete = not (
            self._work > self._work_limit
            or self._work_cap_hit
            or self._depth_cap_hit
            or self._exception_cap_hit
            or self._loop_cap_hit
            or self._recursion_hit
            or self._program_diverged_index is not None
            or _STATIC_EVAL_THROW_KEY in program_env
            or _STATIC_EVAL_NO_NORMAL_KEY in program_env
        )
        if not self._module_state_complete:
            return 0
        if self._external_entries <= self._program_executed_functions:
            # Every external entry point already ran inside the module body (or there is none):
            # `_run_dormant_entry` seeds no function, so nothing reads the module state.
            return 0
        candidates = [
            (binding, info)
            for binding, info in program_env.items()
            if isinstance(binding, tuple)
            and len(binding) == 2
            and binding[0] == 0
            and isinstance(binding[1], str)
            and isinstance(info, dict)
            and info.get("label") in _SOURCE_SEVERITY
        ]
        if not candidates:
            return 0
        program = self._module_state_program
        known = self._module_state_names.get(id(program))
        if known is None or known[0] is not program:
            known = (program, self._module_state_readable_names(program))
            self._module_state_names[id(program)] = known
        readable = known[1]
        eval_abstention = program_env.get(_STATIC_EVAL_ABSTAIN_KEY)
        eval_assumption = (
            eval_abstention.get("assumption") if isinstance(eval_abstention, dict) else None
        )
        eval_reason = eval_abstention.get("reason") if isinstance(eval_abstention, dict) else None
        omitted = 0
        for binding, info in candidates:
            if readable is not None and binding[1] not in readable:
                continue
            if len(self._module_state_seed) >= _MAX_MODULE_STATE_BINDINGS:
                omitted += 1
                continue
            source_assumptions = info.get("provenance_assumptions")
            assumptions = [
                item
                for item in (
                    *(source_assumptions if isinstance(source_assumptions, (list, tuple)) else ()),
                    eval_assumption,
                    None
                    if binding[1] in self._program_const_names
                    and binding[1] not in self._program_writable_names
                    else _MODULE_STATE_ASSUMPTION,
                )
                if isinstance(item, str)
            ]
            seeded = dict(info)
            if assumptions:
                seeded["provenance_assumptions"] = list(dict.fromkeys(assumptions))
            if isinstance(eval_reason, str):
                # A flow from this value is disclosed like one behind the eval itself (`_record`).
                seeded[_MODULE_STATE_EVAL_REASON_KEY] = eval_reason
            self._module_state_seed[binding] = seeded
        return omitted

    @staticmethod
    def _module_state_readable_names(program: Any) -> frozenset[str] | None:
        """Names through which the run of an external entry point can read module-level state,
        or None when that set is not bounded by the file's identifiers.

        Such a run reads the module scope only by evaluating an identifier: in the entry's own
        body and nested closures, in an in-file function or method the analysis follows from it
        (`g()`, `new A().m()`), or in a field initializer of a class it constructs. All of these
        lie inside a function or class body; code outside every such body is the module body,
        which has completed before the entry runs, so a binding it alone references is never
        read by an entry. A non-computed member property or property / method / field key names
        a property, not a binding. An `eval` reference inside a body can read a binding by a
        name no identifier spells: then every name counts. One pass over the file's AST.
        """
        names: set[str] = set()
        stack: list[tuple[Any, bool]] = [(program, False)]
        while stack:
            node, deferred = stack.pop()
            if not isinstance(node, dict):
                continue
            node_type = node.get("type")
            if deferred and node_type in {"Identifier", "JSXIdentifier"}:
                name = node.get("name")
                if name == "eval":
                    return None
                if isinstance(name, str):
                    names.add(name)
                continue
            deferred = deferred or node_type in _MODULE_STATE_DEFERRED_BODIES
            property_key = (
                _MODULE_STATE_PROPERTY_NAME_KEYS.get(node_type)
                if isinstance(node_type, str)
                and not node.get("computed")
                and not node.get("shorthand")
                else None
            )
            for key, value in node.items():
                if key in ("loc", "range", "raw") or key == property_key:
                    continue
                if isinstance(value, dict):
                    stack.append((value, deferred))
                elif isinstance(value, list):
                    stack.extend((item, deferred) for item in value if isinstance(item, dict))
        return frozenset(names)

    def _run_dormant_entry(self, fnode: dict, stable_event_env: dict) -> None:
        """Analyze one function as an independent entry: explicit parameter defaults are
        evaluated, ordinary parameters stay untainted. The enclosing state is unknown, except
        for an external entry point (`_external_entry_functions`) the module body never ran: it
        starts from the completed module-level state (`_enter_module_state`)."""
        function_scope = self._scopes[self._func_scope[id(fnode)]]
        seed: dict = {key: dict(value) for key, value in stable_event_env.items()}
        module_state_entry = (
            self._module_state_complete
            and id(fnode) in self._external_entries
            and id(fnode) not in self._program_executed_functions
        )
        if module_state_entry and self._module_state_seed:
            self._charge_env_work(len(self._module_state_seed))
            for binding, value in self._module_state_seed.items():
                seed[binding] = dict(value)
        enclosing_scope = function_scope.parent
        while enclosing_scope is not None:
            if enclosing_scope.id != 0:
                for event_name in self._global_event_write_scopes.get(
                    enclosing_scope.id,
                    (),
                ):
                    seed[self._event_constructor_slot(event_name)] = {
                        "label": _CLEAN_VALUE,
                        "line": 0,
                    }
            enclosing_scope = enclosing_scope.parent
        invocation_overrides = self._direct_invocation_overrides.get(
            id(fnode),
            [],
        )
        for parameter_index, param in enumerate(fnode.get("params") or []):
            if not isinstance(param, dict):
                continue
            if invocation_overrides and param.get("type") != "AssignmentPattern":
                for parameter_name in self._pattern_names(param):
                    seed[
                        self._binding(
                            parameter_name,
                            function_scope,
                        )
                    ] = {
                        "label": _CLEAN_VALUE,
                        "line": _line_of(param),
                    }
                continue
            definitely_overridden = bool(invocation_overrides) and all(
                parameter_index in overrides for overrides in invocation_overrides
            )
            if definitely_overridden:
                for parameter_name in self._pattern_names(param):
                    seed[
                        self._binding(
                            parameter_name,
                            function_scope,
                        )
                    ] = {
                        "label": _CLEAN_VALUE,
                        "line": _line_of(param),
                    }
                continue
            if param.get("type") == "AssignmentPattern":
                self._assign_destructure(
                    param,
                    None,
                    function_scope,
                    seed,
                    0,
                )
                default = param.get("right")
                if not (
                    isinstance(default, dict)
                    and default.get("type") in {"ObjectExpression", "ArrayExpression"}
                ):
                    for parameter_name in self._pattern_names(param.get("left")):
                        binding = self._binding(
                            parameter_name,
                            function_scope,
                        )
                        marker = seed.get(binding)
                        if not (
                            isinstance(marker, dict)
                            and marker.get("label")
                            in {
                                _OBJECT_REF,
                                _CONST_VALUE,
                                _CLEAN_VALUE,
                            }
                        ):
                            seed[binding] = {
                                "label": _CLEAN_VALUE,
                                "line": _line_of(default),
                            }
        previous_entry = self._module_state_entry
        self._module_state_entry = fnode if module_state_entry else None
        try:
            self._run_function(fnode, function_scope.id, seed, 0)
        finally:
            self._module_state_entry = previous_entry

    def _run_degraded_entries(
        self,
        remaining_statements: list[dict],
        pending_functions: list[dict],
        stable_event_env: dict,
    ) -> dict[str, Any]:
        """Re-analyze, entry by entry, everything an exhausted budget cut or never reached.

        The unstarted top-level statements run in order in one shared env (program semantics,
        stopping after a statement that always diverges), each statement with its own fresh step
        and env budget; then every pending dormant function runs as its own entry with an empty
        enclosing env and a fresh budget. Together they spend at most one more full step budget
        and one more full env budget. Flows found here are recorded normally and, like
        everything after a budget hit, end up probable.
        """
        entry_work_limit = max(1, _MAX_WORK // _DEGRADED_ENTRY_BUDGET_DIVISOR)
        entry_env_work_limit = max(1, _MAX_ENV_WORK // _DEGRADED_ENTRY_BUDGET_DIVISOR)
        total_work_limit = _MAX_WORK
        total_env_work_limit = _MAX_ENV_WORK
        spent = env_spent = analyzed = truncated = skipped = unreachable = 0
        recursion_limited = 0

        def start_entry() -> bool:
            nonlocal skipped
            available = total_work_limit - spent
            env_available = total_env_work_limit - env_spent
            if available <= 0 or env_available <= 0:
                skipped += 1
                return False
            if self._deadline_reached or soft_deadline_passed():
                # Past the work deadline's soft instant no entry starts: the entry stays
                # pending, counted as skipped (coverage is not preserved).
                self._deadline_reached = True
                skipped += 1
                return False
            self._work = 0
            self._work_limit = min(entry_work_limit, available)
            self._env_work = 0
            self._env_work_limit = min(entry_env_work_limit, env_available)
            return True

        def contain_recursion() -> None:
            # One pathological entry must not abort the whole analysis and with it every
            # finding of the primary pass: every frame stack is unwound by its own finally
            # block, so the entry just ends truncated.
            nonlocal recursion_limited
            recursion_limited += 1
            self._work = self._work_limit + 1

        def finish_entry() -> None:
            nonlocal spent, env_spent, analyzed, truncated
            analyzed += 1
            if self._work > self._work_limit:
                truncated += 1
            spent += min(self._work, self._work_limit)
            env_spent += min(self._env_work, self._env_work_limit)

        if remaining_statements:
            program_scope = self._scopes[0]
            program_env: dict = {}
            self._analyzing.add(0)
            self._abrupt_frames.append(None)
            try:
                for index, statement in enumerate(remaining_statements):
                    if not start_entry():
                        continue
                    try:
                        self._exec(statement, program_scope, program_env, 0)
                    except RecursionError:
                        contain_recursion()
                    finish_entry()
                    if self._always_diverges_in_env(statement, program_scope, program_env):
                        unreachable = len(remaining_statements) - index - 1
                        break
            finally:
                self._abrupt_frames.pop()
                self._analyzing.discard(0)
        for fnode in pending_functions:
            if not start_entry():
                continue
            try:
                self._run_dormant_entry(fnode, stable_event_env)
            except RecursionError:
                contain_recursion()
            finish_entry()
        details: dict[str, Any] = {
            "entries_pending": len(remaining_statements) + len(pending_functions),
            "entries_analyzed": analyzed,
            "entries_truncated": truncated,
            "entries_skipped": skipped,
            "entries_unreachable": unreachable,
            "entries_recursion_limited": recursion_limited,
            "max_entry_work": entry_work_limit,
            "max_entry_env_work": entry_env_work_limit,
            "max_total_work": total_work_limit,
            "max_total_env_work": total_env_work_limit,
            "coverage_preserved": truncated == 0 and skipped == 0,
        }
        if self._deadline_reached:
            details["deadline_reached"] = True
        return details

    def _charge_env_work(self, entries: int) -> None:
        """Charge one O(env) loop; exhausting the env budget stops the current entry."""
        previous = self._env_work
        self._env_work = previous + entries
        if self._env_work > self._env_work_limit and self._work <= self._work_limit:
            self._env_cap_hit = True
            self._work_cap_hit = True
            self._work = self._work_limit + 1
        elif (
            self._env_work >> _ENV_DEADLINE_SHIFT != previous >> _ENV_DEADLINE_SHIFT
            and self._work <= self._work_limit
        ):
            self._deadline_cut()

    def _deadline_cut(self) -> bool:
        """Stop the current entry through the step cap once the soft instant has passed.

        The work deadline (core.analysis_deadline) degrades the analysis exactly as an exhausted
        step budget does; `_deadline_reached` names the cause in the budget events.
        """
        if not soft_deadline_passed():
            return False
        self._deadline_reached = True
        self._work_cap_hit = True
        self._work = self._work_limit + 1
        return True

    @staticmethod
    def _note_incomplete(context: AnalysisContext, reason: str, **details: Any) -> None:
        event = {
            "component": "taint_detector",
            "reason": reason,
            "partial_results": True,
            **details,
        }
        events = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(events, list) and event not in events:
            events.append(event)

    def _downgrade_incomplete_findings(self) -> None:
        for finding in self._findings:
            finding.metadata = {
                **finding.metadata,
                "confirmed": False,
                "evidence": "probable",
                "analysis_incomplete": True,
            }
            finding.description = finding.description.replace(
                "CONFIRMED dataflow:", "PROBABLE dataflow:", 1
            )
            if finding.confidence == Confidence.HIGH:
                finding.confidence = Confidence.MEDIUM

    # ------------------------------------------------------------ scope pre-pass

    @staticmethod
    def _exact_with_property_names(node: Any) -> set[str] | None:
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            return None
        names: set[str] = set()
        for prop in node.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return None
            key = prop.get("key")
            if not isinstance(key, dict):
                return None
            name: str | None
            if prop.get("computed"):
                value = key.get("value") if key.get("type") == "Literal" else None
                if not isinstance(value, (str, int, float)) or isinstance(value, bool):
                    return None
                name = str(value)
            elif key.get("type") == "Identifier":
                name = key.get("name")
            elif key.get("type") == "Literal":
                value = key.get("value")
                name = (
                    str(value)
                    if isinstance(value, (str, int, float)) and not isinstance(value, bool)
                    else None
                )
            else:
                return None
            if not isinstance(name, str) or not name or name == "__proto__":
                return None
            names.add(name)
        return names

    def _register_class_members(self, node: dict, binding: tuple[int, str]) -> None:
        tables: dict[str, dict[str, list[dict]]] = {
            "method": {},
            "get": {},
            "set": {},
            "static-method": {},
            "static-get": {},
            "static-set": {},
        }
        constructors: list[dict] = []
        for method in (node.get("body") or {}).get("body", []) or []:
            if not isinstance(method, dict) or method.get("computed"):
                continue
            key = method.get("key") or {}
            name = key.get("name") or key.get("value")
            value = method.get("value")
            if not isinstance(name, str) or not isinstance(value, dict):
                continue
            self._function_class_owner.setdefault(id(value), (binding, bool(method.get("static"))))
            self._callable_property_names[id(value)] = name
            kind = method.get("kind") or "method"
            if not method.get("static") and kind == "constructor":
                constructors.append(value)
                continue
            table_name = f"static-{kind}" if method.get("static") else kind
            table = tables.get(table_name)
            if table is not None:
                table.setdefault(name.lower(), []).append(value)
        destinations = (
            (tables["method"], self._class_methods),
            (tables["get"], self._class_getters),
            (tables["set"], self._class_setters),
            (tables["static-method"], self._static_class_methods),
            (tables["static-get"], self._static_class_getters),
            (tables["static-set"], self._static_class_setters),
        )
        for table, destination in destinations:
            if table:
                destination[binding] = table
        if constructors:
            self._class_constructors[binding] = constructors

    def _build_scopes(self, ast: dict) -> None:
        self._scopes.append(_Scope(0, None))
        program_body = ast.get("body") if isinstance(ast, dict) else None
        if self._has_use_strict(ast) or bool(
            isinstance(program_body, list)
            and any(
                isinstance(statement, dict)
                and statement.get("type")
                in {
                    "ExportAllDeclaration",
                    "ExportDefaultDeclaration",
                    "ExportNamedDeclaration",
                    "ImportDeclaration",
                }
                for statement in program_body
            )
        ):
            self._strict_scope_ids.add(0)
        stack = [(ast, self._scopes[0])]
        function_body_var_scopes: dict[int, _Scope] = {}
        class_supers: list[tuple[tuple[int, str], int, str]] = []
        provenance_reassignments: list[dict] = []
        require_provenance_nodes: list[tuple[dict, int]] = []
        n = 0
        while stack:
            node, scope = stack.pop()
            n += 1
            if n > _MAX_SCOPE_PREPASS_NODES:
                self._work_cap_hit = True
                self._scope_prepass_cap_hit = True
                break
            if not n & _DEADLINE_SAMPLE_MASK:
                deadline_checkpoint()
            if not isinstance(node, dict):
                continue
            t = node.get("type")
            child = scope
            if t in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
                child = _Scope(len(self._scopes), scope)
                self._scopes.append(child)
                self._function_scope_ids.add(child.id)
                self._var_scope_ids.add(child.id)
                if (
                    self._scope_is_strict(scope)
                    or id(node) in self._function_class_owner
                    or self._has_use_strict(node.get("body"))
                ):
                    self._strict_scope_ids.add(child.id)
                self._func_scope[id(node)] = child.id
                self._all_funcs.append(node)
                params = node.get("params", []) or []
                if any(
                    not isinstance(param, dict) or param.get("type") != "Identifier"
                    for param in params
                ):
                    body = node.get("body")
                    if isinstance(body, dict) and body.get("type") == "BlockStatement":
                        body_var_scope = _Scope(len(self._scopes), child)
                        self._scopes.append(body_var_scope)
                        self._var_scope_ids.add(body_var_scope.id)
                        function_body_var_scopes[id(body)] = body_var_scope
                for p in node.get("params", []) or []:
                    for nm in self._pattern_names(p):
                        child.names.add(nm)
                        self._parameter_bindings.add((child.id, nm))
                    for nm in self._event_target_bindings(p):
                        self._event_param_bindings.add((child.id, nm))
                    event_param = p
                    while (
                        isinstance(event_param, dict)
                        and event_param.get("type") == "AssignmentPattern"
                    ):
                        event_param = event_param.get("left")
                    if (
                        isinstance(event_param, dict)
                        and event_param.get("type") == "Identifier"
                        and (event_param.get("name") or "").lower() in _EVENT_NAMES
                    ):
                        self._event_object_bindings.add((child.id, event_param["name"]))
                if t != "ArrowFunctionExpression":
                    child.names.add("this")
                fid = node.get("id")
                if isinstance(fid, dict) and fid.get("name"):
                    function_name_scope = child if t == "FunctionExpression" else scope
                    function_name_scope.names.add(fid["name"])
                    if t == "FunctionDeclaration" and function_name_scope.id == 0:
                        self._program_var_names.add(fid["name"])
                    self._func_by_name.setdefault(fid["name"].lower(), []).append(node)
                    self._func_by_binding.setdefault(
                        (function_name_scope.id, fid["name"]),
                        [],
                    ).append(node)
            elif t == "WithStatement":
                with_names = self._exact_with_property_names(node.get("object"))
                child = _Scope(
                    len(self._scopes),
                    scope,
                    dynamic=with_names is None,
                )
                if with_names is None:
                    self._dynamic_with_scope_unresolved = True
                else:
                    child.names.update(with_names)
                self._scopes.append(child)
            elif t == "StaticBlock":
                child = _Scope(len(self._scopes), scope)
                self._scopes.append(child)
                self._function_scope_ids.add(child.id)
                self._var_scope_ids.add(child.id)
                self._strict_scope_ids.add(child.id)
            elif t in (
                "BlockStatement",
                "CatchClause",
                "SwitchStatement",
                "ForStatement",
                "ForInStatement",
                "ForOfStatement",
            ):
                precreated_body_scope = function_body_var_scopes.get(id(node))
                if precreated_body_scope is not None:
                    child = precreated_body_scope
                else:
                    child = _Scope(len(self._scopes), scope)
                    self._scopes.append(child)
                if t == "CatchClause":
                    for nm in self._pattern_names(node.get("param")):
                        child.names.add(nm)
            elif t in {"ClassDeclaration", "ClassExpression"}:
                child = _Scope(len(self._scopes), scope)
                self._scopes.append(child)
                self._strict_scope_ids.add(child.id)
                class_id = node.get("id") or {}
                class_name = class_id.get("name")
                if isinstance(class_name, str) and class_name:
                    child.names.add(class_name)

            self._node_scope[id(node)] = child.id

            if t == "VariableDeclaration":
                lexical_declaration = node.get("kind") in ("let", "const", "using")
                target = child if lexical_declaration else self._nearest_var_scope(child)
                program_names = (
                    self._program_lexical_names if lexical_declaration else self._program_var_names
                )
                program_kind_names = (
                    self._program_const_names
                    if node.get("kind") == "const"
                    else self._program_writable_names
                )
                for decl in node.get("declarations", []) or []:
                    for nm in self._pattern_names(decl.get("id")):
                        target.names.add(nm)
                        if target.id == 0:
                            program_names.add(nm)
                            program_kind_names.add(nm)
            elif t == "ImportDeclaration":
                source_node = node.get("source") or {}
                source = (
                    source_node.get("value")
                    if isinstance(source_node, dict) and isinstance(source_node.get("value"), str)
                    else ""
                )
                react_source = source in {
                    "react",
                    "react/jsx-dev-runtime",
                    "react/jsx-runtime",
                }
                ajax_source = source if source in {"axios", "jquery"} else ""
                sanitizer_source = source == "dompurify"
                if source not in _VUE_SOURCES:
                    self._vue_runtime_hyperscript_bindings.update(
                        (scope.id, local_name)
                        for local_name in _vue_runtime_hyperscript_locals(node)
                    )
                for specifier in node.get("specifiers", []) or []:
                    local = specifier.get("local") if isinstance(specifier, dict) else None
                    name = (
                        local.get("name")
                        if isinstance(local, dict) and isinstance(local.get("name"), str)
                        else ""
                    )
                    if not name:
                        continue
                    scope.names.add(name)
                    if scope.id == 0:
                        self._program_lexical_names.add(name)
                    binding = (scope.id, name)
                    self._es_import_bindings.add(binding)
                    if isinstance(source, str) and source:
                        self._import_sources[binding] = source
                    if isinstance(source, str) and _shape_identified_import_source(source):
                        self._shape_import_bindings.add(binding)
                    specifier_type = specifier.get("type")
                    imported_node = specifier.get("imported") or {}
                    imported = imported_node.get("name") or imported_node.get("value") or ""
                    imported_lower = imported.lower() if isinstance(imported, str) else ""
                    if source in _VUE_SOURCES:
                        if (
                            specifier_type in {"ImportDefaultSpecifier", "ImportNamespaceSpecifier"}
                            or imported_lower == "default"
                        ):
                            self._vue_namespace_import_bindings.add(binding)
                        elif imported in _VUE_FACTORY_EXPORTS:
                            self._vue_factory_import_bindings.add(binding)
                    for hook_name, hook_sources in _ROUTER_HOOK_SOURCES.items():
                        if source not in hook_sources:
                            continue
                        if specifier_type == "ImportNamespaceSpecifier":
                            self._router_namespace_import_sources[binding] = source
                        elif imported == hook_name:
                            self._router_hook_import_bindings[binding] = hook_name
                    if react_source:
                        if (
                            specifier_type
                            in {
                                "ImportDefaultSpecifier",
                                "ImportNamespaceSpecifier",
                            }
                            or imported_lower == "default"
                        ):
                            self._react_namespace_bindings.add(binding)
                            self._register_provenance_origin(binding, specifier, scope)
                        elif (source == "react" and imported_lower == "createelement") or (
                            source
                            in {
                                "react/jsx-dev-runtime",
                                "react/jsx-runtime",
                            }
                            and imported_lower in _REACT_ELEMENT_CALLS
                        ):
                            self._react_direct_factory_bindings.add(binding)
                            self._register_provenance_origin(binding, specifier, scope)
                    if ajax_source and (
                        specifier_type in {"ImportDefaultSpecifier", "ImportNamespaceSpecifier"}
                        or imported_lower == "default"
                    ):
                        self._ajax_client_bindings[binding] = ajax_source
                        self._register_provenance_origin(binding, specifier, scope)
                    if sanitizer_source:
                        if (
                            specifier_type
                            in {
                                "ImportDefaultSpecifier",
                                "ImportNamespaceSpecifier",
                            }
                            or imported_lower == "default"
                        ):
                            self._sanitizer_namespace_bindings.add(binding)
                            self._register_provenance_origin(binding, specifier, scope)
                        elif imported_lower in {"purify", "sanitize"}:
                            self._sanitizer_function_bindings.add(binding)
                            self._register_provenance_origin(binding, specifier, scope)
            elif t == "VariableDeclarator":
                init = node.get("init")
                require_provenance_nodes.append((node, scope.id))
                if isinstance(init, dict) and init.get("type") in (
                    "FunctionExpression",
                    "ArrowFunctionExpression",
                ):
                    idn = node.get("id")
                    if isinstance(idn, dict) and idn.get("name"):
                        self._func_by_name.setdefault(idn["name"].lower(), []).append(init)
                        binding_scope = scope.resolve(idn["name"])
                        self._func_by_binding.setdefault(
                            (binding_scope if binding_scope is not None else scope.id, idn["name"]),
                            [],
                        ).append(init)
                elif isinstance(init, dict) and init.get("type") == "ClassExpression":
                    idn = node.get("id") or {}
                    class_name = idn.get("name")
                    if isinstance(class_name, str) and class_name:
                        binding_scope = scope.resolve(class_name)
                        binding = (
                            binding_scope if binding_scope is not None else scope.id,
                            class_name,
                        )
                        self._register_class_members(init, binding)
                        super_class = init.get("superClass") or {}
                        if super_class.get("type") == "Identifier" and super_class.get("name"):
                            class_supers.append((binding, scope.id, super_class["name"]))
            elif t == "Property":
                val = node.get("value")
                key = node.get("key") or {}
                kn = key.get("name") or (
                    key.get("value") if isinstance(key.get("value"), str) else None
                )
                if (
                    kn
                    and isinstance(val, dict)
                    and val.get("type") in ("FunctionExpression", "ArrowFunctionExpression")
                ):
                    self._func_by_name.setdefault(kn.lower(), []).append(val)
            elif t == "ClassDeclaration":
                class_id = node.get("id") or {}
                class_name = class_id.get("name")
                if isinstance(class_name, str) and class_name:
                    scope.names.add(class_name)
                    if scope.id == 0:
                        self._program_lexical_names.add(class_name)
                    binding = (scope.id, class_name)
                    self._register_class_members(node, binding)
                    super_class = node.get("superClass") or {}
                    if super_class.get("type") == "Identifier" and super_class.get("name"):
                        class_supers.append((binding, scope.id, super_class["name"]))
            if t in {"AssignmentExpression", "UpdateExpression"}:
                provenance_reassignments.append(node)
            for key, value in node.items():
                if key in ("loc", "range", "raw"):
                    continue
                descendant_scope = scope if t == "WithStatement" and key == "object" else child
                if isinstance(value, dict):
                    stack.append((value, descendant_scope))
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            stack.append((item, descendant_scope))

        for assignment in provenance_reassignments:
            event_target_node = (
                assignment.get("left")
                if assignment.get("type") == "AssignmentExpression"
                else assignment.get("argument")
            )
            assignment_scope_id = self._node_scope.get(id(assignment), 0)
            assignment_scope = self._scopes[assignment_scope_id]
            event_name = self._global_event_constructor_name(
                event_target_node,
                assignment_scope,
            )
            if not event_name:
                continue
            function_scope_id = self._nearest_function_scope(assignment_scope).id
            self._global_event_write_scopes.setdefault(
                function_scope_id,
                set(),
            ).add(event_name)

        for declaration, declaration_scope_id in require_provenance_nodes:
            declaration_scope = self._scopes[declaration_scope_id]
            init = declaration.get("init")
            require_call = (
                init
                if isinstance(init, dict) and init.get("type") == "CallExpression"
                else (
                    init.get("object")
                    if isinstance(init, dict) and init.get("type") == "MemberExpression"
                    else None
                )
            )
            require_callee = (
                require_call.get("callee")
                if isinstance(require_call, dict) and require_call.get("type") == "CallExpression"
                else None
            )
            require_args = (
                require_call.get("arguments") or [] if isinstance(require_call, dict) else []
            )
            require_source = (
                require_args[0].get("value")
                if isinstance(require_callee, dict)
                and require_callee.get("type") == "Identifier"
                and require_callee.get("name") == "require"
                and declaration_scope.resolve("require") is None
                and require_args
                and isinstance(require_args[0], dict)
                and isinstance(require_args[0].get("value"), str)
                else ""
            )
            required_member = (
                _prop_name(init)
                if isinstance(init, dict) and init.get("type") == "MemberExpression"
                else ""
            )
            for name, destructured_export in self._pattern_exports(declaration.get("id")):
                binding_scope = declaration_scope.resolve(name)
                binding = (
                    binding_scope if binding_scope is not None else declaration_scope.id,
                    name,
                )
                exported = (
                    destructured_export.lower()
                    if isinstance(destructured_export, str)
                    else required_member
                )
                namespace = not exported or exported == "default"
                if require_source == "react":
                    if namespace:
                        self._react_namespace_bindings.add(binding)
                        self._register_provenance_origin(
                            binding,
                            declaration,
                            declaration_scope,
                        )
                    elif exported == "createelement":
                        self._react_direct_factory_bindings.add(binding)
                        self._register_provenance_origin(
                            binding,
                            declaration,
                            declaration_scope,
                        )
                elif require_source in {
                    "react/jsx-dev-runtime",
                    "react/jsx-runtime",
                }:
                    if namespace:
                        self._react_namespace_bindings.add(binding)
                        self._register_provenance_origin(
                            binding,
                            declaration,
                            declaration_scope,
                        )
                    elif exported in _REACT_ELEMENT_CALLS:
                        self._react_direct_factory_bindings.add(binding)
                        self._register_provenance_origin(
                            binding,
                            declaration,
                            declaration_scope,
                        )
                if require_source in {"axios", "jquery"} and namespace:
                    self._ajax_client_bindings[binding] = require_source
                    self._register_provenance_origin(
                        binding,
                        declaration,
                        declaration_scope,
                    )
                if require_source == "dompurify":
                    if namespace:
                        self._sanitizer_namespace_bindings.add(binding)
                        self._register_provenance_origin(
                            binding,
                            declaration,
                            declaration_scope,
                        )
                    elif exported in {"purify", "sanitize"}:
                        self._sanitizer_function_bindings.add(binding)
                        self._register_provenance_origin(
                            binding,
                            declaration,
                            declaration_scope,
                        )

        # A declared binding can acquire typed protocol provenance through a later exact
        # `require(...)` assignment. The assignment remains in the reassignment index below; an
        # origin at the same source position wins that kill, while a later custom assignment still
        # invalidates it. This gives kill/reacquire the same temporal semantics as declarations.
        for assignment in provenance_reassignments:
            if (
                assignment.get("type") != "AssignmentExpression"
                or assignment.get("operator") != "="
            ):
                continue
            assignment_target = assignment.get("left") or {}
            right = assignment.get("right") or {}
            if (
                not isinstance(assignment_target, dict)
                or assignment_target.get("type")
                not in {
                    "Identifier",
                    "ObjectPattern",
                }
                or not isinstance(right, dict)
            ):
                continue
            assignment_scope_id = self._node_scope.get(id(assignment), 0)
            assignment_scope = self._scopes[assignment_scope_id]
            require_call = (
                right
                if right.get("type") == "CallExpression"
                else right.get("object")
                if right.get("type") == "MemberExpression"
                else None
            )
            require_callee = (
                require_call.get("callee")
                if isinstance(require_call, dict) and require_call.get("type") == "CallExpression"
                else None
            )
            require_args = (
                require_call.get("arguments") or [] if isinstance(require_call, dict) else []
            )
            require_source = (
                require_args[0].get("value")
                if isinstance(require_callee, dict)
                and require_callee.get("type") == "Identifier"
                and require_callee.get("name") == "require"
                and assignment_scope.resolve("require") is None
                and require_args
                and isinstance(require_args[0], dict)
                and isinstance(require_args[0].get("value"), str)
                else ""
            )
            if not require_source:
                continue
            required_member = _prop_name(right) if right.get("type") == "MemberExpression" else ""
            for target_name, destructured_export in self._pattern_exports(assignment_target):
                exported = (
                    destructured_export.lower()
                    if isinstance(destructured_export, str)
                    else required_member
                )
                namespace = not exported or exported == "default"
                binding = self._binding(target_name, assignment_scope)
                if require_source == "react":
                    if namespace:
                        self._react_namespace_bindings.add(binding)
                        self._register_provenance_origin(binding, assignment, assignment_scope)
                    elif exported == "createelement":
                        self._react_direct_factory_bindings.add(binding)
                        self._register_provenance_origin(binding, assignment, assignment_scope)
                elif require_source in {
                    "react/jsx-dev-runtime",
                    "react/jsx-runtime",
                }:
                    if namespace:
                        self._react_namespace_bindings.add(binding)
                        self._register_provenance_origin(binding, assignment, assignment_scope)
                    elif exported in _REACT_ELEMENT_CALLS:
                        self._react_direct_factory_bindings.add(binding)
                        self._register_provenance_origin(binding, assignment, assignment_scope)
                elif require_source in {"axios", "jquery"} and namespace:
                    self._ajax_client_bindings[binding] = require_source
                    self._register_provenance_origin(binding, assignment, assignment_scope)
                elif require_source == "dompurify":
                    if namespace:
                        self._sanitizer_namespace_bindings.add(binding)
                        self._register_provenance_origin(binding, assignment, assignment_scope)
                    elif exported in {"purify", "sanitize"}:
                        self._sanitizer_function_bindings.add(binding)
                        self._register_provenance_origin(binding, assignment, assignment_scope)

        for reassignment in provenance_reassignments:
            reassignment_target = (
                reassignment.get("left")
                if reassignment.get("type") == "AssignmentExpression"
                else reassignment.get("argument")
            )
            if (
                not isinstance(reassignment_target, dict)
                or reassignment_target.get("type") == "MemberExpression"
            ):
                continue
            target_scope_id = self._node_scope.get(id(reassignment), 0)
            target_scope = self._scopes[target_scope_id]
            for name in self._pattern_names(reassignment_target):
                binding = self._binding(name, target_scope)
                execution_scope = self._nearest_function_scope(target_scope).id
                self._provenance_reassignments.setdefault(binding, {}).setdefault(
                    execution_scope,
                    [],
                ).append(_position_of(reassignment))
        for index in (
            self._provenance_origins,
            self._provenance_reassignments,
        ):
            for scoped_positions in index.values():
                for positions in scoped_positions.values():
                    positions.sort()
        self._compute_declarator_facts(require_provenance_nodes)

        self._class_owner_by_scope = {
            scope_id: owner
            for node_id, owner in self._function_class_owner.items()
            if (scope_id := self._func_scope.get(node_id)) is not None
        }
        for binding, scope_id, super_name in class_supers:
            super_scope = self._scopes[scope_id].resolve(super_name)
            self._class_supers[binding] = (
                super_scope if super_scope is not None else 0,
                super_name,
            )

        for _ in range(len(class_supers) + 1):
            changed = False
            for binding, _, _ in class_supers:
                super_binding = self._class_supers[binding]
                for destination in (
                    self._class_methods,
                    self._class_getters,
                    self._class_setters,
                    self._static_class_methods,
                    self._static_class_getters,
                    self._static_class_setters,
                ):
                    inherited = destination.get(super_binding)
                    if not inherited:
                        continue
                    current = destination.setdefault(binding, {})
                    merged = {**inherited, **current}
                    if merged != current:
                        destination[binding] = merged
                        changed = True
                if binding not in self._class_constructors:
                    inherited_constructors = self._class_constructors.get(super_binding)
                    if inherited_constructors:
                        self._class_constructors[binding] = inherited_constructors
                        changed = True
            if not changed:
                break

    def _is_module_loader_identifier(self, node: Any, scope: _Scope) -> bool:
        """A bundler module-registry `require`: a webpack/browserify module-factory parameter or
        the webpack runtime's own `__webpack_require__` function."""
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name") or ""
        if not isinstance(name, str) or not name:
            return False
        if name.startswith(("__webpack_require__", "__nested_webpack_require_")):
            return True
        resolved = scope.resolve(name)
        return resolved is not None and (resolved, name) in self._parameter_bindings

    def _free_global_unwritten(self, name: str) -> bool:
        return not self._provenance_reassignments.get((0, name))

    def _opaque_module_dependency(
        self,
        node: Any,
        scope: _Scope,
        depth: int = 0,
    ) -> tuple[str, tuple[int, str] | None] | None:
        """Classify an initializer as a module-registry value only external code determines.

        Returns ("seed", None) when it is one by itself (`n(85893)`, `n.n(n(1))`, `n(1).default`,
        an unwritten free global), ("alias", binding) when it is one exactly if `binding` is, and
        None otherwise (in-file values, named/path module requests, anything else).
        """
        if not isinstance(node, dict) or depth > 8:
            return None
        node_type = node.get("type")
        if node_type in {"ParenthesizedExpression", "ChainExpression"}:
            return self._opaque_module_dependency(node.get("expression"), scope, depth + 1)
        if node_type == "SequenceExpression":
            expressions = node.get("expressions") or []
            if expressions and all(
                isinstance(prefix, dict) and prefix.get("type") == "Literal"
                for prefix in expressions[:-1]
            ):
                return self._opaque_module_dependency(expressions[-1], scope, depth + 1)
            return None
        if node_type == "MemberExpression":
            return self._opaque_module_dependency(node.get("object"), scope, depth + 1)
        if node_type == "Identifier":
            name = node.get("name") or ""
            if not isinstance(name, str) or not name:
                return None
            resolved = scope.resolve(name)
            if resolved is None:
                return (
                    ("seed", None)
                    if name not in _BROWSER_HOST_GLOBALS and self._free_global_unwritten(name)
                    else None
                )
            return "alias", (resolved, name)
        if node_type != "CallExpression":
            return None
        callee = node.get("callee") or {}
        arguments = node.get("arguments") or []
        first = arguments[0] if arguments and isinstance(arguments[0], dict) else None
        if callee.get("type") == "Identifier":
            if self._is_module_loader_identifier(callee, scope):
                return ("seed", None) if len(arguments) == 1 and _opaque_module_id(first) else None
            if callee.get("name") in _MODULE_INTEROP_HELPERS and len(arguments) == 1:
                return self._opaque_module_dependency(first, scope, depth + 1)
            return None
        if callee.get("type") != "MemberExpression" or first is None:
            return None
        method = self._static_member_name(callee)
        if method in {"n", "t"} and self._is_module_loader_identifier(callee.get("object"), scope):
            # webpack compat helpers: `n.n(module)` (default-export getter) and
            # `n.t(id, mode)` (namespace object of module `id`).
            if _opaque_module_id(first):
                return "seed", None
            return self._opaque_module_dependency(first, scope, depth + 1)
        if method in _MODULE_INTEROP_HELPERS:
            return self._opaque_module_dependency(first, scope, depth + 1)
        return None

    def _module_request_literal(
        self,
        node: Any,
        scope: _Scope,
        depth: int = 0,
    ) -> str | int | None:
        """The module a bundler / CommonJS request names when `node` is one -- or a member, an
        interop wrapper or a webpack compat helper of one: `n(7856)`, `n(7856).Z`, `n.n(n(7856))`,
        `require("./purify.es.js")`, `n("./node_modules/dompurify/dist/purify.js")`. None for any
        other value (a bare binding is followed by the caller's alias edges)."""
        if not isinstance(node, dict) or depth > _MAX_SANITIZE_RECEIVER_DEPTH:
            return None
        node_type = node.get("type")
        if node_type in {"ParenthesizedExpression", "ChainExpression"}:
            return self._module_request_literal(node.get("expression"), scope, depth + 1)
        if node_type == "SequenceExpression":
            expressions = node.get("expressions") or []
            if expressions and all(
                isinstance(prefix, dict) and prefix.get("type") == "Literal"
                for prefix in expressions[:-1]
            ):
                return self._module_request_literal(expressions[-1], scope, depth + 1)
            return None
        if node_type == "MemberExpression":
            return self._module_request_literal(node.get("object"), scope, depth + 1)
        if node_type != "CallExpression":
            return None
        callee = node.get("callee") or {}
        arguments = node.get("arguments") or []
        first = arguments[0] if arguments and isinstance(arguments[0], dict) else None
        if callee.get("type") == "Identifier":
            name = callee.get("name")
            if self._is_module_loader_identifier(callee, scope) or (
                name == "require" and scope.resolve("require") is None
            ):
                return _module_request_value(first) if len(arguments) == 1 else None
            if name in _MODULE_INTEROP_HELPERS and len(arguments) == 1:
                return self._module_request_literal(first, scope, depth + 1)
            return None
        if callee.get("type") != "MemberExpression" or first is None:
            return None
        method = self._static_member_name(callee)
        if method in {"n", "t"} and self._is_module_loader_identifier(callee.get("object"), scope):
            value = _module_request_value(first)
            return value if value is not None else self._module_request_literal(
                first, scope, depth + 1
            )
        if method in _MODULE_INTEROP_HELPERS:
            return self._module_request_literal(first, scope, depth + 1)
        return None

    def _webpack_module_factories(self) -> dict[str, list[dict]]:
        """Module factories of this file by module id (`{7856: function (e, t, n) {...}}` in a
        webpack chunk or `__webpack_modules__`): one pass over the file, cached per file."""
        cached = self._dompurify_evidence_cache.get("factories")
        if isinstance(cached, dict):
            return cached
        factories: dict[str, list[dict]] = {}
        stack: list[Any] = [self._module_state_program]
        while stack:
            current = stack.pop()
            if isinstance(current, list):
                stack.extend(item for item in current if isinstance(item, (dict, list)))
                continue
            if not isinstance(current, dict):
                continue
            if current.get("type") == "ObjectExpression":
                for prop in current.get("properties") or []:
                    if not isinstance(prop, dict) or prop.get("type") != "Property":
                        continue
                    value = prop.get("value")
                    key = _module_request_value(prop.get("key"))
                    if (
                        key is not None
                        and isinstance(value, dict)
                        and value.get("type") in {"FunctionExpression", "ArrowFunctionExpression"}
                    ):
                        factories.setdefault(str(key), []).append(value)
            stack.extend(
                value
                for name, value in current.items()
                if name not in {"loc", "range", "raw"} and isinstance(value, (dict, list))
            )
        self._dompurify_evidence_cache["factories"] = factories
        return factories

    def _dompurify_body(self, function: dict) -> bool:
        """Whether a function body carries at least `_MIN_DOMPURIFY_SIGNATURES` distinct
        DOMPurify signatures (string literals or identifier / property names). Bounded, cached."""
        key = ("body", id(function))
        cached = self._dompurify_evidence_cache.get(key)
        if isinstance(cached, bool):
            return cached
        found: set[str] = set()
        stack: list[Any] = [function.get("body")]
        visited = 0
        while (
            stack
            and visited < _MAX_DOMPURIFY_SCAN_NODES
            and len(found) < _MIN_DOMPURIFY_SIGNATURES
        ):
            current = stack.pop()
            visited += 1
            if isinstance(current, list):
                stack.extend(item for item in current if isinstance(item, (dict, list)))
                continue
            if not isinstance(current, dict):
                continue
            node_type = current.get("type")
            candidate = (
                current.get("value")
                if node_type == "Literal"
                else current.get("name")
                if node_type == "Identifier"
                else None
            )
            if isinstance(candidate, str) and candidate in _DOMPURIFY_SIGNATURES:
                found.add(candidate)
            stack.extend(
                value
                for name, value in current.items()
                if name not in {"loc", "range", "raw"} and isinstance(value, (dict, list))
            )
        result = len(found) >= _MIN_DOMPURIFY_SIGNATURES
        self._dompurify_evidence_cache[key] = result
        return result

    def _module_request_identity(self, request: str | int) -> tuple[str, str]:
        """("dompurify", evidence) or ("possible", reason) for a value a module request names."""
        shown = repr(request)[:_MAX_REQUEST_TEXT]
        if isinstance(request, str) and _dompurify_module_specifier(request):
            return "dompurify", f"module request {shown} names DOMPurify"
        factories = self._webpack_module_factories().get(str(request), [])
        if len(factories) == 1 and self._dompurify_body(factories[0]):
            return "dompurify", f"module {shown} in this file carries DOMPurify's signatures"
        if not factories:
            return "possible", f"module {shown} is not in this file"
        return "possible", f"module {shown} is not identified as DOMPurify"

    def _bundler_sanitize_identity(
        self,
        receiver: Any,
        scope: _Scope,
        env: dict,
    ) -> tuple[str, str] | None:
        """Classify the receiver of a `.sanitize(dirty[, config])` call (R3-08).

        ("dompurify", evidence) when DOMPurify's identity is established by evidence, ("possible",
        reason) when the receiver is a bundler interop binding whose identity is not established,
        None when it is no bundler binding at all (the generic rule applies).
        """
        node = receiver
        for _ in range(_MAX_SANITIZE_RECEIVER_DEPTH):
            if not isinstance(node, dict):
                return None
            node_type = node.get("type")
            if node_type in {"ParenthesizedExpression", "ChainExpression"}:
                node = node.get("expression")
            elif node_type == "SequenceExpression":
                expressions = node.get("expressions") or []
                node = expressions[-1] if expressions else None
            elif node_type == "MemberExpression":
                node = node.get("object")
            elif node_type == "CallExpression":
                request = self._module_request_literal(node, scope)
                if request is not None:
                    return self._module_request_identity(request)
                if node.get("arguments"):
                    return None
                # A zero-argument getter of a module value: webpack 4's `o()` of `o = n.n(r)`.
                node = node.get("callee")
            else:
                break
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        name = node.get("name") or ""
        if not isinstance(name, str) or not name or self._direct_eval_shadows(name, scope, env):
            return None
        resolved = scope.resolve(name)
        if resolved is None:
            return None
        binding = (resolved, name)
        source = self._import_sources.get(binding)
        if source is not None and not self._provenance_reassignments.get(binding):
            shown = repr(source)[:_MAX_REQUEST_TEXT]
            if _dompurify_module_specifier(source):
                return "dompurify", f"imported from {shown}, which names DOMPurify"
            return "possible", f"imported from {shown}, a module not identified as DOMPurify"
        request = self._module_requests.get(binding)
        if request is not None:
            return self._module_request_identity(request)
        inline_factory = self._factory_call_functions.get(binding)
        if inline_factory is not None:
            if self._dompurify_body(inline_factory):
                return "dompurify", (
                    "the function called in place in this file carries DOMPurify's signatures"
                )
            return None
        factory_call = self._factory_call_bindings.get(binding)
        if factory_call is not None:
            factory_name, factory_scope_id = factory_call
            factory_binding = self._binding(factory_name, self._scopes[factory_scope_id])
            definitions = self._func_by_binding.get(factory_binding, [])
            if len(definitions) == 1 and self._dompurify_body(definitions[0]):
                return "dompurify", (
                    f"`{factory_name}()` in this file carries DOMPurify's signatures"
                )
            return None
        if binding in self._opaque_module_bindings:
            return "possible", "a bundler module value not identified as DOMPurify"
        return None

    def _compute_declarator_facts(
        self,
        declarators: list[tuple[dict, int]],
    ) -> None:
        """Static facts about single-definition, never-reassigned declarator bindings.

        - module-registry values (`_opaque_module_bindings`), propagated over alias edges with a
          worklist that keeps this linear in the number of declarators;
        - aliases of the enclosing `this` (`var _vm = this`), e.g. a Vue 2 component instance;
        - string-literal arrays (`const _hoisted_1 = ["innerHTML"]`), visible to every function
          even where the dormant per-function analysis has no closure state.
        """
        counts: dict[tuple[int, str], int] = {}
        dependencies: dict[tuple[int, str], tuple[str, tuple[int, str] | None] | None] = {}
        initializers: dict[tuple[int, str], Any] = {}
        declaration_scopes: dict[tuple[int, str], _Scope] = {}
        for declaration, scope_id in declarators:
            identifier = declaration.get("id") or {}
            name = identifier.get("name") if identifier.get("type") == "Identifier" else None
            if not isinstance(name, str) or not name:
                continue
            declaration_scope = self._scopes[scope_id]
            resolved = declaration_scope.resolve(name)
            binding = (resolved if resolved is not None else declaration_scope.id, name)
            counts[binding] = counts.get(binding, 0) + 1
            initializers[binding] = declaration.get("init")
            declaration_scopes[binding] = declaration_scope
            dependencies[binding] = self._opaque_module_dependency(
                declaration.get("init"),
                declaration_scope,
            )
        dependents: dict[tuple[int, str], list[tuple[int, str]]] = {}
        worklist: list[tuple[int, str]] = []
        for binding, dependency in dependencies.items():
            if (
                counts.get(binding) != 1
                or self._provenance_reassignments.get(binding)
                or binding in self._parameter_bindings
                or binding in self._func_by_binding
            ):
                continue
            initializer = initializers.get(binding)
            if isinstance(initializer, dict) and initializer.get("type") == "ThisExpression":
                self._this_alias_bindings.add(binding)
            elif isinstance(initializer, dict) and initializer.get("type") == "ArrayExpression":
                elements = initializer.get("elements") or []
                strings = [_literal_str(element) for element in elements]
                if elements and all(strings):
                    self._static_string_arrays[binding] = frozenset(strings)
            if dependency is None:
                continue
            kind, target = dependency
            if kind == "seed":
                self._opaque_module_bindings.add(binding)
                worklist.append(binding)
            elif target is not None:
                dependents.setdefault(target, []).append(binding)
        while worklist:
            current = worklist.pop()
            for dependent in dependents.pop(current, ()):
                if dependent not in self._opaque_module_bindings:
                    self._opaque_module_bindings.add(dependent)
                    worklist.append(dependent)
        # R3-08: the module request an eligible binding holds, directly or over alias edges.
        request_aliases: dict[tuple[int, str], tuple[int, str]] = {}
        for binding, dependency in dependencies.items():
            if (
                counts.get(binding) != 1
                or self._provenance_reassignments.get(binding)
                or binding in self._parameter_bindings
                or binding in self._func_by_binding
            ):
                continue
            initializer = initializers.get(binding)
            request = self._module_request_literal(initializer, declaration_scopes[binding])
            if request is not None:
                self._module_requests[binding] = request
                continue
            if dependency is not None and dependency[0] == "alias" and dependency[1] is not None:
                request_aliases[binding] = dependency[1]
            if isinstance(initializer, dict) and initializer.get("type") == "CallExpression":
                factory = initializer.get("callee") or {}
                while isinstance(factory, dict) and factory.get("type") == "ParenthesizedExpression":
                    factory = factory.get("expression") or {}
                factory_name = factory.get("name") if factory.get("type") == "Identifier" else None
                if isinstance(factory_name, str) and factory_name:
                    self._factory_call_bindings[binding] = (
                        factory_name,
                        declaration_scopes[binding].id,
                    )
                elif factory.get("type") in {"FunctionExpression", "ArrowFunctionExpression"}:
                    self._factory_call_functions[binding] = factory
        for binding, target in request_aliases.items():
            visited = {binding}
            while (
                target not in self._module_requests
                and target in request_aliases
                and target not in visited
            ):
                visited.add(target)
                target = request_aliases[target]
            aliased_request = self._module_requests.get(target)
            if aliased_request is not None:
                self._module_requests[binding] = aliased_request

    def _external_import_root(self, binding: tuple[int, str]) -> bool:
        """An ES import binding from any module other than React's own entry points (a Vite/
        Rollup vendor chunk such as `import {j as e} from "./vendor-abc123.js"`, a re-exporting
        package): like a module-registry value, only the other module determines what it is.
        Used for the React factory shape only -- the `dangerouslySetInnerHTML` prop is React's
        (and Preact's) own, while a Vue-style `innerHTML` prop is too generic."""
        return binding in self._shape_import_bindings and not self._provenance_reassignments.get(
            binding
        )

    def _opaque_module_root(self, node: Any, scope: _Scope, env: dict) -> bool:
        """Whether an identifier at a use site holds a module-registry value (see above) or is an
        unwritten free global; neither has in-file evidence about what it is."""
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name") or ""
        if not isinstance(name, str) or not name or self._direct_eval_shadows(name, scope, env):
            return False
        resolved = scope.resolve(name)
        if resolved is None:
            return name not in _BROWSER_HOST_GLOBALS and self._global_provenance_active(
                name, node, scope
            )
        return (resolved, name) in self._opaque_module_bindings

    def _nearest_function_scope(self, scope: _Scope) -> _Scope:
        cur = scope
        while cur.parent is not None and cur.id not in self._function_scope_ids:
            cur = cur.parent
        return cur

    @staticmethod
    def _has_use_strict(body: Any) -> bool:
        statements = (
            body.get("body")
            if isinstance(body, dict) and body.get("type") in {"BlockStatement", "Program"}
            else None
        )
        if not isinstance(statements, list):
            return False
        for statement in statements:
            if not isinstance(statement, dict) or statement.get("type") != "ExpressionStatement":
                break
            directive = statement.get("directive")
            if not isinstance(directive, str):
                expression = statement.get("expression") or {}
                directive = (
                    expression.get("value")
                    if expression.get("type") == "Literal"
                    and isinstance(expression.get("value"), str)
                    else None
                )
            if directive == "use strict":
                return True
            if not isinstance(directive, str):
                break
        return False

    def _scope_is_strict(self, scope: _Scope) -> bool:
        current: _Scope | None = scope
        while current is not None:
            if current.id in self._strict_scope_ids:
                return True
            current = current.parent
        return False

    def _nearest_var_scope(self, scope: _Scope) -> _Scope:
        cur = scope
        while cur.parent is not None and cur.id not in self._var_scope_ids:
            cur = cur.parent
        return cur

    @staticmethod
    def _direct_eval_shadow_slot(
        scope_id: int,
        name: str,
    ) -> tuple[str, int, str]:
        return "direct-eval-var", scope_id, name

    def _direct_eval_shadows(
        self,
        name: str,
        scope: _Scope,
        env: dict,
        *,
        include_unresolved: bool = True,
    ) -> bool:
        current: _Scope | None = scope
        while current is not None:
            if current.id in self._var_scope_ids and (
                self._direct_eval_shadow_slot(current.id, name) in env
                or (include_unresolved and self._direct_eval_shadow_slot(current.id, "*") in env)
            ):
                return True
            current = current.parent
        return False

    @staticmethod
    def _unwrap_eval_callee(node: Any) -> Any:
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ChainExpression",
            "ParenthesizedExpression",
        }:
            current = current.get("expression")
        return current

    def _unshadowed_global_eval(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        return bool(
            isinstance(node, dict)
            and node.get("type") == "Identifier"
            and node.get("name") == "eval"
            and scope.resolve("eval") is None
            and env.get(self._binding("eval", scope)) is None
            and not self._direct_eval_shadows("eval", scope, env)
        )

    def _eval_call_form(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> tuple[str, int] | None:
        if not isinstance(node, dict) or node.get("type") != "CallExpression":
            return None
        callee = self._unwrap_eval_callee(node.get("callee"))
        if self._unshadowed_global_eval(callee, scope, env):
            return ("indirect" if node.get("optional") else "direct", 0)
        if isinstance(callee, dict) and callee.get("type") == "SequenceExpression":
            expressions = callee.get("expressions")
            if (
                isinstance(expressions, list)
                and expressions
                and all(
                    isinstance(prefix, dict) and prefix.get("type") == "Literal"
                    for prefix in expressions[:-1]
                )
                and self._unshadowed_global_eval(
                    self._unwrap_eval_callee(expressions[-1]),
                    scope,
                    env,
                )
            ):
                return "indirect", 0
        if (
            isinstance(callee, dict)
            and callee.get("type") == "MemberExpression"
            and _exact_prop_name(callee) == "call"
            and self._unshadowed_global_eval(
                self._unwrap_eval_callee(callee.get("object")),
                scope,
                env,
            )
        ):
            return "indirect", 1
        return None

    def _eval_binding_analysis(
        self,
        argument: Any,
        scope: _Scope,
        env: dict,
    ) -> DirectEvalVarBindingAnalysis:
        known, value = self._const_value(argument, scope, env)
        candidate = value if known else argument
        return analyze_sloppy_direct_eval_var_bindings(
            candidate,
            max_source_chars=_MAX_DIRECT_EVAL_SOURCE_CHARS,
            max_ast_nodes=_MAX_DIRECT_EVAL_AST_NODES,
        )

    def _apply_eval_bindings(
        self,
        analysis: DirectEvalVarBindingAnalysis,
        *,
        form: str,
        scope: _Scope,
        env: dict,
        line: int,
        node_id: int,
    ) -> None:
        if analysis.kind in {"no_eval", "invalid"}:
            return
        # The abstention marker never erases a later flow (TNT-05): flows recorded while it is
        # active are surfaced as PROBABLE. `assumption` names the in-file uncertainty such a flow
        # depends on; a marker without one only makes the following path conditional.
        if analysis.kind == "unresolved":
            env[_STATIC_EVAL_ABSTAIN_KEY] = {
                "label": _CLEAN_VALUE,
                "line": line,
                "origin_node_id": node_id,
                "reason": "eval_source_unresolved",
                "assumption": _EVAL_BINDINGS_ASSUMPTION,
            }
            declared_names = set[str]()
        elif analysis.kind == "limit_exhausted":
            env[_STATIC_EVAL_ABSTAIN_KEY] = {
                "label": _CLEAN_VALUE,
                "line": line,
                "origin_node_id": node_id,
                "reason": "eval_scope_limit_exhausted",
                "assumption": _EVAL_BINDINGS_ASSUMPTION,
            }
            declared_names = set[str]()
        else:
            declared_names = (
                set() if form == "direct" and self._scope_is_strict(scope) else set(analysis.names)
            )
        declaration_scope = (
            self._scopes[0] if form == "indirect" else self._nearest_var_scope(scope)
        )
        for name in declared_names:
            if declaration_scope.id == 0 and name in _NONREPLACEABLE_BROWSER_GLOBAL_WRITES:
                continue
            env[self._direct_eval_shadow_slot(declaration_scope.id, name)] = {
                "label": _DIRECT_EVAL_SHADOW,
                "line": line,
            }
        if analysis.kind != "exact":
            return

        for name in analysis.bare_writes:
            resolved_scope = scope.resolve(name) if form == "direct" else None
            if resolved_scope is not None:
                env[(resolved_scope, name)] = {
                    "label": _CLEAN_VALUE,
                    "line": line,
                }
            elif name in _NONREPLACEABLE_BROWSER_GLOBAL_WRITES:
                continue
            else:
                env[self._direct_eval_shadow_slot(0, name)] = {
                    "label": _DIRECT_EVAL_SHADOW,
                    "line": line,
                }
        for _host, member in analysis.global_member_writes:
            if member in _NONREPLACEABLE_BROWSER_GLOBAL_WRITES:
                continue
            env[self._direct_eval_shadow_slot(0, member)] = {
                "label": _DIRECT_EVAL_SHADOW,
                "line": line,
            }

        uncertain_effects = bool(
            analysis.possible_bare_writes
            or analysis.possible_global_member_writes
            or analysis.has_unknown_effects
        )
        if uncertain_effects or analysis.completion_outcomes == {"normal", "throw"}:
            env[_STATIC_EVAL_ABSTAIN_KEY] = {
                "label": _CLEAN_VALUE,
                "line": line,
                "origin_node_id": node_id,
                "assumption": _EVAL_BINDINGS_ASSUMPTION if uncertain_effects else None,
            }

    def _capture_static_eval_throw(
        self,
        env: dict,
        *,
        line: int,
        approximate: bool,
    ) -> None:
        thrown = {
            "label": _CLEAN_VALUE,
            "line": line,
            "step": "eval throw",
        }
        throw_env = dict(env)
        throw_env[_STATIC_EVAL_THROW_KEY] = thrown
        self._capture_exception_state(
            throw_env,
            approximate=approximate,
            value=thrown,
        )
        self._capture_abrupt_state("throw", throw_env, thrown)

    def _current_class_owner(self, scope: _Scope) -> tuple[tuple[int, str], bool] | None:
        current: _Scope | None = scope
        while current is not None:
            owner = self._class_owner_by_scope.get(current.id)
            if owner is not None:
                return owner
            current = current.parent
        return None

    def _current_this_root(self, scope: _Scope, env: dict) -> tuple[int, str] | None:
        marker = env.get(self._binding("this", scope))
        if not isinstance(marker, dict) or marker.get("label") != _OBJECT_REF:
            return None
        root = marker.get("root")
        return root if isinstance(root, tuple) and len(root) == 2 else None

    def _scope_for_node(self, node: Any, fallback: _Scope) -> _Scope:
        sid = self._node_scope.get(id(node)) if isinstance(node, dict) else None
        return self._scopes[sid] if sid is not None else fallback

    def _register_provenance_origin(
        self,
        binding: tuple[int, str],
        node: Any,
        scope: _Scope,
    ) -> None:
        execution_scope = self._nearest_function_scope(scope).id
        position = _position_of(node)
        origins = self._provenance_origins.setdefault(binding, {}).setdefault(
            execution_scope,
            [],
        )
        origins.append(position)

    def _execution_cutoffs(
        self,
        node: Any,
        scope: _Scope,
    ) -> list[tuple[int, _SourcePosition]]:
        """Ordered execution-scope cutoffs for a use on the current direct-call path.

        The current function is observed at the use itself. Enclosing functions are observed at
        the call that entered their child. Scopes absent from this list have no synchronously
        interpretable execution position and therefore cannot establish or kill confirmed typed
        provenance.
        """
        current_scope = self._nearest_function_scope(self._scope_for_node(node, scope)).id
        context = self._execution_context_stack[-1] if self._execution_context_stack else {}
        cutoffs = [
            (execution_scope, position)
            for execution_scope, position in context.items()
            if execution_scope != current_scope
        ]
        cutoffs.append((current_scope, _position_of(node)))
        return cutoffs

    def _provenance_binding_active(
        self,
        binding: tuple[int, str],
        node: Any,
        scope: _Scope,
    ) -> bool:
        """Whether a typed import/require binding still has provenance at this use site.

        Origins and kills are compared only along the use site's executable function ancestry.
        This keeps sibling/dormant function assignments isolated while allowing an enclosing
        assignment to invalidate a captured binding. A later assignment can never alter an
        earlier use.
        """
        if binding in self._es_import_bindings and not self._provenance_reassignments.get(binding):
            # A typed ES import has its provenance at every use, also inside a function analyzed
            # as an entry without a known call position (an exported component, a handler).
            return binding in self._provenance_origins
        cutoffs = self._execution_cutoffs(node, scope)
        ranks = {execution_scope: rank for rank, (execution_scope, _) in enumerate(cutoffs)}
        eligible_origins: list[tuple[int, _SourcePosition]] = []
        origin_index = self._provenance_origins.get(binding, {})
        for execution_scope, cutoff in cutoffs:
            positions = origin_index.get(execution_scope, ())
            position_index = bisect_right(positions, cutoff)
            if position_index:
                eligible_origins.append((ranks[execution_scope], positions[position_index - 1]))
        if not eligible_origins:
            return False
        latest_origin = max(eligible_origins)
        reassignment_index = self._provenance_reassignments.get(binding, {})
        for execution_scope, cutoff in cutoffs:
            positions = reassignment_index.get(execution_scope, ())
            position_index = bisect_right(positions, cutoff)
            latest_kill = (
                (ranks[execution_scope], positions[position_index - 1]) if position_index else None
            )
            if latest_kill is not None and latest_kill > latest_origin:
                return False
        return True

    def _global_provenance_active(
        self,
        name: str,
        node: Any,
        scope: _Scope,
    ) -> bool:
        if not self._global_identifier(name, scope):
            return False
        cutoffs = self._execution_cutoffs(node, scope)
        current_scope = cutoffs[-1][0]
        binding = (0, name)
        reassignment_index = self._provenance_reassignments.get(binding, {})
        # A conventional browser global with no competing assignment is stable across invocation
        # time and remains a useful legacy/runtime positive (`$`, DOMPurify, React, axios). If an
        # enclosing scope does rebind it and that scope has no direct-call cutoff, execution order
        # is unknown and the confirmed detector abstains.
        if (
            current_scope != 0
            and not any(execution_scope == 0 for execution_scope, _ in cutoffs[:-1])
            and any(
                positions
                for execution_scope, positions in reassignment_index.items()
                if execution_scope != current_scope
            )
        ):
            return False
        return not any(
            bisect_right(reassignment_index.get(execution_scope, ()), cutoff)
            for execution_scope, cutoff in cutoffs
        )

    def _event_target_bindings(self, pat: Any) -> list[str]:
        """Local names a destructured handler param binds to an event's `target`/`currentTarget`,
        e.g. `({target}) => target.value` binds "target"; `({currentTarget: ct}) => ct.value` binds
        "ct". These are DOM-input roots (DQ-T02 seeding) -- the same naming-convention class as
        `_EVENT_NAMES`, but strictly narrower (requires the exact DOM Event property name as the
        destructure key). Only Identifier values are seeded; nested patterns are left to the
        deferred sound-taint work."""
        out: list[str] = []
        p = pat
        while isinstance(p, dict) and p.get("type") == "AssignmentPattern":
            p = p.get("left")  # unwrap a default value: `({target} = {}) => ...`
        if not (isinstance(p, dict) and p.get("type") == "ObjectPattern"):
            return out
        for prop in p.get("properties", []) or []:
            if prop.get("type") != "Property":
                continue
            key = prop.get("key") or {}
            kn = key.get("name") or (
                key.get("value") if isinstance(key.get("value"), str) else None
            )
            if not kn or kn.lower() not in ("target", "currenttarget"):
                continue
            val = prop.get("value") or {}
            if val.get("type") == "Identifier" and val.get("name"):
                out.append(val["name"])
        return out

    def _pattern_names(self, pat: Any) -> list[str]:
        out: list[str] = []
        stack = [pat]
        d = 0
        while stack and d < 4000:
            d += 1
            p = stack.pop()
            if not isinstance(p, dict):
                continue
            t = p.get("type")
            if t == "Identifier":
                if p.get("name"):
                    out.append(p["name"])
            elif t == "ObjectPattern":
                for prop in p.get("properties", []) or []:
                    stack.append(
                        prop.get("value")
                        if prop.get("type") == "Property"
                        else prop.get("argument")
                    )
            elif t == "ArrayPattern":
                for el in p.get("elements", []) or []:
                    stack.append(el)
            elif t in ("RestElement", "AssignmentPattern"):
                stack.append(p.get("argument") or p.get("left"))
        if stack:
            self._depth_cap_hit = True
        return out

    @staticmethod
    def _pattern_exports(pat: Any) -> list[tuple[str, str | None]]:
        """Return `(local binding, imported property)` pairs for a require target."""
        if not isinstance(pat, dict):
            return []
        if pat.get("type") == "Identifier":
            name = pat.get("name")
            return [(name, None)] if isinstance(name, str) and name else []
        if pat.get("type") != "ObjectPattern":
            return []
        exports: list[tuple[str, str | None]] = []
        for prop in pat.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                continue
            key = prop.get("key") or {}
            imported = key.get("name") or key.get("value")
            value = prop.get("value") or {}
            while isinstance(value, dict) and value.get("type") == "AssignmentPattern":
                value = value.get("left") or {}
            local = value.get("name") if isinstance(value, dict) else None
            if isinstance(local, str) and local and isinstance(imported, str) and imported:
                exports.append((local, imported))
        return exports

    def _binding(self, name: str, scope: _Scope) -> tuple[int, str]:
        sid = scope.resolve(name)
        return (sid if sid is not None else 0, name)

    def _resolved_property_name(
        self,
        member: Any,
        scope: _Scope,
        env: dict,
    ) -> str:
        if not isinstance(member, dict) or member.get("type") != "MemberExpression":
            return ""
        if not member.get("computed"):
            return _prop_name(member)
        known, value = self._const_value(member.get("property"), scope, env)
        return value.lower() if known and isinstance(value, str) else ""

    def _resolve_write_target(
        self,
        target: Any,
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> _ResolvedWriteTarget:
        node = target if isinstance(target, dict) else {}
        node_type = node.get("type")
        owner = node.get("object") or {}
        owner_value: dict[str, Any] | None = None
        property_result: dict[str, Any] | None = None
        if node_type == "MemberExpression":
            evaluated_owner = self._eval(owner, scope, env, depth)
            owner_value = evaluated_owner if isinstance(evaluated_owner, dict) else None
            if node.get("computed"):
                evaluated_property = self._eval(node.get("property"), scope, env, depth)
                property_result = (
                    evaluated_property if isinstance(evaluated_property, dict) else None
                )

        property_value: str | int | None = None
        if node_type == "MemberExpression":
            if node.get("computed"):
                if (
                    isinstance(property_result, dict)
                    and property_result.get("label") == _CONST_VALUE
                ):
                    candidate = property_result.get("value")
                    known_property = True
                else:
                    known_property, candidate = self._const_value(
                        node.get("property"),
                        scope,
                        env,
                    )
                if (
                    known_property
                    and isinstance(candidate, (str, int))
                    and not isinstance(candidate, bool)
                ):
                    property_value = candidate
            else:
                candidate = _exact_prop_name(node)
                property_value = candidate if candidate else None
        member = property_value.lower() if isinstance(property_value, str) else ""

        owner_marker: dict[str, Any] | None = None
        if isinstance(owner_value, dict) and owner_value.get("label") == _OBJECT_REF:
            owner_marker = owner_value
        elif node_type == "MemberExpression":
            marker = self._object_marker(
                owner,
                scope,
                env,
                depth,
                evaluate_fallback=False,
            )
            if isinstance(marker, dict):
                owner_marker = marker

        heap_key: tuple[Any, ...] | None = None
        owner_root = owner_marker.get("root") if isinstance(owner_marker, dict) else None
        if (
            node_type == "MemberExpression"
            and isinstance(owner_root, tuple)
            and len(owner_root) == 2
            and property_value is not None
        ):
            prefix = owner_marker.get("path") if owner_marker is not None else None
            path = tuple(str(part) for part in prefix) if isinstance(prefix, tuple) else ()
            heap_key = ("heap", *owner_root, *path, str(property_value))
        elif node_type == "MemberExpression":
            unresolved_heap_key = self._heap_key(node, scope, env)
            heap_key = unresolved_heap_key if isinstance(unresolved_heap_key, tuple) else None

        browser_global_owner = bool(
            isinstance(owner_value, dict) and owner_value.get("label") == _BROWSER_GLOBAL_REF
        )
        global_event_constructor = ""
        ajax_global_name = ""
        ajax_method_root: tuple[int, str] | None = None
        ajax_method_members: tuple[str, ...] = ()
        xhr_global_name = ""
        xhr_method_root: tuple[int, str] | None = None
        xhr_method = ""

        if node_type == "Identifier":
            name = str(node.get("name") or "")
            if name in _EVENT_CONSTRUCTOR_NAMES and self._global_identifier(name, scope):
                global_event_constructor = name
            if name.lower() in {"axios", "fetch"} and self._global_identifier(
                name,
                scope,
            ):
                ajax_global_name = name.lower()
            if name in {"XDomainRequest", "XMLHttpRequest"} and self._global_identifier(
                name,
                scope,
            ):
                xhr_global_name = name
        elif node_type == "MemberExpression":
            if (
                browser_global_owner
                and isinstance(property_value, str)
                and property_value in _EVENT_CONSTRUCTOR_NAMES
            ):
                global_event_constructor = property_value
            if browser_global_owner and member in {"axios", "fetch"}:
                ajax_global_name = member
            elif (
                isinstance(owner_value, dict)
                and owner_value.get("label") == _AJAX_CALLABLE_REF
                and owner_value.get("kind") in {"axios_module", "axios_client"}
            ):
                ajax_root = owner_value.get("root")
                if isinstance(ajax_root, tuple) and len(ajax_root) == 2:
                    ajax_method_root = ajax_root
                    ajax_method_members = (
                        (member,)
                        if member in _AXIOS_METHODS
                        else tuple(sorted(_AXIOS_METHODS))
                        if not member
                        else ()
                    )
            constructor_names = ("XDomainRequest", "XMLHttpRequest")
            if browser_global_owner:
                xhr_global_name = next(
                    (candidate for candidate in constructor_names if candidate.lower() == member),
                    "",
                )
            if (
                isinstance(owner_root, tuple)
                and len(owner_root) == 2
                and self._xhr_instance(owner_root, env)
                and member in {"open", "send"}
            ):
                xhr_method_root = owner_root
                xhr_method = member

        typed_dom_owner = bool(
            isinstance(owner_marker, dict) and owner_marker.get("web_api") == "dom_element"
        )
        unshadowed_owner = bool(
            node_type == "MemberExpression"
            and owner.get("type") == "Identifier"
            and scope.resolve(owner.get("name", "")) is None
        )
        conventional_dom_owner = bool(
            unshadowed_owner and (owner.get("name") or "").lower() in _DOM_RECEIVER_NAMES
        )
        array_root = (
            owner_root
            if isinstance(owner_root, tuple)
            and len(owner_root) == 2
            and isinstance(owner_marker, dict)
            and owner_marker.get("container") == "array"
            else None
        )
        return _ResolvedWriteTarget(
            node=node,
            member=member,
            property_value=property_value,
            owner_value=owner_value,
            owner_marker=owner_marker,
            heap_key=heap_key,
            global_event_constructor=global_event_constructor,
            ajax_global_name=ajax_global_name,
            ajax_method_root=ajax_method_root,
            ajax_method_members=ajax_method_members,
            xhr_global_name=xhr_global_name,
            xhr_method_root=xhr_method_root,
            xhr_method=xhr_method,
            owner_is_dom_target=typed_dom_owner or conventional_dom_owner,
            owner_is_dom_target_allow_global=typed_dom_owner or unshadowed_owner,
            array_root=array_root,
        )

    @staticmethod
    def _global_identifier(name: str, scope: _Scope) -> bool:
        return bool(name) and scope.resolve(name) is None

    def _is_global_browser_host_expr(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name") or ""
        return (
            name in _LOCATION_GLOBAL_HOSTS
            and self._global_identifier(name, scope)
            and not self._direct_eval_shadows(name, scope, env)
        )

    def _is_global_location_expr(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        """Recognize only the real, unshadowed browser ``Location`` objects."""
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Identifier":
            name = node.get("name") or ""
            return (
                name == "location"
                and self._global_identifier(name, scope)
                and not self._direct_eval_shadows(name, scope, env)
            )
        if (
            node.get("type") != "MemberExpression"
            or _exact_prop_name(node) != "location"
            or self._direct_eval_shadows("location", scope, env)
        ):
            return False
        owner = node.get("object") or {}
        return self._is_global_browser_host_expr(
            owner,
            scope,
            env,
        ) or self._is_global_document_expr(owner, scope, env)

    def _is_location_value_expr(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        """Also preserve a real Location value passed through a lexical binding."""
        if self._is_global_location_expr(node, scope, env):
            return True
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        marker = env.get(self._binding(node.get("name", ""), scope))
        # A router hook's location object carries URL data but is not a navigable `Location`.
        return (
            isinstance(marker, dict)
            and marker.get("label") == "location"
            and not marker.get("router_location")
        )

    def _is_browser_global_value_expr(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        if self._is_global_browser_host_expr(node, scope, env):
            return True
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        marker = env.get(self._binding(node.get("name", ""), scope))
        return isinstance(marker, dict) and marker.get("label") == _BROWSER_GLOBAL_REF

    @staticmethod
    def _ajax_global_slot(name: str) -> tuple[str, str]:
        return "web-global-ajax", name.lower()

    @staticmethod
    def _ajax_method_slot(
        root: tuple[int, str],
        member: str,
    ) -> tuple[str, int, str, str]:
        return "web-ajax-method", root[0], root[1], member.lower()

    @staticmethod
    def _ajax_native_root(name: str) -> tuple[int, str]:
        return 0, f"\0web-native:{name.lower()}"

    def _ajax_native_marker(self, name: str, line: int) -> dict[str, Any]:
        normalized = name.lower()
        return {
            "label": _AJAX_CALLABLE_REF,
            "kind": "fetch" if normalized == "fetch" else "axios_module",
            "root": self._ajax_native_root(normalized),
            "line": line,
        }

    def _ajax_global_value(
        self,
        name: str,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> dict[str, Any] | None:
        normalized = name.lower()
        if normalized not in {"axios", "fetch"}:
            return None
        slot = self._ajax_global_slot(normalized)
        if slot in env:
            value = env.get(slot)
            return (
                dict(value)
                if isinstance(value, dict) and value.get("label") == _AJAX_CALLABLE_REF
                else None
            )
        if not self._global_provenance_active(name, node, scope):
            return None
        return self._ajax_native_marker(normalized, _line_of(node))

    def _ajax_identifier_value(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        name = str(node.get("name") or "")
        if (
            name.lower() in {"axios", "fetch"}
            and self._global_identifier(name, scope)
            and self._ajax_global_slot(name) in env
        ):
            return self._ajax_global_value(name, node, scope, env)
        binding = self._binding(name, scope)
        if binding in env:
            value = env.get(binding)
            return (
                dict(value)
                if isinstance(value, dict) and value.get("label") == _AJAX_CALLABLE_REF
                else None
            )
        client_kind = self._ajax_client_bindings.get(binding)
        if client_kind and self._provenance_binding_active(binding, node, scope):
            return {
                "label": _AJAX_CALLABLE_REF,
                "kind": ("axios_module" if client_kind == "axios" else "jquery_module"),
                "root": binding,
                "line": _line_of(node),
            }
        if self._global_identifier(name, scope):
            return self._ajax_global_value(name, node, scope, env)
        return None

    def _ajax_member_from_marker(
        self,
        marker: dict[str, Any],
        member: str,
        env: dict,
        *,
        line: int,
    ) -> dict[str, Any] | None:
        kind = marker.get("kind")
        normalized = member.lower()
        root = marker.get("root")
        if kind in {"axios_module", "axios_client"}:
            if normalized == "default" and kind == "axios_module":
                return dict(marker)
            if normalized == "create" and kind == "axios_module":
                return {
                    "label": _AJAX_CALLABLE_REF,
                    "kind": "axios_create",
                    "receiver_root": root,
                    "line": line,
                }
            if normalized not in _AXIOS_METHODS or not isinstance(root, tuple):
                return None
            slot = self._ajax_method_slot(root, normalized)
            if slot in env:
                value = env.get(slot)
                return (
                    dict(value)
                    if isinstance(value, dict) and value.get("label") == _AJAX_CALLABLE_REF
                    else None
                )
            return {
                "label": _AJAX_CALLABLE_REF,
                "kind": "axios_method",
                "method": normalized,
                "member": normalized,
                "receiver_kind": kind,
                "receiver_root": root,
                "line": line,
            }
        if kind == "jquery_module" and normalized in _JQUERY_AJAX_METHODS:
            return {
                "label": _AJAX_CALLABLE_REF,
                "kind": "jquery_method",
                "method": normalized,
                "receiver_root": root,
                "line": line,
            }
        return None

    def _ajax_callable_value(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Identifier":
            return self._ajax_identifier_value(node, scope, env)
        if not self._could_be_ajax_callable(node, scope, env):
            return None
        value = self._eval(node, scope, env, depth + 1)
        return (
            dict(value)
            if isinstance(value, dict) and value.get("label") == _AJAX_CALLABLE_REF
            else None
        )

    def _could_be_ajax_callable(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
        depth: int = 0,
    ) -> bool:
        """Recognize the closed callable-producing AJAX grammar without executing it."""
        if not isinstance(node, dict) or depth > 12:
            return False
        node_type = node.get("type")
        if node_type == "Identifier":
            return self._ajax_identifier_value(node, scope, env) is not None
        if node_type == "MemberExpression":
            member = self._resolved_property_name(node, scope, env)
            if member not in (
                _AXIOS_METHODS | _JQUERY_AJAX_METHODS | {"axios", "create", "default", "fetch"}
            ):
                return False
            owner = node.get("object") or {}
            if member in {"axios", "fetch"} and owner.get("type") == "Identifier":
                owner_name = str(owner.get("name") or "")
                owner_marker = env.get(self._binding(owner_name, scope))
                if (
                    owner_name.lower() in _GLOBAL_HOSTS
                    and self._global_identifier(owner_name, scope)
                ) or (
                    isinstance(owner_marker, dict)
                    and owner_marker.get("label") == _BROWSER_GLOBAL_REF
                ):
                    return True
            return self._could_be_ajax_callable(
                owner,
                scope,
                env,
                depth + 1,
            )
        if node_type != "CallExpression":
            return False
        callee = node.get("callee") or {}
        arguments = node.get("arguments") or []
        if (
            callee.get("type") == "Identifier"
            and callee.get("name") == "require"
            and self._global_identifier("require", scope)
            and arguments
            and isinstance(arguments[0], dict)
            and arguments[0].get("type") == "Literal"
            and arguments[0].get("value") == "axios"
        ):
            return True
        if callee.get("type") != "MemberExpression":
            return False
        if self._resolved_property_name(callee, scope, env) not in {"bind", "create"}:
            return False
        return self._could_be_ajax_callable(
            callee.get("object"),
            scope,
            env,
            depth + 1,
        )

    def _write_ajax_target(
        self,
        target: _ResolvedWriteTarget,
        value: dict | None,
        env: dict,
        *,
        guaranteed: bool,
    ) -> None:
        global_name = target.ajax_global_name
        root = target.ajax_method_root
        if root is not None:
            for method in target.ajax_method_members:
                exact = bool(
                    guaranteed
                    and isinstance(value, dict)
                    and value.get("label") == _AJAX_CALLABLE_REF
                    and value.get("kind") == "axios_method"
                    and value.get("member") == method
                    and value.get("receiver_root") == root
                )
                env[self._ajax_method_slot(root, method)] = (
                    dict(value)
                    if exact and isinstance(value, dict)
                    else {"label": _CLEAN_VALUE, "line": _line_of(target.node)}
                )
            return
        if not global_name:
            return
        expected = "fetch" if global_name == "fetch" else "axios_module"
        exact = bool(
            guaranteed
            and isinstance(value, dict)
            and value.get("label") == _AJAX_CALLABLE_REF
            and value.get("kind") == expected
        )
        env[self._ajax_global_slot(global_name)] = (
            dict(value)
            if exact and isinstance(value, dict)
            else {"label": _CLEAN_VALUE, "line": _line_of(target.node)}
        )

    def _is_global_call(
        self,
        callee: Any,
        expected: str,
        scope: _Scope,
        env: dict | None = None,
        *,
        member_hosts: set[str] | frozenset[str] = frozenset(),
    ) -> bool:
        if not isinstance(callee, dict):
            return False
        if callee.get("type") == "Identifier":
            name = callee.get("name") or ""
            return bool(
                name.lower() == expected
                and self._global_identifier(name, scope)
                and (env is None or not self._direct_eval_shadows(name, scope, env))
            )
        if callee.get("type") != "MemberExpression" or _prop_name(callee) != expected:
            return False
        obj = callee.get("object") or {}
        if obj.get("type") != "Identifier":
            return False
        host = obj.get("name") or ""
        return bool(
            host.lower() in member_hosts
            and self._global_identifier(host, scope)
            and (
                env is None
                or (
                    not self._direct_eval_shadows(host, scope, env)
                    and not self._direct_eval_shadows(expected, scope, env)
                )
            )
        )

    def _intrinsic_constructor_name(self, callee: Any, scope: _Scope) -> str:
        if not isinstance(callee, dict):
            return ""
        if callee.get("type") == "Identifier":
            name = callee.get("name") or ""
            return name if self._global_identifier(name, scope) else ""
        if callee.get("type") != "MemberExpression":
            return ""
        obj = callee.get("object") or {}
        prop = callee.get("property") or {}
        if obj.get("type") != "Identifier" or prop.get("type") != "Identifier":
            return ""
        host = obj.get("name") or ""
        if host.lower() not in _GLOBAL_HOSTS or not self._global_identifier(host, scope):
            return ""
        name = prop.get("name") or ""
        return name if isinstance(name, str) and name in _WEB_INTRINSIC_CONSTRUCTORS else ""

    def _global_event_constructor_name(
        self,
        node: Any,
        scope: _Scope,
        env: dict | None = None,
    ) -> str:
        if not isinstance(node, dict):
            return ""
        if node.get("type") == "Identifier":
            name = node.get("name") or ""
            return (
                str(name)
                if name in _EVENT_CONSTRUCTOR_NAMES and self._global_identifier(str(name), scope)
                else ""
            )
        if node.get("type") != "MemberExpression":
            return ""
        owner = node.get("object") or {}
        if owner.get("type") != "Identifier":
            return ""
        owner_name = owner.get("name") or ""
        direct_global = str(owner_name).lower() in _GLOBAL_HOSTS and self._global_identifier(
            str(owner_name), scope
        )
        owner_marker = env.get(self._binding(str(owner_name), scope)) if env is not None else None
        aliased_global = bool(
            isinstance(owner_marker, dict) and owner_marker.get("label") == _BROWSER_GLOBAL_REF
        )
        if not direct_global and not aliased_global:
            return ""
        prop = node.get("property") or {}
        property_name = prop.get("value") if node.get("computed") else prop.get("name")
        return str(property_name) if property_name in _EVENT_CONSTRUCTOR_NAMES else ""

    @staticmethod
    def _event_constructor_slot(name: str) -> tuple[str, str]:
        return "web-global-event-constructor", name

    def _event_constructor_value(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> dict | None:
        global_name = self._global_event_constructor_name(node, scope, env)
        if global_name:
            marker = env.get(self._event_constructor_slot(global_name))
            if marker is None:
                return {
                    "label": _EVENT_CONSTRUCTOR_REF,
                    "name": global_name,
                    "line": _line_of(node),
                }
            return (
                marker
                if isinstance(marker, dict) and marker.get("label") == _EVENT_CONSTRUCTOR_REF
                else None
            )
        if isinstance(node, dict) and node.get("type") == "Identifier":
            marker = env.get(self._binding(node.get("name", ""), scope))
            if isinstance(marker, dict) and marker.get("label") == _EVENT_CONSTRUCTOR_REF:
                return marker
        return None

    @staticmethod
    def _xhr_constructor_slot(name: str) -> tuple[str, str]:
        return "web-global-xhr-constructor", name

    def _xhr_constructor_candidate(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> tuple[bool, dict[str, Any] | None]:
        names = {"XDomainRequest", "XMLHttpRequest"}
        if not isinstance(node, dict):
            return False, None
        if node.get("type") == "Identifier":
            name = str(node.get("name") or "")
            binding = self._binding(name, scope)
            marker = env.get(binding)
            if isinstance(marker, dict) and marker.get("label") == _XHR_CONSTRUCTOR_REF:
                return True, dict(marker)
            if name not in names or not self._global_identifier(name, scope):
                return False, None
            slot = self._xhr_constructor_slot(name)
            if slot in env:
                value = env.get(slot)
                return True, (
                    dict(value)
                    if isinstance(value, dict) and value.get("label") == _XHR_CONSTRUCTOR_REF
                    else None
                )
            return True, {
                "label": _XHR_CONSTRUCTOR_REF,
                "name": name,
                "line": _line_of(node),
            }
        if node.get("type") != "MemberExpression":
            return False, None
        name = self._resolved_property_name(node, scope, env)
        canonical = next((candidate for candidate in names if candidate.lower() == name), "")
        if not canonical:
            return False, None
        owner = node.get("object") or {}
        if owner.get("type") != "Identifier":
            return False, None
        owner_name = str(owner.get("name") or "")
        direct_global = owner_name.lower() in _GLOBAL_HOSTS and self._global_identifier(
            owner_name, scope
        )
        owner_marker = env.get(self._binding(owner_name, scope))
        aliased_global = bool(
            isinstance(owner_marker, dict) and owner_marker.get("label") == _BROWSER_GLOBAL_REF
        )
        if not direct_global and not aliased_global:
            return False, None
        slot = self._xhr_constructor_slot(canonical)
        if slot in env:
            value = env.get(slot)
            return True, (
                dict(value)
                if isinstance(value, dict) and value.get("label") == _XHR_CONSTRUCTOR_REF
                else None
            )
        return True, {
            "label": _XHR_CONSTRUCTOR_REF,
            "name": canonical,
            "line": _line_of(node),
        }

    @staticmethod
    def _xhr_method_slot(
        root: tuple[int, str],
        method: str,
    ) -> tuple[str, int, str, str]:
        return "web-xhr-method", root[0], root[1], method

    @staticmethod
    def _xhr_instance(root: Any, env: dict) -> bool:
        return bool(
            isinstance(root, tuple) and env.get(("heap-meta", *root, "xhr_instance")) is True
        )

    def _xhr_method_value(
        self,
        root: tuple[int, str],
        method: str,
        env: dict,
        *,
        line: int,
    ) -> dict[str, Any] | None:
        if method not in {"open", "send"} or not self._xhr_instance(root, env):
            return None
        slot = self._xhr_method_slot(root, method)
        if slot in env:
            value = env.get(slot)
            return (
                dict(value)
                if isinstance(value, dict) and value.get("label") == _XHR_METHOD_REF
                else None
            )
        return {
            "label": _XHR_METHOD_REF,
            "method": method,
            "receiver_root": root,
            "line": line,
        }

    def _write_xhr_target(
        self,
        target: _ResolvedWriteTarget,
        value: dict | None,
        env: dict,
        *,
        guaranteed: bool,
    ) -> None:
        global_name = target.xhr_global_name
        root = target.xhr_method_root
        member = target.xhr_method
        if root is not None and member:
            exact = bool(
                guaranteed
                and isinstance(value, dict)
                and value.get("label") == _XHR_METHOD_REF
                and value.get("method") == member
                and value.get("receiver_root") == root
            )
            env[self._xhr_method_slot(root, member)] = (
                dict(value)
                if exact and isinstance(value, dict)
                else {"label": _CLEAN_VALUE, "line": _line_of(target.node)}
            )
            return
        if not global_name:
            return
        exact = bool(
            guaranteed
            and isinstance(value, dict)
            and value.get("label") == _XHR_CONSTRUCTOR_REF
            and value.get("name") == global_name
        )
        env[self._xhr_constructor_slot(global_name)] = (
            dict(value)
            if exact and isinstance(value, dict)
            else {"label": _CLEAN_VALUE, "line": _line_of(target.node)}
        )

    def _is_global_document_expr(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Identifier":
            name = node.get("name") or ""
            return (
                name == "document"
                and self._global_identifier(name, scope)
                and not self._direct_eval_shadows(
                    name,
                    scope,
                    env,
                    include_unresolved=False,
                )
            )
        if (
            node.get("type") != "MemberExpression"
            or _exact_prop_name(node) != "document"
            or self._direct_eval_shadows("document", scope, env)
        ):
            return False
        obj = node.get("object") or {}
        return self._is_global_browser_host_expr(obj, scope, env)

    @staticmethod
    def _static_member_name(node: Any) -> str:
        """Exact property name of `a.b` / `a["b"]`; "" for a dynamic computed key."""
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return ""
        prop = node.get("property") or {}
        if node.get("computed"):
            value = prop.get("value") if prop.get("type") == "Literal" else None
            return value if isinstance(value, str) else ""
        name = prop.get("name")
        return name if isinstance(name, str) else ""

    def _window_name_written(self, env: dict) -> bool:
        """Whether in-file code may have replaced the browsing-context name before this read.

        `window.name` is attacker-chosen only until the page itself assigns it. A program-level
        `var`/function `name` or an implicit-global `name = ...` anywhere in the file, and any
        member write through a window host or an alias of one on the current path, conservatively
        end that provenance. Lexical program bindings (`let`/`const`/`class`/imports) named `name`
        do not touch the global-object property and are ignored.
        """
        if "name" in self._program_var_names:
            return True
        if "name" not in self._program_lexical_names and self._provenance_reassignments.get(
            (0, "name")
        ):
            # An implicit-global `name = ...` (no program-level lexical `name`) writes the
            # global-object property.
            return True
        for key in env:
            if not (isinstance(key, tuple) and len(key) == 4 and key[0] == "heap"):
                continue
            if key[3] != "name":
                continue
            if key[1] == 0 and key[2] in _LOCATION_GLOBAL_HOSTS:
                return True
            host_marker = env.get((key[1], key[2]))
            if (
                isinstance(host_marker, dict)
                and host_marker.get("label") == _BROWSER_GLOBAL_REF
                and "step" not in host_marker
            ):
                return True
        return False

    def _is_global_history_expr(self, node: Any, scope: _Scope, env: dict) -> bool:
        """Recognize only the real, unshadowed `History` object (`history`, `window.history`)."""
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Identifier":
            name = node.get("name") or ""
            return (
                name == "history"
                and self._global_identifier(name, scope)
                and not self._direct_eval_shadows(name, scope, env)
            )
        if (
            self._static_member_name(node) != "history"
            or node.get("optional")
            or self._direct_eval_shadows("history", scope, env)
        ):
            return False
        return self._is_global_browser_host_expr(node.get("object"), scope, env)

    def _browser_property_source(
        self,
        node: dict,
        obj: Any,
        base: dict | None,
        exact_property: str,
        scope: _Scope,
        env: dict,
    ) -> dict | None:
        """`window.name` (window/self/top/parent/globalThis or an alias) and `history.state`."""
        if exact_property == "name":
            direct_host = self._is_global_browser_host_expr(obj, scope, env)
            aliased_host = bool(
                isinstance(obj, dict)
                and obj.get("type") == "Identifier"
                and scope.resolve(obj.get("name", "")) is not None
                and isinstance(base, dict)
                and base.get("label") == _BROWSER_GLOBAL_REF
                and "step" not in base
            )
            if (direct_host or aliased_host) and not self._window_name_written(env):
                host = obj.get("name") if direct_host and isinstance(obj, dict) else "window"
                return {
                    "label": "window_name",
                    "line": _line_of(node),
                    "step": f"{host}.name",
                }
            return None
        if exact_property == "state" and self._is_global_history_expr(obj, scope, env):
            return {
                "label": "history_state",
                "line": _line_of(node),
                "step": "history.state",
            }
        return None

    def _dom_element_marker(
        self,
        node: Any,
        tag: str | None,
        *,
        web_api: str = "dom_element",
    ) -> dict[str, Any]:
        marker: dict[str, Any] = {
            "label": _OBJECT_REF,
            "root": self._new_heap_root(),
            "container": "object",
            "web_api": web_api,
            "line": _line_of(node),
        }
        if tag:
            marker["tag"] = tag
        return marker

    def _dom_query_result(
        self,
        method: str,
        args: list,
        scope: _Scope,
        env: dict,
        node: dict,
    ) -> dict[str, Any]:
        """Typed element / element collection returned by a DOM factory or query, with the
        element type when the call proves it (`createElement("script")`, `querySelector("a.x")`,
        `getElementsByTagName("iframe")`)."""
        known, value = self._const_value(args[0], scope, env) if args else (False, None)
        text = value if known and isinstance(value, str) else None
        if method == "createelement":
            tag = text.lower() if text is not None else None
            return self._dom_element_marker(
                node,
                tag if tag is not None and _TAG_NAME_RE.fullmatch(tag) else None,
            )
        if method == "queryselector":
            return self._dom_element_marker(node, _selector_tag(text))
        if method == "queryselectorall":
            return self._dom_element_marker(node, _selector_tag(text), web_api="dom_collection")
        if method == "getelementsbytagname":
            tag = text.lower() if text is not None else None
            return self._dom_element_marker(
                node,
                tag if tag is not None and _TAG_NAME_RE.fullmatch(tag) else None,
                web_api="dom_collection",
            )
        if method in {"getelementsbyclassname", "getelementsbyname"}:
            return self._dom_element_marker(node, None, web_api="dom_collection")
        return self._dom_element_marker(node, None)

    def _object_marker(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
        depth: int,
        *,
        evaluate_fallback: bool = True,
    ) -> dict | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Identifier":
            binding = self._binding(node.get("name", ""), scope)
            marker = env.get(binding)
            if binding in self._event_param_bindings and binding not in env:
                return {
                    "label": _OBJECT_REF,
                    "root": binding,
                    "container": "object",
                    "web_api": "dom_element",
                    "line": _line_of(node),
                }
            if binding in self._event_object_bindings and binding not in env:
                return {
                    "label": _OBJECT_REF,
                    "root": binding,
                    "container": "object",
                    "web_api": "event",
                    "line": _line_of(node),
                }
            return (
                marker if isinstance(marker, dict) and marker.get("label") == _OBJECT_REF else None
            )
        if node.get("type") == "MemberExpression" and _prop_name(node) in {
            "target",
            "currenttarget",
        }:
            event = node.get("object") or {}
            if event.get("type") == "Identifier" and (
                (
                    self._binding(event.get("name", ""), scope) in self._event_object_bindings
                    and self._binding(event.get("name", ""), scope) not in env
                )
                or (
                    isinstance(
                        env.get(self._binding(event.get("name", ""), scope)),
                        dict,
                    )
                    and env[self._binding(event.get("name", ""), scope)].get("web_api") == "event"
                )
            ):
                event_marker = env.get(self._binding(event.get("name", ""), scope))
                return {
                    "label": _OBJECT_REF,
                    "root": (
                        event_marker.get("root")
                        if isinstance(event_marker, dict)
                        and isinstance(event_marker.get("root"), tuple)
                        else self._binding(event.get("name", ""), scope)
                    ),
                    "container": "object",
                    "web_api": "dom_element",
                    "line": _line_of(node),
                }
        if node.get("type") == "MemberExpression" and _prop_name(node) in _DOM_RECEIVER_NAMES:
            owner = node.get("object") or {}
            if owner.get("type") == "ThisExpression" or (
                owner.get("type") == "Identifier"
                and (owner.get("name") or "").lower() in _THIS_ALIASES
            ):
                return {
                    "label": _OBJECT_REF,
                    "root": self._binding("this", scope),
                    "container": "object",
                    "web_api": "dom_element",
                    "line": _line_of(node),
                }
        if (
            node.get("type") == "MemberExpression"
            and _prop_name(node) in {"body", "documentelement"}
            and self._is_global_document_expr(node.get("object"), scope, env)
        ):
            return {
                "label": _OBJECT_REF,
                "root": self._binding("document", scope),
                "container": "object",
                "web_api": "dom_element",
                "line": _line_of(node),
            }
        if not evaluate_fallback:
            return None
        value = self._expression_value(node, scope, env, depth + 1)
        return value if isinstance(value, dict) and value.get("label") == _OBJECT_REF else None

    def _is_dom_sink_target(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
        depth: int,
        *,
        allow_unshadowed_global: bool = False,
    ) -> bool:
        marker = self._object_marker(node, scope, env, depth)
        if isinstance(marker, dict) and marker.get("web_api") == "dom_element":
            return True
        return (
            isinstance(node, dict)
            and node.get("type") == "Identifier"
            and scope.resolve(node.get("name", "")) is None
            and (allow_unshadowed_global or (node.get("name") or "").lower() in _DOM_RECEIVER_NAMES)
        )

    def _is_react_factory_call(
        self,
        callee: Any,
        last: str,
        scope: _Scope,
    ) -> bool:
        if not isinstance(callee, dict):
            return False
        if callee.get("type") == "Identifier":
            name = callee.get("name") or ""
            binding = self._binding(name, scope)
            return (
                binding in self._react_direct_factory_bindings
                and self._provenance_binding_active(binding, callee, scope)
            ) or (
                last in _REACT_ELEMENT_CALLS
                and last != "createelement"
                and self._global_provenance_active(name, callee, scope)
            )
        if callee.get("type") != "MemberExpression" or last not in _REACT_ELEMENT_CALLS:
            return False
        obj = callee.get("object") or {}
        if obj.get("type") != "Identifier":
            return False
        root = obj.get("name") or ""
        binding = self._binding(root, scope)
        return (
            binding in self._react_namespace_bindings
            and self._provenance_binding_active(binding, obj, scope)
        ) or (
            root.lower() in _REACT_MEMBER_ROOTS and self._global_provenance_active(root, obj, scope)
        )

    def _is_this_reference(self, node: Any, scope: _Scope) -> bool:
        if not isinstance(node, dict):
            return False
        if node.get("type") == "ThisExpression":
            return True
        if node.get("type") != "Identifier":
            return False
        name = node.get("name") or ""
        resolved = scope.resolve(name) if name else None
        return resolved is not None and (resolved, name) in self._this_alias_bindings

    def _callee_exact_name(self, callee: Any) -> str:
        if not isinstance(callee, dict):
            return ""
        if callee.get("type") == "Identifier":
            name = callee.get("name")
            return name if isinstance(name, str) else ""
        return self._static_member_name(callee)

    def _callee_root_identifier(self, callee: Any) -> dict | None:
        """Identifier at the root of `r.a.createElement`, `a().createElement`, `(0,o.default).x`."""
        current = callee
        for _ in range(16):
            current = _unwrap_bundler_callee(current)
            if not isinstance(current, dict):
                return None
            current_type = current.get("type")
            if current_type == "Identifier":
                return current
            if current_type == "MemberExpression":
                current = current.get("object")
            elif current_type == "CallExpression":
                current = current.get("callee")
            else:
                return None
        return None

    def _vue_dynamic_props_signature(self, node: Any, scope: _Scope, env: dict) -> bool:
        """The Vue 3 template compiler's dynamic-props list naming `innerHTML` (`v-html`),
        inline or hoisted (`const _hoisted_1 = ["innerHTML"]`)."""
        names = self._static_strings(node, scope, env)
        return names is not None and "innerHTML" in names

    def _vnode_factory_evidence(
        self,
        callee: Any,
        args: list,
        scope: _Scope,
        env: dict,
    ) -> tuple[str | None, str | None]:
        """(React evidence, Vue evidence) for a virtual-node factory call: "typed" for proven
        import provenance, "shape" for a factory name on a bundler module value (or the compiled
        Vue dynamic-props signature), None otherwise. A factory-named callee whose root has
        in-file evidence of being something else (a parameter, a local function or object, an
        import from another module, a reassigned/killed binding) gets no evidence."""
        inner = _unwrap_bundler_callee(callee)
        if not isinstance(inner, dict) or inner.get("type") not in {
            "Identifier",
            "MemberExpression",
        }:
            return None, None
        name = self._callee_exact_name(inner)
        react: str | None = None
        vue: str | None = None
        if self._is_react_factory_call(inner, name.lower(), scope):
            react = "typed"
        root = self._callee_root_identifier(inner)
        root_name = root.get("name", "") if isinstance(root, dict) else ""
        root_scope = scope.resolve(root_name) if root_name else None
        root_binding = (root_scope, root_name) if root_scope is not None else (0, root_name)
        typed_react_root = (
            root_binding in self._react_namespace_bindings
            or root_binding in self._react_direct_factory_bindings
        )
        opaque_root = self._opaque_module_root(root, scope, env)
        if (
            react is None
            and name in _REACT_SHAPE_FACTORY_NAMES
            and not typed_react_root
            and (opaque_root or self._external_import_root(root_binding))
        ):
            react = "shape"
        # An import binding is immutable, so a factory import of Vue's runtime identifies the
        # call under any local alias (`import {h as _h} from "vue"`).
        imported_callee = inner.get("type") == "Identifier" and root_scope is not None
        if imported_callee and root_binding in self._vue_factory_import_bindings:
            vue = "typed"
        elif name in _VUE_FACTORY_NAMES:
            if (
                inner.get("type") == "MemberExpression"
                and root is inner.get("object")
                and root_binding in self._vue_namespace_import_bindings
            ):
                vue = "typed"
            elif opaque_root:
                vue = "shape"
        if vue is None and imported_callee and root_binding in self._vue_runtime_hyperscript_bindings:
            vue = "shape"
        if vue is None and len(args) >= 5 and self._vue_dynamic_props_signature(args[4], scope, env):
            vue = "shape"
        return react, vue

    def _vnode_sinks(
        self,
        callee: Any,
        args: list,
        scope: _Scope,
        env: dict,
    ) -> list[tuple[dict[str, Any], str, str, _SinkProfile | None]]:
        """HTML-bearing props of a virtual-node factory call: React `dangerouslySetInnerHTML`
        `__html`, Vue `innerHTML` props, and Vue 2 render data `domProps.innerHTML`."""
        props = args[1] if len(args) >= 2 else None
        if not isinstance(props, dict) or props.get("type") != "ObjectExpression":
            return []
        react, vue = self._vnode_factory_evidence(callee, args, scope, env)
        sinks: list[tuple[dict[str, Any], str, str, _SinkProfile | None]] = []
        for prop in props.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                continue
            value = prop.get("value")
            if not isinstance(value, dict):
                continue
            key_name = _exact_prop_name({"property": prop.get("key")})
            if prop.get("computed") and (prop.get("key") or {}).get("type") != "Literal":
                continue
            if react is not None and key_name.lower() == "dangerouslysetinnerhtml":
                if value.get("type") != "ObjectExpression":
                    continue
                for html_prop in value.get("properties", []) or []:
                    if (
                        isinstance(html_prop, dict)
                        and html_prop.get("type") == "Property"
                        and _prop_name({"property": html_prop.get("key")}) == "__html"
                        and isinstance(html_prop.get("value"), dict)
                    ):
                        sinks.append(
                            (
                                html_prop["value"],
                                "",
                                "dangerouslySetInnerHTML",
                                None if react == "typed" else _REACT_SHAPE_SINK_PROFILE,
                            )
                        )
            elif vue is not None and key_name == "innerHTML":
                sinks.append(
                    (
                        value,
                        "",
                        "vnode innerHTML",
                        None if vue == "typed" else _VNODE_SHAPE_SINK_PROFILE,
                    )
                )
            elif key_name == "domProps" and value.get("type") == "ObjectExpression":
                for dom_prop in value.get("properties", []) or []:
                    if (
                        isinstance(dom_prop, dict)
                        and dom_prop.get("type") == "Property"
                        and _exact_prop_name({"property": dom_prop.get("key")}) == "innerHTML"
                        and isinstance(dom_prop.get("value"), dict)
                    ):
                        sinks.append(
                            (
                                dom_prop["value"],
                                "",
                                "domProps.innerHTML",
                                _VUE2_DOMPROPS_SINK_PROFILE,
                            )
                        )
        return sinks

    def _router_hook_source(
        self,
        node: dict,
        callee: Any,
        scope: _Scope,
        env: dict,
    ) -> dict | None:
        """`useLocation()` / `useSearchParams()` of a router: the current URL (TNT-09).

        Exact router imports are proven; the same hook name on a bundler module value is assumed
        (`(0, o.useLocation)()`). Local definitions are resolved and executed before this point.
        """
        inner = _unwrap_bundler_callee(callee)
        if not isinstance(inner, dict):
            return None
        hook: str | None = None
        assumed = False
        if inner.get("type") == "Identifier":
            name = inner.get("name") or ""
            resolved = scope.resolve(name) if name else None
            binding = (resolved if resolved is not None else 0, name)
            hook = self._router_hook_import_bindings.get(binding)
            if hook is None and name in _ROUTER_HOOK_SOURCES and self._opaque_module_root(
                inner, scope, env
            ):
                hook, assumed = name, True
        elif inner.get("type") == "MemberExpression":
            name = self._static_member_name(inner)
            if name not in _ROUTER_HOOK_SOURCES:
                return None
            owner = inner.get("object") or {}
            owner_name = owner.get("name", "") if owner.get("type") == "Identifier" else ""
            resolved = scope.resolve(owner_name) if owner_name else None
            namespace_source = self._router_namespace_import_sources.get(
                (resolved if resolved is not None else 0, owner_name)
            )
            if namespace_source is not None and namespace_source in _ROUTER_HOOK_SOURCES[name]:
                hook = name
            elif self._opaque_module_root(self._callee_root_identifier(inner), scope, env):
                hook, assumed = name, True
        if hook is None:
            return None
        location: dict[str, Any] = {
            "label": "location",
            "line": _line_of(node),
            "step": f"{hook}()",
            "router_location": True,
        }
        if assumed:
            location["provenance_assumptions"] = [_ROUTER_HOOK_ASSUMPTION]
        if hook == "useLocation":
            return location
        # react-router returns [searchParams, setSearchParams]; next/navigation returns the
        # (read-only) URLSearchParams itself. The marker models both shapes.
        params = {
            "label": _OBJECT_REF,
            "root": self._new_heap_root(),
            "container": "object",
            "web_api": "url_search_params",
            "value_taint": location,
            "line": _line_of(node),
        }
        root = self._new_heap_root()
        env[("heap", *root, "0")] = params
        env[("heap", *root, "1")] = {"label": _CLEAN_VALUE, "line": _line_of(node)}
        env[("heap-meta", *root, "length")] = 2
        return {
            "label": _OBJECT_REF,
            "root": root,
            "container": "array",
            "web_api": "url_search_params",
            "value_taint": location,
            "line": _line_of(node),
        }

    def _const_value(
        self, node: Any, scope: _Scope | None = None, env: dict | None = None, *, depth: int = 0
    ) -> tuple[bool, Any]:
        """Return a side-effect-free literal value when it can be proven statically."""
        if not isinstance(node, dict) or depth > _MAX_DEPTH:
            return False, None
        raw_range = node.get("range")
        if (
            isinstance(raw_range, (list, tuple))
            and len(raw_range) == 2
            and all(isinstance(offset, int) for offset in raw_range)
        ):
            intrinsic_value = self._static_intrinsic_values.get((raw_range[0], raw_range[1]))
            if intrinsic_value is not None:
                return True, intrinsic_value
        t = node.get("type")
        if t == "Literal" and "value" in node:
            return True, node.get("value")
        if t == "Identifier" and scope is not None and env is not None:
            name = node.get("name", "")
            binding = self._binding(name, scope)
            marker = env.get(binding)
            if isinstance(marker, dict) and marker.get("label") == _CONST_VALUE:
                return True, marker.get("value")
            if name == "undefined" and scope.resolve(name) is None:
                return True, None
        if t == "UnaryExpression" and node.get("operator") == "!":
            known, value = self._const_value(node.get("argument"), scope, env, depth=depth + 1)
            return (True, not bool(value)) if known else (False, None)
        if t == "UnaryExpression" and node.get("operator") == "void":
            return True, None
        if t == "UnaryExpression" and node.get("operator") in {"+", "-"}:
            known, value = self._const_value(node.get("argument"), scope, env, depth=depth + 1)
            if known and isinstance(value, (int, float)) and not isinstance(value, bool):
                return True, value if node.get("operator") == "+" else -value
        if t == "BinaryExpression" and node.get("operator") in {"+", "===", "!=="}:
            left_known, left = self._const_value(node.get("left"), scope, env, depth=depth + 1)
            right_known, right = self._const_value(node.get("right"), scope, env, depth=depth + 1)
            if left_known and right_known:
                if node["operator"] == "+":
                    if (
                        isinstance(left, str) and isinstance(right, str)
                        and len(left) + len(right) <= MAX_JS_LITERAL_SOURCE_CHARACTERS
                    ):
                        return True, left + right
                    return False, None
                same = self._strict_literal_key(left) == self._strict_literal_key(right)
                return True, same if node.get("operator") == "===" else not same
        return False, None

    def _const_truth(
        self, node: Any, scope: _Scope | None = None, env: dict | None = None
    ) -> bool | None:
        known, value = self._const_value(node, scope, env)
        return bool(value) if known else None

    # ------------------------------------------------------------ function analysis (flow-sensitive)

    def _run_function(
        self,
        fnode: dict,
        fsid: int,
        seed_env: dict,
        depth: int,
        effect_env: dict | None = None,
        abrupt_target: list[_AbruptState] | None = None,
        yield_target: list[dict | None] | None = None,
    ) -> dict | None:
        """Analyze a function body with `seed_env` (inherited closure env + seeded params), in
        source order (flow-sensitive). Returns the function's return taint. Re-entrancy guard."""
        if depth > 30:
            self._depth_cap_hit = True
            return None
        if self._work > self._work_limit:
            self._work_cap_hit = True
            return None
        if fsid in self._analyzing:
            self._recursion_hit = True
            return None
        if self._collect_direct_invocations and fsid != 0:
            self._program_executed_functions.add(id(fnode))
        scope = self._scopes[fsid]
        env = dict(seed_env)
        body = fnode if fnode.get("type") == "Program" else fnode.get("body")
        self._analyzing.add(fsid)
        self._abrupt_frames.append(abrupt_target)
        if yield_target is not None:
            self._yield_frames.append(yield_target)
        try:
            # arrow with expression body -> the body IS the return expression
            if isinstance(body, dict) and body.get("type") not in ("BlockStatement", "Program"):
                return self._expression_value(body, scope, env, depth)
            return self._exec(body, scope, env, depth)
        finally:
            if yield_target is not None:
                self._yield_frames.pop()
            self._abrupt_frames.pop()
            self._analyzing.discard(fsid)
            if effect_env is not None:
                effect_env.clear()
                effect_env.update(env)

    def _exec(self, node: Any, scope: _Scope, env: dict, depth: int) -> dict | None:
        """Execute a statement/block in order, mutating env; returns any return taint."""
        if not isinstance(node, dict):
            return None
        if depth > _MAX_DEPTH:
            self._depth_cap_hit = True
            return None
        work = self._work + 1
        self._work = work
        if work > self._work_limit or not work & _DEADLINE_SAMPLE_MASK and self._deadline_cut():
            self._work_cap_hit = True
            return None
        t = node.get("type")
        scope = self._scope_for_node(node, scope)

        if t in ("Program", "BlockStatement", "StaticBlock"):
            ret = None
            program_root = id(node) == self._program_root_id
            for index, s in enumerate(node.get("body", []) or []):
                if program_root and self._work < self._work_limit:
                    # This top-level statement takes its first step within budget.
                    self._program_cursor = index
                r = self._exec(s, scope, env, depth)
                if r is not None:
                    ret = r
                # DQ-C03: statements after a statement that ALWAYS diverges are UNREACHABLE, so an
                # unreachable sink (e.g. `return; el.innerHTML=x`, or a sink after an if whose BOTH
                # branches return, or after a try whose paths all diverge) must not be analyzed as a
                # reachable -- and thus falsely "confirmed" -- flow. `_always_diverges` is conservative
                # (only stops when every path provably diverges), so it never drops a reachable sink.
                if self._always_diverges_in_env(s, scope, env):
                    if program_root:
                        # Everything after this statement is proven unreachable: never a
                        # degraded entry.
                        self._program_diverged_index = index
                    break
            return ret
        if t == "VariableDeclaration":
            for d in node.get("declarations", []) or []:
                self._exec_declarator(d, scope, env, depth)
            return None
        if t == "ExpressionStatement":
            self._eval(node.get("expression"), scope, env, depth)
            return None
        if t == "ReturnStatement":
            arg = node.get("argument")
            result = (
                self._expression_value(arg, scope, env, depth) if isinstance(arg, dict) else None
            )
            self._capture_abrupt_state(
                "return",
                env,
                result or {"label": _CLEAN_VALUE, "line": _line_of(node)},
            )
            return result
        if t == "IfStatement":
            # Fork the env per branch and UNION at the join -- mutually-exclusive branches must
            # not share taint (else the if-branch's taint leaks into the else-branch's sink).
            self._eval(node.get("test"), scope, env, depth)
            truth = self._const_truth(node.get("test"), scope, env)
            if truth is True:
                return self._exec(node.get("consequent"), scope, env, depth)
            if truth is False:
                return self._exec(node.get("alternate"), scope, env, depth)
            then_condition = self._branch_condition(node.get("test"), scope, True)
            else_condition = self._branch_condition(node.get("test"), scope, False)
            then_feasible = self._condition_is_feasible(then_condition, env)
            else_feasible = self._condition_is_feasible(else_condition, env)
            env_then = self._env_for_condition(env, then_condition)
            env_else = self._env_for_condition(env, else_condition)
            origin_when_true, origin_when_false = self._origin_guard_tokens(
                node.get("test"), scope, env
            )
            self._mark_origin_checked(env_then, origin_when_true)
            self._mark_origin_checked(env_else, origin_when_false)
            r1 = r2 = None
            self._approx += 1
            try:
                if then_feasible:
                    if then_condition is not None:
                        self._path_conditions.append({then_condition[0]: then_condition[1]})
                    try:
                        r1 = self._tag_current_conditions(
                            self._exec(node.get("consequent"), scope, env_then, depth), env_then
                        )
                    finally:
                        if then_condition is not None:
                            self._path_conditions.pop()
                if else_feasible:
                    if else_condition is not None:
                        self._path_conditions.append({else_condition[0]: else_condition[1]})
                    try:
                        r2 = self._tag_current_conditions(
                            self._exec(node.get("alternate"), scope, env_else, depth), env_else
                        )
                    finally:
                        if else_condition is not None:
                            self._path_conditions.pop()
            finally:
                self._approx -= 1
            join_envs = []
            if then_feasible and not self._always_diverges_in_env(
                node.get("consequent"),
                scope,
                env_then,
            ):
                join_envs.append(env_then)
            alternate = node.get("alternate")
            if else_feasible and (
                not isinstance(alternate, dict)
                or not self._always_diverges_in_env(
                    alternate,
                    scope,
                    env_else,
                )
            ):
                join_envs.append(env_else)
            if join_envs:
                self._merge_env(env, *join_envs)
            else:
                env.clear()
            return r1 or r2
        if t in (
            "ForStatement",
            "ForInStatement",
            "ForOfStatement",
            "WhileStatement",
            "DoWhileStatement",
        ):
            exact_forof_values: list[dict | None] | None = None
            iterable_value: dict | None = None
            if t == "ForStatement":
                init = node.get("init")
                if isinstance(init, dict):
                    (self._exec if init.get("type") == "VariableDeclaration" else self._eval)(
                        init, scope, env, depth
                    )
                test = node.get("test")
                if isinstance(test, dict):
                    self._eval(test, scope, env, depth)
                    if self._const_truth(test, scope, env) is False:
                        return None
            elif t in ("ForInStatement", "ForOfStatement"):
                right = node.get("right")
                if isinstance(right, dict):
                    if t == "ForOfStatement":
                        exact_forof_values = self._exact_iterable_values(right, scope, env, depth)
                    if exact_forof_values is None:
                        iterable_value = self._eval(right, scope, env, depth)
                left = node.get("left")
                if isinstance(left, dict):
                    if exact_forof_values is not None:
                        if not exact_forof_values:
                            return None
                    else:
                        (self._exec if left.get("type") == "VariableDeclaration" else self._eval)(
                            left, scope, env, depth
                        )
                        if (
                            t == "ForOfStatement"
                            and isinstance(iterable_value, dict)
                            and iterable_value.get("label") not in _STATE_LABELS
                        ):
                            self._assign_loop_target(
                                left,
                                {
                                    **iterable_value,
                                    "step": "iterable element",
                                    "approx": True,
                                },
                                scope,
                                env,
                                depth,
                            )
            elif t == "WhileStatement":
                test = node.get("test")
                if isinstance(test, dict):
                    self._eval(test, scope, env, depth)
                    if self._const_truth(test, scope, env) is False:
                        return None
            if exact_forof_values is not None:
                left = node.get("left") or {}
                body = node.get("body") or {}
                if node.get("await"):
                    awaited_values: list[dict | None] = []
                    for exact_value in exact_forof_values:
                        if (
                            isinstance(exact_value, dict)
                            and exact_value.get("label") == _PROMISE_REF
                        ):
                            if exact_value.get("rejected"):
                                rejected_value = exact_value.get("rejected_value")
                                self._capture_exception_state(
                                    env,
                                    approximate=bool(exact_value.get("fulfilled")),
                                    value=(
                                        rejected_value if isinstance(rejected_value, dict) else None
                                    ),
                                )
                            fulfilled_value = exact_value.get("fulfilled_value")
                            awaited_values.append(
                                fulfilled_value
                                if exact_value.get("fulfilled")
                                and isinstance(fulfilled_value, dict)
                                else {
                                    "label": _CLEAN_VALUE,
                                    "line": _line_of(node),
                                }
                            )
                        else:
                            awaited_values.append(exact_value)
                    exact_forof_values = awaited_values
                if self._control_outcomes(body) == {"normal"}:
                    for element in exact_forof_values:
                        self._assign_loop_target(left, element, scope, env, depth)
                        self._exec(body, scope, env, depth)
                    return None
                self._assign_loop_target(
                    left,
                    self._merge_promise_values(exact_forof_values),
                    scope,
                    env,
                    depth,
                )
            # Compute a bounded reaching-definition fixed point over the loop backedge. Findings
            # inside a loop remain probable because exact iteration predicates are not modeled, but
            # a flow that first appears on iteration 2+ must not be lost.
            pre_body = dict(env)
            entry_env = dict(env)
            exit_states: list[dict] = []
            converged = False
            test = node.get("test")
            condition_can_exit = t in ("ForInStatement", "ForOfStatement")
            if t in ("ForStatement", "WhileStatement", "DoWhileStatement"):
                condition_can_exit = (
                    isinstance(test, dict) and self._const_truth(test, scope, env) is not True
                )
            for _ in range(_MAX_LOOP_ITERATIONS):
                body_env = dict(entry_env)
                break_envs: list[dict] = []
                self._break_frames.append(break_envs)
                self._approx += 1
                try:
                    self._exec(node.get("body"), scope, body_env, depth)
                    if (
                        t == "ForStatement"
                        and isinstance(node.get("update"), dict)
                        and not self._always_diverges_in_env(
                            node.get("body"),
                            scope,
                            body_env,
                        )
                    ):
                        self._eval(node.get("update"), scope, body_env, depth)
                    if t == "DoWhileStatement" and isinstance(node.get("test"), dict):
                        self._eval(node.get("test"), scope, body_env, depth)
                finally:
                    self._approx -= 1
                    self._break_frames.pop()
                exit_states.extend(break_envs)
                if condition_can_exit:
                    exit_states.append(body_env)
                if self._always_diverges_in_env(
                    node.get("body"),
                    scope,
                    body_env,
                ):
                    converged = True
                    break
                next_entry: dict = {}
                self._merge_env(next_entry, entry_env, body_env)
                if next_entry == entry_env:
                    converged = True
                    break
                entry_env = next_entry
            if not converged:
                self._loop_cap_hit = True
            zero_iteration = (
                t != "DoWhileStatement" and condition_can_exit and exact_forof_values is None
            )
            possible_exits = ([pre_body] if zero_iteration else []) + exit_states
            if possible_exits:
                self._merge_env(env, *possible_exits)
            else:
                env.clear()
            for k, v in list(env.items()):
                if (
                    isinstance(v, dict)
                    and v.get("label")
                    not in {
                        _OBJECT_REF,
                        _CONST_VALUE,
                        _READER_OBJ,
                        _JQUERY_OBJ,
                        _PATH_CONDITION,
                        _PATH_INVALIDATED,
                    }
                    and pre_body.get(k) != v
                    and not v.get("approx")
                ):
                    env[k] = {**v, "approx": True}
            return None
        if t == "TryStatement":
            pre = dict(env)
            normal_env = dict(pre)
            exception_envs: list[dict] = []
            block_abrupt: list[_AbruptState] = []
            block_breaks: list[dict] = []
            self._exception_frames.append(exception_envs)
            self._abrupt_frames.append(block_abrupt)
            self._break_frames.append(block_breaks)
            try:
                self._exec(node.get("block"), scope, normal_env, depth)
            finally:
                self._break_frames.pop()
                self._abrupt_frames.pop()
                self._exception_frames.pop()
            h = node.get("handler")
            outcomes: list[dict] = []
            handler_abrupt: list[_AbruptState] = []
            if not self._always_diverges_in_env(
                node.get("block"),
                scope,
                normal_env,
            ):
                outcomes.append(normal_env)
            if isinstance(h, dict):
                for exception_env in exception_envs:
                    env_catch = dict(exception_env)
                    caught_value = env_catch.pop(_EXCEPTION_VALUE_KEY, None)
                    env_catch.pop(_STATIC_EVAL_THROW_KEY, None)
                    catch_scope = self._scope_for_node(h, scope)
                    catch_param = h.get("param") or {}
                    if isinstance(catch_param, dict):
                        if catch_param.get("type") in {
                            "ObjectPattern",
                            "ArrayPattern",
                            "AssignmentPattern",
                        }:
                            self._assign_destructure(
                                catch_param,
                                caught_value,
                                catch_scope,
                                env_catch,
                                depth + 1,
                            )
                        else:
                            self._assign_pattern(
                                catch_param,
                                caught_value
                                if isinstance(caught_value, dict)
                                else {
                                    "label": _CLEAN_VALUE,
                                    "line": _line_of(catch_param),
                                },
                                catch_scope,
                                env_catch,
                            )
                    caught_exceptions: list[dict] = []
                    caught_breaks: list[dict] = []
                    current_abrupt: list[_AbruptState] = []
                    self._exception_frames.append(caught_exceptions)
                    self._abrupt_frames.append(current_abrupt)
                    self._break_frames.append(caught_breaks)
                    try:
                        self._exec(h.get("body"), scope, env_catch, depth)
                    finally:
                        self._break_frames.pop()
                        self._abrupt_frames.pop()
                        self._exception_frames.pop()
                    handler_abrupt.extend(current_abrupt)
                    for escaped in caught_exceptions:
                        escaped_env = dict(escaped)
                        escaped_value = escaped_env.pop(_EXCEPTION_VALUE_KEY, None)
                        item: _AbruptState = (
                            "throw",
                            escaped_env,
                            escaped_value if isinstance(escaped_value, dict) else None,
                        )
                        if item not in handler_abrupt:
                            handler_abrupt.append(item)
                    if not self._always_diverges_in_env(
                        h.get("body"),
                        catch_scope,
                        env_catch,
                    ):
                        outcomes.append(env_catch)
            abrupt = [
                item for item in block_abrupt if not (isinstance(h, dict) and item[0] == "throw")
            ]
            abrupt.extend(handler_abrupt)
            if not isinstance(h, dict):
                for escaped in exception_envs:
                    escaped_env = dict(escaped)
                    escaped_value = escaped_env.pop(_EXCEPTION_VALUE_KEY, None)
                    item = (
                        "throw",
                        escaped_env,
                        escaped_value if isinstance(escaped_value, dict) else None,
                    )
                    if item not in abrupt:
                        abrupt.append(item)
            finalizer = node.get("finalizer")
            final_outcomes: list[dict] = []
            resulting_abrupt: list[_AbruptState] = []
            if isinstance(finalizer, dict):

                def apply_finalizer(start_env: dict) -> tuple[dict, list[_AbruptState], bool]:
                    final_env = dict(start_env)
                    final_env.pop(_STATIC_EVAL_THROW_KEY, None)
                    final_abrupt: list[_AbruptState] = []
                    final_exceptions: list[dict] = []
                    final_breaks: list[dict] = []
                    self._exception_frames.append(final_exceptions)
                    self._abrupt_frames.append(final_abrupt)
                    self._break_frames.append(final_breaks)
                    try:
                        self._exec(finalizer, scope, final_env, depth)
                    finally:
                        self._break_frames.pop()
                        self._abrupt_frames.pop()
                        self._exception_frames.pop()
                    for escaped in final_exceptions:
                        escaped_env = dict(escaped)
                        escaped_value = escaped_env.pop(_EXCEPTION_VALUE_KEY, None)
                        item: _AbruptState = (
                            "throw",
                            escaped_env,
                            escaped_value if isinstance(escaped_value, dict) else None,
                        )
                        if item not in final_abrupt:
                            final_abrupt.append(item)
                    return (
                        final_env,
                        final_abrupt,
                        not self._always_diverges_in_env(finalizer, scope, start_env),
                    )

                for outcome in outcomes:
                    final_env, final_abrupt, completes = apply_finalizer(outcome)
                    resulting_abrupt.extend(
                        item for item in final_abrupt if item not in resulting_abrupt
                    )
                    if completes:
                        final_outcomes.append(final_env)
                for kind, abrupt_env, value in abrupt:
                    final_env, final_abrupt, completes = apply_finalizer(abrupt_env)
                    resulting_abrupt.extend(
                        item for item in final_abrupt if item not in resulting_abrupt
                    )
                    if completes:
                        item = (kind, final_env, value)
                        if item not in resulting_abrupt:
                            resulting_abrupt.append(item)
            else:
                final_outcomes = outcomes
                resulting_abrupt = abrupt
            for kind, abrupt_env, value in resulting_abrupt:
                self._capture_abrupt_state(kind, abrupt_env, value)
                if kind == "break" and self._break_frames:
                    if abrupt_env not in self._break_frames[-1]:
                        self._break_frames[-1].append(abrupt_env)
                elif kind == "throw":
                    self._capture_exception_state(abrupt_env, approximate=False, value=value)
            if final_outcomes:
                self._merge_env(env, *final_outcomes)
            else:
                env.clear()
            return_values: list[dict[str, Any] | None] = [
                dict(value)
                for kind, _, value in resulting_abrupt
                if kind == "return"
                and isinstance(value, dict)
                and value.get("label") not in {_CLEAN_VALUE, _CONST_VALUE}
            ]
            taint_return = self._combine_concat_taint(return_values)
            return taint_return or (return_values[0] if return_values else None)
        if t == "SwitchStatement":
            # Analyze every possible case-entry path, respecting fallthrough and stopping at an
            # unlabeled break/return/throw. Unknown dispatch is conditional evidence, never a
            # confirmed path.
            self._eval(node.get("discriminant"), scope, env, depth)
            case_envs = []
            cases = [c for c in (node.get("cases") or []) if isinstance(c, dict)]
            known_disc, disc_value = self._const_value(node.get("discriminant"), scope, env)
            starts: list[int] = []
            if known_disc:
                default_idx = None
                for idx, case in enumerate(cases):
                    if case.get("test") is None:
                        default_idx = idx
                        continue
                    known_case, case_value = self._const_value(case.get("test"), scope, env)
                    if known_case and case_value == disc_value:
                        starts = [idx]
                        break
                if not starts and default_idx is not None:
                    starts = [default_idx]
            else:
                starts = list(range(len(cases)))
            for start in starts:
                ce = dict(env)
                switch_break_envs: list[dict] = []
                self._break_frames.append(switch_break_envs)
                if not known_disc:
                    self._approx += 1
                try:
                    stop = False
                    completes = True
                    for case in cases[start:]:
                        for s in case.get("consequent", []) or []:
                            if s.get("type") == "BreakStatement" and not s.get("label"):
                                stop = True
                                break
                            self._exec(s, scope, ce, depth)
                            if self._always_diverges_in_env(s, scope, ce):
                                stop = True
                                completes = False
                                break
                        if stop:
                            break
                finally:
                    if not known_disc:
                        self._approx -= 1
                    self._break_frames.pop()
                case_envs.extend(switch_break_envs)
                if completes:
                    case_envs.append(ce)
            if not known_disc and not any(c.get("test") is None for c in cases):
                case_envs.append(dict(env))
            if case_envs:
                self._merge_env(env, *case_envs)
            return None
        if t == "WithStatement":
            self._eval(node.get("object"), scope, env, depth)
            return self._exec(node.get("body"), scope, env, depth)
        if t == "LabeledStatement":
            return self._exec(node.get("body"), scope, env, depth)
        if t == "ClassDeclaration":
            identifier = node.get("id") or {}
            super_class = node.get("superClass")
            if isinstance(super_class, dict):
                self._eval(super_class, scope, env, depth + 1)
            if identifier.get("type") == "Identifier":
                declaration_scope = scope.parent or scope
                super_marker = self._event_constructor_value(
                    super_class,
                    scope,
                    env,
                )
                self._assign_pattern(
                    identifier,
                    (
                        {
                            **super_marker,
                            "line": _line_of(node),
                        }
                        if isinstance(super_marker, dict)
                        else {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    ),
                    declaration_scope,
                    env,
                )
            self._exec_class_initializers(node, scope, env, depth + 1)
            return None
        if t == "FunctionDeclaration":
            return None  # analyzed as its own entry point / at call sites
        if t == "ExportNamedDeclaration":
            # `export const x = ...` / `export class C {}` run like the unexported declaration;
            # `export {a as b}` and re-exports (`export {x} from "./m"`) execute nothing.
            declaration = node.get("declaration")
            if isinstance(declaration, dict):
                return self._exec(declaration, scope, env, depth)
            return None
        if t == "ExportDefaultDeclaration":
            declaration = node.get("declaration")
            if not isinstance(declaration, dict):
                return None
            if declaration.get("type") in {"ClassDeclaration", "FunctionDeclaration"}:
                return self._exec(declaration, scope, env, depth)
            self._eval(declaration, scope, env, depth)
            return None
        if t == "BreakStatement":
            if self._break_frames:
                snapshot = dict(env)
                if snapshot not in self._break_frames[-1]:
                    self._break_frames[-1].append(snapshot)
            self._capture_abrupt_state("break", env)
            return None
        if t == "ContinueStatement":
            self._capture_abrupt_state("continue", env)
            return None
        # ThrowStatement / others: evaluate embedded expression to catch nested sinks
        if t == "ThrowStatement":
            thrown = self._expression_value(node.get("argument"), scope, env, depth)
            self._capture_exception_state(env, approximate=False, value=thrown)
            self._capture_abrupt_state("throw", env, thrown)
        return None

    def _capture_abrupt_state(self, kind: str, env: dict, value: dict | None = None) -> None:
        if not self._abrupt_frames or self._abrupt_frames[-1] is None:
            return
        frame = self._abrupt_frames[-1]
        if frame is not None:
            item = (kind, dict(env), value)
            if item not in frame:
                frame.append(item)

    def _capture_exception_state(
        self,
        env: dict,
        *,
        approximate: bool = True,
        value: dict | None = None,
    ) -> None:
        if not self._exception_frames:
            return
        frame = self._exception_frames[-1]
        if len(frame) >= _MAX_EXCEPTION_STATES:
            self._exception_cap_hit = True
            return
        marker_labels = {
            _OBJECT_REF,
            _CONST_VALUE,
            _READER_OBJ,
            _JQUERY_OBJ,
            _PATH_CONDITION,
            _PATH_INVALIDATED,
        }
        snapshot = {
            key: (
                {**value, "approx": True}
                if approximate
                and isinstance(value, dict)
                and value.get("label") not in marker_labels
                and not value.get("approx")
                else value
            )
            for key, value in env.items()
        }
        if value is not None:
            snapshot[_EXCEPTION_VALUE_KEY] = (
                {**value, "approx": True}
                if approximate
                and value.get("label") not in marker_labels
                and not value.get("approx")
                else value
            )
        if snapshot not in frame:
            frame.append(snapshot)

    def _always_diverges(self, node: Any, depth: int = 0) -> bool:
        """Conservative 'this statement never completes normally' (every path returns/throws/breaks/
        continues). Used to stop analyzing statements AFTER it in a block as unreachable (DQ-C03).
        Returns True only when SURE, so a reachable sink is never dropped."""
        if depth > 50:
            self._depth_cap_hit = True
            return False
        if not isinstance(node, dict):
            return False
        t = node.get("type")
        if t in ("ReturnStatement", "ThrowStatement", "BreakStatement", "ContinueStatement"):
            return True
        if t in ("BlockStatement", "Program", "StaticBlock"):
            return any(self._always_diverges(s, depth + 1) for s in node.get("body", []) or [])
        if t == "IfStatement":
            alt = node.get("alternate")
            truth = self._const_truth(node.get("test"))
            if truth is True:
                return self._always_diverges(node.get("consequent"), depth + 1)
            if truth is False:
                return self._always_diverges(alt, depth + 1)
            # unreachable-after only when BOTH branches provably diverge (a one-armed / one-diverging
            # if can fall through, so the following sink stays reachable).
            return (
                isinstance(alt, dict)
                and self._always_diverges(node.get("consequent"), depth + 1)
                and self._always_diverges(alt, depth + 1)
            )
        if t == "TryStatement":
            fin = node.get("finalizer")
            if isinstance(fin, dict) and self._always_diverges(fin, depth + 1):
                return True  # finally runs on every path and diverges
            h = node.get("handler")
            handler_div = (not isinstance(h, dict)) or self._always_diverges(
                h.get("body"), depth + 1
            )
            return self._always_diverges(node.get("block"), depth + 1) and handler_div
        if t == "SwitchStatement":
            return "normal" not in self._control_outcomes(node, depth + 1)
        if t in ("ForStatement", "WhileStatement", "DoWhileStatement"):
            test = node.get("test")
            always_true = t == "ForStatement" and not isinstance(test, dict)
            if isinstance(test, dict):
                always_true = self._const_truth(test) is True
            return always_true and not self._has_own_loop_break(node.get("body"), depth + 1)
        if t in ("LabeledStatement", "WithStatement"):
            return self._always_diverges(node.get("body"), depth + 1)
        return False

    def _always_diverges_in_env(self, node: Any, scope: _Scope, env: dict, depth: int = 0) -> bool:
        if _STATIC_EVAL_THROW_KEY in env or _STATIC_EVAL_NO_NORMAL_KEY in env:
            return True
        if depth > 50:
            self._depth_cap_hit = True
            return False
        if not isinstance(node, dict):
            return False
        scope = self._scope_for_node(node, scope)
        t = node.get("type")
        if t == "ExpressionStatement":
            expression = node.get("expression")
            eval_call = self._eval_call_form(expression, scope, env)
            if eval_call is None:
                return False
            _, argument_index = eval_call
            arguments = expression.get("arguments") if isinstance(expression, dict) else None
            argument = (
                arguments[argument_index]
                if isinstance(arguments, list)
                and len(arguments) > argument_index
                and isinstance(arguments[argument_index], dict)
                and arguments[argument_index].get("type") != "SpreadElement"
                else None
            )
            return (
                self._eval_binding_analysis(
                    argument,
                    scope,
                    env,
                ).kind
                == "invalid"
            )
        if t in ("BlockStatement", "Program", "StaticBlock"):
            return any(
                self._always_diverges_in_env(statement, scope, env, depth + 1)
                for statement in node.get("body", []) or []
            )
        if t == "IfStatement":
            truth = self._const_truth(node.get("test"), scope, env)
            if truth is True:
                return self._always_diverges_in_env(node.get("consequent"), scope, env, depth + 1)
            if truth is False:
                return self._always_diverges_in_env(node.get("alternate"), scope, env, depth + 1)
        if t == "TryStatement":
            finalizer = node.get("finalizer")
            if isinstance(finalizer, dict) and self._always_diverges_in_env(
                finalizer,
                scope,
                env,
                depth + 1,
            ):
                return True
            handler = node.get("handler")
            handler_diverges = not isinstance(handler, dict) or (
                self._always_diverges_in_env(
                    handler.get("body"),
                    scope,
                    env,
                    depth + 1,
                )
            )
            return (
                self._always_diverges_in_env(
                    node.get("block"),
                    scope,
                    env,
                    depth + 1,
                )
                and handler_diverges
            )
        if t in {"LabeledStatement", "WithStatement"}:
            return self._always_diverges_in_env(
                node.get("body"),
                scope,
                env,
                depth + 1,
            )
        return self._always_diverges(node, depth)

    def _has_own_loop_break(self, node: Any, depth: int = 0) -> bool:
        if depth > 50:
            self._depth_cap_hit = True
            return False
        if not isinstance(node, dict):
            return False
        t = node.get("type")
        if t == "BreakStatement":
            return True
        if t in (
            "ForStatement",
            "ForInStatement",
            "ForOfStatement",
            "WhileStatement",
            "DoWhileStatement",
            "SwitchStatement",
            "FunctionDeclaration",
            "FunctionExpression",
            "ArrowFunctionExpression",
        ):
            return False
        for key, value in node.items():
            if key in ("loc", "range", "raw"):
                continue
            if isinstance(value, dict) and self._has_own_loop_break(value, depth + 1):
                return True
            if isinstance(value, list) and any(
                self._has_own_loop_break(item, depth + 1)
                for item in value
                if isinstance(item, dict)
            ):
                return True
        return False

    def _control_outcomes(self, node: Any, depth: int = 0) -> set[str]:
        """Bounded statement completion kinds used to keep divergent states out of joins."""
        if depth > 50:
            self._depth_cap_hit = True
            return {"normal"}
        if not isinstance(node, dict):
            return {"normal"}
        t = node.get("type")
        terminal = {
            "ReturnStatement": "return",
            "ThrowStatement": "throw",
            "BreakStatement": "break",
            "ContinueStatement": "continue",
        }
        if t in terminal:
            return {terminal[t]}
        if t in ("Program", "BlockStatement", "StaticBlock"):
            outcomes = {"normal"}
            for statement in node.get("body", []) or []:
                next_outcomes = outcomes - {"normal"}
                if "normal" in outcomes:
                    next_outcomes.update(self._control_outcomes(statement, depth + 1))
                outcomes = next_outcomes
            return outcomes
        if t == "IfStatement":
            truth = self._const_truth(node.get("test"))
            if truth is True:
                return self._control_outcomes(node.get("consequent"), depth + 1)
            if truth is False:
                return self._control_outcomes(node.get("alternate"), depth + 1)
            consequent = self._control_outcomes(node.get("consequent"), depth + 1)
            alternate = (
                self._control_outcomes(node.get("alternate"), depth + 1)
                if isinstance(node.get("alternate"), dict)
                else {"normal"}
            )
            return consequent | alternate
        if t == "SwitchStatement":
            cases = [case for case in (node.get("cases") or []) if isinstance(case, dict)]
            known, discriminant = self._const_value(node.get("discriminant"))
            starts: list[int] = []
            default_index = next(
                (index for index, case in enumerate(cases) if case.get("test") is None), None
            )
            if known:
                for index, case in enumerate(cases):
                    if case.get("test") is None:
                        continue
                    case_known, case_value = self._const_value(case.get("test"))
                    if case_known and case_value == discriminant:
                        starts = [index]
                        break
                if not starts and default_index is not None:
                    starts = [default_index]
            else:
                starts = list(range(len(cases)))
            switch_outcomes: set[str] = set()
            for start in starts:
                path = {"normal"}
                for case in cases[start:]:
                    for statement in case.get("consequent", []) or []:
                        next_path = path - {"normal"}
                        if "normal" in path:
                            next_path.update(self._control_outcomes(statement, depth + 1))
                        path = next_path
                switch_outcomes.update("normal" if item == "break" else item for item in path)
            if (not known and default_index is None) or (known and not starts):
                switch_outcomes.add("normal")
            return switch_outcomes or {"normal"}
        if t == "TryStatement":
            outcomes = self._control_outcomes(node.get("block"), depth + 1)
            handler = node.get("handler")
            if isinstance(handler, dict) and "throw" in outcomes:
                outcomes = (outcomes - {"throw"}) | self._control_outcomes(
                    handler.get("body"), depth + 1
                )
            finalizer = node.get("finalizer")
            if isinstance(finalizer, dict):
                final_outcomes = self._control_outcomes(finalizer, depth + 1)
                if final_outcomes != {"normal"}:
                    outcomes = (outcomes if "normal" in final_outcomes else set()) | (
                        final_outcomes - {"normal"}
                    )
            return outcomes
        if t in ("LabeledStatement", "WithStatement"):
            return self._control_outcomes(node.get("body"), depth + 1)
        return {"normal"}

    def _has_own_switch_break(self, node: Any, depth: int = 0) -> bool:
        """True if `node` contains an unlabeled `break` that would exit the ENCLOSING switch -- i.e.
        one NOT captured by a nested loop/switch/function. Used to tell whether a switch can complete
        normally (a break resumes control after the switch)."""
        if depth > 50:
            self._depth_cap_hit = True
            return False
        if not isinstance(node, dict):
            return False
        t = node.get("type")
        if t == "BreakStatement" and not node.get("label"):
            return True
        if t in (
            "ForStatement",
            "ForInStatement",
            "ForOfStatement",
            "WhileStatement",
            "DoWhileStatement",
            "SwitchStatement",
            "FunctionDeclaration",
            "FunctionExpression",
            "ArrowFunctionExpression",
        ):
            return False  # a break here targets THIS nested construct, not our switch
        for k, v in node.items():
            if k in ("loc", "range", "raw"):
                continue
            if isinstance(v, dict) and self._has_own_switch_break(v, depth + 1):
                return True
            if isinstance(v, list):
                for it in v:
                    if isinstance(it, dict) and self._has_own_switch_break(it, depth + 1):
                        return True
        return False

    def _exec_class_initializers(
        self,
        node: dict,
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> None:
        """Execute class-definition-time expressions without running instance members."""
        body = node.get("body") or {}
        elements = body.get("body") if isinstance(body, dict) else []
        # Class definition evaluates every computed key before any static initializer.
        for element in elements or []:
            if not isinstance(element, dict):
                continue
            element_scope = self._scope_for_node(element, scope)
            key = element.get("key")
            if element.get("computed") and isinstance(key, dict):
                self._eval(key, element_scope, env, depth + 1)
        # Static fields and blocks then execute in element order.
        for element in elements or []:
            if not isinstance(element, dict):
                continue
            element_scope = self._scope_for_node(element, scope)
            if element.get("type") == "StaticBlock":
                self._exec(element, element_scope, env, depth + 1)
            elif element.get("type") == "PropertyDefinition" and element.get("static"):
                self._eval(element.get("value"), element_scope, env, depth + 1)

    def _exec_declarator(self, d: dict, scope: _Scope, env: dict, depth: int) -> None:
        idn = d.get("id")
        init = d.get("init")
        if not isinstance(idn, dict):
            return
        if init is None:
            for nm in self._pattern_names(idn):
                env[self._binding(nm, scope)] = {
                    "label": _CONST_VALUE,
                    "value": None,
                    "line": _line_of(d),
                }
            return
        if (
            idn.get("type") == "Identifier"
            and isinstance(idn.get("name"), str)
            and idn["name"][:1].isupper()
            and isinstance(init, dict)
            and init.get("type") in ("FunctionExpression", "ArrowFunctionExpression")
            and isinstance(init.get("body"), dict)
            and init["body"].get("securityProjections")
        ):
            # JSX component bodies are framework entry points. Analyze their explicit security
            # projections with the declaration-time closure, without executing arbitrary dormant
            # function literals during initializer traversal.
            self._run_callback(init, {}, scope, env, depth)
        if isinstance(init, dict) and init.get("type") in (
            "FunctionExpression",
            "ArrowFunctionExpression",
        ):
            self._assign_pattern(idn, self._function_value(init, env), scope, env)
            return
        if (
            isinstance(init, dict)
            and init.get("type") == "NewExpression"
            and (init.get("callee") or {}).get("type") == "Identifier"
            and (init.get("callee") or {}).get("name") == "Promise"
            and scope.resolve("Promise") is None
        ):
            promise_state = self._promise_state(init, scope, env, depth)
            self._assign_pattern(idn, promise_state, scope, env)
            return
        if idn.get("type") in ("ObjectPattern", "ArrayPattern"):
            if self._assign_destructure(idn, init, scope, env, depth):
                return
        # track `x = new FileReader()`
        if isinstance(init, dict) and init.get("type") == "NewExpression":
            callee = init.get("callee") or {}
            if callee.get("name") == "FileReader" and idn.get("type") == "Identifier":
                env[self._binding(idn["name"], scope)] = {"label": _READER_OBJ, "line": _line_of(d)}
                return
        if (
            idn.get("type") == "Identifier"
            and isinstance(init, dict)
            and init.get("type") == "NewExpression"
        ):
            binding = self._binding(idn["name"], scope)
            marker = self._eval(init, scope, env, depth)
            self._reset_object_binding(binding, env)
            self._assign_pattern(idn, marker, scope, env)
            return
        if (
            idn.get("type") == "Identifier"
            and isinstance(init, dict)
            and init.get("type") == "ClassExpression"
        ):
            class_marker = self._eval(init, scope, env, depth + 1)
            self._assign_pattern(
                idn,
                (
                    class_marker
                    if isinstance(class_marker, dict)
                    else {"label": _CLEAN_VALUE, "line": _line_of(init)}
                ),
                scope,
                env,
            )
            return
        if (
            idn.get("type") == "Identifier"
            and isinstance(init, dict)
            and init.get("type") in ("ObjectExpression", "ArrayExpression")
        ):
            binding = self._binding(idn["name"], scope)
            root = self._new_heap_root()
            self._reset_object_binding(binding, env)
            env[binding] = {
                "label": _OBJECT_REF,
                "root": root,
                "container": "array" if init.get("type") == "ArrayExpression" else "object",
                "line": _line_of(d),
            }
            self._bind_heap_literal(root, init, scope, env, depth)
            self._register_literal_methods(root, init)
            return
        if (
            idn.get("type") == "Identifier"
            and isinstance(init, dict)
            and init.get("type") == "Identifier"
        ):
            source = env.get(self._binding(init.get("name", ""), scope))
            if source and source.get("label") == _OBJECT_REF:
                env[self._binding(idn["name"], scope)] = dict(source)
                return
        if (
            idn.get("type") == "Identifier"
            and isinstance(init, dict)
            and init.get("type") == "Literal"
            and self._strict_literal_key(init.get("value")) is not None
        ):
            env[self._binding(idn["name"], scope)] = {
                "label": _CONST_VALUE,
                "value": init.get("value"),
                "line": _line_of(d),
            }
            return
        if idn.get("type") == "Identifier" and isinstance(init, dict):
            raw_range = init.get("range")
            intrinsic_value = (
                self._static_intrinsic_values.get((raw_range[0], raw_range[1]))
                if isinstance(raw_range, (list, tuple))
                and len(raw_range) == 2
                and all(isinstance(offset, int) for offset in raw_range)
                else None
            )
            if intrinsic_value is not None:
                env[self._binding(idn["name"], scope)] = {
                    "label": _CONST_VALUE,
                    "value": intrinsic_value,
                    "line": _line_of(d),
                }
                return
        rt = self._eval(init, scope, env, depth)
        # DQ-T02: track `x = $(...)` / `jQuery(...)` (non-tainted selector) so a later x.val()/x.data()
        # is recognized as a jQuery form-input source. A tainted-arg $(...) keeps its taint via rt.
        if (
            rt is None
            and idn.get("type") == "Identifier"
            and isinstance(init, dict)
            and init.get("type") == "CallExpression"
            and _member_root_name(init.get("callee")) in ("$", "jquery")
        ):
            env[self._binding(idn["name"], scope)] = {"label": _JQUERY_OBJ, "line": _line_of(d)}
            return
        self._assign_pattern(idn, rt, scope, env)

    @staticmethod
    def _path_atom_binding(atom: _PathAtom) -> tuple[int, str] | None:
        if (
            len(atom) >= 3
            and atom[0] in {"truthy", "strict_eq", "typeof"}
            and isinstance(atom[1], int)
            and isinstance(atom[2], str)
        ):
            return atom[1], atom[2]
        return None

    @staticmethod
    def _strict_literal_key(value: Any) -> tuple[str, Any] | None:
        if value is None:
            return "null", None
        if isinstance(value, bool):
            return "boolean", value
        if isinstance(value, str):
            return "string", value
        if isinstance(value, (int, float)) and value == value:
            return "number", value
        return None

    @staticmethod
    def _literal_js_type(atom: _PathAtom) -> str | None:
        if len(atom) != 5 or atom[0] != "strict_eq":
            return None
        literal_type = atom[3]
        if isinstance(literal_type, str) and literal_type in {"boolean", "string", "number"}:
            return literal_type
        if literal_type == "null":
            return "object"
        return None

    @classmethod
    def _conditions_conflict(
        cls, left: dict[_PathAtom, bool], right: dict[_PathAtom, bool]
    ) -> bool:
        for atom, required in left.items():
            if atom in right and right[atom] != required:
                return True

        left_true = [atom for atom, required in left.items() if required]
        right_true = [atom for atom, required in right.items() if required]
        for first in left_true:
            first_binding = cls._path_atom_binding(first)
            if first_binding is None:
                continue
            for second in right_true:
                if cls._path_atom_binding(second) != first_binding:
                    continue
                if first[0] == second[0] == "strict_eq" and first[3:] != second[3:]:
                    return True
                if first[0] == second[0] == "typeof" and first[3:] != second[3:]:
                    return True
                strict_atom = first if first[0] == "strict_eq" else second
                typeof_atom = first if first[0] == "typeof" else second
                if strict_atom[0] == "strict_eq" and typeof_atom[0] == "typeof":
                    literal_type = cls._literal_js_type(strict_atom)
                    if literal_type is not None and literal_type != typeof_atom[3]:
                        return True

        combined = {**left, **right}
        for atom, required in combined.items():
            if atom[0] != "strict_eq" or not required:
                continue
            binding = cls._path_atom_binding(atom)
            literal_truth = bool(atom[4])
            truth_atom: _PathAtom = ("truthy", *binding) if binding is not None else ()
            if truth_atom in combined and combined[truth_atom] != literal_truth:
                return True
        return False

    def _current_conditions(self, env: dict | None = None) -> dict[_PathAtom, bool]:
        if not self._path_state_seen and not self._path_conditions:
            return {}
        current: dict[_PathAtom, bool] = {}
        invalidated: set[tuple[int, str]] = set()
        if env is not None:
            markers = [marker for marker in env.values() if isinstance(marker, dict)]
            invalidated.update(
                binding
                for marker in markers
                if marker.get("label") == _PATH_INVALIDATED
                and isinstance((binding := marker.get("binding")), tuple)
                and len(binding) == 2
            )
            for marker in markers:
                atom = marker.get("atom")
                if (
                    marker.get("label") == _PATH_CONDITION
                    and isinstance(atom, tuple)
                    and isinstance(marker.get("value"), bool)
                    and self._path_atom_binding(atom) not in invalidated
                ):
                    current[atom] = marker["value"]
        for layer in self._path_conditions:
            current.update(
                {
                    atom: value
                    for atom, value in layer.items()
                    if self._path_atom_binding(atom) not in invalidated
                }
            )
        return current

    def _branch_condition(
        self, node: Any, scope: _Scope, truth: bool
    ) -> tuple[_PathAtom, bool] | None:
        negate = False
        current = node
        while isinstance(current, dict) and current.get("type") == "UnaryExpression":
            if current.get("operator") != "!":
                return None
            negate = not negate
            current = current.get("argument")
        if not isinstance(current, dict):
            return None
        required = not truth if negate else truth
        if current.get("type") == "Identifier":
            binding = self._binding(current.get("name", ""), scope)
            return ("truthy", *binding), required
        if current.get("type") != "BinaryExpression":
            return None
        operator = current.get("operator")
        if operator not in {"===", "!=="}:
            return None
        if operator == "!==":
            required = not required
        left = current.get("left") or {}
        right = current.get("right") or {}

        typeof_node = None
        type_node = None
        if left.get("type") == "UnaryExpression" and left.get("operator") == "typeof":
            typeof_node, type_node = left.get("argument"), right
        elif right.get("type") == "UnaryExpression" and right.get("operator") == "typeof":
            typeof_node, type_node = right.get("argument"), left
        if isinstance(typeof_node, dict) and typeof_node.get("type") == "Identifier":
            known, type_name = self._const_value(type_node)
            if known and isinstance(type_name, str):
                binding = self._binding(typeof_node.get("name", ""), scope)
                return ("typeof", *binding, type_name), required

        identifier = left if left.get("type") == "Identifier" else right
        literal = right if identifier is left else left
        if not isinstance(identifier, dict) or identifier.get("type") != "Identifier":
            return None
        known, value = self._const_value(literal)
        literal_key = self._strict_literal_key(value) if known else None
        if literal_key is None:
            return None
        binding = self._binding(identifier.get("name", ""), scope)
        return ("strict_eq", *binding, *literal_key), required

    def _condition_is_feasible(self, condition: tuple[_PathAtom, bool] | None, env: dict) -> bool:
        if condition is None:
            return True
        atom, value = condition
        current = self._current_conditions(env)
        return not self._conditions_conflict(current, {atom: value})

    @staticmethod
    def _info_conditions(info: Any) -> dict[_PathAtom, bool]:
        conditions = info.get("conditions") if isinstance(info, dict) else None
        return dict(conditions) if isinstance(conditions, dict) else {}

    def _tag_current_conditions(self, info: dict | None, env: dict | None = None) -> dict | None:
        if info is None or info.get("label") in _STATE_LABELS:
            return info
        if not self._path_state_seen and not self._path_conditions:
            return info
        conditions = self._info_conditions(info)
        conditions.update(self._current_conditions(env))
        return {**info, "conditions": conditions} if conditions else info

    def _invalidate_path_condition(self, binding: tuple[int, str], env: dict) -> None:
        if not self._path_state_seen and not self._path_conditions:
            return
        self._charge_env_work(len(env))
        # One pass: only entries that carry conditions can change (a filtered condition map
        # equals the original iff nothing was removed), and an active path marker keeps its
        # label/binding when its own conditions are filtered.
        updates: list[tuple[Any, dict]] = []
        active = False
        for key, value in env.items():
            if not isinstance(value, dict):
                continue
            if (
                not active
                and value.get("label") == _PATH_CONDITION
                and value.get("binding") == binding
            ):
                active = True
            conditions = value.get("conditions")
            if not isinstance(conditions, dict) or not conditions:
                continue
            remaining = {
                atom: required
                for atom, required in conditions.items()
                if self._path_atom_binding(atom) != binding
            }
            if len(remaining) == len(conditions):
                continue
            updated = dict(value)
            if remaining:
                updated["conditions"] = remaining
            else:
                updated.pop("conditions", None)
            updates.append((key, updated))
        for key, updated in updates:
            env[key] = updated
        active = active or any(
            any(self._path_atom_binding(atom) == binding for atom in layer)
            for layer in self._path_conditions
        )
        if active:
            env[("path-invalidated", *binding)] = {
                "label": _PATH_INVALIDATED,
                "binding": binding,
            }

    def _env_for_condition(self, env: dict, condition: tuple[_PathAtom, bool] | None) -> dict:
        if condition is None:
            return dict(env)
        self._path_state_seen = True
        atom, required = condition
        binding = self._path_atom_binding(atom)
        self._charge_env_work(len(env))
        out = dict(env)
        required_conditions = {atom: required}
        for key, value in env.items():
            # An entry without conditions never conflicts with a single required atom.
            conditions = value.get("conditions") if isinstance(value, dict) else None
            if not isinstance(conditions, dict) or not conditions:
                continue
            if self._conditions_conflict(conditions, required_conditions):
                out.pop(key, None)
        out[("path", atom)] = {
            "label": _PATH_CONDITION,
            "atom": atom,
            "binding": binding,
            "value": required,
        }
        return out

    def _merge_env(self, env: dict, *branch_envs: dict) -> None:
        """Join point after mutually-exclusive branches: a binding is possibly-tainted afterwards
        iff it is tainted on ANY branch (union). env stores only tainted bindings, so this is the
        union of the branch maps -- safe (a clean-in-both binding stays clean; a sink INSIDE a
        branch was already checked against that branch's own forked env).

        DQ-C03: a binding tainted on SOME but not ALL branches is CONDITIONALLY tainted. Predicate
        correlation is not modeled (e.g. `if(c){x=hash} if(!c){sink(x)}` are mutually exclusive but
        the union makes x look tainted at the second sink), so a sink fed by conditionally-tainted
        data can only be `probable`, never `confirmed`. Tag such taint `approx` (on a COPY, never
        mutating the shared branch dict) so _emit downgrades it."""
        self._charge_env_work(sum(len(branch) for branch in branch_envs))
        n = len(branch_envs)
        marker_labels = _STATE_LABELS
        keys = {key for branch in branch_envs for key in branch}
        merged: dict = {}
        for k in keys:
            if k == _STATIC_EVAL_ABSTAIN_KEY:
                # An unresolved eval on ANY joined path may have run before what follows, so the
                # ambiguity survives the join (union, never intersection).
                abstention = next(
                    (branch[k] for branch in branch_envs if isinstance(branch.get(k), dict)),
                    None,
                )
                if abstention is not None:
                    merged[k] = abstention
                continue
            if isinstance(k, tuple) and len(k) == 2 and k[0] == "web-global-event-constructor":
                event_name = k[1]
                branch_values = [
                    branch.get(k)
                    or {
                        "label": _EVENT_CONSTRUCTOR_REF,
                        "name": event_name,
                        "line": 0,
                    }
                    for branch in branch_envs
                ]
                if all(
                    isinstance(value, dict)
                    and value.get("label") == _EVENT_CONSTRUCTOR_REF
                    and value.get("name") == event_name
                    for value in branch_values
                ):
                    merged[k] = {
                        "label": _EVENT_CONSTRUCTOR_REF,
                        "name": event_name,
                        "line": 0,
                    }
                else:
                    # A constructor is native after a join only when every reachable branch
                    # proves the same intrinsic. Divergent or unknown writes must stay killed.
                    merged[k] = {"label": _CLEAN_VALUE, "line": 0}
                continue
            if isinstance(k, tuple) and k:
                state_family = k[0]
                native_value: dict[str, Any] | None = None
                if state_family == "web-global-ajax" and len(k) == 2:
                    native_value = self._ajax_native_marker(str(k[1]), 0)
                elif state_family == "web-ajax-method" and len(k) == 4:
                    root = (k[1], k[2])
                    member = str(k[3]).lower()
                    native_value = {
                        "label": _AJAX_CALLABLE_REF,
                        "kind": "axios_method",
                        "method": member,
                        "member": member,
                        "receiver_root": root,
                        "line": 0,
                    }
                elif state_family == "web-global-xhr-constructor" and len(k) == 2:
                    native_value = {
                        "label": _XHR_CONSTRUCTOR_REF,
                        "name": str(k[1]),
                        "line": 0,
                    }
                elif state_family == "web-xhr-method" and len(k) == 4:
                    root = (k[1], k[2])
                    method = str(k[3])
                    native_value = {
                        "label": _XHR_METHOD_REF,
                        "method": method,
                        "receiver_root": root,
                        "line": 0,
                    }
                if native_value is not None:
                    branch_values = [
                        branch[k] if k in branch else native_value for branch in branch_envs
                    ]
                    expected = {key: value for key, value in native_value.items() if key != "line"}
                    all_native = all(
                        isinstance(value, dict)
                        and all(value.get(key) == item for key, item in expected.items())
                        for value in branch_values
                    )
                    # An implicit native on an untouched branch participates in the join. Any
                    # reachable replacement keeps the slot killed; exact saved-native restores on
                    # every branch reconstruct one canonical marker without line-number drift.
                    merged[k] = native_value if all_native else {"label": _CLEAN_VALUE, "line": 0}
                    continue
            branch_values = [branch.get(k) for branch in branch_envs]
            taints = [
                value
                for value in branch_values
                if isinstance(value, dict) and value.get("label") not in marker_labels
            ]
            if not taints:
                candidates = [value for value in branch_values if value is not None]
                if (
                    len(candidates) == n
                    and candidates
                    and all(value == candidates[0] for value in candidates)
                ):
                    merged[k] = candidates[0]
                continue
            v = taints[0]
            common_conditions = self._info_conditions(v)
            for candidate in taints[1:]:
                candidate_conditions = self._info_conditions(candidate)
                common_conditions = {
                    binding: value
                    for binding, value in common_conditions.items()
                    if candidate_conditions.get(binding) == value
                }
            if common_conditions:
                v = {**v, "conditions": common_conditions}
            elif "conditions" in v:
                v = {key: value for key, value in v.items() if key != "conditions"}
            if len(taints) < n and not v.get("approx"):
                v = {**v, "approx": True}  # conditional across branches -> not soundly confirmable
            merged[k] = v
        env.clear()
        env.update(merged)

    @staticmethod
    def _function_value(node: dict, env: dict) -> dict:
        return {
            "label": _FUNCTION_REF,
            "node": node,
            "closure": dict(env),
            "line": _line_of(node),
        }

    def _assign_pattern(self, target: dict, rt: dict | None, scope: _Scope, env: dict) -> None:
        event_name = self._global_event_constructor_name(target, scope, env)
        if event_name:
            env[self._event_constructor_slot(event_name)] = (
                dict(rt)
                if isinstance(rt, dict) and rt.get("label") == _EVENT_CONSTRUCTOR_REF
                else {"label": _CLEAN_VALUE, "line": _line_of(target)}
            )
            return
        tt = target.get("type")
        if tt == "Identifier":
            key = self._binding(target["name"], scope)
            self._clear_heap_root(env, key)
            tagged = self._tag_current_conditions(rt, env) if rt is not None else None
            self._invalidate_path_condition(key, env)
            if rt is None:
                env.pop(key, None)  # kill
            else:
                env[key] = tagged or rt  # gen
        elif tt in ("ObjectPattern", "ArrayPattern"):
            if rt is not None and (
                rt.get("label") == _MODULE_IMPORT_LABEL or _MESSAGE_EVENT_KEY in rt
            ):
                # Which member each name binds decides whether an imported value stays tainted,
                # and only the `origin` member of a message event is that event's origin (see
                # `_member_value`), so such a pattern is bound member by member.
                self._assign_tainted_destructure(target, rt, scope, env, 0)
                return
            for nm in self._pattern_names(target):
                key = self._binding(nm, scope)
                if rt is None:
                    env.pop(key, None)
                else:
                    tagged = self._tag_current_conditions(rt, env) or rt
                    bound = {
                        **tagged,
                        "step": f"destructure {nm}",
                        "line": rt.get("line", 0),
                    }
                    bound.pop(_MESSAGE_ORIGIN_KEY, None)
                    env[key] = bound

    @staticmethod
    def _pattern_property_name(prop: Any) -> str | None:
        if not isinstance(prop, dict) or prop.get("computed"):
            return None
        key = prop.get("key") or {}
        value = key.get("name") or key.get("value")
        return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None

    def _object_root(self, node: Any, scope: _Scope, env: dict) -> tuple[int, str] | None:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        binding = self._binding(node.get("name", ""), scope)
        marker = env.get(binding)
        if not isinstance(marker, dict) or marker.get("label") != _OBJECT_REF:
            return None
        root = marker.get("root")
        return root if isinstance(root, tuple) and len(root) == 2 else binding

    @classmethod
    def _map_heap_key(cls, root: tuple[int, str], value: Any) -> tuple:
        literal_key = cls._strict_literal_key(value)
        if literal_key is None:
            raise ValueError("Map state requires a primitive static key")
        return ("heap", *root, "[[MapData]]", *literal_key)

    @staticmethod
    def _object_marker_for_root(root: tuple[int, str], env: dict) -> dict | None:
        direct = env.get(root)
        if (
            isinstance(direct, dict)
            and direct.get("label") == _OBJECT_REF
            and direct.get("root") == root
        ):
            return direct
        if direct is not None:
            return None
        return next(
            (
                marker
                for marker in env.values()
                if isinstance(marker, dict)
                and marker.get("label") == _OBJECT_REF
                and marker.get("root") == root
            ),
            None,
        )

    @staticmethod
    def _array_length(root: tuple[int, str], env: dict) -> int:
        length = env.get(("heap-meta", root[0], root[1], "length"))
        if isinstance(length, int) and length >= 0:
            return length
        return (
            max(
                (
                    int(key[3])
                    for key in env
                    if isinstance(key, tuple)
                    and len(key) >= 4
                    and key[0] == "heap"
                    and key[1:3] == root
                    and str(key[3]).isdigit()
                ),
                default=-1,
            )
            + 1
        )

    @staticmethod
    def _set_array_length(root: tuple[int, str], env: dict, length: int) -> None:
        for key in list(env):
            if (
                isinstance(key, tuple)
                and len(key) >= 4
                and key[0] == "heap"
                and key[1:3] == root
                and str(key[3]).isdigit()
                and int(key[3]) >= length
            ):
                env.pop(key, None)
        env[("heap-meta", root[0], root[1], "length")] = length

    def _exact_iterable_values(
        self, node: Any, scope: _Scope, env: dict, depth: int
    ) -> list[dict | None] | None:
        """Return ordered values only for an allocation-backed array with a proven length."""
        if not isinstance(node, dict):
            return None
        if node.get("type") == "ArrayExpression":
            values: list[dict | None] = []
            for element in node.get("elements", []) or []:
                if not isinstance(element, dict):
                    values.append({"label": _CONST_VALUE, "value": None, "line": _line_of(node)})
                    continue
                if element.get("type") == "SpreadElement":
                    spread = self._exact_iterable_values(
                        element.get("argument"), scope, env, depth + 1
                    )
                    if spread is None:
                        self._eval(element.get("argument"), scope, env, depth + 1)
                        return None
                    values.extend(spread)
                    continue
                value = self._expression_value(element, scope, env, depth + 1)
                values.append(
                    value
                    or {
                        "label": _CLEAN_VALUE,
                        "line": _line_of(element),
                    }
                )
            return values
        if node.get("type") != "Identifier":
            return None
        marker = env.get(self._binding(node.get("name", ""), scope))
        if not (
            isinstance(marker, dict)
            and marker.get("label") == _OBJECT_REF
            and marker.get("container") == "array"
            and isinstance(marker.get("root"), tuple)
        ):
            return None
        root = marker["root"]
        return [
            self._heap_path_value(root, (str(index),), env, _line_of(node))
            for index in range(self._array_length(root, env))
        ]

    def _heap_path_value(
        self, root: tuple[int, str], path: tuple[str, ...], env: dict, line: int
    ) -> dict:
        value = env.get(("heap", *root, *path))
        if isinstance(value, dict):
            return dict(value)
        descendants = [
            (key, info)
            for key, info in list(env.items())
            if isinstance(key, tuple)
            and len(key) > 3 + len(path)
            and key[0] == "heap"
            and key[1:3] == root
            and key[3 : 3 + len(path)] == path
            and isinstance(info, dict)
        ]
        if descendants:
            materialized_root = self._new_heap_root()
            for key, info in descendants:
                env.pop(key, None)
                env[("heap", *materialized_root, *key[3 + len(path) :])] = dict(info)
            marker = {
                "label": _OBJECT_REF,
                "root": materialized_root,
                "container": "object",
                "line": line,
            }
            env[("heap", *root, *path)] = marker
            return dict(marker)
        return {"label": _CONST_VALUE, "value": None, "line": line}

    def _detach_heap_path(
        self, root: tuple[int, str], path: tuple[str, ...], env: dict, line: int
    ) -> dict:
        value = self._heap_path_value(root, path, env, line)
        if value.get("label") != _OBJECT_REF or value.get("root") != root:
            return value
        detached_root = self._new_heap_root()
        copied = False
        for key, info in list(env.items()):
            if (
                isinstance(key, tuple)
                and len(key) > 3 + len(path)
                and key[0] == "heap"
                and key[1:3] == root
                and key[3 : 3 + len(path)] == path
                and isinstance(info, dict)
            ):
                env[("heap", *detached_root, *key[3 + len(path) :])] = dict(info)
                copied = True
        return (
            {
                "label": _OBJECT_REF,
                "root": detached_root,
                "container": "object",
                "line": line,
            }
            if copied
            else value
        )

    def _assign_loop_target(
        self,
        target: dict,
        value: dict | None,
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> None:
        target_scope = self._scope_for_node(target, scope)
        pattern = target
        if target.get("type") == "VariableDeclaration":
            declarations = [
                declaration
                for declaration in target.get("declarations", []) or []
                if isinstance(declaration, dict)
            ]
            if not declarations:
                return
            pattern = declarations[0].get("id") or {}
        if pattern.get("type") in {"ObjectPattern", "ArrayPattern", "AssignmentPattern"}:
            self._assign_destructure(pattern, value, target_scope, env, depth + 1)
        else:
            self._assign_pattern(pattern, value, target_scope, env)

    def _assign_destructure(
        self,
        target: dict,
        source: Any,
        scope: _Scope,
        env: dict,
        depth: int,
        *,
        heap_root: tuple[int, str] | None = None,
        heap_path: tuple[str, ...] = (),
    ) -> bool:
        """Assign a destructuring pattern without collapsing unrelated object fields."""
        tt = target.get("type")
        if tt == "AssignmentPattern":
            left = target.get("left") or {}
            state = (
                env.get(("heap", heap_root[0], heap_root[1], *heap_path))
                if heap_root is not None and heap_path
                else source
            )
            is_undefined = state is None or (
                isinstance(state, dict)
                and state.get("label") == _CONST_VALUE
                and state.get("value") is None
                and not state.get("null")
            )
            if is_undefined:
                default = target.get("right")
                assigned = True
                if isinstance(default, dict) and left.get("type") in {
                    "ObjectPattern",
                    "ArrayPattern",
                }:
                    assigned = self._assign_destructure(
                        left,
                        default,
                        scope,
                        env,
                        depth + 1,
                    )
                else:
                    info = (
                        self._expression_value(default, scope, env, depth)
                        if isinstance(default, dict)
                        else None
                    )
                    self._assign_pattern(left, info, scope, env)
                # An explicit but unresolved default is not evidence that a conventionally
                # named parameter is a browser Event/DOM object. Keep an exact clean marker so
                # dormant and direct-call analysis cannot fall back to name-only provenance.
                for default_binding_name in self._pattern_names(left):
                    binding = self._binding(default_binding_name, scope)
                    if binding not in env:
                        env[binding] = {
                            "label": _CLEAN_VALUE,
                            "line": _line_of(default),
                        }
                return assigned
            return self._assign_destructure(
                left,
                source,
                scope,
                env,
                depth,
                heap_root=heap_root,
                heap_path=heap_path,
            )
        if tt in {"Identifier", "MemberExpression"}:
            if heap_root is not None and heap_path:
                info = self._heap_path_value(
                    heap_root,
                    heap_path,
                    env,
                    _line_of(target),
                )
                if (
                    info.get("label") == _CONST_VALUE
                    and info.get("value") is None
                    and isinstance(source, dict)
                    and source.get("type")
                    in {
                        "ObjectExpression",
                        "ArrayExpression",
                    }
                ):
                    info = self._allocate_literal(source, scope, env, depth + 1)
            elif isinstance(source, dict) and source.get("label"):
                info = source
            else:
                info = self._eval(source, scope, env, depth) if isinstance(source, dict) else None
            self._assign_pattern(target, info if isinstance(info, dict) else None, scope, env)
            return True
        if tt not in ("ObjectPattern", "ArrayPattern"):
            self._assign_pattern(target, None, scope, env)
            return False

        special_source: dict[str, Any] | None = None
        if isinstance(source, dict) and source.get("label") in {
            _AJAX_CALLABLE_REF,
            _BROWSER_GLOBAL_REF,
            _DOCUMENT_REF,
            "location",
        }:
            special_source = source
        elif (
            tt == "ObjectPattern"
            and isinstance(source, dict)
            and source.get("type") in {"Identifier", "MemberExpression"}
        ):
            candidate = self._eval(source, scope, env, depth + 1)
            if isinstance(candidate, dict) and candidate.get("label") in {
                _AJAX_CALLABLE_REF,
                _BROWSER_GLOBAL_REF,
                _DOCUMENT_REF,
                "location",
            }:
                special_source = candidate
        if tt == "ObjectPattern" and special_source is not None:
            recognized = False
            assignments: list[tuple[dict, dict[str, Any] | None]] = []
            for prop in target.get("properties", []) or []:
                if not isinstance(prop, dict) or prop.get("type") == "RestElement":
                    continue
                name = self._pattern_property_name(prop)
                child = prop.get("value") or {}
                value: dict[str, Any] | None = None
                if isinstance(name, str):
                    normalized = name.lower()
                    if special_source.get("label") == _BROWSER_GLOBAL_REF:
                        if normalized in {"axios", "fetch"}:
                            value = self._ajax_global_value(
                                normalized,
                                source,
                                scope,
                                env,
                            )
                            recognized = True
                        elif normalized == "location":
                            value = {
                                "label": "location",
                                "line": _line_of(prop),
                                "step": (f"{special_source.get('host')}.location"),
                            }
                            recognized = True
                        elif normalized == "document":
                            value = {
                                "label": _DOCUMENT_REF,
                                "line": _line_of(prop),
                                "step": (f"{special_source.get('host')}.document"),
                            }
                            recognized = True
                        elif (
                            name == "name"
                            and "step" not in special_source
                            and not self._window_name_written(env)
                        ):
                            value = {
                                "label": "window_name",
                                "line": _line_of(prop),
                                "step": f"{special_source.get('host')}.name",
                            }
                            recognized = True
                    elif special_source.get("label") == _DOCUMENT_REF:
                        document_source = _DOCUMENT_SOURCE_PROPERTIES.get(name)
                        if document_source is not None:
                            value = {
                                "label": document_source,
                                "line": _line_of(prop),
                                "step": f"document.{name}",
                            }
                            recognized = True
                    elif special_source.get("label") == "location":
                        recognized = True
                        if normalized in _LOCATION_DATA_PROPS:
                            value = {
                                **special_source,
                                "line": _line_of(prop),
                                "step": f".{normalized}",
                                "loc_prop": normalized,
                            }
                    else:
                        value = self._ajax_member_from_marker(
                            special_source,
                            normalized,
                            env,
                            line=_line_of(prop),
                        )
                        recognized = recognized or value is not None
                assignments.append((child, value))
            if recognized:
                for child, value in assignments:
                    self._assign_destructure(
                        child,
                        value,
                        scope,
                        env,
                        depth + 1,
                    )
                return True

        if (
            heap_root is None
            and isinstance(source, dict)
            and "type" not in source
            and isinstance(source.get("label"), str)
            and source.get("label") not in _STATE_LABELS
        ):
            # Destructuring a tainted value (a MessageEvent, a parsed server response, ...) binds
            # members of that same attacker-controlled data.
            self._assign_tainted_destructure(target, source, scope, env, depth + 1)
            return True
        if heap_root is None and isinstance(source, dict) and source.get("label") == _OBJECT_REF:
            candidate = source.get("root")
            heap_root = candidate if isinstance(candidate, tuple) else None
        if (
            heap_root is None
            and isinstance(source, dict)
            and source.get("type")
            in (
                "ObjectExpression",
                "ArrayExpression",
            )
        ):
            marker = self._allocate_literal(source, scope, env, depth + 1)
            candidate = marker.get("root")
            heap_root = candidate if isinstance(candidate, tuple) else None
        if heap_root is None:
            heap_root = self._object_root(source, scope, env)
        if heap_root is None and isinstance(source, dict):
            expected = "ObjectExpression" if tt == "ObjectPattern" else "ArrayExpression"
            if source.get("type") != expected:
                whole = self._eval(source, scope, env, depth)
                if whole is not None:
                    self._assign_pattern(target, whole, scope, env)
                    return True

        if tt == "ObjectPattern":
            literal_values: dict[str, Any] = {}
            if isinstance(source, dict) and source.get("type") == "ObjectExpression":
                for source_prop in source.get("properties", []) or []:
                    name = self._pattern_property_name(source_prop)
                    if name is not None:
                        literal_values[name] = source_prop.get("value")
            excluded: set[str] = set()
            for prop in target.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "RestElement":
                    if heap_root is None:
                        self._assign_pattern(prop.get("argument") or {}, None, scope, env)
                        continue
                    rest_root = self._new_heap_root()
                    rest_marker = {
                        "label": _OBJECT_REF,
                        "root": rest_root,
                        "container": "object",
                        "line": _line_of(prop),
                    }
                    for key, info in list(env.items()):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == heap_root
                            and str(key[3]) not in excluded
                            and isinstance(info, dict)
                        ):
                            env[("heap", *rest_root, *key[3:])] = dict(info)
                    self._assign_pattern(prop.get("argument") or {}, rest_marker, scope, env)
                    continue
                name = self._pattern_property_name(prop)
                child = prop.get("value") or {}
                if name is None and prop.get("computed"):
                    key_node = prop.get("key") or {}
                    self._eval(key_node, scope, env, depth + 1)
                    known_name, name_value = self._const_value(key_node, scope, env)
                    if (
                        known_name
                        and isinstance(name_value, (str, int))
                        and not isinstance(name_value, bool)
                    ):
                        name = str(name_value)
                if name is None:
                    self._assign_pattern(child, None, scope, env)
                    continue
                excluded.add(name)
                if (
                    isinstance(source, dict)
                    and source.get("label") == _OBJECT_REF
                    and source.get("web_api") == "event"
                    and name.lower() in {"target", "currenttarget"}
                ):
                    self._assign_destructure(
                        child,
                        {
                            "label": _OBJECT_REF,
                            "root": self._new_heap_root(),
                            "container": "object",
                            "web_api": "dom_element",
                            "line": _line_of(child),
                        },
                        scope,
                        env,
                        depth + 1,
                    )
                    continue
                self._assign_destructure(
                    child,
                    literal_values.get(name),
                    scope,
                    env,
                    depth + 1,
                    heap_root=heap_root,
                    heap_path=(*heap_path, name),
                )
            return True

        elements = source.get("elements", []) if isinstance(source, dict) else []
        for index, child in enumerate(target.get("elements", []) or []):
            if not isinstance(child, dict):
                continue
            if child.get("type") == "RestElement":
                if heap_root is None:
                    self._assign_pattern(child.get("argument") or {}, None, scope, env)
                    continue
                rest_root = self._new_heap_root()
                source_length = self._array_length(heap_root, env)
                for source_index in range(index, source_length):
                    for key, info in list(env.items()):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == heap_root
                            and str(key[3]) == str(source_index)
                            and isinstance(info, dict)
                        ):
                            env[("heap", *rest_root, str(source_index - index), *key[4:])] = dict(
                                info
                            )
                env[("heap-meta", *rest_root, "length")] = max(0, source_length - index)
                self._assign_pattern(
                    child.get("argument") or {},
                    {
                        "label": _OBJECT_REF,
                        "root": rest_root,
                        "container": "array",
                        "line": _line_of(child),
                    },
                    scope,
                    env,
                )
                continue
            child_source = elements[index] if index < len(elements) else None
            self._assign_destructure(
                child,
                child_source,
                scope,
                env,
                depth + 1,
                heap_root=heap_root,
                heap_path=(*heap_path, str(index)),
            )
        return True

    def _assign_tainted_destructure(
        self,
        target: Any,
        info: dict[str, Any],
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> None:
        """Bind every leaf of `target` to a member of the tainted value `info`.

        Mirrors member reads on tainted data: each member is the same source with a
        `destructure <name>` step, except `length` (a number). A default value makes the binding
        only conditionally tainted.
        """
        if depth > _MAX_DEPTH:
            self._depth_cap_hit = True
            return
        if not isinstance(target, dict):
            return
        target_type = target.get("type")
        if target_type == "AssignmentPattern":
            self._assign_tainted_destructure(
                target.get("left"),
                {**info, "approx": True},
                scope,
                env,
                depth + 1,
            )
            return
        if target_type in {"Identifier", "MemberExpression"}:
            self._assign_pattern(target, info, scope, env)
            return
        if target_type == "ObjectPattern":
            for prop in target.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "RestElement":
                    self._assign_tainted_destructure(
                        prop.get("argument"),
                        _member_value(info, None, "destructure rest"),
                        scope,
                        env,
                        depth + 1,
                    )
                    continue
                name = self._pattern_property_name(prop)
                if name is None and prop.get("computed"):
                    key_node = prop.get("key") or {}
                    self._eval(key_node, scope, env, depth + 1)
                    known_name, name_value = self._const_value(key_node, scope, env)
                    if known_name and isinstance(name_value, (str, int)) and not isinstance(
                        name_value, bool
                    ):
                        name = str(name_value)
                child = prop.get("value")
                if name == "length":
                    if isinstance(child, dict):
                        self._assign_pattern(child, None, scope, env)
                    continue
                self._assign_tainted_destructure(
                    child,
                    _member_value(
                        info,
                        name,
                        f"destructure {name if name is not None else '[computed]'}",
                    ),
                    scope,
                    env,
                    depth + 1,
                )
            return
        if target_type == "ArrayPattern":
            for index, child in enumerate(target.get("elements", []) or []):
                if not isinstance(child, dict):
                    continue
                if child.get("type") == "RestElement":
                    self._assign_tainted_destructure(
                        child.get("argument"),
                        _member_value(info, None, "destructure rest"),
                        scope,
                        env,
                        depth + 1,
                    )
                    continue
                self._assign_tainted_destructure(
                    child,
                    _member_value(info, str(index), f"destructure [{index}]"),
                    scope,
                    env,
                    depth + 1,
                )

    @staticmethod
    def _clear_heap_root(env: dict, root: tuple[int, str]) -> None:
        direct = env.get(root)
        if not (
            isinstance(direct, dict)
            and direct.get("label") == _OBJECT_REF
            and direct.get("root") == root
        ):
            return
        for key in list(env):
            if isinstance(key, tuple) and len(key) >= 4 and key[0] == "heap" and key[1:3] == root:
                env.pop(key, None)

    def _new_heap_root(self) -> tuple[int, str]:
        self._allocation_seq += 1
        return -1, f"allocation:{self._allocation_seq}"

    def _allocate_literal(self, node: dict, scope: _Scope, env: dict, depth: int) -> dict[str, Any]:
        root = self._new_heap_root()
        marker: dict[str, Any] = {
            "label": _OBJECT_REF,
            "root": root,
            "container": "array" if node.get("type") == "ArrayExpression" else "object",
            "line": _line_of(node),
        }
        self._bind_heap_literal(root, node, scope, env, depth)
        self._register_literal_methods(root, node)
        return marker

    def _allocate_new_expression(
        self, node: dict, scope: _Scope, env: dict, depth: int
    ) -> dict | None:
        callee = node.get("callee") or {}
        event_constructor = self._event_constructor_value(callee, scope, env)
        xhr_candidate, xhr_constructor = self._xhr_constructor_candidate(
            callee,
            scope,
            env,
        )
        intrinsic_name = (
            str(event_constructor.get("name") or "Event")
            if isinstance(event_constructor, dict)
            else str(xhr_constructor.get("name") or "XMLHttpRequest")
            if isinstance(xhr_constructor, dict)
            else ""
            if xhr_candidate
            else self._intrinsic_constructor_name(callee, scope)
        )
        if event_constructor is None and intrinsic_name in _EVENT_CONSTRUCTOR_NAMES:
            intrinsic_name = ""
        if callee.get("type") == "Identifier":
            class_name = callee.get("name") or ""
        elif intrinsic_name:
            class_name = intrinsic_name
        else:
            for argument in node.get("arguments", []) or []:
                self._eval(argument, scope, env, depth + 1)
            return None
        argument_values: list[dict | None] = []
        for argument in node.get("arguments", []) or []:
            if isinstance(argument, dict) and argument.get("type") == "SpreadElement":
                spread_values = self._exact_iterable_values(
                    argument.get("argument"), scope, env, depth + 1
                )
                if spread_values is not None:
                    argument_values.extend(spread_values)
                    continue
            argument_values.append(
                self._expression_value(argument, scope, env, depth + 1)
                if isinstance(argument, dict)
                else None
            )
        if intrinsic_name == "Function":
            for argument, value in zip(
                node.get("arguments", []) or [], argument_values, strict=False
            ):
                if isinstance(argument, dict) and isinstance(value, dict):
                    self._record(node, argument, "", "new Function()", value, scope, env)
            return None
        binding = self._binding(class_name, scope)
        root = self._new_heap_root()
        marker: dict[str, Any] = {
            "label": _OBJECT_REF,
            "root": root,
            "container": "map" if intrinsic_name == "Map" else "object",
            "class_name": class_name,
            "line": _line_of(node),
        }
        if intrinsic_name in {
            "HTMLIFrameElement",
            "HTMLElement",
            "Image",
        }:
            marker["web_api"] = "dom_element"
            if intrinsic_name == "Image":
                # `new Image()` is an <img>: its `src` only fetches, it never executes.
                marker["tag"] = "img"
            return marker
        if intrinsic_name in _EVENT_CONSTRUCTOR_NAMES:
            marker["web_api"] = "event"
            return marker
        if intrinsic_name == "Range":
            marker["web_api"] = "range"
            return marker
        if intrinsic_name in {"XMLHttpRequest", "XDomainRequest"}:
            marker["web_api"] = "xhr"
            env[("heap-meta", *root, "xhr_instance")] = True
            return marker
        if intrinsic_name in {"URL", "URLSearchParams"}:
            marker["web_api"] = "url" if intrinsic_name == "URL" else "url_search_params"
            initial = argument_values[0] if argument_values else None
            if isinstance(initial, dict):
                inherited = initial.get("value_taint")
                if isinstance(inherited, dict):
                    marker["value_taint"] = dict(inherited)
                elif initial.get("label") not in _STATE_LABELS:
                    marker["value_taint"] = dict(initial)
            return marker
        if intrinsic_name == "Map":
            entries = argument_values[0] if argument_values else None
            entries_root = (
                entries.get("root")
                if isinstance(entries, dict)
                and entries.get("label") == _OBJECT_REF
                and entries.get("container") == "array"
                and isinstance(entries.get("root"), tuple)
                else None
            )
            if isinstance(entries_root, tuple):
                for index in range(self._array_length(entries_root, env)):
                    key_info = env.get(("heap", *entries_root, str(index), "0"))
                    if not isinstance(key_info, dict) or key_info.get("label") != _CONST_VALUE:
                        continue
                    key = key_info.get("value")
                    if self._strict_literal_key(key) is None:
                        continue
                    value = env.get(("heap", *entries_root, str(index), "1"))
                    env[self._map_heap_key(root, key)] = dict(
                        value
                        if isinstance(value, dict)
                        else {
                            "label": _CLEAN_VALUE,
                            "line": _line_of(node),
                        }
                    )
            return marker
        class_methods = self._class_methods.get(binding, {})
        prototype_methods = self._prototype_methods.get(binding, {})
        methods = {**class_methods, **prototype_methods}
        getters = self._class_getters.get(binding)
        setters = self._class_setters.get(binding)
        if methods:
            self._instance_methods[root] = methods
        if getters:
            self._instance_getters[root] = getters
        if setters:
            self._instance_setters[root] = setters
        constructors = list(self._class_constructors.get(binding, []))
        if not constructors:
            constructors = [
                definition
                for definition in self._func_by_binding.get(binding, [])
                if definition.get("type") in {"FunctionDeclaration", "FunctionExpression"}
            ]
        if len(constructors) == 1:
            _, constructor_result = self._run_callback_result(
                constructors[0],
                {
                    index: value
                    for index, value in enumerate(argument_values)
                    if isinstance(value, dict)
                },
                scope,
                env,
                depth + 1,
                effect_target=env,
                this_root=root,
            )
            if (
                isinstance(constructor_result, dict)
                and constructor_result.get("label") == _OBJECT_REF
            ):
                return constructor_result
        return marker

    def _reset_object_binding(self, binding: tuple[int, str], env: dict) -> None:
        # Rebinding a variable must not destroy the allocation still reachable through aliases.
        env.pop(binding, None)

    def _register_literal_methods(self, root: tuple[int, str], node: dict) -> None:
        if node.get("type") != "ObjectExpression":
            return
        methods: dict[str, list[dict]] = {}
        getters: dict[str, list[dict]] = {}
        setters: dict[str, list[dict]] = {}
        for prop in node.get("properties", []) or []:
            if not isinstance(prop, dict) or prop.get("computed"):
                continue
            key = prop.get("key") or {}
            name = key.get("name") or key.get("value")
            value = prop.get("value")
            if (
                isinstance(name, str)
                and isinstance(value, dict)
                and value.get("type")
                in ("FunctionExpression", "ArrowFunctionExpression", "FunctionDeclaration")
            ):
                self._callable_property_names[id(value)] = name
                method_name = name.lower()
                kind = prop.get("kind") or "init"
                if kind == "get":
                    getters[method_name] = [value]
                    methods.pop(method_name, None)
                    setters.pop(method_name, None)
                elif kind == "set":
                    setters[method_name] = [value]
                    methods.pop(method_name, None)
                    getters.pop(method_name, None)
                else:
                    methods[method_name] = [value]
                    getters.pop(method_name, None)
                    setters.pop(method_name, None)
            elif isinstance(name, str):
                methods.pop(name.lower(), None)
                getters.pop(name.lower(), None)
                setters.pop(name.lower(), None)
        if methods:
            self._instance_methods[root] = methods
        if getters:
            self._instance_getters[root] = getters
        if setters:
            self._instance_setters[root] = setters

    def _heap_key(self, node: Any, scope: _Scope, env: dict) -> tuple | None:
        parts: list[str] = []
        cur = node
        while isinstance(cur, dict) and cur.get("type") == "MemberExpression":
            prop = cur.get("property") or {}
            if cur.get("computed"):
                value = prop.get("value") if prop.get("type") == "Literal" else None
                if prop.get("type") == "Identifier":
                    marker = env.get(self._binding(prop.get("name", ""), scope))
                    if isinstance(marker, dict) and marker.get("label") == _CONST_VALUE:
                        value = marker.get("value")
                if not isinstance(value, (str, int)) or isinstance(value, bool):
                    return None
                parts.append(str(value))
            else:
                name = prop.get("name")
                if not isinstance(name, str) or not name:
                    return None
                parts.append(name)
            cur = cur.get("object")
        if not isinstance(cur, dict) or cur.get("type") not in ("Identifier", "ThisExpression"):
            return None
        root = self._binding(
            "this" if cur.get("type") == "ThisExpression" else cur.get("name", ""), scope
        )
        marker = env.get(root)
        if marker and marker.get("label") == _OBJECT_REF and isinstance(marker.get("root"), tuple):
            prefix = marker.get("path")
            if isinstance(prefix, tuple):
                parts.extend(str(part) for part in reversed(prefix))
            root = marker["root"]
        return ("heap", root[0], root[1], *reversed(parts))

    def _bind_heap_literal(
        self,
        root: tuple[int, str],
        node: dict,
        scope: _Scope,
        env: dict,
        depth: int,
        prefix: tuple[str, ...] = (),
    ) -> None:
        def store(path: tuple[str, ...], value: Any) -> None:
            if not isinstance(value, dict):
                env[("heap", root[0], root[1], *path)] = {"label": _CLEAN_VALUE}
                return
            if value.get("type") in ("ObjectExpression", "ArrayExpression"):
                self._bind_heap_literal(root, value, scope, env, depth + 1, path)
                return
            info = self._eval(value, scope, env, depth + 1)
            if info is None:
                known, constant = self._const_value(value, scope, env)
                info = (
                    {"label": _CONST_VALUE, "value": constant, "line": _line_of(value)}
                    if known
                    else {"label": _CLEAN_VALUE, "line": _line_of(value)}
                )
            tagged = self._tag_current_conditions(info, env) or info
            env[("heap", root[0], root[1], *path)] = {
                **tagged,
                "step": f"member {'.'.join(path)}",
            }

        def source_root(value: Any) -> tuple[int, str] | None:
            existing = self._object_root(value, scope, env)
            if existing is not None:
                return existing
            if isinstance(value, dict) and value.get("type") in (
                "ObjectExpression",
                "ArrayExpression",
            ):
                marker = self._allocate_literal(value, scope, env, depth + 1)
                candidate = marker.get("root")
                return candidate if isinstance(candidate, tuple) else None
            self._eval(value, scope, env, depth + 1)
            return None

        if node.get("type") == "ObjectExpression":
            for prop in node.get("properties", []) or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "SpreadElement":
                    spread_root = source_root(prop.get("argument"))
                    if spread_root is not None:
                        for key, info in list(env.items()):
                            if (
                                isinstance(key, tuple)
                                and len(key) >= 4
                                and key[0] == "heap"
                                and key[1:3] == spread_root
                                and isinstance(info, dict)
                            ):
                                destination = ("heap", root[0], root[1], *prefix, *key[3:])
                                env[destination] = dict(info)
                    continue
                if prop.get("type") != "Property":
                    continue
                key_node = prop.get("key") or {}
                if prop.get("computed"):
                    self._eval(key_node, scope, env, depth + 1)
                    known, name_value = self._const_value(key_node, scope, env)
                else:
                    name_value = key_node.get("name") or key_node.get("value")
                    known = isinstance(name_value, (str, int)) and not isinstance(name_value, bool)
                value = prop.get("value")
                if (
                    not known
                    or not isinstance(name_value, (str, int))
                    or isinstance(name_value, bool)
                ):
                    self._eval(value, scope, env, depth + 1)
                    continue
                store((*prefix, str(name_value)), value)
            return

        destination_index = 0
        for element in node.get("elements", []) or []:
            if isinstance(element, dict) and element.get("type") == "SpreadElement":
                spread_root = source_root(element.get("argument"))
                if spread_root is None:
                    continue
                source_items = [
                    (key, info)
                    for key, info in list(env.items())
                    if isinstance(key, tuple)
                    and len(key) >= 4
                    and key[0] == "heap"
                    and key[1:3] == spread_root
                    and str(key[3]).isdigit()
                    and isinstance(info, dict)
                ]
                source_length = max((int(key[3]) for key, _ in source_items), default=-1) + 1
                for key, info in source_items:
                    destination = (
                        "heap",
                        root[0],
                        root[1],
                        *prefix,
                        str(destination_index + int(key[3])),
                        *key[4:],
                    )
                    env[destination] = dict(info)
                destination_index += source_length
                continue
            store((*prefix, str(destination_index)), element)
            destination_index += 1
        if not prefix:
            env[("heap-meta", root[0], root[1], "length")] = destination_index

    # ------------------------------------------------------------ expression evaluation

    @staticmethod
    def _combine_concat_taint(
        taints: list[dict[str, Any] | None],
    ) -> dict[str, Any] | None:
        """Combine the taints of a '+'-concat / template literal's operands into one representative
        taint. Prefer a nav-UNSAFE part (attacker-controllable, e.g. location.hash / dom_input) over
        a same-origin-safe location part, so a navigation sink is not wrongly suppressed just because
        the FIRST operand happens to be safe (DQ-T03: previously only the first taint was kept)."""
        present = [t for t in taints if t is not None and t.get("label") not in _STATE_LABELS]
        if not present:
            return None
        for t in present:
            if not _nav_fp_safe(t):
                return t
        return present[0]

    def _eval(self, node: Any, scope: _Scope, env: dict, depth: int) -> dict | None:
        if not isinstance(node, dict):
            return None
        if _STATIC_EVAL_THROW_KEY in env:
            return None
        if depth > _MAX_DEPTH:
            self._depth_cap_hit = True
            return None
        work = self._work + 1
        self._work = work
        if work > self._work_limit or not work & _DEADLINE_SAMPLE_MASK and self._deadline_cut():
            self._work_cap_hit = True
            return None
        t = node.get("type")
        scope = self._scope_for_node(node, scope)

        if t in ("Literal", "TemplateElement"):
            return None
        if t == "ThisExpression":
            return env.get(self._binding("this", scope))
        if t == "Identifier":
            name = node.get("name") or ""
            if (
                name == "location"
                and self._global_identifier(name, scope)
                and not self._direct_eval_shadows(name, scope, env)
            ):
                return {
                    "label": "location",
                    "line": _line_of(node),
                    "step": "location",
                }
            if self._global_event_constructor_name(node, scope, env):
                return self._event_constructor_value(node, scope, env)
            xhr_candidate, xhr_constructor = self._xhr_constructor_candidate(
                node,
                scope,
                env,
            )
            if xhr_candidate:
                return xhr_constructor
            if str(name) in _BROWSER_GLOBAL_IDENTIFIERS and self._global_identifier(
                str(name), scope
            ):
                return {
                    "label": _BROWSER_GLOBAL_REF,
                    "host": str(name),
                    "line": _line_of(node),
                }
            if (
                name == "document"
                and self._global_identifier(name, scope)
                and not self._direct_eval_shadows(
                    name,
                    scope,
                    env,
                    include_unresolved=False,
                )
            ):
                return {
                    "label": _DOCUMENT_REF,
                    "line": _line_of(node),
                    "step": "document",
                }
            ajax_callable = self._ajax_identifier_value(node, scope, env)
            if ajax_callable is not None:
                return ajax_callable
            binding = self._binding(node.get("name", ""), scope)
            info = env.get(binding)
            if info is None:
                if self._module_import_bindings and binding in self._module_import_bindings:
                    # A relatively imported named binding: its value lives in another module.
                    # The file's own analysis only notes the read (the value stays unknown); an
                    # import replay evaluates the one binding it follows to a module-import
                    # value.
                    self._module_import_reads.add(binding)
                    entry = self._module_state_entry
                    if entry is not None:
                        self._entry_import_readers.setdefault(binding, {})[id(entry)] = entry
                    imported_value = self._module_import_bindings[binding]
                    if imported_value is not None:
                        return dict(imported_value)
                if node.get("name") == "DOMPurify" and scope.resolve("DOMPurify") is None:
                    return {
                        "label": _SANITIZER_REF,
                        "kind": "dompurify",
                        "line": _line_of(node),
                    }
                declarations = [
                    definition
                    for definition in self._func_by_binding.get(binding, [])
                    if definition.get("type") == "FunctionDeclaration"
                ]
                if len(declarations) == 1:
                    return self._function_value(declarations[0], env)
            if isinstance(info, dict) and info.get("label") == _OBJECT_REF:
                if info.get("container") == "array" and isinstance(info.get("root"), tuple):
                    root = info["root"]
                    heap_values: list[dict[str, Any] | None] = [
                        dict(value)
                        for key, value in env.items()
                        if isinstance(key, tuple)
                        and len(key) >= 4
                        and key[0] in {"heap", "heap-meta"}
                        and key[1:3] == root
                        and isinstance(value, dict)
                    ]
                    aggregate = self._combine_concat_taint(heap_values)
                    return {**aggregate, "step": "array value"} if aggregate else None
                return None
            # a FileReader / jQuery OBJECT binding is not itself tainted -- only its .result /
            # .val()/.data() reads are sources -- so reading the bare identifier yields no taint.
            return (
                None
                if (
                    info
                    and info.get("label")
                    in (
                        _READER_OBJ,
                        _JQUERY_OBJ,
                        _CONST_VALUE,
                        _CLEAN_VALUE,
                    )
                )
                else info
            )
        if t == "AssignmentExpression":
            return self._eval_assign(node, scope, env, depth)
        if t == "MemberExpression":
            return self._eval_member(node, scope, env, depth)
        if t == "ClassExpression":
            super_class = node.get("superClass")
            marker = self._event_constructor_value(
                super_class,
                scope,
                env,
            )
            if isinstance(super_class, dict):
                self._eval(super_class, scope, env, depth + 1)
            self._exec_class_initializers(node, scope, env, depth + 1)
            return (
                {**marker, "line": _line_of(node)}
                if isinstance(marker, dict)
                else {"label": _CLEAN_VALUE, "line": _line_of(node)}
            )
        if t == "AwaitExpression":
            awaited = self._promise_state(
                node.get("argument"),
                scope,
                env,
                depth + 1,
                chain_env=env,
            )
            if awaited is None:
                awaited = self._eval(node.get("argument"), scope, env, depth)
            if isinstance(awaited, dict) and awaited.get("label") == _PROMISE_REF:
                if awaited.get("rejected"):
                    rejected_value = awaited.get("rejected_value")
                    rejected_info = rejected_value if isinstance(rejected_value, dict) else None
                    self._capture_exception_state(
                        env,
                        approximate=bool(awaited.get("fulfilled")),
                        value=rejected_info,
                    )
                    self._capture_abrupt_state("throw", env, rejected_info)
                value = awaited.get("fulfilled_value")
                return value if awaited.get("fulfilled") and isinstance(value, dict) else None
            return awaited
        if t == "YieldExpression":
            yielded = self._expression_value(node.get("argument"), scope, env, depth)
            if self._yield_frames:
                self._yield_frames[-1].append(yielded)
            return yielded
        if t == "SpreadElement":
            return self._eval(node.get("argument"), scope, env, depth)
        if t == "TaggedTemplateExpression":
            info = self._eval(node.get("quasi"), scope, env, depth)
            return {**info, "step": "tagged template", "approx": True} if info else None
        if t == "UpdateExpression":
            argument = node.get("argument") or {}
            self._eval(argument, scope, env, depth)
            if argument.get("type") == "Identifier":
                self._assign_pattern(argument, None, scope, env)
            elif argument.get("type") == "MemberExpression":
                key = self._heap_key(argument, scope, env)
                if key is not None:
                    env[key] = {"label": _CLEAN_VALUE, "line": _line_of(argument)}
            return None
        if t == "UnaryExpression":
            argument = node.get("argument") or {}
            if node.get("operator") == "delete" and argument.get("type") == "MemberExpression":
                target = self._resolve_write_target(argument, scope, env, depth)
                self._write_ajax_target(
                    target,
                    None,
                    env,
                    guaranteed=False,
                )
                self._write_xhr_target(
                    target,
                    None,
                    env,
                    guaranteed=False,
                )
                event_name = target.global_event_constructor
                if event_name:
                    env[self._event_constructor_slot(event_name)] = {
                        "label": _CLEAN_VALUE,
                        "line": _line_of(node),
                    }
                key = target.heap_key
                if key is not None:
                    env.pop(key, None)
            else:
                self._eval(argument, scope, env, depth)
            return None
        if t == "BinaryExpression":
            if node.get("operator") == "+":
                # DQ-T03: evaluate BOTH operands (no short-circuit -- the right side's sinks must
                # still be checked) and keep a nav-unsafe part if present.
                lt = self._eval(node.get("left"), scope, env, depth)
                rt = self._eval(node.get("right"), scope, env, depth)
                taint = self._combine_concat_taint([lt, rt])
                if taint is not None:
                    return taint
                known, constant = self._const_value(node, scope, env)
                if known:
                    return {"label": _CONST_VALUE, "value": constant, "line": _line_of(node)}
                return None
            self._eval(node.get("left"), scope, env, depth)
            self._eval(node.get("right"), scope, env, depth)
            return None
        if t == "TemplateLiteral":
            hits = [self._eval(e, scope, env, depth) for e in (node.get("expressions") or [])]
            return self._combine_concat_taint(hits)
        if t == "ConditionalExpression":
            self._eval(node.get("test"), scope, env, depth)
            truth = self._const_truth(node.get("test"), scope, env)
            if truth is not None:
                return self._expression_value(
                    node.get("consequent" if truth else "alternate"), scope, env, depth
                )
            left_condition = self._branch_condition(node.get("test"), scope, True)
            right_condition = self._branch_condition(node.get("test"), scope, False)
            left_feasible = self._condition_is_feasible(left_condition, env)
            right_feasible = self._condition_is_feasible(right_condition, env)
            env_left = self._env_for_condition(env, left_condition)
            env_right = self._env_for_condition(env, right_condition)
            origin_when_true, origin_when_false = self._origin_guard_tokens(
                node.get("test"), scope, env
            )
            self._mark_origin_checked(env_left, origin_when_true)
            self._mark_origin_checked(env_right, origin_when_false)
            left = right = None
            self._approx += 1
            try:
                if left_feasible:
                    if left_condition is not None:
                        self._path_conditions.append({left_condition[0]: left_condition[1]})
                    try:
                        left = self._tag_current_conditions(
                            self._expression_value(node.get("consequent"), scope, env_left, depth),
                            env_left,
                        )
                    finally:
                        if left_condition is not None:
                            self._path_conditions.pop()
                if right_feasible:
                    if right_condition is not None:
                        self._path_conditions.append({right_condition[0]: right_condition[1]})
                    try:
                        right = self._tag_current_conditions(
                            self._expression_value(node.get("alternate"), scope, env_right, depth),
                            env_right,
                        )
                    finally:
                        if right_condition is not None:
                            self._path_conditions.pop()
            finally:
                self._approx -= 1
            branches = []
            if left_feasible:
                branches.append(env_left)
            if right_feasible:
                branches.append(env_right)
            if branches:
                self._merge_env(env, *branches)
            result = left or right
            return {**result, "approx": True} if result is not None else None
        if t == "LogicalExpression":
            left_node = node.get("left")
            left = self._expression_value(left_node, scope, env, depth)
            op = node.get("operator")
            known, value = self._const_value(left_node, scope, env)
            if (
                not known
                and isinstance(left, dict)
                and left.get("label")
                in {
                    _OBJECT_REF,
                    _FUNCTION_REF,
                    _PROMISE_REF,
                    _GENERATOR_REF,
                    _SANITIZER_REF,
                }
            ):
                known, value = True, left
            if op == "??":
                if known and value is not None:
                    return left
                if known:
                    return self._expression_value(node.get("right"), scope, env, depth)
                right_env = dict(env)
                self._approx += 1
                try:
                    right = self._eval(node.get("right"), scope, right_env, depth)
                finally:
                    self._approx -= 1
                self._merge_env(env, dict(env), right_env)
                result = left or right
                return {**result, "approx": True} if result is not None else None
            truth = bool(value) if known else None
            if (op == "&&" and truth is False) or (op == "||" and truth is True):
                return left
            if (op == "&&" and truth is True) or (op == "||" and truth is False):
                return self._expression_value(node.get("right"), scope, env, depth)
            execute_truth = op == "&&"
            execute_condition = self._branch_condition(node.get("left"), scope, execute_truth)
            short_condition = self._branch_condition(node.get("left"), scope, not execute_truth)
            execute_feasible = self._condition_is_feasible(execute_condition, env)
            short_feasible = self._condition_is_feasible(short_condition, env)
            if not execute_feasible:
                return left
            right_env = self._env_for_condition(env, execute_condition)
            origin_when_true, origin_when_false = self._origin_guard_tokens(
                left_node, scope, env
            )
            self._mark_origin_checked(
                right_env,
                origin_when_true if execute_truth else origin_when_false,
            )
            self._approx += 1
            try:
                if execute_condition is not None:
                    self._path_conditions.append({execute_condition[0]: execute_condition[1]})
                try:
                    right = self._tag_current_conditions(
                        self._eval(node.get("right"), scope, right_env, depth), right_env
                    )
                finally:
                    if execute_condition is not None:
                        self._path_conditions.pop()
            finally:
                self._approx -= 1
            states = [right_env]
            if short_feasible:
                states.insert(0, self._env_for_condition(env, short_condition))
            self._merge_env(env, *states)
            result = left or right
            return {**result, "approx": True} if result is not None else None
        if t == "SequenceExpression":
            r = None
            expressions = node.get("expressions", []) or []
            for index, expression in enumerate(expressions):
                r = (
                    self._expression_value(expression, scope, env, depth)
                    if index == len(expressions) - 1
                    else self._eval(expression, scope, env, depth)
                )
            return r
        if t == "CallExpression":
            return self._eval_call(node, scope, env, depth)
        if t == "NewExpression":
            promise_state = self._promise_state(node, scope, env, depth)
            if promise_state is not None:
                return promise_state
            self._capture_exception_state(env)
            return self._allocate_new_expression(node, scope, env, depth + 1)
        if t == "ArrayExpression":
            array_values: list[dict[str, Any] | None] = [
                self._eval(element, scope, env, depth)
                for element in (node.get("elements") or [])
                if isinstance(element, dict)
            ]
            info = self._combine_concat_taint(array_values)
            return {**info, "step": "array element"} if info else None
        if t == "ObjectExpression":
            for k in ("elements", "properties"):
                for el in node.get(k, []) or []:
                    if isinstance(el, dict):
                        self._eval(
                            el.get("value") if el.get("type") == "Property" else el,
                            scope,
                            env,
                            depth,
                        )
            return None
        if t == "Property":
            return self._eval(node.get("value"), scope, env, depth)
        if t in ("FunctionExpression", "ArrowFunctionExpression", "FunctionDeclaration"):
            return self._function_value(node, env)
        # generic: descend to catch nested sinks/sources
        for k, v in node.items():
            if k in ("loc", "range", "raw", "type"):
                continue
            if isinstance(v, dict):
                self._eval(v, scope, env, depth)
            elif isinstance(v, list):
                for it in v:
                    if isinstance(it, dict):
                        self._eval(it, scope, env, depth)
        return None

    def _eval_member(
        self,
        node: dict,
        scope: _Scope,
        env: dict,
        depth: int,
        resolved_target: _ResolvedWriteTarget | None = None,
    ) -> dict | None:
        resolved_property = (
            resolved_target.member
            if resolved_target is not None
            else self._resolved_property_name(node, scope, env)
        )
        if resolved_target is not None and resolved_target.global_event_constructor:
            event_name = resolved_target.global_event_constructor
            event_marker = env.get(self._event_constructor_slot(event_name))
            event_constructor = (
                {
                    "label": _EVENT_CONSTRUCTOR_REF,
                    "name": event_name,
                    "line": _line_of(node),
                }
                if event_marker is None
                else event_marker
                if isinstance(event_marker, dict)
                and event_marker.get("label") == _EVENT_CONSTRUCTOR_REF
                else None
            )
        else:
            event_constructor = self._event_constructor_value(node, scope, env)
        if event_constructor is not None:
            return event_constructor
        if resolved_target is not None and resolved_target.xhr_global_name:
            xhr_name = resolved_target.xhr_global_name
            xhr_marker = env.get(self._xhr_constructor_slot(xhr_name))
            xhr_candidate = True
            xhr_constructor = (
                {
                    "label": _XHR_CONSTRUCTOR_REF,
                    "name": xhr_name,
                    "line": _line_of(node),
                }
                if xhr_marker is None
                else dict(xhr_marker)
                if isinstance(xhr_marker, dict) and xhr_marker.get("label") == _XHR_CONSTRUCTOR_REF
                else None
            )
        else:
            xhr_candidate, xhr_constructor = self._xhr_constructor_candidate(
                node,
                scope,
                env,
            )
        if xhr_candidate:
            return xhr_constructor
        obj = node.get("object")
        base = (
            resolved_target.owner_value
            if resolved_target is not None
            else (
                None
                if isinstance(obj, dict)
                and obj.get("type") in ("ObjectExpression", "ArrayExpression")
                else self._eval(obj, scope, env, depth)
            )
        )
        property_node = node.get("property") or {}
        if node.get("computed") and resolved_target is None:
            self._eval(property_node, scope, env, depth)
        object_base = (
            resolved_target.owner_marker
            if resolved_target is not None
            else (
                base
                if isinstance(base, dict) and base.get("label") == _OBJECT_REF
                else (
                    self._object_marker(obj, scope, env, depth)
                    if isinstance(obj, dict) and obj.get("type") == "Identifier"
                    else None
                )
            )
        )
        if (
            isinstance(base, dict)
            and base.get("label") == _BROWSER_GLOBAL_REF
            and resolved_property in {"axios", "fetch"}
        ):
            return self._ajax_global_value(
                resolved_property,
                node,
                scope,
                env,
            )
        if isinstance(base, dict) and base.get("label") == _AJAX_CALLABLE_REF:
            ajax_member = self._ajax_member_from_marker(
                base,
                resolved_property,
                env,
                line=_line_of(node),
            )
            if ajax_member is not None:
                return ajax_member
            return None
        if resolved_property in {"body", "documentelement"} and self._is_global_document_expr(
            obj, scope, env
        ):
            return {
                "label": _OBJECT_REF,
                "root": self._binding("document", scope),
                "container": "object",
                "web_api": "dom_element",
                "line": _line_of(node),
            }
        if isinstance(object_base, dict):
            web_api = object_base.get("web_api")
            if web_api in {"event", "xhr_event"} and resolved_property in {
                "target",
                "currenttarget",
            }:
                event_root = object_base.get("root")
                xhr_target_root = object_base.get("event_target_root")
                if web_api == "xhr_event" and isinstance(xhr_target_root, tuple):
                    return {
                        "label": _OBJECT_REF,
                        "root": xhr_target_root,
                        "container": "object",
                        "web_api": "xhr",
                        "line": _line_of(node),
                    }
                return {
                    "label": _OBJECT_REF,
                    "root": (
                        event_root if isinstance(event_root, tuple) else self._new_heap_root()
                    ),
                    "container": "object",
                    "web_api": "dom_element",
                    "line": _line_of(node),
                }
            if web_api == "dom_element" and resolved_property in {"value", "files"}:
                return {
                    "label": "dom_input",
                    "line": _line_of(node),
                    "step": f"DOM element .{resolved_property}",
                }
            if web_api == "dom_collection" and resolved_property not in _DOM_COLLECTION_MEMBERS:
                # An indexed (`[0]`, `[i]`) or named member of a live element collection.
                return self._dom_element_marker(node, object_base.get("tag"))
            xhr_root = object_base.get("root")
            is_xhr = web_api == "xhr" or self._xhr_instance(xhr_root, env)
            if is_xhr and isinstance(xhr_root, tuple):
                xhr_method = self._xhr_method_value(
                    xhr_root,
                    resolved_property,
                    env,
                    line=_line_of(node),
                )
                if xhr_method is not None:
                    return xhr_method
            if (
                is_xhr
                and resolved_property in _RESPONSE_MEMBERS
                and isinstance(xhr_root, tuple)
                and (
                    env.get(("heap-meta", *xhr_root, "xhr_sync_sent")) is True
                    or env.get(("heap-meta", *xhr_root, "xhr_listener_active")) is True
                )
            ):
                return {
                    "label": "ajax_response",
                    "line": _line_of(node),
                    "step": f"XMLHttpRequest .{resolved_property}",
                }
            if web_api in {"url", "url_search_params"}:
                value_taint = object_base.get("value_taint")
                if web_api == "url" and resolved_property == "searchparams":
                    marker = dict(object_base)
                    marker["web_api"] = "url_search_params"
                    marker["line"] = _line_of(node)
                    return marker
                if isinstance(value_taint, dict) and resolved_property in {
                    "hash",
                    "host",
                    "hostname",
                    "href",
                    "origin",
                    "pathname",
                    "port",
                    "protocol",
                    "search",
                }:
                    return {**value_taint, "step": f"URL .{resolved_property}"}
        if isinstance(obj, dict) and obj.get("type") == "Super" and not node.get("computed"):
            owner = self._current_class_owner(scope)
            parent = self._class_supers.get(owner[0]) if owner is not None else None
            if owner is not None and parent is not None:
                getters = (
                    (self._static_class_getters if owner[1] else self._class_getters)
                    .get(parent, {})
                    .get(resolved_property, [])
                )
                if len(getters) == 1:
                    this_root = self._current_this_root(scope, env)
                    if owner[1] or this_root is None:
                        resolved, getter_value = self._run_callback_result(
                            getters[0],
                            {},
                            scope,
                            env,
                            depth + 1,
                            effect_target=env,
                        )
                    else:
                        resolved, getter_value = self._run_callback_result(
                            getters[0],
                            {},
                            scope,
                            env,
                            depth + 1,
                            effect_target=env,
                            this_root=this_root,
                        )
                    if resolved:
                        return getter_value
                methods = (
                    (self._static_class_methods if owner[1] else self._class_methods)
                    .get(parent, {})
                    .get(resolved_property, [])
                )
                if len(methods) == 1:
                    return self._function_value(methods[0], env)
        if isinstance(obj, dict) and obj.get("type") == "Identifier" and not node.get("computed"):
            static_getters = self._static_class_getters.get(
                self._binding(obj.get("name", ""), scope), {}
            ).get(resolved_property, [])
            if len(static_getters) == 1:
                resolved, getter_value = self._run_callback_result(
                    static_getters[0],
                    {},
                    scope,
                    env,
                    depth + 1,
                    effect_target=env,
                )
                if resolved:
                    return getter_value
            static_methods = self._static_class_methods.get(
                self._binding(obj.get("name", ""), scope), {}
            ).get(resolved_property, [])
            if len(static_methods) == 1:
                return self._function_value(static_methods[0], env)
        if (
            isinstance(base, dict)
            and base.get("label") == _OBJECT_REF
            and isinstance(base.get("root"), tuple)
        ):
            direct_root = base["root"]
            direct_getters = self._instance_getters.get(direct_root, {}).get(resolved_property, [])
            if len(direct_getters) == 1:
                resolved, getter_value = self._run_callback_result(
                    direct_getters[0],
                    {},
                    scope,
                    env,
                    depth + 1,
                    effect_target=env,
                    this_root=direct_root,
                )
                if resolved:
                    return getter_value
            direct_methods = self._instance_methods.get(direct_root, {}).get(resolved_property, [])
            if len(direct_methods) == 1:
                return self._function_value(direct_methods[0], env)
        heap_key = (
            resolved_target.heap_key
            if resolved_target is not None
            else self._heap_key(node, scope, env)
        )
        if heap_key is not None and len(heap_key) == 4:
            root = (heap_key[1], heap_key[2])
            getters = self._instance_getters.get(root, {}).get(str(heap_key[3]).lower(), [])
            if len(getters) == 1:
                resolved, getter_value = self._run_callback_result(
                    getters[0],
                    {},
                    scope,
                    env,
                    depth + 1,
                    effect_target=env,
                    this_root=root,
                )
                if resolved:
                    return getter_value
        if heap_key is not None and heap_key in env:
            heap_value = env[heap_key]
            return heap_value if isinstance(heap_value, dict) else None
        if (
            not (isinstance(base, dict) and base.get("label") == _OBJECT_REF)
            and heap_key is not None
        ):
            root = (heap_key[1], heap_key[2])
            # `_heap_key` already follows an identifier's object-reference alias. If evaluating
            # that base did not produce an object, only its direct root can justify materializing
            # a descendant; scanning unrelated bindings here makes ordinary global members
            # (`location.hash`, `document.body`) quadratic.
            root_marker = env.get(root)
            if (
                isinstance(root_marker, dict)
                and root_marker.get("label") == _OBJECT_REF
                and root_marker.get("root") == root
            ):
                return self._heap_path_value(
                    root,
                    tuple(str(part) for part in heap_key[3:]),
                    env,
                    _line_of(node),
                )
        if resolved_target is not None:
            property_value = resolved_target.property_value
        elif node.get("computed"):
            known_property, property_value = self._const_value(property_node, scope, env)
            if not known_property:
                property_value = None
        else:
            property_value = property_node.get("name")
        exact_property = property_value if isinstance(property_value, str) else ""
        if (
            isinstance(obj, dict)
            and obj.get("type") == "ObjectExpression"
            and isinstance(property_value, (str, int))
        ):
            for candidate in reversed(obj.get("properties", []) or []):
                if not isinstance(candidate, dict):
                    continue
                if candidate.get("type") == "SpreadElement":
                    return None
                name = self._pattern_property_name(candidate)
                if name == str(property_value):
                    return self._eval(candidate.get("value"), scope, env, depth)
        if (
            isinstance(obj, dict)
            and obj.get("type") == "ArrayExpression"
            and isinstance(property_value, int)
            and not isinstance(property_value, bool)
        ):
            elements = obj.get("elements", []) or []
            if 0 <= property_value < len(elements):
                return self._eval(elements[property_value], scope, env, depth)
        if (
            isinstance(base, dict)
            and base.get("label") == _OBJECT_REF
            and isinstance(base.get("root"), tuple)
            and isinstance(property_value, (str, int))
            and not isinstance(property_value, bool)
        ):
            root = base["root"]
            prefix = base.get("path")
            path = tuple(str(part) for part in prefix) if isinstance(prefix, tuple) else ()
            path = (*path, str(property_value))
            value = env.get(("heap", *root, *path))
            if isinstance(value, dict):
                return value
            if any(
                isinstance(key, tuple)
                and len(key) > 3 + len(path)
                and key[0] == "heap"
                and key[1:3] == root
                and key[3 : 3 + len(path)] == path
                for key in env
            ):
                return {
                    "label": _OBJECT_REF,
                    "root": root,
                    "container": "object",
                    "path": path,
                    "line": _line_of(node),
                }
            return None
        browser_source = self._browser_property_source(
            node,
            obj,
            base,
            exact_property,
            scope,
            env,
        )
        if browser_source is not None:
            return browser_source
        prop = resolved_property
        if base is not None:
            if (
                base.get("label") == _BROWSER_GLOBAL_REF
                and prop == "location"
                and exact_property == "location"
            ):
                host = base.get("host")
                return {
                    "label": "location",
                    "line": _line_of(node),
                    "step": f"{host}.location",
                }
            if (
                base.get("label") == _BROWSER_GLOBAL_REF
                and prop == "document"
                and exact_property == "document"
            ):
                host = base.get("host")
                return {
                    "label": _DOCUMENT_REF,
                    "line": _line_of(node),
                    "step": f"{host}.document",
                }
            if base.get("label") == _DOCUMENT_REF:
                document_source = _DOCUMENT_SOURCE_PROPERTIES.get(exact_property)
                if document_source is not None:
                    return {
                        "label": document_source,
                        "line": _line_of(node),
                        "step": f"document.{exact_property}",
                    }
                collection_tag = _DOCUMENT_COLLECTION_TAGS.get(exact_property)
                if collection_tag is not None:
                    return self._dom_element_marker(
                        node,
                        collection_tag,
                        web_api="dom_collection",
                    )
                return {**base, "step": f".{exact_property or prop}"}
            if base.get("label") == _ITERATOR_RESULT_REF:
                value = base.get("value")
                if prop == "value":
                    return value if isinstance(value, dict) else None
                if prop == "done":
                    return {
                        "label": _CONST_VALUE,
                        "value": bool(base.get("done")),
                        "line": _line_of(node),
                    }
                return None
            if base.get("label") == "filereader" and base.get("reader"):
                return (
                    {**base, "step": "FileReader .result"} if prop in ("result", "target") else None
                )
            if prop == "length":
                return None
            # carry which URL component is read (hash/search/href vs pathname/origin) so the
            # navigation sink can suppress same-origin redirects.
            if base.get("label") == "location":
                if exact_property != prop:
                    return None
                if prop not in _LOCATION_DATA_PROPS:
                    return None
                return {**base, "step": f".{prop}", "loc_prop": prop}
            return _member_value(base, exact_property or prop, f".{prop}")
        if prop in _RESPONSE_MEMBERS:
            if base is not None:
                return {**base, "label": "ajax_response", "step": f".{prop}"}
        if self._is_global_location_expr(node, scope, env):
            return {
                "label": "location",
                "line": _line_of(node),
                "step": "location",
            }
        fallback_document_source = (
            _DOCUMENT_SOURCE_PROPERTIES.get(exact_property) if exact_property != "location" else None
        )
        if fallback_document_source is not None and self._is_global_document_expr(
            obj, scope, env
        ):
            return {
                "label": fallback_document_source,
                "line": _line_of(node),
                "step": f"document.{exact_property}",
            }
        return None

    def _read_resolved_write_target(
        self,
        target: _ResolvedWriteTarget,
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> dict | None:
        if target.node.get("type") != "MemberExpression":
            return self._eval(target.node, scope, env, depth)
        if depth > _MAX_DEPTH:
            self._depth_cap_hit = True
            return None
        self._work += 1
        if self._work > self._work_limit:
            self._work_cap_hit = True
            return None
        scope = self._scope_for_node(target.node, scope)
        return self._eval_member(
            target.node,
            scope,
            env,
            depth,
            resolved_target=target,
        )

    def _eval_assign(self, node: dict, scope: _Scope, env: dict, depth: int) -> dict | None:
        left = node.get("left") or {}
        right = node.get("right")
        # reader.onload = fn  -> seed the callback's event param as a FileReader source.
        # Look up the reader marker DIRECTLY (the _eval Identifier path filters _READER_OBJ out).
        if left.get("type") == "MemberExpression" and _prop_name(left) in ("onload", "onloadend"):
            obj = left.get("object") or {}
            is_reader = False
            if obj.get("type") == "Identifier":
                b = env.get(self._binding(obj.get("name", ""), scope))
                is_reader = b is not None and b.get("label") == _READER_OBJ
            if is_reader and isinstance(right, dict):
                self._run_callback(
                    right,
                    {
                        0: {
                            "label": "filereader",
                            "reader": True,
                            "line": _line_of(node),
                            "step": "FileReader onload event",
                        }
                    },
                    scope,
                    env,
                    depth,
                )
                return None
        if not isinstance(right, dict):
            return None
        target = self._resolve_write_target(left, scope, env, depth)
        operator = node.get("operator")
        global_event_constructor = target.global_event_constructor
        event_slot = (
            self._event_constructor_slot(global_event_constructor)
            if global_event_constructor
            else None
        )
        if event_slot is not None and operator in {"||=", "??="}:
            current_event_constructor = env.get(event_slot)
            if current_event_constructor is None or (
                isinstance(current_event_constructor, dict)
                and current_event_constructor.get("label") == _EVENT_CONSTRUCTOR_REF
            ):
                # Native Event constructors are truthy and non-nullish, so neither operator
                # evaluates its RHS or changes the shared browser-global slot.
                return (
                    current_event_constructor
                    if isinstance(current_event_constructor, dict)
                    else {
                        "label": _EVENT_CONSTRUCTOR_REF,
                        "name": global_event_constructor,
                        "line": _line_of(node),
                    }
                )
        prior = (
            self._read_resolved_write_target(target, scope, env, depth) if operator != "=" else None
        )
        if operator in ("&&=", "||=", "??="):
            known, current_value = self._const_value(left, scope, env)
            if not known and isinstance(prior, dict) and prior.get("label") == _CONST_VALUE:
                known = True
                current_value = prior.get("value")
            executes = (
                (operator == "&&=" and bool(current_value))
                or (operator == "||=" and not bool(current_value))
                or (operator == "??=" and current_value is None)
            )
            if known and not executes:
                return prior
        rt = self._eval(right, scope, env, depth)
        write_taint = rt
        if operator == "+=":
            write_taint = self._combine_concat_taint([prior, rt])
        elif operator in ("&&=", "||=", "??="):
            combined = self._combine_concat_taint([prior, rt])
            write_taint = {**combined, "approx": True} if combined is not None else None
        elif operator != "=":
            write_taint = None
        self._write_ajax_target(
            target,
            rt,
            env,
            guaranteed=operator == "=",
        )
        self._write_xhr_target(
            target,
            rt,
            env,
            guaranteed=operator == "=",
        )
        if global_event_constructor:
            slot = self._event_constructor_slot(global_event_constructor)
            if operator == "=":
                env[slot] = (
                    dict(rt)
                    if isinstance(rt, dict) and rt.get("label") == _EVENT_CONSTRUCTOR_REF
                    else {"label": _CLEAN_VALUE, "line": _line_of(node)}
                )
            else:
                env[slot] = {"label": _CLEAN_VALUE, "line": _line_of(node)}
        event_handler_name = target.property_value if isinstance(target.property_value, str) else ""
        if (
            operator == "="
            and left.get("type") == "MemberExpression"
            and event_handler_name.startswith("on")
            and event_handler_name == event_handler_name.lower()
            and len(event_handler_name) > 2
        ):
            receiver = left.get("object") or {}
            receiver_name = (
                str(receiver.get("name") or "").lower()
                if receiver.get("type") == "Identifier"
                else ""
            )
            browser_receiver = target.owner_is_dom_target or (
                receiver_name
                in {
                    "button",
                    "document",
                    "form",
                    "globalthis",
                    "self",
                    "window",
                }
                and self._global_identifier(
                    str(receiver.get("name") or ""),
                    scope,
                )
            )
            callback = rt if isinstance(rt, dict) and rt.get("label") == _FUNCTION_REF else right
            # `window.onmessage = handler` receives cross-origin MessageEvents exactly like
            # `window.addEventListener("message", handler)`.
            window_message_handler = event_handler_name == "onmessage" and (
                (
                    receiver_name in {"globalthis", "self", "window"}
                    and self._global_identifier(str(receiver.get("name") or ""), scope)
                    and not self._direct_eval_shadows(str(receiver.get("name") or ""), scope, env)
                )
                or (
                    isinstance(target.owner_value, dict)
                    and target.owner_value.get("label") == _BROWSER_GLOBAL_REF
                    and "step" not in target.owner_value
                )
            )
            if window_message_handler and self._resolve_callable(callback, scope, env):
                self._run_callback_result(
                    callback,
                    {0: self._postmessage_event_source(node)},
                    scope,
                    env,
                    depth,
                )
            elif browser_receiver and self._resolve_callable(callback, scope, env):
                self._run_callback_result(
                    callback,
                    {
                        0: {
                            "label": _OBJECT_REF,
                            "root": self._new_heap_root(),
                            "container": "object",
                            "web_api": "event",
                            "line": _line_of(node),
                        }
                    },
                    scope,
                    env,
                    depth,
                )
        if operator == "=" and left.get("type") == "MemberExpression":
            prototype = left.get("object") or {}
            constructor = prototype.get("object") or {}
            if (
                not left.get("computed")
                and prototype.get("type") == "MemberExpression"
                and not prototype.get("computed")
                and _prop_name(prototype) == "prototype"
                and constructor.get("type") == "Identifier"
            ):
                prototype_binding = self._binding(constructor.get("name", ""), scope)
                method_name = _prop_name(left)
                if right.get("type") in {"FunctionExpression", "FunctionDeclaration"}:
                    self._prototype_methods.setdefault(prototype_binding, {})[method_name] = [right]
                else:
                    self._prototype_methods.get(prototype_binding, {}).pop(method_name, None)
        if operator == "=" and left.get("type") == "MemberExpression":
            static_object = left.get("object") or {}
            if static_object.get("type") == "Super" and not left.get("computed"):
                owner = self._current_class_owner(scope)
                parent = self._class_supers.get(owner[0]) if owner is not None else None
                if owner is not None and parent is not None:
                    setter_table = self._static_class_setters if owner[1] else self._class_setters
                    getter_table = self._static_class_getters if owner[1] else self._class_getters
                    member_name = _prop_name(left)
                    setters = setter_table.get(parent, {}).get(member_name, [])
                    if len(setters) == 1:
                        parameters = {
                            0: write_taint or {"label": _CLEAN_VALUE, "line": _line_of(right)}
                        }
                        this_root = self._current_this_root(scope, env)
                        if owner[1] or this_root is None:
                            self._run_callback_result(
                                setters[0],
                                parameters,
                                scope,
                                env,
                                depth + 1,
                                effect_target=env,
                            )
                        else:
                            self._run_callback_result(
                                setters[0],
                                parameters,
                                scope,
                                env,
                                depth + 1,
                                effect_target=env,
                                this_root=this_root,
                            )
                        return write_taint
                    if len(getter_table.get(parent, {}).get(member_name, [])) == 1:
                        return write_taint
            if static_object.get("type") == "Identifier" and not left.get("computed"):
                static_binding = self._binding(static_object.get("name", ""), scope)
                static_name = _prop_name(left)
                static_setters = self._static_class_setters.get(static_binding, {}).get(
                    static_name, []
                )
                if len(static_setters) == 1:
                    self._run_callback_result(
                        static_setters[0],
                        {0: write_taint or {"label": _CLEAN_VALUE, "line": _line_of(right)}},
                        scope,
                        env,
                        depth + 1,
                        effect_target=env,
                    )
                    return write_taint
                static_getters = self._static_class_getters.get(static_binding, {}).get(
                    static_name, []
                )
                if len(static_getters) == 1:
                    return write_taint
            setter_key = target.heap_key
            if setter_key is not None and len(setter_key) == 4:
                setter_root = (setter_key[1], setter_key[2])
                setters = self._instance_setters.get(setter_root, {}).get(
                    str(setter_key[3]).lower(), []
                )
                if len(setters) == 1:
                    self._run_callback_result(
                        setters[0],
                        {0: write_taint or {"label": _CLEAN_VALUE, "line": _line_of(right)}},
                        scope,
                        env,
                        depth + 1,
                        effect_target=env,
                        this_root=setter_root,
                    )
                    return write_taint
                getters = self._instance_getters.get(setter_root, {}).get(
                    str(setter_key[3]).lower(), []
                )
                if len(getters) == 1:
                    # A getter-only own/class accessor has no writable data slot. Assignment is
                    # ignored in sloppy code and throws in strict code; it never replaces getter.
                    return write_taint
        if operator == "=" and left.get("type") == "MemberExpression" and target.member == "length":
            array_root = target.array_root
            marker = (
                self._object_marker_for_root(array_root, env) if array_root is not None else None
            )
            known_length, length = self._const_value(right, scope, env)
            if (
                array_root is not None
                and marker is not None
                and marker.get("container") == "array"
                and known_length
                and isinstance(length, int)
                and not isinstance(length, bool)
                and length >= 0
            ):
                self._set_array_length(array_root, env, length)
                return None
        # HTML-bearing DOM properties are sinks even when the key is a proven static
        # computed value (`const key = "innerHTML"; element[key] = value`).
        if (
            target.owner_is_dom_target_allow_global
            and target.property_value in _DOM_HTML_PROPERTIES
        ):
            # `=` sets and `+=` APPENDS raw HTML -- both put the tainted value into the DOM as HTML.
            if (
                write_taint is not None
                and operator in ("=", "+=", "&&=", "||=", "??=")
            ):
                self._record(
                    node,
                    right,
                    "srcdoc" if target.property_value == "srcdoc" else "",
                    f"{target.member}=",
                    write_taint,
                    scope,
                    env,
                )
            return write_taint
        # URL-valued element properties: script.src / iframe.src / a.href / form.action / ...
        # (TNT-04). The member write below still updates the heap state.
        url_sink = self._element_url_sink(target)
        if (
            url_sink is not None
            and write_taint is not None
            and operator in ("=", "+=", "&&=", "||=", "??=")
            and not _nav_fp_safe(write_taint)
        ):
            url_control = self._url_value_control(right, scope, env)
            if operator == "+=" and url_control == "current_document":
                # Appended to the element's existing URL: the page's URL does not start it.
                url_control = "fixed"
            if url_control != "fixed":
                url_sink_label, url_attr, url_profile = url_sink
                self._record(
                    node,
                    right,
                    url_attr,
                    url_sink_label,
                    write_taint,
                    scope,
                    env,
                    sink_profile=url_profile,
                    nav_filtered=True,
                    current_document_url=url_control == "current_document",
                )
        # navigation / open-redirect assignment sink: location.href = X, window.location = X.
        # Only member forms (a bare `location = x` is a common React-router local var -> ambiguous).
        if operator == "=" and left.get("type") == "MemberExpression":
            lp = _prop_name(left)
            exact_lp = _exact_prop_name(left)
            if (
                lp == "href"
                and exact_lp == "href"
                and self._is_location_value_expr(
                    left.get("object"),
                    scope,
                    env,
                )
            ):
                if rt is not None and not _nav_fp_safe(rt):
                    self._record(
                        node, right, "", "location.href=", rt, scope, env, nav_filtered=True
                    )
                return rt
            if (
                lp == "location"
                and exact_lp == "location"
                and (
                    self._is_global_location_expr(left, scope, env)
                    or self._is_browser_global_value_expr(
                        left.get("object"),
                        scope,
                        env,
                    )
                    or self._is_global_document_expr(
                        left.get("object"),
                        scope,
                        env,
                    )
                )
            ):
                if rt is not None and not _nav_fp_safe(rt):
                    self._record(
                        node, right, "", "location=", rt, scope, env, nav_filtered=True
                    )
                return rt
        # env update for a simple / destructuring target (flow-sensitive kill/gen)
        if isinstance(operator, str):
            if left.get("type") == "Identifier":
                binding = self._binding(left.get("name", ""), scope)
                self._invalidate_path_condition(binding, env)
                if operator != "=":
                    self._assign_pattern(left, write_taint, scope, env)
                elif right.get("type") in ("ObjectExpression", "ArrayExpression"):
                    self._reset_object_binding(binding, env)
                    root = self._new_heap_root()
                    env[binding] = {
                        "label": _OBJECT_REF,
                        "root": root,
                        "container": (
                            "array" if right.get("type") == "ArrayExpression" else "object"
                        ),
                        "line": _line_of(node),
                    }
                    self._bind_heap_literal(root, right, scope, env, depth)
                    self._register_literal_methods(root, right)
                elif right.get("type") == "Identifier":
                    source = env.get(self._binding(right.get("name", ""), scope))
                    if isinstance(source, dict) and source.get("label") == _OBJECT_REF:
                        env[binding] = dict(source)
                    else:
                        self._assign_pattern(left, rt, scope, env)
                elif isinstance(rt, dict) and rt.get("label") == _PROMISE_REF:
                    self._assign_pattern(left, rt, scope, env)
                elif right.get("type") == "NewExpression":
                    self._reset_object_binding(binding, env)
                    self._assign_pattern(left, rt, scope, env)
                elif (
                    right.get("type") == "Literal"
                    and self._strict_literal_key(right.get("value")) is not None
                ):
                    self._clear_heap_root(env, binding)
                    env[binding] = {
                        "label": _CONST_VALUE,
                        "value": right.get("value"),
                        "line": _line_of(node),
                    }
                else:
                    self._assign_pattern(left, rt, scope, env)
                if operator == "=":
                    assigned_value = env.get(binding)
                    if isinstance(assigned_value, dict):
                        write_taint = assigned_value
            elif left.get("type") in ("ObjectPattern", "ArrayPattern"):
                if operator == "=":
                    self._assign_destructure(left, right, scope, env, depth)
            elif left.get("type") == "MemberExpression":
                key = target.heap_key
                if key is not None:
                    if write_taint is None:
                        known, constant = self._const_value(right, scope, env)
                        env[key] = (
                            {
                                "label": _CONST_VALUE,
                                "value": constant,
                                "line": _line_of(right),
                            }
                            if known
                            else {"label": _CLEAN_VALUE, "line": _line_of(right)}
                        )
                    else:
                        tagged = self._tag_current_conditions(write_taint, env) or write_taint
                        env[key] = {**tagged, "step": f"member write {_expr_source(left)}"}
                    if len(key) == 4:
                        root = (key[1], key[2])
                        method_name = str(key[3]).lower()
                        self._instance_getters.get(root, {}).pop(method_name, None)
                        self._instance_setters.get(root, {}).pop(method_name, None)
                        if right.get("type") in (
                            "FunctionExpression",
                            "ArrowFunctionExpression",
                            "FunctionDeclaration",
                        ):
                            self._callable_property_names[id(right)] = str(key[3])
                            self._instance_methods.setdefault(root, {})[method_name] = [right]
                        elif (
                            isinstance(write_taint, dict)
                            and write_taint.get("label") == _FUNCTION_REF
                            and isinstance(write_taint.get("node"), dict)
                        ):
                            restored_method = write_taint["node"]
                            self._callable_property_names[id(restored_method)] = str(key[3])
                            self._instance_methods.setdefault(root, {})[method_name] = [
                                restored_method
                            ]
                        elif root in self._instance_methods:
                            self._instance_methods[root].pop(method_name, None)
        return write_taint

    def _location_read_kind(self, node: Any, scope: _Scope, env: dict) -> str | None:
        """`_location_value_kind` of a side-effect-free read (an identifier or a chain of plain
        member reads); None for any other expression, which is never re-evaluated here."""
        current = node
        while isinstance(current, dict) and current.get("type") == "MemberExpression":
            if current.get("computed") and (current.get("property") or {}).get("type") != "Literal":
                return None
            current = current.get("object")
        if not isinstance(current, dict) or current.get("type") != "Identifier":
            return None
        return _location_value_kind(self._eval(node, scope, env, 0))

    def _current_url_part_kind(self, node: Any, scope: _Scope, env: dict) -> str | None:
        """Kind of one part of a URL expression that the page, not the attacker, starts:
        `object` / `document_url` (the Location object or the current URL as read; also
        `location.href.split("#" | "?")[0]` and `new URL(<current URL>).href`, which keep its
        scheme and authority), `origin`, `pathname`, `component` (protocol, host, hostname,
        port), `fragment` / `query` ("" or a string starting with "#" / "?"); None otherwise."""
        if not isinstance(node, dict):
            return None
        node_type = node.get("type")
        if node_type in {"ParenthesizedExpression", "ChainExpression"}:
            return self._current_url_part_kind(node.get("expression"), scope, env)
        kind = self._location_read_kind(node, scope, env)
        if kind is not None:
            return kind
        if self._current_url_string_call(node, scope, env):
            return "document_url"
        if node_type != "MemberExpression":
            return None
        owner = node.get("object") or {}
        member = _exact_prop_name(node)
        url_callee = owner.get("callee") or {}
        url_arguments = owner.get("arguments") or []
        if (
            member in {"origin", "href"}
            and owner.get("type") == "NewExpression"
            and url_callee.get("type") == "Identifier"
            and url_callee.get("name") == "URL"
            and self._global_identifier("URL", scope)
            and url_arguments
            and self._current_url_part_kind(url_arguments[0], scope, env)
            in {"object", "document_url"}
        ):
            return "origin" if member == "origin" else "document_url"
        # The current URL up to its first "#" / "?": scheme and authority unchanged.
        index = node.get("property") or {}
        split_callee = owner.get("callee") or {} if owner.get("type") == "CallExpression" else {}
        separator = (owner.get("arguments") or [None])[0] if split_callee else None
        if (
            node.get("computed")
            and index.get("type") == "Literal"
            and index.get("value") == 0
            and self._static_member_name(split_callee) == "split"
            and _literal_str(separator).startswith(("#", "?"))
            and self._current_url_part_kind(split_callee.get("object"), scope, env)
            in {"object", "document_url"}
        ):
            return "document_url"
        return None

    def _current_url_string_call(self, node: Any, scope: _Scope, env: dict) -> bool:
        """`location.toString()` / `String(location)` (also on `location.href`, `document.URL`):
        the unmodified current URL as a string."""
        if not isinstance(node, dict) or node.get("type") != "CallExpression":
            return False
        callee = node.get("callee") or {}
        arguments = node.get("arguments") or []
        if callee.get("type") == "MemberExpression" and not arguments:
            target = callee.get("object")
            if self._static_member_name(callee) not in {"toString", "valueOf"}:
                return False
        elif (
            callee.get("type") == "Identifier"
            and callee.get("name") == "String"
            and self._global_identifier("String", scope)
            and len(arguments) == 1
        ):
            target = arguments[0]
        else:
            return False
        return self._location_read_kind(target, scope, env) in {"object", "document_url"}

    def _url_value_control(self, node: Any, scope: _Scope, env: dict) -> str:
        """Who decides the scheme and origin of a URL written to a URL-valued sink.

        `current_document`: the value is the current document URL as read (no attacker-chosen
        destination; reported like a navigation to that URL, informational). `fixed`: what the
        attacker controls can neither start the URL nor reach its authority -- it is only a
        fragment or query (`location.hash`, `location.search`) or follows text the page fixes
        (a literal such as `"/items/"` or `"https://a.test/?q="`, the current URL, the page's
        origin followed by a path) -- so no `javascript:` URL and no other origin can result
        and the write is not a DOM-XSS sink, just as the same-origin location components are
        not (`_nav_fp_safe`). `attacker`: anything else (reported as before).
        """
        while isinstance(node, dict) and node.get("type") in {
            "ParenthesizedExpression",
            "ChainExpression",
        }:
            node = node.get("expression")
        if not isinstance(node, dict):
            return "attacker"
        node_type = node.get("type")
        kind = self._current_url_part_kind(node, scope, env)
        if kind in {"object", "document_url"}:
            exact = self._location_read_kind(node, scope, env) in {
                "object",
                "document_url",
            } or self._current_url_string_call(node, scope, env)
            return "current_document" if exact else "fixed"
        if kind is not None:
            return "fixed"
        parts: list[Any] = []
        if node_type == "BinaryExpression" and node.get("operator") == "+":
            _flatten_concat(node, parts)
        elif node_type == "TemplateLiteral":
            quasis = node.get("quasis") or []
            expressions = node.get("expressions") or []
            for index, quasi in enumerate(quasis):
                cooked = ((quasi or {}).get("value") or {}).get("cooked")
                if isinstance(cooked, str) and cooked:
                    parts.append({"type": "Literal", "value": cooked})
                if index < len(expressions):
                    parts.append(expressions[index])
        if len(parts) < 2:
            return "attacker"
        kinds: list[str | None] = []
        for part in parts:
            if isinstance(part, dict) and part.get("type") == "Literal":
                kinds.append("literal")
            else:
                kinds.append(self._current_url_part_kind(part, scope, env))
        if None not in kinds:
            # Every attacker-influenced character is inside a fragment/query that starts with
            # "#" / "?" (or is empty) or behind the current URL's own scheme and authority.
            return "fixed"
        head, head_kind = parts[0], kinds[0]
        if head_kind == "literal":
            return "fixed" if _fixed_url_prefix(_literal_str(head)) else "attacker"
        if head_kind in {"object", "document_url"}:
            # A non-empty absolute URL: whatever follows cannot reach its scheme or authority.
            return "fixed"
        if head_kind == "origin" and kinds[1] == "literal":
            return "fixed" if _literal_str(parts[1]).startswith(("/", "?", "#")) else "attacker"
        # A possibly empty fragment/query, an origin or pathname ("/") left open, or an unknown
        # start: an attacker-controlled part could begin the URL or its authority.
        return "attacker"

    @staticmethod
    def _element_url_sink(
        target: _ResolvedWriteTarget,
    ) -> tuple[str, str, _SinkProfile | None] | None:
        """(sink label, attribute, profile) when the write target is a URL-valued property of a
        typed DOM element that loads, executes or navigates; None otherwise (media src, unknown
        receivers, non-URL properties)."""
        marker = target.owner_marker
        property_name = target.property_value
        if not (
            isinstance(marker, dict)
            and marker.get("web_api") == "dom_element"
            and isinstance(property_name, str)
        ):
            return None
        tag = marker.get("tag")
        if isinstance(tag, str):
            allowed = _URL_PROPERTY_SINKS_BY_TAG.get(tag)
            if allowed is None or property_name not in allowed:
                return None
            return (
                f"{tag}.{property_name.lower()}=",
                property_name.lower(),
                _LINK_HREF_SINK_PROFILE if tag == "link" else None,
            )
        if property_name not in _UNKNOWN_ELEMENT_URL_PROPERTIES:
            return None
        return (
            f"element.{property_name.lower()}=",
            property_name.lower(),
            _UNKNOWN_ELEMENT_URL_SINK_PROFILE,
        )

    def _is_jquery_namespace(self, node: Any, scope: _Scope, env: dict) -> bool:
        """The jQuery function itself (`$` / `jQuery`): the unshadowed global, an exact
        `jquery` import/require, the plugin-IIFE parameter idiom `(function($){...})(jQuery)`,
        or a module-registry value. A `$` bound to any other in-file value is not jQuery (a local
        function is resolved and executed before sinks are considered)."""
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name") or ""
        if name not in {"$", "jQuery"} or self._direct_eval_shadows(name, scope, env):
            return False
        resolved = scope.resolve(name)
        if resolved is None:
            return self._global_provenance_active(name, node, scope)
        binding = (resolved, name)
        if self._ajax_client_bindings.get(binding) == "jquery":
            return self._provenance_binding_active(binding, node, scope)
        if binding in self._parameter_bindings:
            return not self._provenance_reassignments.get(binding)
        return binding in self._opaque_module_bindings

    def _jquery_receiver(self, obj: Any, scope: _Scope, env: dict) -> bool:
        """DQ-T02: True if `obj` is a jQuery object, so `obj.val()`/`obj.data()` is a form-input
        source. Recognizes a direct `$(...)`/`jQuery(...)` call, a `$`-prefixed or `jquery` identifier
        (the $field convention), a `$`-prefixed IMMEDIATE property (this.$el), and a variable tracked
        as bound to `$(...)`. Deliberately NOT an arbitrary receiver (calculator.val())."""
        if not isinstance(obj, dict):
            return False
        t = obj.get("type")
        if t == "CallExpression":
            return _member_root_name(obj.get("callee")) in ("$", "jquery")
        if t == "Identifier":
            n = (obj.get("name") or "").lower()
            if n == "jquery" or n.startswith("$"):
                return True
            info = env.get(self._binding(obj.get("name", ""), scope))
            return bool(info and info.get("label") == _JQUERY_OBJ)
        if t == "MemberExpression":
            p = _prop_name(obj)  # immediate property, lowercased
            return p == "jquery" or p in _JQUERY_CACHE_PROPS
        return False

    @staticmethod
    def _xhr_listener_token(value: dict | None) -> int | None:
        node = value.get("node") if isinstance(value, dict) else None
        return (
            id(node)
            if isinstance(value, dict)
            and value.get("label") == _FUNCTION_REF
            and isinstance(node, dict)
            else None
        )

    def _run_xhr_callback(
        self,
        callback: dict,
        root: tuple[int, str],
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> None:
        active_slot = ("heap-meta", *root, "xhr_listener_active")
        previous = env.get(active_slot)
        env[active_slot] = True
        self._approx += 1
        try:
            self._run_callback_result(
                callback,
                {
                    0: {
                        "label": _OBJECT_REF,
                        "root": self._new_heap_root(),
                        "container": "object",
                        "web_api": "xhr_event",
                        "event_target_root": root,
                        "line": callback.get("line", 0),
                    }
                },
                scope,
                env,
                depth + 1,
                this_root=root,
            )
        finally:
            self._approx -= 1
            if previous is None:
                env.pop(active_slot, None)
            else:
                env[active_slot] = previous

    def _handle_xhr_call(
        self,
        receiver: dict,
        method: str,
        arguments: list,
        argument_values: list[dict | None],
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> bool:
        root = receiver.get("root")
        if not isinstance(root, tuple) or not self._xhr_instance(root, env):
            return False
        if method in {"open", "send"}:
            native = self._xhr_method_value(
                root,
                method,
                env,
                line=receiver.get("line", 0),
            )
            if native is None:
                return True
        if method == "open":
            env.pop(("heap-meta", *root, "xhr_sync_sent"), None)
            env.pop(("heap-meta", *root, "xhr_dispatched"), None)
            if len(arguments) < 2:
                env.pop(("heap-meta", *root, "xhr_open"), None)
                return True
            async_mode: bool | None = True
            if len(arguments) >= 3:
                known, value = self._const_value(arguments[2], scope, env)
                async_mode = value if known and isinstance(value, bool) else None
            env[("heap-meta", *root, "xhr_open")] = {
                "async": async_mode,
                "line": _line_of(arguments[0]),
            }
            return True
        if method in {"addeventlistener", "removeeventlistener"}:
            if len(arguments) < 2:
                return True
            known, event_name = self._const_value(arguments[0], scope, env)
            event = str(event_name).lower() if known and isinstance(event_name, str) else ""
            if event not in {"load", "loadend", "readystatechange"}:
                return True
            callback = argument_values[1] if len(argument_values) > 1 else None
            token = self._xhr_listener_token(callback)
            if token is None:
                return True
            slot = ("xhr-listener", *root, event, token)
            if method == "removeeventlistener":
                env.pop(slot, None)
            elif isinstance(callback, dict):
                env[slot] = dict(callback)
            return True
        if method != "send":
            return False
        open_state = env.get(("heap-meta", *root, "xhr_open"))
        if not isinstance(open_state, dict):
            return True
        env[("heap-meta", *root, "xhr_dispatched")] = True
        if open_state.get("async") is False:
            env[("heap-meta", *root, "xhr_sync_sent")] = True
        else:
            env.pop(("heap-meta", *root, "xhr_sync_sent"), None)

        callbacks: list[dict] = []
        for handler_name in ("onload", "onloadend", "onreadystatechange"):
            handler = env.get(("heap", *root, handler_name))
            if isinstance(handler, dict) and handler.get("label") == _FUNCTION_REF:
                callbacks.append(handler)
        callbacks.extend(
            value
            for key, value in list(env.items())
            if isinstance(key, tuple)
            and len(key) == 5
            and key[0] == "xhr-listener"
            and key[1:3] == root
            and isinstance(value, dict)
            and value.get("label") == _FUNCTION_REF
        )
        for callback in callbacks:
            self._run_xhr_callback(callback, root, scope, env, depth + 1)
        return True

    def _eval_call(self, node: dict, scope: _Scope, env: dict, depth: int) -> dict | None:
        callee = node.get("callee") or {}
        args = node.get("arguments") or []
        last = _callee_last_name(callee)
        optional_subject = None
        if node.get("optional"):
            optional_subject = callee
        elif callee.get("type") == "MemberExpression" and callee.get("optional"):
            optional_subject = callee.get("object")
        if isinstance(optional_subject, dict):
            known, value = self._const_value(optional_subject, scope, env)
            if not known and optional_subject.get("type") == "Identifier":
                marker = env.get(self._binding(optional_subject.get("name", ""), scope))
                known = isinstance(marker, dict) and marker.get("label") in {
                    _OBJECT_REF,
                    _FUNCTION_REF,
                    _READER_OBJ,
                    _JQUERY_OBJ,
                }
                value = marker if known else None
            if known and value is None:
                return None
            if not known:
                branch_env = dict(env)
                branch_callee = dict(callee)
                branch_callee["optional"] = False
                branch_node = {**node, "callee": branch_callee, "optional": False}
                self._approx += 1
                try:
                    result = self._eval_call(branch_node, scope, branch_env, depth + 1)
                finally:
                    self._approx -= 1
                self._merge_env(env, dict(env), branch_env)
                return {**result, "approx": True} if result is not None else None
        callee_receiver_value: dict | None = None
        if callee.get("type") == "MemberExpression":
            receiver_node = callee.get("object")
            if isinstance(receiver_node, dict) and receiver_node.get("type") in {
                "AssignmentExpression",
                "AwaitExpression",
                "CallExpression",
                "ConditionalExpression",
                "LogicalExpression",
                "SequenceExpression",
                "UpdateExpression",
                "YieldExpression",
            }:
                callee_receiver_value = self._eval(
                    receiver_node,
                    scope,
                    env,
                    depth + 1,
                )
        function_adapter = ""
        adapted_callable = None
        if callee.get("type") == "MemberExpression" and last in {"call", "apply", "bind"}:
            adapted_callable = self._resolve_callable(callee.get("object"), scope, env)
            if adapted_callable is not None:
                function_adapter = last
        resolved_receiver_root: tuple[int, str] | None = None
        super_callable: tuple[dict, dict] | None = None
        owner = self._current_class_owner(scope)
        parent = self._class_supers.get(owner[0]) if owner is not None else None
        if (
            callee.get("type") == "Super"
            and owner is not None
            and parent is not None
            and not owner[1]
        ):
            constructors = self._class_constructors.get(parent, [])
            if len(constructors) == 1:
                super_callable = constructors[0], dict(env)
                resolved_receiver_root = self._current_this_root(scope, env)
        elif (
            callee.get("type") == "MemberExpression"
            and isinstance(callee.get("object"), dict)
            and callee["object"].get("type") == "Super"
            and not callee.get("computed")
            and owner is not None
            and parent is not None
        ):
            methods = (
                (self._static_class_methods if owner[1] else self._class_methods)
                .get(parent, {})
                .get(last, [])
            )
            if len(methods) == 1:
                super_callable = methods[0], dict(env)
                if not owner[1]:
                    resolved_receiver_root = self._current_this_root(scope, env)
        resolved_exact_callable = (
            None
            if adapted_callable is not None
            else super_callable or self._resolve_callable(callee, scope, env)
        )
        if (
            resolved_exact_callable is None
            and callee.get("type") == "MemberExpression"
            and isinstance(callee.get("object"), dict)
            and callee["object"].get("type") in {"CallExpression", "NewExpression"}
        ):
            receiver_value = self._eval(callee.get("object"), scope, env, depth + 1)
            if (
                isinstance(receiver_value, dict)
                and receiver_value.get("label") == _OBJECT_REF
                and isinstance(receiver_value.get("root"), tuple)
            ):
                resolved_receiver_root = receiver_value["root"]
                receiver_methods = self._instance_methods.get(resolved_receiver_root, {})
                definitions = receiver_methods.get(last, [])
                if len(definitions) == 1:
                    resolved_exact_callable = definitions[0], dict(env)
        if callee.get("type") in _CALL_RESULT_CALLEE_TYPES:
            invoked_result = _unwrap_bundler_callee(callee)
            if isinstance(invoked_result, dict) and invoked_result.get("type") in {
                "CallExpression",
                "NewExpression",
            }:
                # The callee is the result of another call (`new Function(code)()`,
                # `Function(code)()`, `eval(code)()`, `factory()()`). It runs before the arguments
                # are evaluated, so its own sinks and effects belong to this call; the function it
                # returns is not resolved.
                self._eval(invoked_result, scope, env, depth + 1)
        arg_values: list[dict | None] = []
        arg_taints: list[dict | None] = []
        argument_taints: dict[int, dict | None] = {}
        marker_labels = _STATE_LABELS
        for argument in args:
            if isinstance(argument, dict) and argument.get("type") == "SpreadElement":
                spread_values = self._exact_iterable_values(
                    argument.get("argument"), scope, env, depth + 1
                )
                if spread_values is not None:
                    for spread_value in spread_values:
                        arg_values.append(spread_value)
                        arg_taints.append(
                            None
                            if isinstance(spread_value, dict)
                            and spread_value.get("label") in marker_labels
                            else spread_value
                        )
                    continue
            value = None
            if isinstance(argument, dict) and argument.get("type") in (
                "FunctionExpression",
                "ArrowFunctionExpression",
                "FunctionDeclaration",
            ):
                value = self._function_value(argument, env)
            elif isinstance(argument, dict):
                if argument.get("type") in ("ObjectExpression", "ArrayExpression"):
                    value = self._allocate_literal(argument, scope, env, depth)
                elif argument.get("type") == "Identifier":
                    marker = env.get(self._binding(argument.get("name", ""), scope))
                    if isinstance(marker, dict) and marker.get("label") in marker_labels:
                        value = marker
                if value is None:
                    value = self._eval(argument, scope, env, depth)
                if value is None:
                    known, constant = self._const_value(argument, scope, env)
                    if known:
                        value = {
                            "label": _CONST_VALUE,
                            "value": constant,
                            "line": _line_of(argument),
                            "null": (
                                argument.get("type") == "Literal" and argument.get("value") is None
                            ),
                        }
                if value is None:
                    value = {
                        "label": _CLEAN_VALUE,
                        "line": _line_of(argument),
                    }
            arg_values.append(value)
            argument_taint = (
                None if isinstance(value, dict) and value.get("label") in marker_labels else value
            )
            arg_taints.append(argument_taint)
            if isinstance(argument, dict):
                argument_taints[id(argument)] = argument_taint
        if _STATIC_EVAL_THROW_KEY in env:
            return None
        eval_call = self._eval_call_form(node, scope, env)
        if eval_call is not None:
            eval_form, argument_index = eval_call
            eval_argument = (
                args[argument_index]
                if len(args) > argument_index
                and isinstance(args[argument_index], dict)
                and args[argument_index].get("type") != "SpreadElement"
                else None
            )
            analysis = self._eval_binding_analysis(
                eval_argument,
                scope,
                env,
            )
            if analysis.kind == "invalid":
                line = _line_of(eval_argument or node)
                self._capture_static_eval_throw(
                    env,
                    line=line,
                    approximate=False,
                )
                env[_STATIC_EVAL_THROW_KEY] = {
                    "label": _CLEAN_VALUE,
                    "line": line,
                    "step": "eval SyntaxError",
                }
                return None
            self._apply_eval_bindings(
                analysis,
                form=eval_form,
                scope=scope,
                env=env,
                line=_line_of(eval_argument or node),
                node_id=id(node),
            )
            outcomes = analysis.completion_outcomes
            if analysis.kind == "exact" and outcomes == {"throw"}:
                line = _line_of(eval_argument or node)
                self._capture_static_eval_throw(
                    env,
                    line=line,
                    approximate=False,
                )
                env[_STATIC_EVAL_THROW_KEY] = {
                    "label": _CLEAN_VALUE,
                    "line": line,
                    "step": "eval throw",
                }
                return None
            if analysis.kind == "exact" and outcomes == set():
                env[_STATIC_EVAL_NO_NORMAL_KEY] = {
                    "label": _CLEAN_VALUE,
                    "line": _line_of(eval_argument or node),
                }
                return None
            if analysis.kind == "exact" and outcomes == {"normal", "throw"}:
                self._capture_static_eval_throw(
                    env,
                    line=_line_of(eval_argument or node),
                    approximate=True,
                )
            if analysis.kind == "no_eval":
                return arg_values[argument_index] if len(arg_values) > argument_index else None
        if (
            callee.get("type") == "Identifier"
            and callee.get("name") == "String"
            and self._global_identifier("String", scope)
            and not self._direct_eval_shadows("String", scope, env)
            and arg_taints
            and isinstance(arg_taints[0], dict)
            and arg_taints[0].get("label") in _STRING_COERCIBLE_LABELS
        ):
            return _string_coerced_value(
                arg_taints[0],
                _line_of(node),
                f"String({arg_taints[0].get('label')})",
            )
        if callee.get("type") == "MemberExpression" and last in {"tostring", "valueof"}:
            receiver = callee_receiver_value
            if receiver is None:
                receiver = self._eval(
                    callee.get("object"),
                    scope,
                    env,
                    depth + 1,
                )
            if isinstance(receiver, dict) and receiver.get("label") in _STRING_COERCIBLE_LABELS:
                return _string_coerced_value(
                    receiver,
                    _line_of(node),
                    f"{receiver.get('label')}.{last}()",
                )
        if (
            last == "defineproperty"
            and callee.get("type") == "MemberExpression"
            and _member_root_name(callee) == "object"
            and scope.resolve("Object") is None
            and len(args) >= 3
        ):
            target_host = args[0] if isinstance(args[0], dict) else {}
            target_host_name = (
                target_host.get("name") if target_host.get("type") == "Identifier" else ""
            )
            known_property, property_name = self._const_value(
                args[1],
                scope,
                env,
            )
            if (
                target_host_name in {"window", "globalThis", "self"}
                and self._global_identifier(str(target_host_name), scope)
                and known_property
                and property_name in _EVENT_CONSTRUCTOR_NAMES
            ):
                descriptor = args[2] if isinstance(args[2], dict) else {}
                descriptor_value = None
                if descriptor.get("type") == "ObjectExpression":
                    for descriptor_property in descriptor.get("properties") or []:
                        if (
                            isinstance(descriptor_property, dict)
                            and descriptor_property.get("type") == "Property"
                            and not descriptor_property.get("computed")
                            and _prop_name({"property": descriptor_property.get("key")}) == "value"
                        ):
                            descriptor_value = descriptor_property.get("value")
                            break
                event_value = self._event_constructor_value(
                    descriptor_value,
                    scope,
                    env,
                )
                env[self._event_constructor_slot(str(property_name))] = (
                    dict(event_value)
                    if isinstance(event_value, dict)
                    else {
                        "label": _CLEAN_VALUE,
                        "line": _line_of(node),
                    }
                )
        # Any call may synchronously throw after its argument side effects. A surrounding catch
        # therefore observes this exact reaching-definition state, not the pre-try or post-try
        # state. The bounded exception frontier is merged at the owning TryStatement.
        self._capture_exception_state(env)

        # --- SINK checks (value taint against current env) ---
        if resolved_exact_callable is None:
            for value_node, attr, sink_label, sink_profile in self._call_sinks(
                node,
                callee,
                args,
                scope,
                env,
                depth,
            ):
                vt = argument_taints.get(id(value_node))
                if id(value_node) not in argument_taints:
                    vt = self._eval(value_node, scope, env, depth)
                # navigation sinks ignore same-origin location components (redirect to
                # location.pathname is not an open redirect); other sinks are unaffected.
                nav = sink_label.startswith("location.") or sink_label == "window.open()"
                if vt is None or (nav and _nav_fp_safe(vt)):
                    continue
                # A URL attribute written through setAttribute()/.attr() follows the rule of the
                # URL-valued properties: only a value whose start the attacker controls is a
                # script-injection sink (`_url_value_control`).
                url_control = (
                    self._url_value_control(value_node, scope, env)
                    if attr in _URL_ATTRIBUTE_NAMES
                    and sink_label in {f".setattribute({attr})", f".attr({attr})"}
                    else "attacker"
                )
                if url_control == "fixed":
                    continue
                self._record(
                    node,
                    value_node,
                    attr,
                    sink_label,
                    vt,
                    scope,
                    env,
                    sink_profile=sink_profile,
                    nav_filtered=nav,
                    current_document_url=url_control == "current_document",
                )

        if adapted_callable is not None:
            this_root = None
            if arg_values and isinstance(arg_values[0], dict):
                candidate_root = arg_values[0].get("root")
                if arg_values[0].get("label") == _OBJECT_REF and isinstance(candidate_root, tuple):
                    this_root = candidate_root
            if function_adapter == "bind":
                function, captured_env = adapted_callable
                closure = dict(captured_env)
                existing_args = closure.get(("call-meta", "bound-args"))
                bound_args = list(existing_args) if isinstance(existing_args, list) else []
                bound_args.extend(arg_values[1:])
                closure[("call-meta", "bound-args")] = bound_args
                if ("call-meta", "bound-this") not in closure:
                    closure[("call-meta", "bound-this")] = this_root
                return {
                    "label": _FUNCTION_REF,
                    "node": function,
                    "closure": closure,
                    "line": _line_of(node),
                }
            call_values = arg_values[1:]
            if function_adapter == "apply":
                call_values = []
                applied = arg_values[1] if len(arg_values) > 1 else None
                if (
                    isinstance(applied, dict)
                    and applied.get("label") == _OBJECT_REF
                    and applied.get("container") == "array"
                    and isinstance(applied.get("root"), tuple)
                ):
                    applied_root = applied["root"]
                    call_values = [
                        self._heap_path_value(applied_root, (str(index),), env, _line_of(node))
                        for index in range(self._array_length(applied_root, env))
                    ]
                elif not (
                    isinstance(applied, dict)
                    and applied.get("label") == _CONST_VALUE
                    and applied.get("value") is None
                ):
                    return None
            return self._execute_resolved_call(
                adapted_callable,
                node,
                callee.get("object") or {},
                call_values,
                scope,
                env,
                depth,
                receiver_root=this_root,
            )

        if resolved_exact_callable is not None:
            return self._execute_resolved_call(
                resolved_exact_callable,
                node,
                callee,
                arg_values,
                scope,
                env,
                depth,
                receiver_root=resolved_receiver_root,
            )

        if (
            callee.get("type") == "Identifier"
            and callee.get("name") == "require"
            and self._global_identifier("require", scope)
            and args
            and isinstance(args[0], dict)
            and args[0].get("type") == "Literal"
            and args[0].get("value") == "axios"
        ):
            return {
                "label": _AJAX_CALLABLE_REF,
                "kind": "axios_module",
                "root": self._new_heap_root(),
                "line": _line_of(node),
            }

        if callee.get("type") == "MemberExpression" and last == "bind":
            target = self._ajax_callable_value(
                callee.get("object"),
                scope,
                env,
                depth + 1,
            )
            if target is not None:
                target_kind = target.get("kind")
                if target_kind == "axios_method":
                    receiver = arg_values[0] if arg_values else None
                    if not (
                        isinstance(receiver, dict)
                        and receiver.get("label") == _AJAX_CALLABLE_REF
                        and receiver.get("root") == target.get("receiver_root")
                    ):
                        return None
                elif target_kind not in {
                    "axios_module",
                    "axios_client",
                    "fetch",
                }:
                    return None
                return {**target, "line": _line_of(node)}

        ajax_callee = self._ajax_callable_value(callee, scope, env, depth + 1)
        if ajax_callee is not None and ajax_callee.get("kind") == "axios_create":
            return {
                "label": _AJAX_CALLABLE_REF,
                "kind": "axios_client",
                "root": self._new_heap_root(),
                "line": _line_of(node),
            }

        if (
            callee.get("type") == "MemberExpression"
            and last == "apply"
            and _member_root_name(callee) == "reflect"
            and scope.resolve("Reflect") is None
            and args
        ):
            reflected = self._resolve_callable(args[0], scope, env)
            applied = arg_values[2] if len(arg_values) > 2 else None
            if reflected is not None and (
                isinstance(applied, dict)
                and applied.get("label") == _OBJECT_REF
                and applied.get("container") == "array"
                and isinstance(applied.get("root"), tuple)
            ):
                applied_root = applied["root"]
                reflected_values: list[dict | None] = [
                    self._heap_path_value(applied_root, (str(index),), env, _line_of(node))
                    for index in range(self._array_length(applied_root, env))
                ]
                reflected_this = arg_values[1] if len(arg_values) > 1 else None
                reflected_root = (
                    reflected_this.get("root")
                    if isinstance(reflected_this, dict)
                    and reflected_this.get("label") == _OBJECT_REF
                    and isinstance(reflected_this.get("root"), tuple)
                    else None
                )
                return self._execute_resolved_call(
                    reflected,
                    node,
                    args[0],
                    reflected_values,
                    scope,
                    env,
                    depth,
                    receiver_root=reflected_root,
                )

        if callee.get("type") == "MemberExpression":
            receiver_node = callee.get("object") or {}
            if self._is_global_document_expr(receiver_node, scope, env):
                if last in _DOM_QUERY_METHODS or last in {
                    "getelementsbyname",
                    *_ELEMENT_QUERY_METHODS,
                }:
                    return self._dom_query_result(last, args, scope, env, node)
                if last == "createrange":
                    return {
                        "label": _OBJECT_REF,
                        "root": self._new_heap_root(),
                        "container": "object",
                        "web_api": "range",
                        "line": _line_of(node),
                    }

            receiver_marker = self._object_marker(receiver_node, scope, env, depth)
            receiver_api = (
                receiver_marker.get("web_api") if isinstance(receiver_marker, dict) else None
            )
            if receiver_api == "dom_element" and last in _ELEMENT_QUERY_METHODS:
                return self._dom_query_result(last, args, scope, env, node)
            if (
                receiver_api == "dom_collection"
                and last in {"item", "nameditem"}
                and isinstance(receiver_marker, dict)
            ):
                return self._dom_element_marker(node, receiver_marker.get("tag"))
            if isinstance(receiver_marker, dict) and self._handle_xhr_call(
                receiver_marker,
                last,
                args,
                arg_values,
                scope,
                env,
                depth + 1,
            ):
                return None
            if (
                isinstance(receiver_marker, dict)
                and receiver_marker.get("container") == "map"
                and isinstance(receiver_marker.get("root"), tuple)
            ):
                map_root = receiver_marker["root"]
                if last in {"get", "set", "delete"} and args:
                    known_key, map_key = self._const_value(args[0], scope, env)
                    if not known_key or self._strict_literal_key(map_key) is None:
                        return None
                    state_key = self._map_heap_key(map_root, map_key)
                    if last == "get":
                        value = env.get(state_key)
                        return dict(value) if isinstance(value, dict) else None
                    if last == "delete":
                        env.pop(state_key, None)
                        return {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    value = arg_values[1] if len(arg_values) > 1 else None
                    env[state_key] = dict(value or {"label": _CLEAN_VALUE, "line": _line_of(node)})
                    return dict(receiver_marker)
                if last == "clear":
                    for key in list(env):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 6
                            and key[:4] == ("heap", *map_root, "[[MapData]]")
                        ):
                            env.pop(key, None)
                    return None

            if isinstance(receiver_marker, dict) and receiver_marker.get("web_api") in {
                "url",
                "url_search_params",
            }:
                value_taint = receiver_marker.get("value_taint")
                if last in {"get", "getall", "tostring"} and isinstance(value_taint, dict):
                    return {**value_taint, "step": f"URLSearchParams.{last}()"}

        if (
            last == "set"
            and len(args) >= 3
            and self._is_global_call(
                callee,
                "set",
                scope,
                env,
                member_hosts={"reflect"},
            )
        ):
            target = arg_values[0]
            known_name, property_name = self._const_value(args[1], scope, env)
            target_root = (
                target.get("root")
                if isinstance(target, dict)
                and target.get("label") == _OBJECT_REF
                and isinstance(target.get("root"), tuple)
                else None
            )
            if (
                isinstance(target_root, tuple)
                and known_name
                and isinstance(property_name, (str, int))
                and not isinstance(property_name, bool)
            ):
                value = arg_values[2]
                env[("heap", *target_root, str(property_name))] = dict(
                    value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                )
            return {"label": _CLEAN_VALUE, "line": _line_of(node)}

        if callee.get("type") == "MemberExpression":
            static_object = callee.get("object") or {}
            static_name = (
                static_object.get("name") if static_object.get("type") == "Identifier" else None
            )
            if (
                static_name == "Array"
                and scope.resolve("Array") is None
                and last
                in {
                    "from",
                    "of",
                }
            ):
                collection_values: list[dict | None]
                if last == "of":
                    collection_values = list(arg_values)
                else:
                    source = arg_values[0] if arg_values else None
                    if not (
                        isinstance(source, dict)
                        and source.get("label") == _OBJECT_REF
                        and source.get("container") == "array"
                        and isinstance(source.get("root"), tuple)
                    ):
                        return None
                    source_root = source["root"]
                    collection_values = [
                        self._heap_path_value(source_root, (str(index),), env, _line_of(node))
                        for index in range(self._array_length(source_root, env))
                    ]
                    mapper = args[1] if len(args) > 1 else None
                    if isinstance(mapper, dict):
                        mapped_values: list[dict | None] = []
                        for index, value in enumerate(collection_values):
                            resolved, mapped = self._run_callback_result(
                                mapper,
                                {
                                    0: value or {"label": _CLEAN_VALUE, "line": _line_of(node)},
                                    1: {
                                        "label": _CONST_VALUE,
                                        "value": index,
                                        "line": _line_of(node),
                                    },
                                },
                                scope,
                                env,
                                depth + 1,
                                effect_target=env,
                            )
                            if not resolved:
                                return None
                            mapped_values.append(mapped)
                        collection_values = mapped_values
                result_root = self._new_heap_root()
                for index, value in enumerate(collection_values):
                    env[("heap", *result_root, str(index))] = dict(
                        value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    )
                env[("heap-meta", *result_root, "length")] = len(collection_values)
                return {
                    "label": _OBJECT_REF,
                    "root": result_root,
                    "container": "array",
                    "line": _line_of(node),
                }
            if (
                static_name == "Object"
                and scope.resolve("Object") is None
                and last in {"keys", "values", "entries"}
            ):
                source = arg_values[0] if arg_values else None
                if not (
                    isinstance(source, dict)
                    and source.get("label") == _OBJECT_REF
                    and isinstance(source.get("root"), tuple)
                ):
                    return None
                source_root = source["root"]
                property_names = list(
                    dict.fromkeys(
                        str(key[3])
                        for key in env
                        if isinstance(key, tuple)
                        and len(key) >= 4
                        and key[0] == "heap"
                        and key[1:3] == source_root
                    )
                )
                result_values: list[dict | None] = []
                for property_name in property_names:
                    property_value = self._heap_path_value(
                        source_root, (property_name,), env, _line_of(node)
                    )
                    if last == "keys":
                        result_values.append(
                            {
                                "label": _CONST_VALUE,
                                "value": property_name,
                                "line": _line_of(node),
                            }
                        )
                    elif last == "values":
                        result_values.append(property_value)
                    else:
                        entry_root = self._new_heap_root()
                        env[("heap", *entry_root, "0")] = {
                            "label": _CONST_VALUE,
                            "value": property_name,
                            "line": _line_of(node),
                        }
                        env[("heap", *entry_root, "1")] = dict(property_value)
                        env[("heap-meta", *entry_root, "length")] = 2
                        result_values.append(
                            {
                                "label": _OBJECT_REF,
                                "root": entry_root,
                                "container": "array",
                                "line": _line_of(node),
                            }
                        )
                result_root = self._new_heap_root()
                for index, value in enumerate(result_values):
                    env[("heap", *result_root, str(index))] = dict(
                        value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    )
                env[("heap-meta", *result_root, "length")] = len(result_values)
                return {
                    "label": _OBJECT_REF,
                    "root": result_root,
                    "container": "array",
                    "line": _line_of(node),
                }

        if callee.get("type") == "MemberExpression" and last == "next":
            generator = self._eval(callee.get("object"), scope, env, depth + 1)
            if isinstance(generator, dict) and generator.get("label") == _GENERATOR_REF:
                yielded_values = generator.get("yielded_values")
                if not isinstance(yielded_values, list):
                    yielded_values = []
                    generator_seed = generator.get("seed")
                    generator_node = generator.get("node")
                    generator_scope = generator.get("scope")
                    if (
                        isinstance(generator_seed, dict)
                        and isinstance(generator_node, dict)
                        and isinstance(generator_scope, int)
                    ):
                        abrupt: list[_AbruptState] = []
                        return_value = self._run_function(
                            generator_node,
                            generator_scope,
                            generator_seed,
                            depth + 1,
                            effect_env=generator_seed,
                            abrupt_target=abrupt,
                            yield_target=yielded_values,
                        )
                        generator["return_value"] = return_value
                        for key, value in generator_seed.items():
                            if (
                                isinstance(key, tuple)
                                and len(key) == 2
                                and isinstance(key[0], int)
                                and not self._scope_descends_from(key[0], generator_scope)
                            ) or (
                                isinstance(key, tuple)
                                and len(key) >= 4
                                and key[0] in {"heap", "heap-meta"}
                            ):
                                env[key] = value
                    generator["yielded_values"] = yielded_values
                    generator["yield_index"] = 0
                yield_index = generator.get("yield_index", 0)
                if not isinstance(yield_index, int) or yield_index < 0:
                    yield_index = 0
                value = (
                    yielded_values[yield_index]
                    if yield_index < len(yielded_values)
                    else generator.get("return_value")
                    if yield_index == len(yielded_values)
                    else None
                )
                generator["yield_index"] = yield_index + 1
                return {
                    "label": _ITERATOR_RESULT_REF,
                    "value": value,
                    "done": yield_index >= len(yielded_values),
                    "line": _line_of(node),
                }

        if (
            callee.get("type") == "MemberExpression"
            and last == "assign"
            and _member_root_name(callee) == "object"
            and scope.resolve("Object") is None
            and arg_values
        ):
            target = arg_values[0]
            if self._is_dom_sink_target(args[0], scope, env, depth):
                for source_node, source in zip(
                    args[1:],
                    arg_values[1:],
                    strict=False,
                ):
                    source_root = (
                        source.get("root")
                        if isinstance(source, dict)
                        and source.get("label") == _OBJECT_REF
                        and isinstance(source.get("root"), tuple)
                        else None
                    )
                    if not isinstance(source_root, tuple):
                        continue
                    for property_name in _DOM_HTML_PROPERTIES:
                        info = env.get(("heap", *source_root, property_name))
                        if isinstance(info, dict) and info.get("label") not in _STATE_LABELS:
                            self._record(
                                node,
                                source_node,
                                "srcdoc" if property_name == "srcdoc" else "",
                                f"{property_name.lower()}=",
                                info,
                                scope,
                                env,
                            )
            target_root = (
                target.get("root")
                if isinstance(target, dict) and target.get("label") == _OBJECT_REF
                else None
            )
            if isinstance(target_root, tuple):
                for source in arg_values[1:]:
                    source_root = (
                        source.get("root")
                        if isinstance(source, dict) and source.get("label") == _OBJECT_REF
                        else None
                    )
                    if not isinstance(source_root, tuple):
                        continue
                    for key, info in list(env.items()):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == source_root
                            and isinstance(info, dict)
                        ):
                            destination = ("heap", target_root[0], target_root[1], *key[3:])
                            env[destination] = dict(info)
                            if len(key) == 4:
                                method_name = str(key[3]).lower()
                                if info.get("label") == _FUNCTION_REF and isinstance(
                                    info.get("node"), dict
                                ):
                                    self._instance_methods.setdefault(target_root, {})[
                                        method_name
                                    ] = [info["node"]]
                                elif target_root in self._instance_methods:
                                    self._instance_methods[target_root].pop(method_name, None)
                return dict(target) if isinstance(target, dict) else None
            return None

        if callee.get("type") == "MemberExpression" and last in {
            "push",
            "pop",
            "shift",
            "unshift",
            "reverse",
            "slice",
            "concat",
            "at",
            "splice",
            "fill",
            "copywithin",
        }:
            receiver_root = self._object_root(callee.get("object"), scope, env)
            receiver_marker = None
            if (
                receiver_root is None
                and (callee.get("object") or {}).get("type") == "ArrayExpression"
            ):
                receiver_marker = self._allocate_literal(callee["object"], scope, env, depth + 1)
                candidate_root = receiver_marker.get("root")
                receiver_root = candidate_root if isinstance(candidate_root, tuple) else None
            receiver_marker = (
                self._object_marker_for_root(receiver_root, env)
                if receiver_root is not None and receiver_marker is None
                else receiver_marker
            )
            if (
                receiver_root is not None
                and receiver_marker is not None
                and receiver_marker.get("container") == "array"
            ):
                length = self._array_length(receiver_root, env)

                def constant_index(position: int, default: int) -> int | None:
                    if position >= len(args):
                        return default
                    known, value = self._const_value(args[position], scope, env)
                    if not known or not isinstance(value, int) or isinstance(value, bool):
                        return None
                    return value

                def bounded_index(value: int) -> int:
                    return min(length, max(0, length + value if value < 0 else value))

                def new_array(values: Sequence[dict | None]) -> dict:
                    result_root = self._new_heap_root()
                    for index, value in enumerate(values):
                        env[("heap", *result_root, str(index))] = dict(
                            value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                        )
                    env[("heap-meta", *result_root, "length")] = len(values)
                    return {
                        "label": _OBJECT_REF,
                        "root": result_root,
                        "container": "array",
                        "line": _line_of(node),
                    }

                if last == "at":
                    raw_index = constant_index(0, 0)
                    if raw_index is None:
                        return None
                    index = raw_index if raw_index >= 0 else length + raw_index
                    if not 0 <= index < length:
                        return {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    return self._heap_path_value(receiver_root, (str(index),), env, _line_of(node))
                if last == "slice":
                    raw_start = constant_index(0, 0)
                    raw_end = constant_index(1, length)
                    if raw_start is None or raw_end is None:
                        return None
                    start, end = bounded_index(raw_start), bounded_index(raw_end)
                    return new_array(
                        [
                            self._heap_path_value(receiver_root, (str(index),), env, _line_of(node))
                            for index in range(start, max(start, end))
                        ]
                    )
                if last == "concat":
                    values: list[dict | None] = [
                        self._heap_path_value(receiver_root, (str(index),), env, _line_of(node))
                        for index in range(length)
                    ]
                    for value in arg_values:
                        if (
                            isinstance(value, dict)
                            and value.get("label") == _OBJECT_REF
                            and value.get("container") == "array"
                            and isinstance(value.get("root"), tuple)
                        ):
                            argument_root = value["root"]
                            values.extend(
                                self._heap_path_value(
                                    argument_root,
                                    (str(index),),
                                    env,
                                    _line_of(node),
                                )
                                for index in range(self._array_length(argument_root, env))
                            )
                        else:
                            values.append(value)
                    return new_array(values)
                if last == "reverse":
                    reverse_moved: dict[tuple, Any] = {}
                    for key, info in list(env.items()):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == receiver_root
                            and str(key[3]).isdigit()
                        ):
                            env.pop(key, None)
                            reverse_moved[
                                (
                                    "heap",
                                    *receiver_root,
                                    str(length - 1 - int(key[3])),
                                    *key[4:],
                                )
                            ] = info
                    env.update(reverse_moved)
                    return dict(receiver_marker)
                if last == "fill":
                    raw_start = constant_index(1, 0)
                    raw_end = constant_index(2, length)
                    if raw_start is None or raw_end is None:
                        return None
                    start, end = bounded_index(raw_start), bounded_index(raw_end)
                    fill_value = arg_values[0] if arg_values else None
                    for key in list(env):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == receiver_root
                            and str(key[3]).isdigit()
                            and start <= int(key[3]) < end
                        ):
                            env.pop(key, None)
                    for index in range(start, end):
                        env[("heap", *receiver_root, str(index))] = dict(
                            fill_value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                        )
                    return dict(receiver_marker)
                if last == "copywithin":
                    raw_target = constant_index(0, 0)
                    raw_start = constant_index(1, 0)
                    raw_end = constant_index(2, length)
                    if raw_target is None or raw_start is None or raw_end is None:
                        return None
                    copy_target = bounded_index(raw_target)
                    start, end = bounded_index(raw_start), bounded_index(raw_end)
                    count = min(max(0, end - start), max(0, length - copy_target))
                    snapshot = [
                        self._heap_path_value(
                            receiver_root, (str(start + offset),), env, _line_of(node)
                        )
                        for offset in range(count)
                    ]
                    for key in list(env):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == receiver_root
                            and str(key[3]).isdigit()
                            and copy_target <= int(key[3]) < copy_target + count
                        ):
                            env.pop(key, None)
                    for offset, value in enumerate(snapshot):
                        env[("heap", *receiver_root, str(copy_target + offset))] = dict(value)
                    return dict(receiver_marker)
                if last == "splice":
                    raw_start = constant_index(0, 0)
                    raw_delete = constant_index(1, length)
                    if raw_start is None or raw_delete is None:
                        return None
                    start = bounded_index(raw_start)
                    delete_count = min(max(0, raw_delete), length - start)
                    existing = [
                        self._detach_heap_path(receiver_root, (str(index),), env, _line_of(node))
                        for index in range(length)
                    ]
                    removed = existing[start : start + delete_count]
                    remaining = (
                        existing[:start] + list(arg_values[2:]) + existing[start + delete_count :]
                    )
                    for key in list(env):
                        if (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == receiver_root
                            and str(key[3]).isdigit()
                        ):
                            env.pop(key, None)
                    for index, value in enumerate(remaining):
                        env[("heap", *receiver_root, str(index))] = dict(
                            value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                        )
                    self._set_array_length(receiver_root, env, len(remaining))
                    return new_array(removed)
                if last == "push":
                    for offset, value in enumerate(arg_values):
                        env[("heap", *receiver_root, str(length + offset))] = dict(
                            value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                        )
                    self._set_array_length(receiver_root, env, length + len(arg_values))
                    return None
                if last == "pop":
                    if length == 0:
                        return None
                    value = self._detach_heap_path(
                        receiver_root,
                        (str(length - 1),),
                        env,
                        _line_of(node),
                    )
                    self._set_array_length(receiver_root, env, length - 1)
                    return value
                if last == "shift":
                    value = self._detach_heap_path(receiver_root, ("0",), env, _line_of(node))
                    shift_moved: dict[tuple, Any] = {}
                    for key, info in list(env.items()):
                        if not (
                            isinstance(key, tuple)
                            and len(key) >= 4
                            and key[0] == "heap"
                            and key[1:3] == receiver_root
                            and str(key[3]).isdigit()
                        ):
                            continue
                        env.pop(key, None)
                        index = int(key[3])
                        if index > 0:
                            shift_moved[("heap", *receiver_root, str(index - 1), *key[4:])] = info
                    env.update(shift_moved)
                    self._set_array_length(receiver_root, env, max(0, length - 1))
                    return value
                shift = len(arg_values)
                unshift_moved: dict[tuple, Any] = {}
                for key, info in list(env.items()):
                    if not (
                        isinstance(key, tuple)
                        and len(key) >= 4
                        and key[0] == "heap"
                        and key[1:3] == receiver_root
                        and str(key[3]).isdigit()
                    ):
                        continue
                    env.pop(key, None)
                    unshift_moved[("heap", *receiver_root, str(int(key[3]) + shift), *key[4:])] = (
                        info
                    )
                env.update(unshift_moved)
                for index, value in enumerate(arg_values):
                    env[("heap", *receiver_root, str(index))] = dict(
                        value or {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    )
                self._set_array_length(receiver_root, env, length + shift)
                return None

        if callee.get("type") == "Identifier" and self._promise_settlement_frames:
            settler = env.get(self._binding(callee.get("name", ""), scope))
            if isinstance(settler, dict) and settler.get("label") in {
                _PROMISE_RESOLVE_FN,
                _PROMISE_REJECT_FN,
            }:
                kind = "resolve" if settler.get("label") == _PROMISE_RESOLVE_FN else "reject"
                conditions = self._current_conditions(env)
                frame = self._promise_settlement_frames[-1]
                if not any(
                    not prior_conditions or prior_conditions == conditions
                    for _, _, prior_conditions in frame
                ):
                    frame.append((kind, arg_values[0] if arg_values else None, conditions))
                return None

        if (
            callee.get("type") == "MemberExpression"
            and self._is_global_promise_member(callee, scope)
            and last in {"resolve", "reject", "all", "race", "any", "allsettled"}
        ):
            return self._promise_state(node, scope, env, depth)

        # --- CALLBACK SEEDING (side effects; must run regardless of this call's return value) ---
        # Promise/AJAX continuations carry the callback's actual return summary into the next
        # continuation. A clean/sanitized return therefore kills taint instead of re-seeding every
        # `.then()` from the original fetch receiver.
        if (
            last in (_PROMISE_CALLBACK_METHODS | _RESP_CALLBACK_METHODS)
            and callee.get("type") == "MemberExpression"
        ):
            promise_state = self._promise_state(node, scope, env, depth)
            if promise_state is not None:
                return promise_state
        # ajax config callbacks: $.ajax({success: fn, done: fn})
        if self._is_direct_ajax_source_expr(node, scope, env):
            for a in args:
                if isinstance(a, dict) and a.get("type") == "ObjectExpression":
                    for prop in a.get("properties", []) or []:
                        kn = _prop_name({"property": prop.get("key")}) or ""
                        if kn in _RESP_CALLBACK_METHODS and isinstance(prop.get("value"), dict):
                            self._run_callback(
                                prop["value"],
                                {
                                    0: {
                                        "label": "ajax_response",
                                        "line": _line_of(node),
                                        "step": f"AJAX {kn} callback",
                                    }
                                },
                                scope,
                                env,
                                depth,
                            )
        # postMessage source: the callback event's `.data` is attacker-controlled unless the app
        # validates origin/content later. Keep the explicit source kind in the evidence path.
        exact_event_receiver = False
        if callee.get("type") == "MemberExpression":
            receiver = callee.get("object") or {}
            if receiver.get("type") == "Identifier":
                receiver_name = receiver.get("name") or ""
                if self._global_identifier(str(receiver_name), scope):
                    exact_event_receiver = str(receiver_name) in {
                        *_DOM_RECEIVER_NAMES,
                        "button",
                        "document",
                        "form",
                        "globalThis",
                        "self",
                        "window",
                    }
                else:
                    marker = self._object_marker(
                        receiver,
                        scope,
                        env,
                        depth + 1,
                    )
                    exact_event_receiver = bool(
                        isinstance(marker, dict) and marker.get("web_api") == "dom_element"
                    )
            else:
                marker = self._object_marker(
                    receiver,
                    scope,
                    env,
                    depth + 1,
                )
                exact_event_receiver = bool(
                    isinstance(marker, dict) and marker.get("web_api") == "dom_element"
                )
        exact_event_listener = bool(
            (
                callee.get("type") == "Identifier"
                and callee.get("name") == "addEventListener"
                and self._global_identifier("addEventListener", scope)
            )
            or (
                callee.get("type") == "MemberExpression"
                and _exact_prop_name(callee) == "addEventListener"
                and exact_event_receiver
            )
        )
        if exact_event_listener and len(args) >= 2:
            event_name = args[0].get("value") if isinstance(args[0], dict) else None
            callback_value = arg_values[1] if len(arg_values) > 1 else None
            callback, callback_this = self._listener_callback(
                args[1],
                callback_value,
                env,
            )
            if (
                isinstance(event_name, str)
                and event_name == "message"
                and isinstance(callback, dict)
            ):
                self._run_callback_result(
                    callback,
                    {0: self._postmessage_event_source(node)},
                    scope,
                    env,
                    depth,
                    this_root=callback_this,
                )
            elif isinstance(callback, dict):
                event_root = self._new_heap_root()
                self._approx += 1
                try:
                    self._run_callback_result(
                        callback,
                        {
                            0: {
                                "label": _OBJECT_REF,
                                "root": event_root,
                                "container": "object",
                                "web_api": "event",
                                "line": _line_of(node),
                            }
                        },
                        scope,
                        env,
                        depth,
                        this_root=callback_this,
                    )
                finally:
                    self._approx -= 1
        if last in ("queuemicrotask", "requestanimationframe") and args:
            if self._is_global_call(
                callee,
                last,
                scope,
                env,
                member_hosts=_GLOBAL_HOSTS,
            ):
                callback = args[0]
                if isinstance(callback, dict) and callback.get("type") != "Literal":
                    self._approx += 1
                    try:
                        self._run_callback(callback, {}, scope, env, depth)
                    finally:
                        self._approx -= 1
        if last in ("settimeout", "setinterval", "setimmediate") and args:
            if self._is_global_call(
                callee,
                last,
                scope,
                env,
                member_hosts=_GLOBAL_HOSTS,
            ):
                callback = args[0]
                if isinstance(callback, dict) and callback.get("type") != "Literal":
                    timer_params = {
                        index: info for index, info in enumerate(arg_values[2:]) if info is not None
                    }
                    self._run_callback(callback, timer_params, scope, env, depth)
        # iterator callback binding: recv.map/forEach(cb) / $.each(recv, cb)
        iterator_result = None
        exact_own_callable = self._resolve_callable(callee, scope, env)
        if (
            last in _ITERATOR_METHODS
            and callee.get("type") == "MemberExpression"
            and exact_own_callable is None
        ):
            iterator_result = self._run_iterator(callee, args, scope, env, depth)
        if iterator_result is not None:
            return iterator_result
        if (
            last in {"reduce", "reduceright"}
            and callee.get("type") == "MemberExpression"
            and exact_own_callable is None
        ):
            reduced = self._run_reduce(callee, args, arg_values, scope, env, depth)
            if reduced is not None:
                return reduced

        # --- RETURN taint ---
        # SOURCE: router location / search-params hooks (TNT-09)
        router_source = self._router_hook_source(node, callee, scope, env)
        if router_source is not None:
            return router_source
        # SOURCE: ajax/fetch response (jqXHR / resolved value)
        if self._is_direct_ajax_source_expr(node, scope, env):
            return {"label": "ajax_response", "line": _line_of(node), "step": "AJAX/fetch response"}

        if (
            callee.get("type") == "MemberExpression"
            and last == "getitem"
            and _member_root_name(callee) in ("localstorage", "sessionstorage")
        ):
            return {
                "label": "browser_storage",
                "line": _line_of(node),
                "step": f"{_member_root_name(callee)}.getItem()",
            }

        # jQuery $(<tainted>) preserves taint
        if callee.get("type") == "Identifier" and (callee.get("name") or "").lower() in (
            "$",
            "jquery",
        ):
            for at in arg_taints:
                if at is not None:
                    return {**at, "step": "$(...)"}
            return None

        # DOM getters -- only on a jQuery receiver (DQ-T02: `calculator.val()` / `obj.data(k)` on an
        # arbitrary receiver are NOT form input).
        if callee.get("type") == "MemberExpression":
            _jq = self._jquery_receiver(callee.get("object"), scope, env)
            if _jq and last in _DOM_GETTER_0 and len(args) == 0:
                return {"label": "dom_input", "line": _line_of(node), "step": f".{last}()"}
            if _jq and last in _DOM_GETTER_1 and len(args) == 1:
                return {"label": "dom_input", "line": _line_of(node), "step": f".{last}()"}

        if last in _GLOBAL_TAINT_TRANSFORMS and self._is_global_call(
            callee,
            last,
            scope,
            env,
            member_hosts=_GLOBAL_HOSTS,
        ):
            for info in arg_taints:
                if info is not None:
                    return {**info, "step": f"{last}()"}
            return None

        # A sanitizer remains evidence-bearing until the concrete sink context is known. Exact
        # local callables shadow all global/intrinsic names and are evaluated below instead.
        sanitizer_shadow = self._resolve_callable(callee, scope, env)
        sanitizer_kind = (
            None
            if sanitizer_shadow is not None
            else self._sanitizer_kind(callee, last, scope, env, depth)
        )
        # R3-08: `.sanitize(dirty[, config])` on a bundler interop binding (see
        # `_DOMPURIFY_IDENTITY_ASSUMPTION`).
        bundler_sanitize = (
            self._bundler_sanitize_identity(callee.get("object"), scope, env)
            if sanitizer_kind is None
            and sanitizer_shadow is None
            and last == "sanitize"
            and 1 <= len(args) <= 2
            and callee.get("type") == "MemberExpression"
            else None
        )
        sanitizer_step = f"verified {last}()"
        identity_assumed = False
        if bundler_sanitize is not None and bundler_sanitize[0] == "dompurify":
            sanitizer_kind = "html"
            sanitizer_step = (
                f"verified {last}() ({_DOMPURIFY_IDENTITY_ASSUMPTION}: {bundler_sanitize[1]})"
            )
            identity_assumed = True
            bundler_sanitize = None
        if sanitizer_kind is not None:
            candidates = list(arg_taints)
            if callee.get("type") == "MemberExpression":
                candidates.append(self._eval(callee.get("object"), scope, env, depth))
            for info in candidates:
                if info is not None and info.get("label") not in _STATE_LABELS:
                    sanitizers = set(info.get("sanitizers") or ())
                    sanitizers.add(sanitizer_kind)
                    sanitized = {
                        **info,
                        "step": sanitizer_step,
                        "sanitizers": tuple(sorted(sanitizers)),
                    }
                    if identity_assumed:
                        prior = info.get("provenance_assumptions")
                        sanitized["provenance_assumptions"] = list(
                            dict.fromkeys(
                                (
                                    *(prior if isinstance(prior, (list, tuple)) else ()),
                                    _DOMPURIFY_IDENTITY_ASSUMPTION,
                                )
                            )
                        )
                    return sanitized
            return None
        if bundler_sanitize is not None:
            # Name-shaped only: the flow is kept; `_record` demotes it at sinks DOMPurify would
            # neutralize.
            call_text = f"{_expr_source(callee)[:_MAX_REQUEST_TEXT]}()"
            for info in arg_taints:
                if info is not None:
                    return {
                        **info,
                        "step": f"unidentified {call_text}",
                        "approx": True,
                        _SANITIZER_POSSIBLE_KEY: {"call": call_text, "reason": bundler_sanitize[1]},
                    }
            return None
        if last in _SANITIZERS and sanitizer_shadow is None:
            for info in arg_taints:
                if info is not None:
                    return {**info, "step": f"unverified .{last}()", "approx": True}
            return None
        if last == "replace" and self._is_numeric_strip(args):
            receiver = self._eval(callee.get("object"), scope, env, depth)
            if receiver is not None:
                sanitizers = set(receiver.get("sanitizers") or ())
                sanitizers.add("numeric")
                return {
                    **receiver,
                    "step": "verified numeric replace()",
                    "sanitizers": tuple(sorted(sanitizers)),
                }
            return None
        # JSON.parse of attacker data yields attacker-controlled structure (message handlers
        # routinely `JSON.parse(e.data)`). Only the real, unshadowed JSON global; `Date.parse`,
        # `qs.parse`, ... are unrelated.
        json_owner = callee.get("object") if callee.get("type") == "MemberExpression" else None
        if (
            last == "parse"
            and self._static_member_name(callee) == "parse"
            and isinstance(json_owner, dict)
            and json_owner.get("type") == "Identifier"
            and json_owner.get("name") == "JSON"
            and self._global_identifier("JSON", scope)
            and not self._direct_eval_shadows("JSON", scope, env)
        ):
            first_taint = arg_taints[0] if arg_taints else None
            return {**first_taint, "step": "JSON.parse()"} if first_taint is not None else None
        # JSON.stringify does NOT HTML-escape (`<`/`>`/`&` pass through unchanged), so a tainted
        # value stringified into .html()/innerHTML is still DOM-XSS -- preserve the ARGUMENT taint
        # (it is not a sanitizer). Narrow: only `stringify`, only when an argument is tainted.
        if last == "stringify":
            for at in arg_taints:
                if at is not None:
                    return {**at, "step": "JSON.stringify()"}
            return None

        # Vue 2 compiled templates stringify every binding through the component instance's
        # `_s` helper (`domProps:{innerHTML:_vm._s(x)}`); it is toString, so it keeps taint. Only
        # on `this` or an exact alias of it, never on an arbitrary receiver.
        if (
            last == "_s"
            and callee.get("type") == "MemberExpression"
            and self._static_member_name(callee) == "_s"
            and self._is_this_reference(callee.get("object"), scope)
        ):
            first_taint = arg_taints[0] if arg_taints else None
            return {**first_taint, "step": "Vue _s()"} if first_taint is not None else None
        # string/array transform preserves receiver taint
        if callee.get("type") == "MemberExpression" and last in _TRANSFORMS:
            recv = self._eval(callee.get("object"), scope, env, depth)
            if recv is not None:
                return {**recv, "step": f".{last}()"}
            return None

        # Fetch/Response body decoders preserve server-response taint.
        if callee.get("type") == "MemberExpression" and last in {
            "json",
            "text",
            "blob",
            "arraybuffer",
            "formdata",
        }:
            recv = self._eval(callee.get("object"), scope, env, depth)
            if recv is not None and recv.get("label") == "ajax_response":
                return {**recv, "step": f"Response.{last}()"}

        return None

    def _execute_resolved_call(
        self,
        resolved_callable: tuple[dict, dict],
        node: dict,
        callee: dict,
        arg_values: list[dict | None],
        scope: _Scope,
        env: dict,
        depth: int,
        receiver_root: tuple[int, str] | None = None,
    ) -> dict | None:
        if self._work > self._work_limit:
            # The entry budget is spent: nothing below would be analyzed, and the closure/heap
            # merge-back loops (O(env) each) are what made exhausted entries slow to unwind.
            self._work_cap_hit = True
            return None
        fnode, captured_env = resolved_callable
        fsid = self._func_scope.get(id(fnode))
        if fsid is None:
            return None
        captured_env = dict(captured_env)
        existing_bound_args = captured_env.pop(("call-meta", "bound-args"), None)
        if isinstance(existing_bound_args, list):
            arg_values = [*existing_bound_args, *arg_values]
        if self._collect_direct_invocations:
            self._direct_invocation_overrides.setdefault(
                id(fnode),
                [],
            ).append(
                frozenset(
                    index
                    for index, value in enumerate(arg_values)
                    if isinstance(value, dict)
                    and not (
                        value.get("label") == _CONST_VALUE
                        and value.get("value") is None
                        and not value.get("null")
                    )
                )
            )
        bound_this = captured_env.pop(("call-meta", "bound-this"), None)
        if receiver_root is None and isinstance(bound_this, tuple):
            receiver_root = bound_this
        seed = dict(captured_env)
        seed.update(env)
        shared_roots: set[tuple[int, str]] = set()
        for argument in arg_values:
            if isinstance(argument, dict) and argument.get("label") == _OBJECT_REF:
                root = argument.get("root")
                if isinstance(root, tuple) and len(root) == 2:
                    shared_roots.add(root)
        self._seed_parameters(fnode, fsid, arg_values, seed, depth)
        if callee.get("type") == "MemberExpression":
            receiver_root = receiver_root or self._object_root(callee.get("object"), scope, env)
        if receiver_root is not None:
            shared_roots.add(receiver_root)
            seed[(fsid, "this")] = {
                "label": _OBJECT_REF,
                "root": receiver_root,
                "line": _line_of(node),
            }
        if fnode.get("generator"):
            return {
                "label": _GENERATOR_REF,
                "node": fnode,
                "scope": fsid,
                "seed": seed,
                "line": _line_of(node),
            }
        call_abrupt: list[_AbruptState] | None = [] if fnode.get("async") else None
        caller_scope = self._nearest_function_scope(scope).id
        execution_context = dict(self._execution_context_stack[-1])
        execution_context[caller_scope] = _position_of(node)
        self._execution_context_stack.append(execution_context)
        try:
            result = self._run_function(
                fnode,
                fsid,
                seed,
                depth + 1,
                effect_env=seed,
                abrupt_target=call_abrupt,
            )
        finally:
            self._execution_context_stack.pop()
        if isinstance(result, dict) and result.get("label") == _OBJECT_REF:
            returned_root = result.get("root")
            if isinstance(returned_root, tuple) and len(returned_root) == 2:
                shared_roots.add(returned_root)
        # One pass over caller and callee env per shared root, plus the closure and global-event
        # passes below.
        self._charge_env_work((len(env) + len(seed)) * (len(shared_roots) + 2))
        for root in shared_roots:
            heap_keys = {
                key
                for mapping in (env, seed)
                for key in mapping
                if isinstance(key, tuple)
                and len(key) >= 4
                and key[0] in {"heap", "heap-meta"}
                and key[1:3] == root
            }
            for key in heap_keys:
                if key in seed:
                    env[key] = seed[key]
                else:
                    env.pop(key, None)
        closure_keys = {
            key
            for mapping in (env, seed)
            for key in mapping
            if isinstance(key, tuple)
            and len(key) == 2
            and isinstance(key[0], int)
            and not self._scope_descends_from(key[0], fsid)
        }
        for key in closure_keys:
            if key in seed:
                env[key] = seed[key]
            else:
                env.pop(key, None)
        global_event_keys = {
            key
            for mapping in (env, seed)
            for key in mapping
            if isinstance(key, tuple) and len(key) == 2 and key[0] == "web-global-event-constructor"
        }
        for key in global_event_keys:
            if key in seed:
                env[key] = seed[key]
            else:
                env.pop(key, None)
        if fnode.get("async"):
            return self._promise_from_execution(
                fnode,
                result,
                call_abrupt or [],
                _line_of(node),
            )
        last = _callee_last_name(callee)
        return {**result, "step": f"return of {last}()"} if result else None

    def _sanitizer_kind(
        self,
        callee: dict,
        last: str,
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> str | None:
        if callee.get("type") == "Identifier":
            exact_name = callee.get("name") or ""
            binding = self._binding(exact_name, scope)
            if binding in self._sanitizer_function_bindings and self._provenance_binding_active(
                binding, callee, scope
            ):
                return "html"
            if scope.resolve(exact_name) is not None:
                return None
            return {
                "encodeuricomponent": "uri_component",
                "encodeuri": "uri",
                "escape": "uri",
                "number": "numeric",
                "parseint": "numeric",
                "parsefloat": "numeric",
                "btoa": "base64",
            }.get(last)
        if callee.get("type") != "MemberExpression":
            return None
        receiver = callee.get("object") or {}
        if last in {"sanitize", "purify"}:
            if receiver.get("type") == "Identifier":
                name = receiver.get("name") or ""
                binding = self._binding(name, scope)
                if (
                    binding in self._sanitizer_namespace_bindings
                    and self._provenance_binding_active(binding, receiver, scope)
                ):
                    return "html"
                marker = env.get(self._binding(name, scope))
                if isinstance(marker, dict) and marker.get("label") == _SANITIZER_REF:
                    return "html"
                if name == "DOMPurify" and self._global_provenance_active(
                    name,
                    receiver,
                    scope,
                ):
                    return "html"
            return None
        if last == "gettime" and receiver.get("type") == "Identifier":
            marker = env.get(self._binding(receiver.get("name", ""), scope))
            if (
                isinstance(marker, dict)
                and marker.get("label") == _OBJECT_REF
                and marker.get("class_name") == "Date"
                and scope.resolve("Date") is None
            ):
                return "numeric"
            return None
        if last == "tofixed":
            known, value = self._const_value(receiver, scope, env)
            if known and isinstance(value, (int, float)) and not isinstance(value, bool):
                return "numeric"
            receiver_value = self._eval(receiver, scope, env, depth)
            if isinstance(receiver_value, dict) and "numeric" in set(
                receiver_value.get("sanitizers") or ()
            ):
                return "numeric"
        return None

    @staticmethod
    def _promise_marker(
        *,
        fulfilled: bool,
        fulfilled_value: dict | None,
        rejected: bool,
        rejected_value: dict | None,
        line: int,
    ) -> dict:
        return {
            "label": _PROMISE_REF,
            "fulfilled": fulfilled,
            "fulfilled_value": fulfilled_value,
            "rejected": rejected,
            "rejected_value": rejected_value,
            "line": line,
        }

    def _expression_value(self, node: Any, scope: _Scope, env: dict, depth: int) -> dict | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") in ("ObjectExpression", "ArrayExpression"):
            return self._allocate_literal(node, scope, env, depth + 1)
        if node.get("type") == "Identifier":
            marker = env.get(self._binding(node.get("name", ""), scope))
            if isinstance(marker, dict) and marker.get("label") in _STATE_LABELS:
                return marker
        value = self._eval(node, scope, env, depth + 1)
        if value is not None:
            return value
        known, constant = self._const_value(node, scope, env)
        return {"label": _CONST_VALUE, "value": constant, "line": _line_of(node)} if known else None

    def _adopt_promise_value(self, value: dict | None, line: int) -> dict:
        if isinstance(value, dict) and value.get("label") == _PROMISE_REF:
            return dict(value)
        clean_value = (
            None
            if isinstance(value, dict) and value.get("label") in {_CONST_VALUE, _CLEAN_VALUE}
            else value
        )
        return self._promise_marker(
            fulfilled=True,
            fulfilled_value=clean_value,
            rejected=False,
            rejected_value=None,
            line=line,
        )

    def _promise_from_execution(
        self,
        function: dict,
        result: dict | None,
        abrupt: list[_AbruptState],
        line: int,
    ) -> dict:
        outcomes = self._control_outcomes(function.get("body"))
        can_fulfill = bool(outcomes & {"normal", "return"})
        fulfilled_state = (
            self._adopt_promise_value(result, line)
            if can_fulfill
            else self._promise_marker(
                fulfilled=False,
                fulfilled_value=None,
                rejected=False,
                rejected_value=None,
                line=line,
            )
        )
        thrown_values = [
            value if isinstance(value, dict) else None
            for kind, _, value in abrupt
            if kind == "throw"
        ]
        rejected_values = list(thrown_values)
        if fulfilled_state.get("rejected"):
            rejected_value = fulfilled_state.get("rejected_value")
            rejected_values.append(rejected_value if isinstance(rejected_value, dict) else None)
        return self._promise_marker(
            fulfilled=bool(fulfilled_state.get("fulfilled")),
            fulfilled_value=(
                fulfilled_state.get("fulfilled_value")
                if isinstance(fulfilled_state.get("fulfilled_value"), dict)
                else None
            ),
            rejected=bool(rejected_values),
            rejected_value=self._merge_promise_values(rejected_values),
            line=line,
        )

    def _merge_promise_values(self, values: list[dict | None]) -> dict | None:
        taint_values: list[dict[str, Any] | None] = [
            dict(value)
            for value in values
            if isinstance(value, dict) and value.get("label") not in _STATE_LABELS
        ]
        merged = self._combine_concat_taint(taint_values)
        if merged is not None:
            return {**merged, "approx": True} if len(values) > 1 else merged
        return next(
            (
                value
                for value in values
                if isinstance(value, dict)
                and value.get("label") in {_OBJECT_REF, _FUNCTION_REF, _PROMISE_REF}
            ),
            None,
        )

    def _promise_state(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
        depth: int,
        chain_env: dict | None = None,
    ) -> dict | None:
        """Return a bounded two-channel fulfilled/rejected state for a proven Promise chain."""
        if chain_env is None:
            chain_env = dict(env)
        if not isinstance(node, dict) or depth > _MAX_DEPTH:
            if depth > _MAX_DEPTH:
                self._depth_cap_hit = True
            return None
        if node.get("type") == "AwaitExpression":
            return self._promise_state(node.get("argument"), scope, env, depth + 1, chain_env)
        if node.get("type") == "Identifier":
            marker = chain_env.get(self._binding(node.get("name", ""), scope))
            if isinstance(marker, dict) and marker.get("label") == _PROMISE_REF:
                return dict(marker)
            if isinstance(marker, dict) and marker.get("label") == "ajax_response":
                return self._promise_marker(
                    fulfilled=True,
                    fulfilled_value=marker,
                    rejected=True,
                    rejected_value=None,
                    line=_line_of(node),
                )
            return None
        if node.get("type") == "NewExpression":
            callee = node.get("callee") or {}
            if (
                callee.get("type") != "Identifier"
                or callee.get("name") != "Promise"
                or scope.resolve("Promise") is not None
            ):
                return None
            args = node.get("arguments") or []
            executor = args[0] if args and isinstance(args[0], dict) else None
            if executor is None:
                return None
            settlements: list[tuple[str, dict | None, dict[_PathAtom, bool]]] = []
            executor_abrupt: list[_AbruptState] = []
            self._promise_settlement_frames.append(settlements)
            try:
                self._run_callback_result(
                    executor,
                    {
                        0: {"label": _PROMISE_RESOLVE_FN, "line": _line_of(node)},
                        1: {"label": _PROMISE_REJECT_FN, "line": _line_of(node)},
                    },
                    scope,
                    chain_env,
                    depth + 1,
                    effect_target=chain_env,
                    abrupt_target=executor_abrupt,
                )
            finally:
                self._promise_settlement_frames.pop()
            fulfilled_values: list[dict | None] = []
            executor_rejected_values: list[dict | None] = []
            for kind, value, _ in settlements:
                adopted = self._adopt_promise_value(value, _line_of(node))
                if kind == "resolve":
                    if adopted.get("fulfilled"):
                        fulfilled_values.append(adopted.get("fulfilled_value"))
                    if adopted.get("rejected"):
                        executor_rejected_values.append(adopted.get("rejected_value"))
                else:
                    executor_rejected_values.append(value)
            if not any(not conditions for _, _, conditions in settlements):
                executor_rejected_values.extend(
                    value if isinstance(value, dict) else None
                    for kind, _, value in executor_abrupt
                    if kind == "throw"
                )
            return self._promise_marker(
                fulfilled=bool(fulfilled_values),
                fulfilled_value=self._merge_promise_values(fulfilled_values),
                rejected=bool(executor_rejected_values),
                rejected_value=self._merge_promise_values(executor_rejected_values),
                line=_line_of(node),
            )
        if node.get("type") != "CallExpression":
            return None
        callee = node.get("callee") or {}
        args = node.get("arguments") or []
        last = _callee_last_name(callee)
        if self._is_direct_ajax_source_expr(node, scope, env):
            return self._promise_marker(
                fulfilled=True,
                fulfilled_value={
                    "label": "ajax_response",
                    "line": _line_of(node),
                    "step": "AJAX/fetch response",
                },
                rejected=True,
                rejected_value=None,
                line=_line_of(node),
            )
        if (
            callee.get("type") == "MemberExpression"
            and self._is_global_promise_member(callee, scope)
            and last in {"all", "race", "any", "allsettled"}
        ):
            collection = args[0] if args and isinstance(args[0], dict) else None
            elements = self._exact_iterable_values(collection, scope, chain_env, depth + 1)
            if elements is None:
                return None
            states = [
                (
                    dict(element)
                    if isinstance(element, dict) and element.get("label") == _PROMISE_REF
                    else self._adopt_promise_value(element, _line_of(node))
                )
                for element in elements
            ]
            fulfilled_values = [
                state.get("fulfilled_value")
                if isinstance(state.get("fulfilled_value"), dict)
                else None
                for state in states
                if state.get("fulfilled")
            ]
            rejected_values = [
                state.get("rejected_value")
                if isinstance(state.get("rejected_value"), dict)
                else None
                for state in states
                if state.get("rejected")
            ]
            if last in {"race", "any"}:
                raw_elements = (
                    collection.get("elements", [])
                    if isinstance(collection, dict) and collection.get("type") == "ArrayExpression"
                    else []
                )
                direct_settlements = len(raw_elements) == len(states) and all(
                    isinstance(raw, dict)
                    and raw.get("type") == "CallExpression"
                    and isinstance(raw.get("callee"), dict)
                    and self._is_global_promise_member(raw["callee"], scope)
                    and _callee_last_name(raw["callee"]) in {"resolve", "reject"}
                    and bool(state.get("fulfilled")) != bool(state.get("rejected"))
                    for raw, state in zip(raw_elements, states, strict=True)
                )
                if direct_settlements and last == "race" and states:
                    winner = states[0]
                    return self._promise_marker(
                        fulfilled=bool(winner.get("fulfilled")),
                        fulfilled_value=(
                            winner.get("fulfilled_value")
                            if isinstance(winner.get("fulfilled_value"), dict)
                            else None
                        ),
                        rejected=bool(winner.get("rejected")),
                        rejected_value=(
                            winner.get("rejected_value")
                            if isinstance(winner.get("rejected_value"), dict)
                            else None
                        ),
                        line=_line_of(node),
                    )
                if direct_settlements and last == "any":
                    any_winner: dict | None = None
                    for state in states:
                        if state.get("fulfilled"):
                            any_winner = state
                            break
                    if any_winner is not None:
                        fulfilled_value = any_winner.get("fulfilled_value")
                        return self._promise_marker(
                            fulfilled=True,
                            fulfilled_value=(
                                fulfilled_value if isinstance(fulfilled_value, dict) else None
                            ),
                            rejected=False,
                            rejected_value=None,
                            line=_line_of(node),
                        )
                can_fulfill = bool(fulfilled_values)
                can_reject = (
                    bool(rejected_values)
                    if last == "race"
                    else bool(states) and all(state.get("rejected") for state in states)
                )
                return self._promise_marker(
                    fulfilled=can_fulfill,
                    fulfilled_value=self._merge_promise_values(fulfilled_values),
                    rejected=can_reject,
                    rejected_value=(
                        self._merge_promise_values(rejected_values) if can_reject else None
                    ),
                    line=_line_of(node),
                )

            result_root = self._new_heap_root()
            all_fulfilled = all(state.get("fulfilled") for state in states)
            for index, state in enumerate(states):
                fulfilled_value = state.get("fulfilled_value")
                if last == "allsettled":
                    chain_env[("heap", *result_root, str(index), "status")] = {
                        "label": _CONST_VALUE,
                        "value": "fulfilled" if state.get("fulfilled") else "rejected",
                        "line": _line_of(node),
                    }
                    if state.get("fulfilled"):
                        chain_env[("heap", *result_root, str(index), "value")] = dict(
                            fulfilled_value
                            if isinstance(fulfilled_value, dict)
                            else {"label": _CLEAN_VALUE, "line": _line_of(node)}
                        )
                    if state.get("rejected"):
                        rejected_value = state.get("rejected_value")
                        chain_env[("heap", *result_root, str(index), "reason")] = dict(
                            rejected_value
                            if isinstance(rejected_value, dict)
                            else {"label": _CLEAN_VALUE, "line": _line_of(node)}
                        )
                else:
                    chain_env[("heap", *result_root, str(index))] = dict(
                        fulfilled_value
                        if isinstance(fulfilled_value, dict)
                        else {"label": _CLEAN_VALUE, "line": _line_of(node)}
                    )
            chain_env[("heap-meta", *result_root, "length")] = len(elements)
            settled = last == "allsettled"
            return self._promise_marker(
                fulfilled=settled or all_fulfilled,
                fulfilled_value={
                    "label": _OBJECT_REF,
                    "root": result_root,
                    "container": "array",
                    "line": _line_of(node),
                }
                if settled or all_fulfilled
                else None,
                rejected=not settled and bool(rejected_values),
                rejected_value=(
                    self._merge_promise_values(rejected_values) if not settled else None
                ),
                line=_line_of(node),
            )
        if (
            callee.get("type") == "MemberExpression"
            and self._is_global_promise_member(callee, scope)
            and last in {"resolve", "reject"}
        ):
            value = self._expression_value(args[0], scope, chain_env, depth + 1) if args else None
            if last == "resolve":
                return self._adopt_promise_value(value, _line_of(node))
            return self._promise_marker(
                fulfilled=False,
                fulfilled_value=None,
                rejected=True,
                rejected_value=value,
                line=_line_of(node),
            )
        resolved_callable = self._resolve_callable(callee, scope, chain_env)
        if resolved_callable is not None and resolved_callable[0].get("async"):
            evaluated = self._eval(node, scope, chain_env, depth + 1)
            return (
                dict(evaluated)
                if isinstance(evaluated, dict) and evaluated.get("label") == _PROMISE_REF
                else None
            )
        if callee.get("type") != "MemberExpression" or last not in (
            _PROMISE_CALLBACK_METHODS | _RESP_CALLBACK_METHODS
        ):
            return None
        prior = self._promise_state(callee.get("object"), scope, env, depth + 1, chain_env)
        if prior is None:
            return None

        def callback_state(callback: Any, value: Any) -> dict | None:
            if not isinstance(callback, dict) or callback.get("type") == "Literal":
                return None
            seed = {0: value} if isinstance(value, dict) else {}
            callback_abrupt: list[_AbruptState] = []
            resolved, result = self._run_callback_result(
                callback,
                seed,
                scope,
                chain_env,
                depth + 1,
                effect_target=chain_env,
                abrupt_target=callback_abrupt,
            )
            if not resolved:
                return None
            resolved_callback = self._resolve_callable(callback, scope, chain_env)
            function = resolved_callback[0] if resolved_callback is not None else callback
            return self._promise_from_execution(
                function,
                result,
                callback_abrupt,
                _line_of(callback),
            )

        if last in {"done", "success", "complete"}:
            if prior.get("fulfilled") and args:
                callback_state(args[0], prior.get("fulfilled_value"))
            return prior
        if last == "finally":
            if not args or not (prior.get("fulfilled") or prior.get("rejected")):
                return prior
            final_state = callback_state(args[0], None)
            if final_state is None:
                return prior
            callback_fulfills = bool(final_state.get("fulfilled"))
            final_rejected_values: list[dict | None] = []
            if callback_fulfills and prior.get("rejected"):
                original_rejection = prior.get("rejected_value")
                final_rejected_values.append(
                    original_rejection if isinstance(original_rejection, dict) else None
                )
            if final_state.get("rejected"):
                callback_rejection = final_state.get("rejected_value")
                final_rejected_values.append(
                    callback_rejection if isinstance(callback_rejection, dict) else None
                )
            return self._promise_marker(
                fulfilled=callback_fulfills and bool(prior.get("fulfilled")),
                fulfilled_value=(
                    prior.get("fulfilled_value")
                    if callback_fulfills and isinstance(prior.get("fulfilled_value"), dict)
                    else None
                ),
                rejected=bool(final_rejected_values),
                rejected_value=self._merge_promise_values(final_rejected_values),
                line=_line_of(node),
            )

        fulfilled = bool(prior.get("fulfilled"))
        fulfilled_value = prior.get("fulfilled_value")
        rejected = bool(prior.get("rejected"))
        rejected_value = prior.get("rejected_value")
        on_fulfilled = args[0] if last == "then" and args else None
        on_rejected = (
            args[1]
            if last == "then" and len(args) > 1
            else (args[0] if last == "catch" and args else None)
        )
        if fulfilled and on_fulfilled is not None:
            next_state = callback_state(on_fulfilled, fulfilled_value)
            if next_state is not None:
                fulfilled = bool(next_state.get("fulfilled"))
                fulfilled_value = next_state.get("fulfilled_value")
                if next_state.get("rejected"):
                    rejected = True
                    rejected_value = next_state.get("rejected_value")
        if rejected and on_rejected is not None:
            existing_fulfilled = fulfilled
            existing_fulfilled_value = fulfilled_value
            next_state = callback_state(on_rejected, rejected_value)
            if next_state is not None:
                rejected = bool(next_state.get("rejected"))
                rejected_value = next_state.get("rejected_value")
                if next_state.get("fulfilled"):
                    fulfilled = True
                    recovery_value = next_state.get("fulfilled_value")
                    fulfilled_value = (
                        self._merge_promise_values(
                            [
                                existing_fulfilled_value
                                if isinstance(existing_fulfilled_value, dict)
                                else None,
                                recovery_value if isinstance(recovery_value, dict) else None,
                            ]
                        )
                        if existing_fulfilled
                        else recovery_value
                    )
        return self._promise_marker(
            fulfilled=fulfilled,
            fulfilled_value=fulfilled_value if isinstance(fulfilled_value, dict) else None,
            rejected=rejected,
            rejected_value=rejected_value if isinstance(rejected_value, dict) else None,
            line=_line_of(node),
        )

    def _seed_parameters(
        self,
        fn: dict,
        fsid: int,
        values: list[dict | None],
        seed: dict,
        depth: int,
    ) -> None:
        function_scope = self._scopes[fsid]
        for index, param in enumerate(fn.get("params") or []):
            if not isinstance(param, dict):
                continue
            if param.get("type") == "RestElement":
                rest_root = self._new_heap_root()
                rest_values = values[index:]
                for offset, value in enumerate(rest_values):
                    seed[("heap", *rest_root, str(offset))] = dict(
                        value
                        or {
                            "label": _CONST_VALUE,
                            "value": None,
                            "line": _line_of(param),
                        }
                    )
                seed[("heap-meta", *rest_root, "length")] = len(rest_values)
                self._assign_pattern(
                    param.get("argument") or {},
                    {
                        "label": _OBJECT_REF,
                        "root": rest_root,
                        "container": "array",
                        "line": _line_of(param),
                    },
                    function_scope,
                    seed,
                )
                break
            value = values[index] if index < len(values) else None
            if param.get("type") == "Identifier":
                self._assign_pattern(
                    param,
                    value
                    or {
                        "label": _CONST_VALUE,
                        "value": None,
                        "line": _line_of(param),
                    },
                    function_scope,
                    seed,
                )
            else:
                self._assign_destructure(param, value, function_scope, seed, depth + 1)

    def _run_callback_result(
        self,
        fn: dict,
        param_taints: dict[int, dict],
        scope: _Scope,
        env: dict,
        depth: int,
        effect_target: dict | None = None,
        abrupt_target: list[_AbruptState] | None = None,
        this_root: tuple[int, str] | None = None,
    ) -> tuple[bool, dict | None]:
        if self._work > self._work_limit:
            # Spent entry budget: per-element callback loops must not keep copying and merging
            # the env for callbacks that can no longer be analyzed.
            self._work_cap_hit = True
            return False, None
        resolved = self._resolve_callable(fn, scope, env)
        if resolved is None:
            return False, None
        fn, captured_env = resolved
        fsid = self._func_scope.get(id(fn))
        if fsid is None:
            return False, None
        seed = dict(captured_env)
        seed.update(env)
        callback_values = [param_taints.get(index) for index in range(len(fn.get("params") or []))]
        self._seed_parameters(fn, fsid, callback_values, seed, depth)
        if this_root is not None:
            seed[(fsid, "this")] = {
                "label": _OBJECT_REF,
                "root": this_root,
                "container": "object",
                "line": _line_of(fn),
            }
        result = self._run_function(
            fn,
            fsid,
            seed,
            depth + 1,
            effect_env=seed if effect_target is not None else None,
            abrupt_target=abrupt_target,
        )
        if effect_target is not None:
            # External-key, heap-root and heap-key passes over the caller and callback env.
            self._charge_env_work((len(effect_target) + len(seed)) * 3)
            external_keys = {
                key
                for mapping in (effect_target, seed)
                for key in mapping
                if isinstance(key, tuple)
                and len(key) == 2
                and isinstance(key[0], int)
                and not self._scope_descends_from(key[0], fsid)
            }
            heap_roots = {
                marker.get("root")
                for marker in effect_target.values()
                if isinstance(marker, dict)
                and marker.get("label") == _OBJECT_REF
                and isinstance(marker.get("root"), tuple)
            }
            if this_root is not None:
                heap_roots.add(this_root)
            if isinstance(result, dict) and result.get("label") == _OBJECT_REF:
                returned_root = result.get("root")
                if isinstance(returned_root, tuple):
                    heap_roots.add(returned_root)
            heap_keys = {
                key
                for mapping in (effect_target, seed)
                for key in mapping
                if isinstance(key, tuple)
                and len(key) >= 4
                and key[0] in {"heap", "heap-meta"}
                and key[1:3] in heap_roots
            }
            for key in external_keys | heap_keys:
                if key in seed:
                    effect_target[key] = seed[key]
                else:
                    effect_target.pop(key, None)
        return True, result

    def _listener_callback(
        self,
        candidate: dict,
        value: dict | None,
        env: dict,
    ) -> tuple[dict, tuple[int, str] | None]:
        if isinstance(value, dict) and value.get("label") == _FUNCTION_REF:
            return value, None
        if (
            isinstance(value, dict)
            and value.get("label") == _OBJECT_REF
            and isinstance(value.get("root"), tuple)
        ):
            root = value["root"]
            definitions = self._instance_methods.get(root, {}).get(
                "handleevent",
                [],
            )
            if (
                len(definitions) == 1
                and self._callable_property_names.get(id(definitions[0])) == "handleEvent"
            ):
                return definitions[0], root
        return candidate, None

    def _run_callback(
        self, fn: dict, param_taints: dict, scope: _Scope, env: dict, depth: int
    ) -> None:
        """Analyze a callback function (lexically nested) with its params seeded + closure env."""
        self._run_callback_result(fn, param_taints, scope, env, depth)

    def _run_iterator(
        self, callee: dict, args: list, scope: _Scope, env: dict, depth: int
    ) -> dict | None:
        last = _callee_last_name(callee)
        if _member_root_name(callee) == "$" and last in ("each", "map") and len(args) >= 2:
            receiver, cb, elem_idx = args[0], args[1], 1
        else:
            receiver, cb, elem_idx = callee.get("object"), (args[0] if args else None), 0
        if not isinstance(receiver, dict) or not isinstance(cb, dict):
            return None

        exact_values = self._exact_iterable_values(receiver, scope, env, depth + 1)
        exact = exact_values is not None
        elements = exact_values or []
        if exact_values is None and receiver.get("type") == "Identifier":
            marker = env.get(self._binding(receiver.get("name", ""), scope))
            if isinstance(marker, dict) and marker.get("label") == "ajax_response":
                elements = [marker]
            elif marker is not None:
                return None
            else:
                elements = [None]
        elif exact_values is None and _member_root_name(callee) == "$":
            elements = [self._eval(receiver, scope, env, depth)]
        elif exact_values is None:
            return None

        callback_results: list[tuple[bool, dict | None]] = []
        for index, element in enumerate(elements):
            seed: dict[int, dict] = {
                elem_idx + 1: {
                    "label": _CONST_VALUE,
                    "value": index,
                    "line": _line_of(receiver),
                }
            }
            if isinstance(element, dict):
                seed[elem_idx] = {**element, "step": "iterator element"}
            if not exact:
                self._approx += 1
            try:
                resolved, result = self._run_callback_result(
                    cb,
                    seed,
                    scope,
                    env,
                    depth,
                    effect_target=env,
                )
                callback_results.append((resolved, result))
            finally:
                if not exact:
                    self._approx -= 1
        if not exact:
            return None
        if last in {"some", "every"} and all(resolved for resolved, _ in callback_results):
            return {"label": _CLEAN_VALUE, "line": _line_of(callee)}
        if last == "find" and all(resolved for resolved, _ in callback_results):
            for element, (_, result) in zip(elements, callback_results, strict=True):
                if not (isinstance(result, dict) and result.get("label") == _CONST_VALUE):
                    return None
                if bool(result.get("value")):
                    return element or {"label": _CLEAN_VALUE, "line": _line_of(callee)}
            return {"label": _CLEAN_VALUE, "line": _line_of(callee)}
        selected = elements
        if last == "filter" and all(resolved for resolved, _ in callback_results):
            selected = []
            for element, (_, result) in zip(elements, callback_results, strict=True):
                if not (isinstance(result, dict) and result.get("label") == _CONST_VALUE):
                    return None
                if bool(result.get("value")):
                    selected.append(element)
        elif last not in {"map", "flatmap"}:
            return None
        result_root = self._new_heap_root()
        if last == "flatmap":
            result_values: list[dict | None] = []
            for _, result in callback_results:
                if (
                    isinstance(result, dict)
                    and result.get("label") == _OBJECT_REF
                    and result.get("container") == "array"
                    and isinstance(result.get("root"), tuple)
                ):
                    nested_root = result["root"]
                    result_values.extend(
                        self._heap_path_value(nested_root, (str(index),), env, _line_of(cb))
                        for index in range(self._array_length(nested_root, env))
                    )
                else:
                    result_values.append(result)
        else:
            result_values = (
                [result for _, result in callback_results] if last == "map" else selected
            )
        for index, result in enumerate(result_values):
            env[("heap", *result_root, str(index))] = dict(
                result
                if isinstance(result, dict)
                else {"label": _CLEAN_VALUE, "line": _line_of(cb)}
            )
        env[("heap-meta", *result_root, "length")] = len(result_values)
        return {
            "label": _OBJECT_REF,
            "root": result_root,
            "container": "array",
            "line": _line_of(callee),
        }

    def _run_reduce(
        self,
        callee: dict,
        args: list,
        arg_values: list[dict | None],
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> dict | None:
        receiver = callee.get("object") or {}
        callback = args[0] if args and isinstance(args[0], dict) else None
        elements = self._exact_iterable_values(receiver, scope, env, depth + 1)
        if callback is None or elements is None:
            return None
        reverse = _callee_last_name(callee) == "reduceright"
        ordered = list(reversed(elements)) if reverse else list(elements)
        if len(arg_values) > 1:
            accumulator = arg_values[1]
            start = 0
        elif ordered:
            accumulator = ordered[0]
            start = 1
        else:
            return None
        for offset, element in enumerate(ordered[start:], start=start):
            index = len(elements) - 1 - offset if reverse else offset
            resolved, result = self._run_callback_result(
                callback,
                {
                    0: accumulator or {"label": _CLEAN_VALUE, "line": _line_of(callback)},
                    1: element or {"label": _CLEAN_VALUE, "line": _line_of(receiver)},
                    2: {
                        "label": _CONST_VALUE,
                        "value": index,
                        "line": _line_of(receiver),
                    },
                },
                scope,
                env,
                depth + 1,
                effect_target=env,
            )
            if not resolved:
                return None
            accumulator = result
        if isinstance(accumulator, dict) and accumulator.get("label") not in {
            _CLEAN_VALUE,
            _CONST_VALUE,
        }:
            return accumulator
        return None

    def _resolve_callable(
        self, callee: Any, scope: _Scope | None = None, env: dict | None = None
    ) -> tuple[dict, dict] | None:
        """Resolve an exact callable value and its lexical snapshot without name-only dispatch."""
        if not isinstance(callee, dict):
            return None
        if callee.get("label") == _FUNCTION_REF:
            node = callee.get("node")
            closure = callee.get("closure")
            if isinstance(node, dict):
                return node, dict(closure) if isinstance(closure, dict) else {}
            return None
        if callee.get("type") in (
            "FunctionExpression",
            "ArrowFunctionExpression",
            "FunctionDeclaration",
        ):
            return callee, dict(env or {})
        exact_computed_name: str | None = None
        if callee.get("type") == "Identifier":
            exact_name = callee.get("name") or ""
            if scope is not None:
                binding = self._binding(exact_name, scope)
                marker = env.get(binding) if env is not None else None
                if isinstance(marker, dict) and marker.get("label") == _FUNCTION_REF:
                    node = marker.get("node")
                    closure = marker.get("closure")
                    if isinstance(node, dict):
                        return node, dict(closure) if isinstance(closure, dict) else {}
                if env is not None and binding in env:
                    return None
                definitions = [
                    definition
                    for definition in self._func_by_binding.get(binding, [])
                    if definition.get("type") == "FunctionDeclaration"
                ]
                return (definitions[0], dict(env or {})) if len(definitions) == 1 else None
            name = exact_name.lower()
        elif callee.get("type") == "MemberExpression":
            obj = callee.get("object") or {}
            if scope is not None and env is not None:
                name = self._resolved_property_name(callee, scope, env)
                if callee.get("computed"):
                    known, value = self._const_value(callee.get("property"), scope, env)
                    exact_computed_name = value if known and isinstance(value, str) else None
            else:
                name = _prop_name(callee) if not callee.get("computed") else ""
            # Computed calls are resolved only when the key is a proven constant.  The receiver
            # checks below still require an exact heap/class identity, so this does not reintroduce
            # name-only dispatch across arbitrary objects.
            if not name:
                return None
            if scope is not None and env is not None:
                if obj.get("type") == "Identifier":
                    static_definitions = self._static_class_methods.get(
                        self._binding(obj.get("name", ""), scope), {}
                    ).get(name, [])
                    if exact_computed_name is not None:
                        static_definitions = [
                            definition
                            for definition in static_definitions
                            if self._callable_property_names.get(id(definition))
                            == exact_computed_name
                        ]
                    if len(static_definitions) == 1:
                        return static_definitions[0], dict(env)
                heap_key = self._heap_key(callee, scope, env)
                marker = env.get(heap_key) if heap_key is not None else None
                if isinstance(marker, dict) and marker.get("label") == _FUNCTION_REF:
                    node = marker.get("node")
                    closure = marker.get("closure")
                    if isinstance(node, dict):
                        return node, dict(closure) if isinstance(closure, dict) else {}
            if obj.get("type") == "ThisExpression" or (
                obj.get("type") == "Identifier" and (obj.get("name") or "").lower() in _THIS_ALIASES
            ):
                pass
            elif scope is not None and env is not None:
                root = self._object_root(obj, scope, env)
                methods = self._instance_methods.get(root) if root is not None else None
                definitions = methods.get(name, []) if methods else []
                if exact_computed_name is not None:
                    definitions = [
                        definition
                        for definition in definitions
                        if self._callable_property_names.get(id(definition)) == exact_computed_name
                    ]
                return (definitions[0], dict(env)) if len(definitions) == 1 else None
            else:
                return None
        else:
            return None
        defs = self._func_by_name.get(name)
        if defs and exact_computed_name is not None:
            defs = [
                definition
                for definition in defs
                if self._callable_property_names.get(id(definition)) == exact_computed_name
            ]
        return (defs[0], dict(env or {})) if defs and len(defs) == 1 else None

    def _scope_descends_from(self, scope_id: int, ancestor_id: int) -> bool:
        if not (0 <= scope_id < len(self._scopes)):
            return False
        current: _Scope | None = self._scopes[scope_id]
        while current is not None:
            if current.id == ancestor_id:
                return True
            current = current.parent
        return False

    def _is_numeric_strip(self, args: list) -> bool:
        if len(args) >= 2 and isinstance(args[0], dict) and args[0].get("type") == "Literal":
            rx = args[0].get("regex") or {}
            pat = rx.get("pattern", "") if isinstance(rx, dict) else ""
            return "[^0-9" in pat or "[^\\d" in pat or "\\D" in pat
        return False

    def _is_direct_ajax_source_expr(
        self,
        node: Any,
        scope: _Scope,
        env: dict,
    ) -> bool:
        if not isinstance(node, dict) or node.get("type") != "CallExpression":
            return False
        callee = node.get("callee") or {}
        marker = self._ajax_callable_value(callee, scope, env, 0)
        if marker is not None and marker.get("kind") in {
            "axios_client",
            "axios_method",
            "axios_module",
            "fetch",
            "jquery_method",
        }:
            return True
        if callee.get("type") == "Identifier":
            callee_name = str(callee.get("name") or "")
            if (
                callee_name.lower() in {"axios", "fetch"}
                and self._global_identifier(callee_name, scope)
                and self._ajax_global_slot(callee_name) in env
            ):
                return False
        if callee.get("type") == "MemberExpression":
            receiver = callee.get("object") or {}
            receiver_marker = self._ajax_callable_value(receiver, scope, env, 0)
            if receiver_marker is not None and receiver_marker.get("kind") in {
                "axios_module",
                "axios_client",
            }:
                return False
            root_name = _member_root_name(callee)
            if (
                root_name == "axios"
                and self._ajax_global_slot("axios") in env
                and self._ajax_global_value("axios", callee, scope, env) is None
            ):
                return False
        last = _callee_last_name(callee)
        if callee.get("type") == "Identifier":
            name = callee.get("name") or ""
            return last in _FETCH_NAMES and self._global_provenance_active(
                name,
                callee,
                scope,
            )
        if callee.get("type") != "MemberExpression":
            return False
        if last in _FETCH_NAMES:
            obj = callee.get("object") or {}
            if obj.get("type") != "Identifier":
                return False
            host = obj.get("name") or ""
            return host.lower() in _GLOBAL_HOSTS and self._global_provenance_active(
                host,
                obj,
                scope,
            )
        root = _member_root_name(callee)
        root_node = callee.get("object") or {}
        while isinstance(root_node, dict) and root_node.get("type") == "MemberExpression":
            root_node = root_node.get("object") or {}
        exact_root = root_node.get("name") if root_node.get("type") == "Identifier" else None
        if not isinstance(exact_root, str):
            return False
        binding = self._binding(exact_root, scope)
        client_kind = self._ajax_client_bindings.get(binding)
        if client_kind == "axios" and self._provenance_binding_active(
            binding,
            root_node,
            scope,
        ):
            return last in _AXIOS_METHODS
        if client_kind == "jquery" and self._provenance_binding_active(
            binding,
            root_node,
            scope,
        ):
            return last in _JQUERY_AJAX_METHODS
        if scope.resolve(exact_root) is not None:
            return False
        normalized_root = root.lower()
        if normalized_root == "axios" and self._global_provenance_active(
            exact_root,
            root_node,
            scope,
        ):
            return last in _AXIOS_METHODS
        if normalized_root in {"$", "jquery"} and self._global_provenance_active(
            exact_root,
            root_node,
            scope,
        ):
            return last in _JQUERY_AJAX_METHODS
        return False

    @staticmethod
    def _is_global_promise_member(callee: Any, scope: _Scope) -> bool:
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
            return False
        obj = callee.get("object") or {}
        if obj.get("type") == "Identifier":
            return obj.get("name") == "Promise" and scope.resolve("Promise") is None
        return (
            obj.get("type") == "MemberExpression"
            and _prop_name(obj) == "promise"
            and _member_root_name(obj) in {"globalthis", "window", "self"}
        )

    # ------------------------------------------------------------ sink surface

    def _call_sinks(
        self,
        node: dict[str, Any],
        callee: dict[str, Any],
        args: list[dict[str, Any]],
        scope: _Scope,
        env: dict,
        depth: int,
    ) -> Iterator[tuple[dict[str, Any], str, str, _SinkProfile | None]]:
        last = _callee_last_name(callee)
        if (
            last in ("write", "writeln")
            and callee.get("type") == "MemberExpression"
            and self._is_global_document_expr(callee.get("object"), scope, env)
        ):
            if args:
                yield (args[0], "", "document.write()", None)
        elif last in {"insertadjacenthtml", "sethtmlunsafe", "createcontextualfragment"}:
            receiver = (
                self._object_marker(callee.get("object"), scope, env, depth)
                if callee.get("type") == "MemberExpression"
                else None
            )
            receiver_kind = receiver.get("web_api") if isinstance(receiver, dict) else None
            if last == "insertadjacenthtml" and len(args) >= 2 and receiver_kind == "dom_element":
                yield (args[1], "", "insertAdjacentHTML()", None)
            elif last == "sethtmlunsafe" and args and receiver_kind == "dom_element":
                yield (args[0], "", "setHTMLUnsafe()", None)
            elif last == "createcontextualfragment" and args and receiver_kind == "range":
                yield (args[0], "", "createContextualFragment()", None)
        elif len(args) >= 2 and (vnode_sinks := self._vnode_sinks(callee, args, scope, env)):
            # React `dangerouslySetInnerHTML` (typed provenance, or the JSX-factory call shape on
            # a bundler module value), Vue `innerHTML` vnode props and Vue 2 `domProps`.
            yield from vnode_sinks
        elif (
            last == "set"
            and len(args) >= 3
            and self._is_global_call(
                callee,
                "set",
                scope,
                env,
                member_hosts={"reflect"},
            )
            and self._is_dom_sink_target(args[0], scope, env, depth)
        ):
            known_name, property_name = self._const_value(args[1], scope, env)
            if known_name and isinstance(property_name, str) and property_name in _DOM_HTML_PROPERTIES:
                yield (
                    args[2],
                    "srcdoc" if property_name == "srcdoc" else "",
                    f"{property_name.lower()}=",
                    None,
                )
        elif (
            last == "assign"
            and len(args) >= 2
            and self._is_global_call(
                callee,
                "assign",
                scope,
                env,
                member_hosts={"object"},
            )
            and self._is_dom_sink_target(args[0], scope, env, depth)
        ):
            for source in args[1:]:
                if not isinstance(source, dict) or source.get("type") != "ObjectExpression":
                    continue
                for prop in source.get("properties", []) or []:
                    if not isinstance(prop, dict) or prop.get("type") != "Property":
                        continue
                    if prop.get("computed"):
                        known_name, property_name = self._const_value(
                            prop.get("key"),
                            scope,
                            env,
                        )
                        if not known_name:
                            continue
                    else:
                        property_name = _exact_prop_name({"property": prop.get("key")})
                    value = prop.get("value")
                    if isinstance(property_name, str) and property_name in _DOM_HTML_PROPERTIES and isinstance(value, dict):
                        yield (
                            value,
                            "srcdoc" if property_name == "srcdoc" else "",
                            f"{property_name.lower()}=",
                            None,
                        )
        elif last in _HTML_CALL_SINKS and args:
            yield (args[0], "", f".{last}()", None)
        elif (
            last == "eval"
            and args
            and (
                (
                    isinstance(env.get(_STATIC_EVAL_ABSTAIN_KEY), dict)
                    and env[_STATIC_EVAL_ABSTAIN_KEY].get("origin_node_id") == id(node)
                )
                or self._is_global_call(
                    callee,
                    "eval",
                    scope,
                    env,
                    member_hosts=_GLOBAL_HOSTS,
                )
            )
        ):
            yield (args[0], "", "eval()", None)
        elif (
            last == "function"
            and args
            and self._is_global_call(
                callee,
                "function",
                scope,
                env,
                member_hosts=_GLOBAL_HOSTS,
            )
        ):
            yield (args[-1], "", "Function()", None)
        elif (
            last in ("settimeout", "setinterval", "setimmediate", "execscript")
            and args
            and self._is_global_call(
                callee,
                last,
                scope,
                env,
                member_hosts=_GLOBAL_HOSTS,
            )
        ):
            yield (args[0], "", f"{last}()", None)
        # navigation / open-redirect sinks -- location.assign/replace(<tainted>), window.open(<tainted>).
        # Object-rooted at location (excludes str.replace / Object.assign) and window/self (excludes
        # xhr.open / a local open()).
        elif (
            last in ("assign", "replace")
            and _exact_prop_name(callee) == last
            and self._is_location_value_expr(
                callee.get("object"),
                scope,
                env,
            )
            and args
        ):
            yield (args[0], "", f"location.{last}()", None)
        elif (
            last == "open"
            and callee.get("type") == "MemberExpression"
            and _exact_prop_name(callee) == "open"
            and self._is_browser_global_value_expr(
                callee.get("object"),
                scope,
                env,
            )
            and args
        ):
            yield (args[0], "", "window.open()", None)
        # jQuery factory HTML parsing: $('<div>'+tainted) runs innerHTML on a detached node -> DOM-XSS.
        # Only when the arg is CONSTRUCTED HTML (contains `<`), never a selector like $('#'+id).
        elif (
            callee.get("type") == "Identifier"
            and (callee.get("name") or "").lower() in ("$", "jquery")
            and args
            and _is_built_html(args[0])
        ):
            yield (args[0], "", "$() html", None)
        # jQuery reverse-insertion: $('<div>'+tainted).appendTo(target) -- the built HTML is the
        # receiver, so the outer call's own name isn't a sink; reach into the $() receiver.
        elif last in _REVERSE_INSERT_METHODS and callee.get("type") == "MemberExpression":
            ob = callee.get("object") or {}
            if (
                isinstance(ob, dict)
                and ob.get("type") == "CallExpression"
                and _callee_last_name(ob.get("callee") or {}) in ("$", "jquery")
            ):
                jargs = ob.get("arguments") or []
                if jargs and _is_built_html(jargs[0]):
                    yield (jargs[0], "", f".{last}()", None)
        elif last in _ATTR_SINK_CALLS and len(args) >= 2:
            a0 = args[0]
            an = a0.get("value") if isinstance(a0, dict) and a0.get("type") == "Literal" else ""
            receiver = callee.get("object") if callee.get("type") == "MemberExpression" else None
            receiver_marker = self._object_marker(receiver, scope, env, depth)
            conventional_dom_receiver = (
                isinstance(receiver, dict)
                and receiver.get("type") == "Identifier"
                and scope.resolve(receiver.get("name", "")) is None
                and (receiver.get("name") or "").lower() in _DOM_RECEIVER_NAMES
            )
            typed_receiver = (
                last == "setattribute"
                and (
                    (
                        isinstance(receiver_marker, dict)
                        and receiver_marker.get("web_api") == "dom_element"
                    )
                    or conventional_dom_receiver
                )
            ) or (last in {"attr", "prop"} and self._jquery_receiver(receiver, scope, env))
            attribute = an.lower() if isinstance(an, str) else ""
            # setAttribute()/.attr() write the content attribute, so any inline event handler
            # (`on*`) compiles; `.prop()` writes the IDL property, where strings never compile.
            dangerous = (
                _is_dangerous_attr(attribute) if last != "prop" else attribute in _DANGEROUS_ATTRS
            )
            if typed_receiver and dangerous:
                yield (args[1], attribute, f".{last}({attribute})", None)
        # jQuery.globalEval(code) runs `code` as a global script.
        elif (
            last == "globaleval"
            and callee.get("type") == "MemberExpression"
            and self._static_member_name(callee) == "globalEval"
            and self._is_jquery_namespace(callee.get("object"), scope, env)
            and args
        ):
            yield (args[0], "", "$.globalEval()", None)
        # Bare `$(tainted)` / `jQuery(tainted)`: jQuery parses a string argument as HTML when it
        # starts with "<" (any position before jQuery 1.9), otherwise treats it as a selector. An
        # attacker-controlled string therefore reaches the HTML parser, but the danger depends on
        # the jQuery version and the value's first character -> PROBABLE, capped MEDIUM/LOW.
        # Built HTML is handled above; selector building with a literal prefix (`$("#"+id)`)
        # can never start with "<" and is not a sink.
        # `$(location)` wraps the Location OBJECT (a common idiom for `.attr("href")`); jQuery
        # parses only a string argument as a selector or HTML.
        elif (
            callee.get("type") == "Identifier"
            and args
            and not _is_built_html(args[0])
            and not _is_selector_building(args[0])
            and self._is_jquery_namespace(callee, scope, env)
            and self._location_read_kind(args[0], scope, env) != "object"
        ):
            yield (args[0], "", "$() selector", _JQUERY_SELECTOR_SINK_PROFILE)

    @staticmethod
    def _is_built_html(arg: Any) -> bool:
        """True if `arg` is a string built by concatenation/interpolation whose LITERAL portion
        contains a `<` -- i.e. HTML being constructed, not a jQuery selector. A bare identifier
        or a plain literal returns False (kept out to hold false positives near zero)."""
        if not isinstance(arg, dict):
            return False
        t = arg.get("type")
        if t == "TemplateLiteral":
            return any(
                "<" in ((q.get("value") or {}).get("raw") or "") for q in arg.get("quasis") or []
            )
        if t == "BinaryExpression" and arg.get("operator") == "+":
            parts: list = []
            _flatten_concat(arg, parts)
            return any("<" in _literal_str(p) for p in parts)
        return False

    # ------------------------------------------------------------ finding emission

    @classmethod
    def _possible_sanitizer_for_sink(
        cls,
        info: dict,
        sink_label: str,
        attr: str,
    ) -> dict | None:
        """The `.sanitize()` marker of a value (R3-08) when DOMPurify would neutralize this sink
        (an HTML / markup sink); None at code and URL sinks, where it would not."""
        marker = info.get(_SANITIZER_POSSIBLE_KEY)
        if not isinstance(marker, dict):
            return None
        return marker if cls._html_sanitizer_neutralizes(sink_label, attr) else None

    @classmethod
    def _html_sanitizer_neutralizes(cls, sink_label: str, attr: str) -> bool:
        """Whether an HTML sanitizer's output is safe at this sink (markup, not code or URL)."""
        return cls._sanitizer_safe_for_sink({"sanitizers": ("html",)}, sink_label, attr)

    @staticmethod
    def _sanitizer_safe_for_sink(info: dict, sink_label: str, attr: str) -> bool:
        sanitizers = set(info.get("sanitizers") or ())
        if not sanitizers:
            return False
        universally_safe = {"numeric", "base64"}
        if sanitizers & universally_safe:
            return True
        code_sink = sink_label in {
            "eval()",
            "Function()",
            "new Function()",
            "settimeout()",
            "setinterval()",
            "setimmediate()",
            "execscript()",
            "$.globalEval()",
        } or attr.startswith("on")
        if code_sink:
            return False
        navigation_sink = sink_label.startswith("location.") or sink_label in {
            "location=",
            "location.href=",
            "window.open()",
        }
        url_attr = attr in {"href", "src", "action", "formaction", "xlink:href"}
        if navigation_sink or url_attr:
            return "uri_component" in sanitizers
        if attr == "style":
            return False
        return bool(sanitizers & {"html", "uri", "uri_component"})

    def _is_current_document_url(self, node: Any, scope: _Scope, env: dict) -> bool:
        """Recognize a direct, unmodified current-document URL at a navigation sink.

        This is not a sanitizer for HTML, nor a claim about transformed components,
        aliases, other browsing contexts, or an attacker-selected destination.
        """
        if not isinstance(node, dict):
            return False

        def global_name(value: Any, names: set[str]) -> bool:
            if not isinstance(value, dict) or value.get("type") != "Identifier":
                return False
            name = value.get("name", "")
            return bool(
                name in names
                and self._global_provenance_active(name, value, scope)
                and not self._direct_eval_shadows(name, scope, env)
            )

        def member(value: Any, name: str) -> bool:
            if not isinstance(value, dict) or value.get("type") != "MemberExpression":
                return False
            prop = value.get("property") or {}
            return bool(
                not value.get("optional")
                and (
                    not value.get("computed") and prop.get("name") == name
                    or value.get("computed") and prop.get("type") == "Literal"
                    and prop.get("value") == name
                )
            )

        if member(node, "href"):
            node = node.get("object")
        if global_name(node, {"location"}):
            return True
        if not member(node, "location"):
            return False
        owner = node.get("object")
        return global_name(owner, {"window", "self", "globalThis", "document"})

    @staticmethod
    def _is_navigation_sink(sink_label: str) -> bool:
        return sink_label.startswith("location.") or sink_label in {"location=", "window.open()"}

    @staticmethod
    def _postmessage_origin_checked(info: dict, env: dict) -> bool:
        """Whether every path to this sink passed an exact origin guard for the flow's event."""
        if info.get("label") != "postmessage":
            return False
        token = info.get("event_token")
        return isinstance(token, int) and (_ORIGIN_CHECKED_KEY, token) in env

    @staticmethod
    def _postmessage_event_source(registration: dict) -> dict[str, Any]:
        """The MessageEvent a registered handler receives; `event_token` identifies the event so
        an origin guard on it can be related to the flows its data reaches."""
        return {
            "label": "postmessage",
            "line": _line_of(registration),
            "step": "message event data",
            "event_token": id(registration),
            _MESSAGE_EVENT_KEY: id(registration),
        }

    def _message_origin_token(self, node: Any, scope: _Scope, env: dict) -> int | None:
        """Event token when `node` is exactly a message event's own `origin` (`e.origin` on the
        event object or an exact alias of it, or a binding that holds that property unmodified,
        e.g. `const {origin} = e`). An `origin` read from anything else -- the payload
        (`e.data.origin`, `msg.origin`, a parsed or destructured payload field), another object --
        is data the sender chose and proves nothing about the sender."""
        if not isinstance(node, dict):
            return None
        value: Any = None
        if node.get("type") == "MemberExpression":
            owner = node.get("object") or {}
            if self._static_member_name(node) != "origin" or owner.get("type") != "Identifier":
                return None
            # A plain binding lookup: re-evaluating an arbitrary owner expression could repeat
            # its side effects (calls, getters) inside a branch test.
            value = env.get(self._binding(owner.get("name", ""), scope))
            marker = _MESSAGE_EVENT_KEY
        elif node.get("type") == "Identifier":
            value = env.get(self._binding(node.get("name", ""), scope))
            if not isinstance(value, dict) or value.get("step") not in {
                ".origin",
                "destructure origin",
            }:
                return None
            marker = _MESSAGE_ORIGIN_KEY
        else:
            return None
        if not isinstance(value, dict) or value.get("label") != "postmessage":
            return None
        token = value.get("event_token")
        if not isinstance(token, int) or value.get(marker) != token:
            return None
        return token

    def _trusted_origin_value(self, node: Any, scope: _Scope, env: dict) -> bool:
        """An exact serialized origin literal (`https://a.example`) or the page's own origin."""
        known, value = self._const_value(node, scope, env)
        if known:
            return isinstance(value, str) and _TRUSTED_ORIGIN_RE.fullmatch(value) is not None
        if not isinstance(node, dict) or self._static_member_name(node) != "origin":
            return False
        owner = node.get("object") or {}
        if self._is_global_location_expr(owner, scope, env):
            return True
        owner_name = owner.get("name") if owner.get("type") == "Identifier" else None
        return bool(
            owner_name in _BROWSER_GLOBAL_IDENTIFIERS
            and self._global_identifier(str(owner_name), scope)
            and not self._direct_eval_shadows(str(owner_name), scope, env)
        )

    def _static_strings(self, node: Any, scope: _Scope, env: dict) -> list[str] | None:
        """Exact string elements of an array literal of literals or of an exact array binding,
        computed without evaluating (and so without re-running) any element expression."""
        if isinstance(node, dict) and node.get("type") == "ArrayExpression":
            strings: list[str] = []
            for element in node.get("elements") or []:
                known, value = self._const_value(element, scope, env)
                if not known or not isinstance(value, str):
                    return None
                strings.append(value)
            return strings
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return None
        name = node.get("name") or ""
        resolved = scope.resolve(name) if name else None
        hoisted = self._static_string_arrays.get((resolved, name)) if resolved is not None else None
        if hoisted is not None:
            return sorted(hoisted)
        values = self._exact_iterable_values(node, scope, env, 0)
        if values is None:
            return None
        bound: list[str] = []
        for value in values:
            if not (
                isinstance(value, dict)
                and value.get("label") == _CONST_VALUE
                and isinstance(value.get("value"), str)
            ):
                return None
            bound.append(value["value"])
        return bound

    def _trusted_origin_list(self, node: Any, scope: _Scope, env: dict) -> bool:
        """A non-empty array (literal or exact array binding) of trusted origins only."""
        values = self._static_strings(node, scope, env)
        return bool(values) and all(
            _TRUSTED_ORIGIN_RE.fullmatch(value) is not None for value in values or ()
        )

    def _origin_allowlist_token(
        self,
        call: Any,
        method: str,
        scope: _Scope,
        env: dict,
    ) -> int | None:
        """Token for `[trusted, ...].<method>(e.origin)` (`includes` / `indexOf`)."""
        if not isinstance(call, dict) or call.get("type") != "CallExpression":
            return None
        callee = call.get("callee") or {}
        arguments = call.get("arguments") or []
        if self._static_member_name(callee) != method or not arguments:
            return None
        token = self._message_origin_token(arguments[0], scope, env)
        if token is None or not self._trusted_origin_list(callee.get("object"), scope, env):
            return None
        return token

    def _origin_guard_tokens(
        self,
        test: Any,
        scope: _Scope,
        env: dict,
        depth: int = 0,
    ) -> tuple[frozenset[int], frozenset[int]]:
        """Message-event tokens whose origin is proven to be exactly trusted when `test` is truthy
        and when it is falsy. Only exact equality / allowlist membership counts; prefix, suffix,
        substring, regex and helper-function checks are bypassable or unknown and prove nothing."""
        none: frozenset[int] = frozenset()
        if not isinstance(test, dict) or depth > 16:
            return none, none
        node_type = test.get("type")
        if node_type in {"ParenthesizedExpression", "ChainExpression"}:
            return self._origin_guard_tokens(test.get("expression"), scope, env, depth + 1)
        if node_type == "UnaryExpression" and test.get("operator") == "!":
            when_true, when_false = self._origin_guard_tokens(
                test.get("argument"), scope, env, depth + 1
            )
            return when_false, when_true
        if node_type == "LogicalExpression":
            left_true, left_false = self._origin_guard_tokens(
                test.get("left"), scope, env, depth + 1
            )
            right_true, right_false = self._origin_guard_tokens(
                test.get("right"), scope, env, depth + 1
            )
            if test.get("operator") == "&&":
                return left_true | right_true, left_false & right_false
            if test.get("operator") == "||":
                return left_true & right_true, left_false | right_false
            return none, none
        if node_type == "CallExpression":
            token = self._origin_allowlist_token(test, "includes", scope, env)
            return (frozenset({token}), none) if token is not None else (none, none)
        if node_type != "BinaryExpression":
            return none, none
        operator = test.get("operator")
        left = test.get("left")
        right = test.get("right")
        if operator in {"===", "==", "!==", "!="}:
            token = None
            if self._trusted_origin_value(right, scope, env):
                token = self._message_origin_token(left, scope, env)
            if token is None and self._trusted_origin_value(left, scope, env):
                token = self._message_origin_token(right, scope, env)
            if token is not None:
                checked = frozenset({token})
                return (checked, none) if operator in {"===", "=="} else (none, checked)
        # `[trusted].indexOf(e.origin)` compared with -1 / 0, in either operand order.
        flipped = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
        index_call, bound, relation = left, right, operator
        token = self._origin_allowlist_token(index_call, "indexOf", scope, env)
        if token is None:
            index_call, bound = right, left
            relation = flipped.get(str(operator), operator)
            token = self._origin_allowlist_token(index_call, "indexOf", scope, env)
        if token is None:
            return none, none
        known, number = self._const_value(bound, scope, env)
        if not known or isinstance(number, bool) or not isinstance(number, (int, float)):
            return none, none
        member = frozenset({token})
        if (relation in {"!==", "!="} and number == -1) or (
            (relation == ">" and number == -1) or (relation == ">=" and number == 0)
        ):
            return member, none
        if (relation in {"===", "=="} and number == -1) or (relation == "<" and number == 0):
            return none, member
        return none, none

    @staticmethod
    def _mark_origin_checked(env: dict, tokens: frozenset[int]) -> None:
        for token in tokens:
            # A constant marker value keeps re-checks idempotent across branch joins.
            env[(_ORIGIN_CHECKED_KEY, token)] = {"label": _CLEAN_VALUE, "line": 0}

    def _record(
        self,
        sink_node: dict,
        value_node: dict,
        attr: str,
        sink_label: str,
        info: dict,
        scope: _Scope,
        env: dict,
        *,
        sink_profile: _SinkProfile | None = None,
        nav_filtered: bool = False,
        current_document_url: bool = False,
    ) -> None:
        # `nav_filtered`: the caller already dropped same-origin-only location values for this
        # navigation / URL-property sink (`_nav_fp_safe`). Informational here; the import replay
        # needs it because the kind of an imported value is unknown until the modules are linked.
        # `current_document_url`: a URL-property sink receives the unmodified current document URL
        # (`_url_value_control`); it is reported like a navigation to that URL.
        # An eval() on this path whose code or effects are unresolved could rebind what the flow
        # uses. That is in-file ambiguity, not proven absence: the flow is surfaced as PROBABLE
        # with the eval assumption instead of being erased (TNT-05, WORKPLAN 2.1 P2/P4).
        eval_abstention = env.get(_STATIC_EVAL_ABSTAIN_KEY)
        eval_ambiguous = isinstance(eval_abstention, dict) and eval_abstention.get(
            "origin_node_id"
        ) != id(sink_node)
        assumptions: tuple[str, ...] = ()
        if eval_ambiguous and isinstance(eval_abstention, dict):
            reason = eval_abstention.get("reason")
            if isinstance(reason, str):
                self._eval_incomplete_reasons.add(reason)
            assumption = eval_abstention.get("assumption")
            if isinstance(assumption, str):
                assumptions = (assumption,)
        if info.get("label") in _STATE_LABELS:
            return
        source_assumptions = info.get("provenance_assumptions")
        if isinstance(source_assumptions, (list, tuple)):
            # A source identified only by its call shape (e.g. a router hook on a bundler module
            # value) carries its own assumption into every flow it reaches.
            assumptions = (
                *assumptions,
                *(item for item in source_assumptions if isinstance(item, str)),
            )
        if self._sanitizer_safe_for_sink(info, sink_label, attr):
            return
        sanitizer_possible = self._possible_sanitizer_for_sink(info, sink_label, attr)
        if sanitizer_possible is not None:
            assumptions = (*assumptions, _SANITIZE_METHOD_ASSUMPTION)
        module_eval_reason = info.get(_MODULE_STATE_EVAL_REASON_KEY)
        if isinstance(module_eval_reason, str):
            self._eval_incomplete_reasons.add(module_eval_reason)
        current_conditions = self._current_conditions(env)
        if self._conditions_conflict(self._info_conditions(info), current_conditions):
            return
        tainted_src = self._tainted_source_str(value_node, scope, env)
        key = (_line_of(sink_node), sink_label, attr, tainted_src[:48])
        superseded_index: int | None = None
        if key in self._seen:
            superseded_index = self._eval_ambiguous_findings.get(key)
            if eval_ambiguous or superseded_index is None:
                return
        finding = self._emit(
            sink_node, attr, sink_label, info, tainted_src,
            current_document_navigation=current_document_url
            or (
                info.get("label") == "location"
                and not info.get("router_location")
                and self._is_navigation_sink(sink_label)
                and self._is_current_document_url(value_node, scope, env)
            ),
            ambiguous=eval_ambiguous,
            provenance_assumptions=assumptions,
            sink_profile=sink_profile,
            origin_checked=self._postmessage_origin_checked(info, env),
            approximate_context=self._approx > 0,
            sanitizer_possible=sanitizer_possible,
        )
        if superseded_index is not None:
            # A context free of eval ambiguity (e.g. the dormant entry analysis of the same
            # function) re-derives this exact flow; its own verdict supersedes the ambiguous one,
            # exactly as when the ambiguous record was not emitted at all.
            del self._eval_ambiguous_findings[key]
            self._findings[superseded_index] = finding
            return
        self._seen.add(key)
        if eval_ambiguous:
            self._eval_ambiguous_findings[key] = len(self._findings)
        self._findings.append(finding)

    def _tainted_source_str(self, node: Any, scope: _Scope, env: dict, depth: int = 0) -> str:
        if not isinstance(node, dict) or depth > 20:
            return _expr_source(node)
        t = node.get("type")
        if t == "TemplateLiteral":
            # DQ-T03: mirror _combine_concat_taint -- show the attacker-controllable (nav-unsafe)
            # operand, not the first tainted one, so an open-redirect finding's displayed value is
            # location.hash (the real source), not a same-origin location.pathname.
            tainted = [
                e
                for e in (node.get("expressions") or [])
                if self._eval(e, scope, env, 0) is not None
            ]
            for e in tainted:
                if not _nav_fp_safe(self._eval(e, scope, env, 0)):
                    return self._tainted_source_str(e, scope, env, depth + 1)
            if tainted:
                return self._tainted_source_str(tainted[0], scope, env, depth + 1)
        elif t == "BinaryExpression" and node.get("operator") == "+":
            parts: list = []
            _flatten_concat(node, parts)
            tainted = [
                p for p in parts if isinstance(p, dict) and self._eval(p, scope, env, 0) is not None
            ]
            for p in tainted:
                if not _nav_fp_safe(self._eval(p, scope, env, 0)):
                    return self._tainted_source_str(p, scope, env, depth + 1)
            if tainted:
                return self._tainted_source_str(tainted[0], scope, env, depth + 1)
        elif t == "CallExpression":
            for a in node.get("arguments", []) or []:
                if self._eval(a, scope, env, 0) is not None:
                    return self._tainted_source_str(a, scope, env, depth + 1)
        return _expr_source(node)

    def _emit(
        self, sink_node: dict, attr: str, sink_label: str, info: dict, sink_source: str,
        *, current_document_navigation: bool = False,
        ambiguous: bool = False,
        provenance_assumptions: tuple[str, ...] = (),
        sink_profile: _SinkProfile | None = None,
        origin_checked: bool = False,
        approximate_context: bool = False,
        source_module: str = "",
        module_link: str = "",
        sanitizer_possible: Mapping[str, Any] | None = None,
    ) -> RuleResult:
        # `approximate_context`: the sink was reached inside a construct the evaluator only
        # approximates (see `_approx`). `source_module` / `module_link` are set only for a flow
        # whose source is read in another ES module (`cross_module_flow`).
        label = info.get("label", "dom_input")
        sev, conf, human = _SOURCE_SEVERITY.get(
            label, (Severity.MEDIUM, Confidence.MEDIUM, "tainted input")
        )
        assumptions = tuple(
            dict.fromkeys(
                (
                    *provenance_assumptions,
                    *(sink_profile.assumptions if sink_profile is not None else ()),
                )
            )
        )
        if sink_profile is not None:
            sev = _cap_severity(sev, sink_profile.severity_cap)
            conf = _cap_confidence(conf, sink_profile.confidence_cap)
        if assumptions:
            conf = _cap_confidence(conf, Confidence.MEDIUM)
        if origin_checked:
            # TNT-06: the handler verified event.origin against an exact trusted origin before
            # this sink, so exploitation needs control of that origin's content.
            conf = Confidence.LOW
        possibly_sanitized = _SANITIZE_METHOD_ASSUMPTION in assumptions
        if possibly_sanitized:
            # R3-08: an unidentified `.sanitize()` (most likely DOMPurify) is on the path.
            conf = _cap_confidence(conf, Confidence.LOW)
        navigation = self._is_navigation_sink(sink_label)
        if current_document_navigation:
            sev = Severity.INFO
        src_line = info.get("line", 0)
        sink_line = _line_of(sink_node)
        # DQ-C03 / INV-05: `confirmed` asserts a soundly reachable straight-line def-use chain. If
        # the flow traversed a construct the evaluator only approximates -- a loop body
        # (self._approx) or a conditional cross-branch merge (info["approx"]) -- it is downgraded to
        # `probable`. A flow that depends on an assumption about unresolved in-file code (an
        # eval() on its path, a framework factory identified only by its call shape, a sink whose
        # danger depends on the runtime element or library) is never `confirmed` either.
        # fp_annotate/reporters/chain_view treat only `confirmed` flows as proven.
        approximate = (
            approximate_context
            or bool(info.get("approx"))
            or ambiguous
            or bool(assumptions)
            or (sink_profile is not None and sink_profile.probable)
        )
        confirmed = not approximate
        verdict = "CONFIRMED" if confirmed else "PROBABLE"
        path = [
            f"source: {human} ({info.get('step', 'input')}) @L{src_line}"
            + (f" in {source_module}" if source_module else ""),
            *((module_link,) if module_link else ()),
            f"tainted value `{sink_source}`",
            f"sink: {sink_label}" + (f" ['{attr}' attribute]" if attr else "") + f" @L{sink_line}",
        ]
        desc = (
            f"{verdict} dataflow: {human} flows into sink {sink_label}"
            + (f" ('{attr}' attribute)" if attr else "")
            + f" via `{sink_source}`. Chain: "
            + " -> ".join(path)
        )
        desc += (
            ". The destination is the unmodified current document URL; this flow alone "
            "does not establish an injection or open-redirect vulnerability."
            if current_document_navigation
            else ". Static flow evidence does not establish runtime execution or exploitability."
        )
        if source_module:
            desc += (
                " The source is read in another module; the link follows a relative named "
                "import that resolves to exactly one analyzed file."
            )
        for assumption in assumptions:
            note = _PROVENANCE_ASSUMPTION_NOTES.get(assumption)
            if note:
                desc += f" Assumption: {note}."
        if sink_profile is not None and sink_profile.note:
            desc += f" {sink_profile.note}"
        if origin_checked:
            desc += (
                " The message handler compares event.origin with an exact trusted origin before "
                "this sink; exploitation requires content control of that origin."
            )
        tags = [
            "taint_flow",
            "dataflow_navigation" if navigation else "dataflow_xss",
            f"source:{label}",
        ]
        extra_metadata: dict[str, Any] = {}
        if assumptions:
            tags.append("provenance-assumed")
            extra_metadata["provenance_assumptions"] = list(assumptions)
        if origin_checked:
            extra_metadata["origin_checked"] = True
        if possibly_sanitized:
            tags.append(_SANITIZER_POSSIBLE_TAG)
            extra_metadata[_SANITIZER_POSSIBLE_KEY] = {
                "call": str((sanitizer_possible or {}).get("call") or ""),
                "reason": str(
                    (sanitizer_possible or {}).get("reason")
                    or "a bundler module's `.sanitize()` whose identity is not established"
                ),
            }
        if sink_profile is not None:
            extra_metadata.update(dict(sink_profile.metadata))
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=sev,
            confidence=conf,
            title=f"Taint flow: {human} -> {sink_label}",
            description=desc,
            extracted_value=f"{human} -> {sink_label}",
            value_type="taint_flow",
            line=sink_line,
            column=((sink_node.get("loc") or {}).get("start") or {}).get("column", 0),
            ast_node_type="",
            tags=tags,
            metadata={
                "flow_path": path,
                "source_kind": label,
                "source_line": src_line,
                "sink_line": sink_line,
                "sink": sink_label,
                "sink_attr": attr,
                "sink_source": sink_source,
                "confirmed": confirmed,
                "evidence": "confirmed" if confirmed else "probable",
                "proof_scope": "static_dataflow",
                "security_impact": "not_established" if current_document_navigation else "unverified",
                **({"navigation_target": "current_document_url"} if current_document_navigation else {}),
                **extra_metadata,
            },
        )


_ReplayT = TypeVar("_ReplayT", bound="_ModuleReplay")


class _ModuleReplay(TaintFlowDetector):
    """One more program-level run of an analyzed file, for its cross-module facts.

    A replay shares the read-only scope tables of the analysis it was forked from and starts from
    a fresh evaluation state, so it cannot change that analysis. It never produces findings:
    `_record` keeps the sinks reached by the module-import value this run follows, and leaves the
    file's own flows to the file's own analysis.
    """

    _sink_records: list[dict[str, Any]]
    _sink_record_index: dict[tuple[int, str, str, str], int]
    _eval_ambiguous_records: set[tuple[int, str, str, str]]
    _unnamed_sink_profile: bool

    @classmethod
    def fork(
        cls: type[_ReplayT],
        origin: TaintFlowDetector,
        program: _ModuleProgram,
        ast: dict,
        *,
        work_limit: int,
        env_work_limit: int,
        follow: _ModuleImport | None = None,
    ) -> _ReplayT:
        """A replay of `origin`'s file; `follow` is the one import whose value it tracks."""
        replay = cls.__new__(cls)
        replay.__dict__.update(origin.__dict__)
        replay._work_cap_hit, replay._depth_cap_hit = program.prepass_caps
        replay._callable_property_names = dict(program.callable_property_names)
        replay._module_import_bindings = dict.fromkeys(origin._module_import_bindings)
        if follow is not None:
            replay._module_import_bindings[(0, follow.local)] = {
                "label": _MODULE_IMPORT_LABEL,
                "line": follow.line,
                "step": f"import {follow.imported}",
            }
        replay._reset_execution_state(ast, work_limit=work_limit, env_work_limit=env_work_limit)
        replay._sink_records = []
        replay._sink_record_index = {}
        replay._eval_ambiguous_records = set()
        replay._unnamed_sink_profile = False
        return replay

    def run(self, ast: dict) -> dict:
        """Run the module body; returns its final env."""
        program_env: dict = {}
        self._run_function(ast, 0, program_env, 0, effect_env=program_env)
        return program_env

    def run_entries(self, program_env: dict, entries: Sequence[dict]) -> None:
        """After `run`: the entries of `entries` (external entry points the module body never
        ran, in the order of the file's own analysis), from the completed module state."""
        stable_event_env = self._stable_event_env(program_env)
        self._enter_module_state(program_env)
        self._collect_direct_invocations = False
        for fnode in entries:
            if self._work > self._work_limit:
                break
            self._run_dormant_entry(fnode, stable_event_env)

    @property
    def bounded(self) -> bool:
        """Whether a budget or bound cut this run (its records are then approximate)."""
        return bool(
            self._work > self._work_limit
            or self._work_cap_hit
            or self._depth_cap_hit
            or self._exception_cap_hit
            or self._loop_cap_hit
            or self._recursion_hit
        )

    @property
    def sink_records(self) -> list[dict[str, Any]]:
        return [
            {key: value for key, value in record.items() if key != "eval_ambiguous"}
            for record in self._sink_records
        ]

    def _record(
        self,
        sink_node: dict,
        value_node: dict,
        attr: str,
        sink_label: str,
        info: dict,
        scope: _Scope,
        env: dict,
        *,
        sink_profile: _SinkProfile | None = None,
        nav_filtered: bool = False,
        current_document_url: bool = False,
    ) -> None:
        # `current_document_url` never holds for an imported value (it is not a location value).
        if info.get("label") != _MODULE_IMPORT_LABEL:
            return
        # From here on: `TaintFlowDetector._record` for a value whose kind is not known yet.
        eval_abstention = env.get(_STATIC_EVAL_ABSTAIN_KEY)
        eval_ambiguous = isinstance(eval_abstention, dict) and eval_abstention.get(
            "origin_node_id"
        ) != id(sink_node)
        assumptions: tuple[str, ...] = ()
        if eval_ambiguous and isinstance(eval_abstention, dict):
            reason = eval_abstention.get("reason")
            if isinstance(reason, str):
                self._eval_incomplete_reasons.add(reason)
            assumption = eval_abstention.get("assumption")
            if isinstance(assumption, str):
                assumptions = (assumption,)
        if self._sanitizer_safe_for_sink(info, sink_label, attr):
            return
        if self._possible_sanitizer_for_sink(info, sink_label, attr) is not None:
            assumptions = (*assumptions, _SANITIZE_METHOD_ASSUMPTION)
        if self._conditions_conflict(self._info_conditions(info), self._current_conditions(env)):
            return
        profile_name: str | None = None
        if sink_profile is not None:
            profile_name = next(
                (name for name, known in _SINK_PROFILE_NAMES.items() if known is sink_profile),
                None,
            )
            if profile_name is None:
                self._unnamed_sink_profile = True
                return
        tainted_src = self._tainted_source_str(value_node, scope, env)
        line, column = _position_of(sink_node)
        key = (line, sink_label, attr, tainted_src[:48])
        superseded = self._sink_record_index.get(key)
        if superseded is not None and (eval_ambiguous or key not in self._eval_ambiguous_records):
            return
        record = {
            "sink": sink_label,
            "sink_attr": attr,
            "sink_line": line,
            "sink_column": column,
            "sink_source": tainted_src,
            "member_path": [str(member) for member in info.get("member_path", ())],
            "string_coerced": bool(info.get("string_coerced")),
            "sanitizers": sorted(str(item) for item in info.get("sanitizers") or ()),
            "approximate": bool(self._approx > 0 or info.get("approx") or eval_ambiguous),
            "assumptions": list(assumptions),
            "nav_filtered": nav_filtered,
            "sink_profile": profile_name,
        }
        if (
            _is_url_value_sink(sink_label, attr) or sink_label == "$() selector"
        ) and _is_plain_read(value_node):
            # The sink receives the imported value itself: its kind (the current URL, a fragment,
            # the Location object) decides the verdict once the modules are linked, as it does in
            # one file (`cross_module_flow`).
            record["value_form"] = "whole"
        if superseded is not None:
            # A derivation free of eval ambiguity supersedes the ambiguous record of the same sink.
            self._eval_ambiguous_records.discard(key)
            self._sink_records[superseded] = record
            return
        self._sink_record_index[key] = len(self._sink_records)
        if eval_ambiguous:
            self._eval_ambiguous_records.add(key)
        self._sink_records.append(record)


class _ModuleColumnReplay(_ModuleReplay):
    """A replay that follows no import and remembers where each source value was read.

    The analysis keeps the line of a source read only; the column of the read node completes the
    source location of an exported value.
    """

    _POSITION_KEY = "source_position"

    def _eval(self, node: Any, scope: _Scope, env: dict, depth: int) -> dict | None:
        value = super()._eval(node, scope, env, depth)
        if (
            isinstance(value, dict)
            and self._POSITION_KEY not in value
            and value.get("label") in _SOURCE_SEVERITY
        ):
            position = _position_of(node)
            if position[0] > 0 and position[0] == value.get("line"):
                # The first node that yields the value on its own line is the source read.
                value[self._POSITION_KEY] = position
        return value

    def source_column(self, value: Any, kind: str, line: int) -> int | None:
        """Column of the source read behind `value`, when this run saw that same read."""
        if not isinstance(value, dict) or value.get("label") != kind:
            return None
        position = value.get(self._POSITION_KEY)
        if (
            isinstance(position, tuple)
            and len(position) == 2
            and position[0] == line
            and isinstance(position[1], int)
        ):
            return position[1]
        return None
