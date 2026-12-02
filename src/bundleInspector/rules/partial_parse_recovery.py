"""Detection on the recovered fragments of a partially parsed file (P4: degrade, never silence).

A partial parse (syntax errors, undecodable literals, conversion caps) makes the flag, client-route
and taint detectors abstain for the whole file, because their structural and data-flow lanes need a
complete program. This module finds the parts of such a file that DID parse - maximal runs of clean
top-level statements separated only by trivia - so the rule engine can analyse each run as a
complete program of its own: the file with every character outside the run blanked to a space and
every line terminator kept, which preserves each line, column and offset of the original file.

Soundness of a replay rests on the run being analysed alone: nothing outside it (other runs, text
that did not parse) can contribute a definition, a use or a kill. Shape lanes (flags, routes) need
nothing more. A data flow additionally needs the run to be ISOLATED (`data_flow_isolation`): it is
self-contained (`fragment_is_self_contained`: every identifier it does not declare is a platform
global and it calls nothing through the global object, so no code outside the run executes inside
one of its flows), and no code outside it may redefine a global it uses (another statement declaring
`function setTimeout() {}`, assigning `document.write = f`, or unparsed text naming it at all) - a
flow killed, sanitized or neutralized by code elsewhere is never reported. The flows of a run that
is not isolated are withheld; its statements that are isolated on their own are replayed together
(`isolated_statement_runs`, `combine_runs`). Replayed findings are published under the explicit
`partial_parse` assumption - tag `partial-parse`, metadata `analysis_assumptions` (distinct from the
endpoint Lane A `provenance-assumed` contract of 00_WORKPLAN 2.1 P3) - with confidence at most
MEDIUM, and data flows as `probable` one confidence level lower.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Final

from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_SOURCE_SHA256_METADATA_KEY,
    decode_js_string_literal,
)
from bundleInspector.parser.language import LanguageHint
from bundleInspector.parser.tree_sitter_backend import syntax_error_spans
from bundleInspector.storage.models import Confidence, Finding

PARTIAL_PARSE_ASSUMPTION: Final = "partial_parse"
PARTIAL_PARSE_TAG: Final = "partial-parse"
ASSUMPTIONS_METADATA_KEY: Final = "analysis_assumptions"
FRAGMENT_METADATA_KEY: Final = "partial_parse_fragment"
REPLAY_RULE_IDS: Final = ("flag-detector", "route-detector", "taint-flow-detector")
TAINT_RULE_ID: Final = "taint-flow-detector"
# At most this many fragment analyses per file, and at most this many characters of masked source
# across them (each replay reads a file-length masked source): the bound is disclosed when hit.
MAX_REPLAYS: Final = 32
MAX_MASKED_CHARACTERS: Final = 64_000_000

_MARKER_NODE_TYPES: Final = frozenset(
    {"TreeSitterUnknownNode", "TreeSitterMissingNode", "TreeSitterTruncatedNode"}
)
_LANGUAGE_HINTS: Final[dict[str, LanguageHint]] = {
    "javascript": "javascript",
    "jsx": "jsx",
    "typescript": "typescript",
    "tsx": "tsx",
}
_NOT_LINE_TERMINATOR: Final = re.compile("[^\r\n\u2028\u2029]")
_LINE_TERMINATORS: Final = "\r\n\u2028\u2029"

# Globals the platform provides. A run whose undeclared identifiers are all among them cannot call
# into code of another run by name. (Callbacks a platform API itself dispatches synchronously, e.g.
# `element.click()` running another script's listener, are the residual of the assumption.)
_PLATFORM_GLOBALS: Final = frozenset(
    {
        # ECMAScript
        "Array", "ArrayBuffer", "BigInt", "Boolean", "DataView", "Date", "Error", "EvalError",
        "Float32Array", "Float64Array", "Infinity", "Int16Array", "Int32Array", "Int8Array",
        "Intl", "JSON", "Map", "Math", "NaN", "Number", "Object", "Promise", "RangeError",
        "ReferenceError", "Reflect", "RegExp", "Set", "String", "Symbol", "SyntaxError",
        "TypeError", "URIError", "Uint16Array", "Uint32Array", "Uint8Array",
        "Uint8ClampedArray", "WeakMap", "WeakSet", "arguments", "decodeURI",
        "decodeURIComponent", "encodeURI", "encodeURIComponent", "escape", "isFinite", "isNaN",
        "parseFloat", "parseInt", "undefined", "unescape",
        # Web platform
        "AbortController", "Audio", "Blob", "BroadcastChannel", "CustomEvent", "DOMParser",
        "Document", "Element", "Event", "EventSource", "File", "FileReader", "FormData",
        "HTMLElement", "Headers", "Image", "Location", "MessageChannel", "Node", "Option",
        "Request", "Response", "TextDecoder", "TextEncoder", "URL", "URLSearchParams",
        "WebSocket", "Window", "Worker", "XMLHttpRequest", "addEventListener", "alert", "atob",
        "btoa", "caches", "clearInterval", "clearTimeout", "close", "confirm", "console",
        "crypto", "document", "fetch", "frames", "getComputedStyle", "globalThis", "history",
        "indexedDB", "localStorage", "location", "matchMedia", "name", "navigator", "open",
        "opener", "origin", "parent", "performance", "postMessage", "prompt",
        "queueMicrotask", "removeEventListener", "requestAnimationFrame", "screen", "self",
        "sessionStorage", "setInterval", "setTimeout", "structuredClone", "top", "window",
    }
)
# Calling through one of these reaches whatever other code stored on the global object.
_GLOBAL_OBJECT_ALIASES: Final = frozenset(
    {"window", "self", "globalThis", "top", "parent", "frames"}
)
_FUNCTION_TYPES: Final = frozenset(
    {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
)
# Type annotations are not runtime code (tree-sitter projects them as TSTypeMetadata).
_TYPE_ONLY_TYPES: Final = frozenset({"TSTypeMetadata"})
_MEMBER_TYPES: Final = frozenset({"MemberExpression", "OptionalMemberExpression"})
_WRAPPER_TYPES: Final = frozenset(
    {
        "ChainExpression",
        "ParenthesizedExpression",
        "TSAsExpression",
        "TSNonNullExpression",
        "TSSatisfiesExpression",
    }
)
_CALL_TYPES: Final = frozenset({"CallExpression", "OptionalCallExpression"})
# (owner, method) of the calls that define or replace members of their first argument.
_DEFINING_CALLS: Final = frozenset(
    {
        ("Object", "assign"),
        ("Object", "defineProperties"),
        ("Object", "defineProperty"),
        ("Object", "setPrototypeOf"),
        ("Reflect", "defineProperty"),
        ("Reflect", "deleteProperty"),
        ("Reflect", "set"),
        ("Reflect", "setPrototypeOf"),
    }
)
_ACCESSOR_DEFINERS: Final = frozenset({"__defineGetter__", "__defineSetter__"})
# A path element standing for any member (a computed key, or the whole global object).
_WILDCARD: Final = "*"
_WORD: Final = re.compile(r"[\w$]+")
_UNICODE_ESCAPE: Final = re.compile(r"\\u\{([0-9A-Fa-f]{1,6})\}|\\u([0-9A-Fa-f]{4})")


@dataclass(frozen=True)
class RecoveredFragment:
    """A replay item (code point offsets, 1-based lines).

    One maximal run of clean top-level statements, or the runs of one fragment replayed together
    (``combine_runs``): the text in ``gaps`` between them is masked as well.
    """

    start: int
    end: int
    start_line: int
    end_line: int
    statements: tuple[tuple[int, int, int, int], ...]  # (start, end, start_line, end_line)
    gaps: tuple[tuple[int, int], ...] = ()


@dataclass
class FragmentPlan:
    """The recovered fragments of one partial AST and the census of what was not recovered."""

    fragments: list[RecoveredFragment] = field(default_factory=list)
    language: LanguageHint | None = None
    statements: int = 0
    unclean_statements: int = 0
    unparsed_regions: int = 0
    reason: str | None = None
    # Every clean statement (bounds, node) and the spans of non-trivia text no clean statement
    # covers (unclean statements, unparsed regions): what `data_flow_isolation` checks against.
    clean_statements: list[tuple[tuple[int, int, int, int], Any]] = field(
        default_factory=list, repr=False
    )
    uncovered_spans: list[tuple[int, int]] = field(default_factory=list, repr=False)
    source: str = field(default="", repr=False)
    outside_effects: (
        tuple[list[tuple[tuple[int, int, int, int], frozenset[tuple[str, ...]]]], frozenset[str]]
        | None
    ) = field(default=None, repr=False)


def plan_recovered_fragments(ast: Any, source: str) -> FragmentPlan:
    """Fragments of a partial ``ast`` of exactly ``source``; else an empty plan with a reason."""
    if not isinstance(ast, dict) or ast.get("type") != "Program" or not isinstance(source, str):
        return FragmentPlan(reason="no_program")
    if not ast.get("partial"):
        return FragmentPlan(reason="complete_parse")
    if ast.get("regex_fallback"):
        return FragmentPlan(reason="regex_fallback")
    seal = ast.get(AST_SOURCE_SHA256_METADATA_KEY)
    coordinates = ast.get(AST_SOURCE_COORDINATE_METADATA_KEY)
    if (
        seal != hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()
        or not isinstance(coordinates, dict)
        or coordinates.get("coordinate_space") != "unicode_code_point"
    ):
        # The statement ranges must be code point offsets into exactly this text.
        return FragmentPlan(reason="unsealed_coordinates")
    language = _LANGUAGE_HINTS.get(str(ast.get("source_language") or ""))
    error_spans: tuple[tuple[int, int], ...] = ()
    if ast.get("parser_capability") == "tree_sitter_structural":
        if language is None:
            return FragmentPlan(reason="unknown_grammar")
        located = syntax_error_spans(source, language_hint=language)
        if located is None:
            return FragmentPlan(language=language, reason="error_spans_unavailable")
        error_spans = located
    body = ast.get("body")
    if not isinstance(body, list):
        return FragmentPlan(language=language, reason="no_program")

    plan = FragmentPlan(language=language)
    run: list[tuple[int, int, int, int]] = []
    previous_end = 0
    for statement in body:
        plan.statements += 1
        bounds = _statement_bounds(statement, len(source))
        if bounds is None or bounds[0] < previous_end:
            plan.unclean_statements += 1
            _close_run(plan, run)
            run = []
            continue
        start, end, start_line, end_line = bounds
        if not _is_trivia(source[previous_end:start]):
            plan.unparsed_regions += 1
            _close_run(plan, run)
            run = []
        previous_end = end
        if _overlaps(start, end, error_spans) or not _statement_is_clean(statement):
            plan.unclean_statements += 1
            _close_run(plan, run)
            run = []
            continue
        run.append(bounds)
        plan.clean_statements.append((bounds, statement))
    _close_run(plan, run)
    if not _is_trivia(source[previous_end:]):
        plan.unparsed_regions += 1
    covered = 0
    gaps: list[tuple[int, int]] = []
    for (start, end, _start_line, _end_line), _node in plan.clean_statements:
        if start > covered:
            gaps.append((covered, start))
        covered = max(covered, end)
    if covered < len(source):
        gaps.append((covered, len(source)))
    plan.uncovered_spans = [
        (start, end) for start, end in gaps if not _is_trivia(source[start:end])
    ]
    plan.source = source
    return plan


def masked_source(
    source: str,
    start: int,
    end: int,
    gaps: tuple[tuple[int, int], ...] = (),
) -> str:
    """``source`` blanked outside ``[start, end)`` and inside each gap, line terminators kept."""
    pieces = [_NOT_LINE_TERMINATOR.sub(" ", source[:start])]
    cursor = start
    for gap_start, gap_end in gaps:
        pieces.append(source[cursor:gap_start])
        pieces.append(_NOT_LINE_TERMINATOR.sub(" ", source[gap_start:gap_end]))
        cursor = gap_end
    pieces.append(source[cursor:end])
    pieces.append(_NOT_LINE_TERMINATOR.sub(" ", source[end:]))
    return "".join(pieces)


def combine_runs(runs: list[RecoveredFragment]) -> RecoveredFragment:
    """One replay item for several runs of one fragment; the text between the runs is masked.

    Every statement of every run is isolated on its own, so their union is isolated as well and
    yields the flows the runs yield one by one, in one replay instead of one per run.
    """
    return RecoveredFragment(
        start=runs[0].start,
        end=runs[-1].end,
        start_line=runs[0].start_line,
        end_line=runs[-1].end_line,
        statements=tuple(bounds for run in runs for bounds in run.statements),
        gaps=tuple(
            (left.end, right.start) for left, right in zip(runs, runs[1:], strict=False)
        ),
    )


def flow_within_runs(finding: Finding, runs: list[RecoveredFragment]) -> bool:
    """Whether every line a data-flow finding names (evidence, source, sink) lies in ``runs``."""
    lines = {finding.evidence.line}
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    for key in ("source_line", "sink_line"):
        value = metadata.get(key)
        if type(value) is int:
            lines.add(value)
    spans = [
        (start_line, end_line)
        for run in runs
        for _start, _end, start_line, end_line in run.statements
    ]
    return all(any(first <= line <= last for first, last in spans) for line in lines)


def split_runs(fragment: RecoveredFragment) -> list[RecoveredFragment]:
    """The runs a combined replay item was made of (the item itself when it has no gap)."""
    if not fragment.gaps:
        return [fragment]
    gap_starts = {start for start, _end in fragment.gaps}
    runs: list[RecoveredFragment] = []
    run: list[tuple[int, int, int, int]] = []
    for bounds in fragment.statements:
        run.append(bounds)
        if bounds[1] in gap_starts:
            runs.append(_run_fragment(run))
            run = []
    if run:
        runs.append(_run_fragment(run))
    return runs


def reparse_matches(program: Any, fragment: RecoveredFragment) -> bool:
    """Whether a reparse holds exactly the item's statements (masking merged none of them)."""
    body = program.get("body") if isinstance(program, dict) else None
    if not isinstance(body, list) or len(body) != len(fragment.statements):
        return False
    for node, bounds in zip(body, fragment.statements, strict=False):
        span = node.get("range") if isinstance(node, dict) else None
        if not isinstance(span, (list, tuple)) or len(span) != 2:
            return False
        if (span[0], span[1]) != (bounds[0], bounds[1]):
            return False
    return True


def fragment_is_self_contained(program: Any) -> bool:
    """True when no code outside this complete fragment program can run inside one of its flows.

    Every identifier the program reads, writes or calls without declaring it must be a platform
    global; it must not call through the global object (``window.f()``, top-level ``this.f()``),
    use ``with``, or reach a module import (its implementation is outside the fragment).
    """
    free_names = _free_identifiers(program)
    return free_names is not None and free_names <= _PLATFORM_GLOBALS


def data_flow_isolation(
    plan: FragmentPlan,
    fragment: RecoveredFragment,
    program: Any,
) -> str | None:
    """None when no code outside ``fragment`` can change a data flow of ``program`` (its reparse).

    Otherwise the reason its data flows must not be replayed:

    * ``data_flow_not_self_contained``: the fragment itself reaches outside code
      (``fragment_is_self_contained``);
    * ``data_flow_redefined_outside``: code outside the fragment may redefine a global it uses -
      another clean statement declares or assigns it, or assigns / defines a member path related to
      one the fragment uses (``function setTimeout() {}``, ``document.write = f``,
      ``window.fetch = f``, ``Object.defineProperty(document, ...)``), or non-trivia text that no
      clean statement covers (an unparsed region, a statement that did not parse cleanly) names it
      at all. The analysis of the complete program sees such a redefinition; the fragment alone
      would not.
    """
    free_names = _free_identifiers(program)
    if free_names is None or not free_names <= _PLATFORM_GLOBALS:
        return "data_flow_not_self_contained"
    used = _global_uses(program, free_names)
    if not used:
        return None
    writes, uncovered = _outside_effects(plan)
    roots = {path[0] for path in used if path[0] != _WILDCARD} | set(free_names)
    if roots & uncovered or ((_WILDCARD,) in used and uncovered):
        return "data_flow_redefined_outside"
    inside = set(fragment.statements)
    for bounds, written_paths in writes:
        if bounds in inside:
            continue
        for written in written_paths:
            if any(_paths_related(written, path) for path in used):
                return "data_flow_redefined_outside"
    return None


def isolated_statement_runs(
    plan: FragmentPlan,
    fragment: RecoveredFragment,
) -> tuple[list[RecoveredFragment], dict[str, int]]:
    """Maximal runs of consecutive statements of ``fragment`` that are each isolated on their own.

    A run of individually isolated statements is isolated as a whole: its free names are a subset
    of theirs, and no statement outside the run writes a global one of them uses (each was checked
    against every other statement). So each run is one data-flow replay. The statements that are
    not isolated are counted by reason (from the plan's own statement nodes, without a reparse).
    """
    nodes = dict(plan.clean_statements)
    runs: list[RecoveredFragment] = []
    skipped: dict[str, int] = {}
    run: list[tuple[int, int, int, int]] = []
    for bounds in fragment.statements:
        node = nodes.get(bounds)
        reason = (
            data_flow_isolation(
                plan,
                RecoveredFragment(
                    start=bounds[0],
                    end=bounds[1],
                    start_line=bounds[2],
                    end_line=bounds[3],
                    statements=(bounds,),
                ),
                {"type": "Program", "body": [node]},
            )
            if node is not None
            else "data_flow_not_self_contained"
        )
        if reason is None:
            run.append(bounds)
            continue
        skipped[reason] = skipped.get(reason, 0) + 1
        if run:
            runs.append(_run_fragment(run))
            run = []
    if run:
        runs.append(_run_fragment(run))
    return runs, skipped


def mark_replayed_finding(
    finding: Finding,
    fragment: RecoveredFragment,
    *,
    data_flow: bool,
) -> None:
    """Publish a replayed finding under the explicit ``partial_parse`` assumption."""
    if PARTIAL_PARSE_TAG not in finding.tags:
        finding.tags = [*finding.tags, PARTIAL_PARSE_TAG]
    metadata = dict(finding.metadata or {})
    existing = metadata.get(ASSUMPTIONS_METADATA_KEY)
    assumptions = (
        [item for item in existing if isinstance(item, str)] if isinstance(existing, list) else []
    )
    if PARTIAL_PARSE_ASSUMPTION not in assumptions:
        assumptions.append(PARTIAL_PARSE_ASSUMPTION)
    metadata[ASSUMPTIONS_METADATA_KEY] = assumptions
    start_line, end_line = fragment.start_line, fragment.end_line
    for run in split_runs(fragment):
        if run.start_line <= finding.evidence.line <= run.end_line:
            start_line, end_line = run.start_line, run.end_line
            break
    metadata[FRAGMENT_METADATA_KEY] = {"start_line": start_line, "end_line": end_line}
    confidence = finding.confidence
    if data_flow:
        metadata["confirmed"] = False
        metadata["evidence"] = "probable"
        confidence = _lower_confidence(confidence)
    if confidence == Confidence.HIGH:
        confidence = Confidence.MEDIUM
    finding.metadata = metadata
    finding.confidence = confidence


def replay_language_hint(ast: Any) -> LanguageHint | None:
    """The file's grammar: the structural backend's, else the legacy (None) path."""
    if isinstance(ast, dict) and ast.get("parser_capability") == "tree_sitter_structural":
        return _LANGUAGE_HINTS.get(str(ast.get("source_language") or ""))
    return None


def _lower_confidence(confidence: Confidence) -> Confidence:
    if confidence == Confidence.HIGH:
        return Confidence.MEDIUM
    return Confidence.LOW


def _close_run(plan: FragmentPlan, run: list[tuple[int, int, int, int]]) -> None:
    if run:
        plan.fragments.append(_run_fragment(run))


def _run_fragment(run: list[tuple[int, int, int, int]]) -> RecoveredFragment:
    return RecoveredFragment(
        start=run[0][0],
        end=run[-1][1],
        start_line=run[0][2],
        end_line=run[-1][3],
        statements=tuple(run),
    )


def _statement_bounds(statement: Any, length: int) -> tuple[int, int, int, int] | None:
    if not isinstance(statement, dict):
        return None
    span = statement.get("range")
    loc = statement.get("loc")
    if (
        not isinstance(span, (list, tuple))
        or len(span) != 2
        or not all(type(offset) is int for offset in span)
        or not 0 <= span[0] <= span[1] <= length
        or not isinstance(loc, dict)
    ):
        return None
    start_line = (loc.get("start") or {}).get("line")
    end_line = (loc.get("end") or {}).get("line")
    if type(start_line) is not int or type(end_line) is not int or start_line < 1:
        return None
    return span[0], span[1], start_line, max(start_line, end_line)


def _overlaps(start: int, end: int, spans: tuple[tuple[int, int], ...]) -> bool:
    # A zero-width MISSING span at the statement's edge belongs to it as well.
    return any(span_start <= end and start <= span_end for span_start, span_end in spans)


def _statement_is_clean(statement: dict[str, Any]) -> bool:
    """No recovery/cap node and every string literal decodable in the statement's subtree."""
    for node in _iter_nodes(statement):
        node_type = node.get("type")
        if node_type in _MARKER_NODE_TYPES:
            return False
        if node_type == "Literal":
            raw = node.get("raw")
            if (
                isinstance(raw, str)
                and raw[:1] in {"'", '"'}
                and isinstance(node.get("value"), str)
            ):
                decoded = decode_js_string_literal(raw)
                if not decoded.complete or not decoded.valid:
                    return False
    return True


def _iter_nodes(root: Any) -> Iterator[dict[str, Any]]:
    pending = [root]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, dict):
            if isinstance(current.get("type"), str):
                yield current
            for key, value in current.items():
                if key not in {"loc", "range"} and isinstance(value, (dict, list)):
                    pending.append(value)


def _is_trivia(text: str) -> bool:
    """Only ECMAScript whitespace, line terminators and comments."""
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if (
            char in "\t\v\f \ufeff\xa0"
            or char in _LINE_TERMINATORS
            or unicodedata.category(char) == "Zs"
        ):
            index += 1
            continue
        if text.startswith("//", index):
            index += 2
            while index < length and text[index] not in _LINE_TERMINATORS:
                index += 1
            continue
        if text.startswith("/*", index):
            close = text.find("*/", index + 2)
            if close < 0:
                return False
            index = close + 2
            continue
        return False
    return True


# ------------------------------------------------------------------ fragment scope analysis


def _free_identifiers(program: Any) -> frozenset[str] | None:
    """Names a complete program reads/writes/calls without declaring them; None if undecidable."""
    if not isinstance(program, dict) or program.get("type") != "Program":
        return None
    free: set[str] = set()
    # (node, scope chain, inside a non-arrow function)
    stack: list[tuple[Any, tuple[frozenset[str], ...], bool]] = [
        (program, (), False)
    ]
    while stack:
        node, scopes, in_function = stack.pop()
        if isinstance(node, list):
            stack.extend((item, scopes, in_function) for item in node)
            continue
        if not isinstance(node, dict):
            continue
        node_type = node.get("type")
        if not isinstance(node_type, str) or node_type in _TYPE_ONLY_TYPES:
            continue
        if node_type in {"WithStatement", "ImportDeclaration", "ImportExpression", "Import"}:
            return None
        if node_type in {
            "CallExpression",
            "OptionalCallExpression",
            "NewExpression",
            "TaggedTemplateExpression",
        }:
            callee = (
                node.get("callee") if node_type != "TaggedTemplateExpression" else node.get("tag")
            )
            if _calls_through_global_object(callee, in_function=in_function):
                return None
        if node_type == "Identifier":
            name = node.get("name")
            if isinstance(name, str) and not any(name in scope for scope in scopes):
                free.add(name)
            continue
        if node_type in {"JSXOpeningElement", "JSXClosingElement"}:
            component = _jsx_component_root(node.get("name"))
            if component is not None and not any(component in scope for scope in scopes):
                free.add(component)
            stack.extend(
                (attribute, scopes, in_function) for attribute in node.get("attributes") or ()
            )
            continue
        if node_type == "Program":
            stack.append((node.get("body"), (*scopes, _declared_in_body(node.get("body"))), False))
            continue
        if node_type in _FUNCTION_TYPES:
            declared = _function_scope_names(node)
            inner = (*scopes, declared)
            body_in_function = in_function if node_type == "ArrowFunctionExpression" else True
            for param in node.get("params") or ():
                stack.extend(
                    (expression, inner, body_in_function)
                    for expression in _pattern_expressions(param)
                )
            stack.append((node.get("body"), inner, body_in_function))
            continue
        if node_type in {"ClassDeclaration", "ClassExpression"}:
            class_id = node.get("id")
            class_scope = (
                frozenset({class_id["name"]})
                if isinstance(class_id, dict) and isinstance(class_id.get("name"), str)
                else frozenset()
            )
            stack.append((node.get("superClass"), scopes, in_function))
            stack.append((node.get("body"), (*scopes, class_scope), in_function))
            continue
        if node_type in {"BlockStatement", "StaticBlock"}:
            block_scope = _declared_in_block(node.get("body"))
            stack.append((node.get("body"), (*scopes, block_scope), in_function))
            continue
        if node_type == "SwitchStatement":
            stack.append((node.get("discriminant"), scopes, in_function))
            case_bodies = [
                consequent
                for case in node.get("cases") or ()
                if isinstance(case, dict)
                for consequent in case.get("consequent") or ()
            ]
            inner = (*scopes, _declared_in_block(case_bodies))
            for case in node.get("cases") or ():
                if isinstance(case, dict):
                    stack.append((case.get("test"), inner, in_function))
                    stack.append((case.get("consequent"), inner, in_function))
            continue
        if node_type in {"ForStatement", "ForInStatement", "ForOfStatement"}:
            head = node.get("init") if node_type == "ForStatement" else node.get("left")
            inner = (*scopes, _lexical_declaration_names(head))
            for key in ("init", "test", "update", "left", "right", "body"):
                child = node.get(key)
                if (
                    key in {"init", "left"}
                    and isinstance(child, dict)
                    and child.get("type") == "VariableDeclaration"
                ):
                    stack.extend(
                        (expression, inner, in_function)
                        for expression in _declaration_expressions(child)
                    )
                else:
                    stack.append((child, inner, in_function))
            continue
        if node_type == "CatchClause":
            names: set[str] = set()
            _pattern_names(node.get("param"), names)
            inner = (*scopes, frozenset(names))
            stack.extend(
                (expression, inner, in_function)
                for expression in _pattern_expressions(node.get("param"))
            )
            stack.append((node.get("body"), inner, in_function))
            continue
        if node_type == "VariableDeclaration":
            stack.extend(
                (expression, scopes, in_function) for expression in _declaration_expressions(node)
            )
            continue
        if node_type in {"MemberExpression", "OptionalMemberExpression"}:
            stack.append((node.get("object"), scopes, in_function))
            if node.get("computed"):
                stack.append((node.get("property"), scopes, in_function))
            continue
        if node_type in {"Property", "MethodDefinition", "PropertyDefinition"}:
            if node.get("computed"):
                stack.append((node.get("key"), scopes, in_function))
            stack.append((node.get("value"), scopes, in_function))
            continue
        if node_type in {"LabeledStatement", "BreakStatement", "ContinueStatement"}:
            stack.append((node.get("body"), scopes, in_function))
            continue
        if node_type in {
            "ExportNamedDeclaration",
            "ExportDefaultDeclaration",
            "ExportAllDeclaration",
        }:
            stack.append((node.get("declaration"), scopes, in_function))
            for specifier in node.get("specifiers") or ():
                if isinstance(specifier, dict):
                    stack.append((specifier.get("local"), scopes, in_function))
            if node.get("source") is not None:
                return None
            continue
        if node_type in {
            "MetaProperty",
            "JSXIdentifier",
            "JSXNamespacedName",
            "JSXMemberExpression",
        }:
            continue
        for key, value in node.items():
            if key not in {"loc", "range"} and isinstance(value, (dict, list)):
                stack.append((value, scopes, in_function))
    return frozenset(free)


def _calls_through_global_object(callee: Any, *, in_function: bool) -> bool:
    current = callee
    while isinstance(current, dict):
        current_type = current.get("type")
        if current_type in {"MemberExpression", "OptionalMemberExpression"}:
            current = current.get("object")
            continue
        if current_type in {"ChainExpression", "ParenthesizedExpression"}:
            current = current.get("expression")
            continue
        if current_type == "Identifier":
            return callee is not current and current.get("name") in _GLOBAL_OBJECT_ALIASES
        if current_type == "ThisExpression":
            return callee is not current and not in_function
        return False
    return False


def _jsx_component_root(name: Any) -> str | None:
    current = name
    while isinstance(current, dict) and current.get("type") == "JSXMemberExpression":
        current = current.get("object")
    if isinstance(current, dict) and current.get("type") == "JSXIdentifier":
        value = current.get("name")
        if isinstance(value, str) and value[:1].isupper():
            return value
    return None


def _declared_in_body(statements: Any) -> frozenset[str]:
    """Program/function body: hoisted `var` + function names, plus top-level lexical names."""
    names: set[str] = set()
    _collect_var_names(statements, names)
    names.update(_declared_in_block(statements))
    return frozenset(names)


def _declared_in_block(statements: Any) -> frozenset[str]:
    names: set[str] = set()
    for statement in statements if isinstance(statements, list) else ():
        target = statement
        if isinstance(target, dict) and target.get("type") in {
            "ExportNamedDeclaration",
            "ExportDefaultDeclaration",
        }:
            target = target.get("declaration")
        if not isinstance(target, dict):
            continue
        target_type = target.get("type")
        if target_type == "VariableDeclaration" and target.get("kind") in {"let", "const"}:
            for declarator in target.get("declarations") or ():
                if isinstance(declarator, dict):
                    _pattern_names(declarator.get("id"), names)
        elif target_type in {"FunctionDeclaration", "ClassDeclaration"}:
            identifier = target.get("id")
            if isinstance(identifier, dict) and isinstance(identifier.get("name"), str):
                names.add(identifier["name"])
    return frozenset(names)


def _function_scope_names(function: dict[str, Any]) -> frozenset[str]:
    names: set[str] = {"arguments"} if function.get("type") != "ArrowFunctionExpression" else set()
    for param in function.get("params") or ():
        _pattern_names(param, names)
    if function.get("type") == "FunctionExpression":
        identifier = function.get("id")
        if isinstance(identifier, dict) and isinstance(identifier.get("name"), str):
            names.add(identifier["name"])
    body = function.get("body")
    if isinstance(body, dict) and body.get("type") == "BlockStatement":
        _collect_var_names(body.get("body"), names)
    return frozenset(names)


def _collect_var_names(statements: Any, names: set[str]) -> None:
    """`var` declarations and top-level function declarations of one function body.

    A function declared inside a nested block stays block-scoped here (narrower than the sloppy
    mode Annex B rule), so a reference outside that block counts as undeclared - the conservative
    direction for `fragment_is_self_contained`.
    """
    for statement in statements if isinstance(statements, list) else ():
        if isinstance(statement, dict) and statement.get("type") == "FunctionDeclaration":
            identifier = statement.get("id")
            if isinstance(identifier, dict) and isinstance(identifier.get("name"), str):
                names.add(identifier["name"])
    pending = [statements]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
            continue
        if not isinstance(current, dict):
            continue
        current_type = current.get("type")
        if current_type in _FUNCTION_TYPES or current_type in {
            "ClassDeclaration",
            "ClassExpression",
        }:
            continue
        if current_type == "VariableDeclaration" and current.get("kind") == "var":
            for declarator in current.get("declarations") or ():
                if isinstance(declarator, dict):
                    _pattern_names(declarator.get("id"), names)
        for key, value in current.items():
            if key not in {"loc", "range"} and isinstance(value, (dict, list)):
                pending.append(value)


def _lexical_declaration_names(head: Any) -> frozenset[str]:
    names: set[str] = set()
    if (
        isinstance(head, dict)
        and head.get("type") == "VariableDeclaration"
        and head.get("kind") in {"let", "const"}
    ):
        for declarator in head.get("declarations") or ():
            if isinstance(declarator, dict):
                _pattern_names(declarator.get("id"), names)
    return frozenset(names)


def _declaration_expressions(declaration: dict[str, Any]) -> Iterator[Any]:
    for declarator in declaration.get("declarations") or ():
        if isinstance(declarator, dict):
            yield from _pattern_expressions(declarator.get("id"))
            yield declarator.get("init")


def _pattern_names(pattern: Any, names: set[str]) -> None:
    pending = [pattern]
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        current_type = current.get("type")
        if current_type == "Identifier":
            if isinstance(current.get("name"), str):
                names.add(current["name"])
        elif current_type == "ObjectPattern":
            for item in current.get("properties") or ():
                if isinstance(item, dict):
                    pending.append(
                        item.get("argument")
                        if item.get("type") == "RestElement"
                        else item.get("value")
                    )
        elif current_type == "ArrayPattern":
            pending.extend(item for item in current.get("elements") or () if item is not None)
        elif current_type == "AssignmentPattern":
            pending.append(current.get("left"))
        elif current_type == "RestElement":
            pending.append(current.get("argument"))


def _pattern_expressions(pattern: Any) -> Iterator[Any]:
    """Expressions evaluated by a binding pattern: defaults and computed keys (not its names)."""
    pending = [pattern]
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        current_type = current.get("type")
        if current_type == "ObjectPattern":
            for item in current.get("properties") or ():
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "RestElement":
                    pending.append(item.get("argument"))
                    continue
                if item.get("computed"):
                    yield item.get("key")
                pending.append(item.get("value"))
        elif current_type == "ArrayPattern":
            pending.extend(item for item in current.get("elements") or () if item is not None)
        elif current_type == "AssignmentPattern":
            pending.append(current.get("left"))
            yield current.get("right")
        elif current_type == "RestElement":
            pending.append(current.get("argument"))
        elif current_type not in {"Identifier", None}:
            # Any other target shape (a member expression in an assignment pattern) is evaluated.
            yield current


# ------------------------------------------------------------------ outside redefinitions


def _outside_effects(
    plan: FragmentPlan,
) -> tuple[list[tuple[tuple[int, int, int, int], frozenset[tuple[str, ...]]]], frozenset[str]]:
    """Per clean statement the global paths it may write, and every word of the uncovered text."""
    if plan.outside_effects is None:
        writes = [(bounds, _global_writes(node)) for bounds, node in plan.clean_statements]
        text = "".join(plan.source[start:end] for start, end in plan.uncovered_spans)
        words = frozenset(_WORD.findall(_UNICODE_ESCAPE.sub(_decode_unicode_escape, text)))
        plan.outside_effects = (writes, words)
    return plan.outside_effects


def _decode_unicode_escape(match: re.Match[str]) -> str:
    value = int(match.group(1) or match.group(2), 16)
    return chr(value) if value <= 0x10FFFF else match.group(0)


def _global_uses(program: Any, names: frozenset[str]) -> frozenset[tuple[str, ...]]:
    """Every global path ``program`` reads, calls or passes on.

    The maximal member paths rooted at one of the free ``names`` or at the global object, and each
    bare use of such a name (the bare global object is the wildcard path).
    """
    paths: set[tuple[str, ...]] = set()
    # (node, it is the object of a member expression, `this` is the global object)
    stack: list[tuple[Any, bool, bool]] = [(program, False, True)]
    while stack:
        node, as_object, this_global = stack.pop()
        if isinstance(node, list):
            stack.extend((item, False, this_global) for item in node)
            continue
        if not isinstance(node, dict):
            continue
        node_type = node.get("type")
        if node_type in _MEMBER_TYPES:
            if not as_object:
                root, path = _reference_path(node, this_global=this_global)
                if root == "this" or root in names:
                    paths.add(path)
            stack.append((node.get("object"), True, this_global))
            if node.get("computed"):
                stack.append((node.get("property"), False, this_global))
            continue
        if node_type == "Identifier":
            name = node.get("name")
            if not as_object and isinstance(name, str) and name in names:
                paths.add((_WILDCARD,) if name in _GLOBAL_OBJECT_ALIASES else (name,))
            continue
        if node_type == "ThisExpression":
            if not as_object and this_global:
                paths.add((_WILDCARD,))
            continue
        inner_this = this_global and node_type not in {
            "FunctionDeclaration",
            "FunctionExpression",
            "ClassDeclaration",
            "ClassExpression",
        }
        for key, value in node.items():
            if key not in {"loc", "range"} and isinstance(value, (dict, list)):
                stack.append((value, False, inner_this))
    return frozenset(paths)


def _global_writes(statement: Any) -> frozenset[tuple[str, ...]]:
    """The global paths one statement may declare, assign or redefine (a superset).

    Declarations count where they bind globally (outside functions); assignments, updates,
    ``delete`` and member-defining calls count anywhere, a function body included.
    """
    paths: set[tuple[str, ...]] = set()
    # (node, inside a function (declarations are local), `this` is the global object)
    stack: list[tuple[Any, bool, bool]] = [(statement, False, True)]
    while stack:
        node, local, this_global = stack.pop()
        if isinstance(node, list):
            stack.extend((item, local, this_global) for item in node)
            continue
        if not isinstance(node, dict):
            continue
        node_type = node.get("type")
        targets: list[Any] = []
        if node_type == "AssignmentExpression":
            targets.append(node.get("left"))
        elif node_type == "UpdateExpression" or (
            node_type == "UnaryExpression" and node.get("operator") == "delete"
        ):
            targets.append(node.get("argument"))
        elif node_type in {"ForInStatement", "ForOfStatement"}:
            left = node.get("left")
            if not (isinstance(left, dict) and left.get("type") == "VariableDeclaration"):
                targets.append(left)
        elif node_type == "VariableDeclaration" and not local:
            names: set[str] = set()
            for declarator in node.get("declarations") or ():
                if isinstance(declarator, dict):
                    _pattern_names(declarator.get("id"), names)
            paths.update((name,) for name in names)
        elif node_type in {"FunctionDeclaration", "ClassDeclaration"} and not local:
            identifier = node.get("id")
            if isinstance(identifier, dict) and isinstance(identifier.get("name"), str):
                paths.add((identifier["name"],))
        elif node_type == "ImportDeclaration":
            for specifier in node.get("specifiers") or ():
                local_name = specifier.get("local") if isinstance(specifier, dict) else None
                if isinstance(local_name, dict) and isinstance(local_name.get("name"), str):
                    paths.add((local_name["name"],))
        elif node_type in _CALL_TYPES:
            for defined in _defined_objects(node):
                root, path = _reference_path(defined, this_global=this_global)
                if root is not None:
                    paths.add(path if path[-1] == _WILDCARD else (*path, _WILDCARD))
        for target in targets:
            for reference in _assignment_targets(target):
                root, path = _reference_path(reference, this_global=this_global)
                if root is not None:
                    paths.add(path)
        if node_type in _FUNCTION_TYPES:
            inner_local = True
            inner_this = this_global and node_type == "ArrowFunctionExpression"
        elif node_type in {"ClassDeclaration", "ClassExpression"}:
            inner_local, inner_this = local, False
        else:
            inner_local, inner_this = local, this_global
        for key, value in node.items():
            if key not in {"loc", "range"} and isinstance(value, (dict, list)):
                stack.append((value, inner_local, inner_this))
    return frozenset(paths)


def _defined_objects(call: dict[str, Any]) -> list[Any]:
    """The objects whose members a call defines or replaces (``Object.defineProperty(o, ...)``)."""
    callee = call.get("callee")
    while isinstance(callee, dict) and callee.get("type") in _WRAPPER_TYPES:
        callee = callee.get("expression")
    if (
        not isinstance(callee, dict)
        or callee.get("type") not in _MEMBER_TYPES
        or callee.get("computed")
    ):
        return []
    key = callee.get("property")
    method = key.get("name") if isinstance(key, dict) else None
    owner = callee.get("object")
    if method in _ACCESSOR_DEFINERS:
        return [owner]
    owner_name = (
        owner.get("name") if isinstance(owner, dict) and owner.get("type") == "Identifier" else None
    )
    if (owner_name, method) in _DEFINING_CALLS:
        arguments = call.get("arguments")
        return list(arguments[:1]) if isinstance(arguments, list) else []
    return []


def _assignment_targets(target: Any) -> Iterator[Any]:
    """The references a (possibly destructuring) assignment target writes."""
    pending = [target]
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        current_type = current.get("type")
        if current_type in {"ObjectPattern", "ObjectExpression"}:
            for item in current.get("properties") or ():
                if isinstance(item, dict):
                    pending.append(
                        item.get("argument")
                        if item.get("type") in {"RestElement", "SpreadElement"}
                        else item.get("value")
                    )
        elif current_type in {"ArrayPattern", "ArrayExpression"}:
            pending.extend(item for item in current.get("elements") or () if item is not None)
        elif current_type == "AssignmentPattern":
            pending.append(current.get("left"))
        elif current_type in {"RestElement", "SpreadElement"}:
            pending.append(current.get("argument"))
        elif current_type in _WRAPPER_TYPES:
            pending.append(current.get("expression"))
        else:
            yield current


def _reference_path(node: Any, *, this_global: bool) -> tuple[str | None, tuple[str, ...]]:
    """The global path a reference names, with its root name.

    ``a.b["c"]`` -> ("a", ("a", "b", "c")); a computed member with a non-literal key ends the path
    with the wildcard; the global object (``window``, ``self``, ``globalThis``, ``top``,
    ``parent``, ``frames``, or ``this`` where it is global) is stripped: ``window.fetch`` ->
    ("fetch",), the bare global object -> ("*",). The root is None when the reference does not
    start at a name or at a global ``this``.
    """
    properties: list[str] = []
    current = node
    while isinstance(current, dict):
        current_type = current.get("type")
        if current_type in _MEMBER_TYPES:
            key = current.get("property")
            if not current.get("computed"):
                name = key.get("name") if isinstance(key, dict) else None
                properties.append(name if isinstance(name, str) else _WILDCARD)
            elif (
                isinstance(key, dict)
                and key.get("type") == "Literal"
                and isinstance(key.get("value"), str)
            ):
                properties.append(key["value"])
            else:
                properties.append(_WILDCARD)
            current = current.get("object")
            continue
        if current_type in _WRAPPER_TYPES:
            current = current.get("expression")
            continue
        break
    if not isinstance(current, dict):
        return None, ()
    root: str
    if current.get("type") == "Identifier" and isinstance(current.get("name"), str):
        root = current["name"]
        strip = root in _GLOBAL_OBJECT_ALIASES
    elif current.get("type") == "ThisExpression" and this_global:
        root, strip = "this", True
    else:
        return None, ()
    properties.reverse()
    if _WILDCARD in properties:
        del properties[properties.index(_WILDCARD) + 1 :]
    path = tuple(properties) if strip else (root, *properties)
    return root, path or (_WILDCARD,)


def _paths_related(first: tuple[str, ...], second: tuple[str, ...]) -> bool:
    """Whether writing one path can change what reading the other yields (prefix or wildcard)."""
    for left, right in zip(first, second, strict=False):
        if _WILDCARD in (left, right):
            return True
        if left != right:
            return False
    return True
