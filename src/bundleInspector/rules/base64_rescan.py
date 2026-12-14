"""Static inspection of base64 text carriers in a JavaScript input (F-04).

`RuleEngine.analyze` runs `Base64Rescanner` on every input after its own rules: each string
literal (or carrier inside one) that decodes to strict UTF-8 text is analyzed again by a child
engine, and what that engine finds is reported at the literal's position in the parent.
"""

from __future__ import annotations

import hashlib
import json
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from bundleInspector.config import Base64RescanConfig
from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached, soft_deadline_passed
from bundleInspector.core.informational_events import is_informational_event
from bundleInspector.core.performance_metrics import activate_collector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.static_intrinsics import decode_base64_text
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    IntermediateRepresentation,
)

if TYPE_CHECKING:
    from bundleInspector.rules.engine import RuleEngine

_ALPHABET = re.compile(r"[A-Za-z0-9_+/-]+={0,2}")
_HEX = re.compile(r"[a-fA-F0-9]+")
_JWT = re.compile(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)")
_RUN = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_BASIC = re.compile(r"(?i)basic[ \t]+([A-Za-z0-9+/_-]+={0,2})")
_SRI = re.compile(r"sha(?:256|384|512)-[A-Za-z0-9+/=_-]+")
_MIME_WHITESPACE = str.maketrans("", "", " \t\r\n\f")
_TEXT_MIMES = {
    "application/json",
    "application/javascript",
    "application/ecmascript",
    "application/x-javascript",
    "application/xml",
    "application/x-www-form-urlencoded",
}


# How a decoded payload's execution is proven (F04 §9.2): ``eval`` -- the literal is decoded by
# `atob`/`Buffer.from` straight into `eval`, `Function` or a string `setTimeout`/`setInterval`;
# ``data_uri`` -- a `data:` URI is the source of `import()`, `new Worker()`/`new SharedWorker()`
# or a script element's `src`.
EXECUTION_EVAL = "eval"
EXECUTION_DATA_URI = "data_uri"
_GLOBAL_DECODERS = {"atob"}
# `static_transform` values of the static decoding lanes, whose reported values this pass skips.
_STATIC_DECODER_TRANSFORMS = frozenset({"atob", "buffer_base64"})
_EVAL_SINKS = {"eval", "setTimeout", "setInterval"}
_WORKER_CONSTRUCTORS = {"Worker", "SharedWorker"}
_EXECUTION_WORDS = ("eval", "Function", "setTimeout", "setInterval", "data:")
# F04 §7.3: the decoded text shown around a non-secret match, in characters on each side.
_DECODED_SNIPPET_CONTEXT = 120


@dataclass(frozen=True, slots=True)
class Carrier:
    encoded: str
    line: int
    column: int
    container: str | None
    parent_value: str
    parent_column: int
    # `EXECUTION_EVAL`, `EXECUTION_DATA_URI` or None: the program executes the decoded payload.
    execution: str | None = None


def _plausible(value: str, minimum: int) -> bool:
    if len(value) < minimum:
        return False
    compact = value.translate(_MIME_WHITESPACE) if not _ALPHABET.fullmatch(value) else value
    if len(compact) < minimum or not _ALPHABET.fullmatch(compact) or _HEX.fullmatch(compact):
        return False
    data = compact.rstrip("=")
    padding = len(compact) - len(data)
    return (
        len(data) % 4 != 1
        and (not padding or padding == -len(data) % 4)
        and not (("+" in data or "/" in data) and ("-" in data or "_" in data))
    )


def _parts(value: str, config: Base64RescanConfig) -> Iterator[tuple[str, int, str | None]]:
    if len(value) < min(12, config.min_length):
        return
    if value.startswith(("sha256-", "sha384-", "sha512-")) and all(
        _SRI.fullmatch(atom) for atom in value.split()
    ):
        return
    if value[:5].lower() == "data:":
        header, comma, data = value.partition(",")
        fields = header[5:].lower().split(";")
        mime = fields[0] or "text/plain"
        textual = (
            mime.startswith("text/")
            or mime in _TEXT_MIMES
            or (mime.startswith("application/") and mime.endswith("+json"))
            or (mime == "image/svg+xml" and config.include_svg_data_uri)
        )
        if comma and fields[-1] == "base64" and textual and _plausible(data, config.min_length):
            yield data, len(header) + 1, "data_uri"
        return
    jwt = _JWT.fullmatch(value)
    if jwt:
        for group in (1, 2):
            if _plausible(jwt[group], config.min_length):
                yield jwt[group], jwt.start(group), "jwt"
        return
    basic = _BASIC.fullmatch(value)
    if basic:
        if config.include_embedded_runs and _plausible(basic[1], min(12, config.min_length)):
            yield basic[1], basic.start(1), "embedded_run"
        return
    if _plausible(value, config.min_length):
        yield value, 0, None
        return
    if config.include_embedded_runs:
        # One malformed atom is not a collection of separate payloads.
        if re.fullmatch(r"[a-zA-Z0-9+/=_-]+", value):
            return
        for match in _RUN.finditer(value):
            minimum = max(20, config.min_length)
            if value[max(0, match.start() - 6) : match.start()].lower() == "basic ":
                minimum = min(12, config.min_length)
            if match.end() < len(value) and value[match.end()] == "=":
                continue
            if _plausible(match[0], minimum):
                yield match[0], match.start(), "embedded_run"


def cap_multiplier(context: AnalysisContext, *, first_party_unbounded: bool = True) -> int:
    """How many times the per-asset candidate and decoded-byte caps an input receives.

    A first-party asset collected under the F-05 policy (``crawler.first_party_unbounded``, the
    default) gets four times the caps (F04 §10.2): the caps protect CPU and memory, so they are
    raised for the assets the scan is about, never removed. ``--bounded-first-party`` keeps the
    default caps for every asset.
    """
    return 4 if context.is_first_party and first_party_unbounded else 1


def _literal_key(node: Any) -> tuple[int, int] | None:
    """The (line, column) a string literal node starts at, as `StringLiteral` records it."""
    if not isinstance(node, dict):
        return None
    if node.get("type") == "TemplateLiteral":
        quasis = node.get("quasis")
        if node.get("expressions") or not isinstance(quasis, list) or len(quasis) != 1:
            return None
        node = quasis[0]
    elif node.get("type") != "Literal" or not isinstance(node.get("value"), str):
        return None
    start = (node.get("loc") or {}).get("start") if isinstance(node, dict) else None
    if not isinstance(start, dict):
        return None
    line, column = start.get("line"), start.get("column")
    return (line, column) if type(line) is int and type(column) is int else None


def _bound_value(syntax: Any, identifier: dict[str, Any]) -> Any:
    """The value a binding provably holds at ``identifier``: its initializer, or ``None``.

    A never-written binding holds its initializer. So does a ``const`` binding where the program
    also runs dynamic code: the write inventory then counts every top-level binding as written,
    but no code can assign a ``const``.
    """
    from bundleInspector.rules.source_syntax import name, span

    value = syntax.initializer(identifier)
    if value is not None:
        return value
    scope = syntax.scopes.get(id(identifier))
    owner = scope.owner(name(identifier)) if scope is not None else None
    definitions = owner.bindings.get(name(identifier)) if owner is not None else None
    if not definitions or len(definitions) != 1 or not isinstance(definitions[0], dict):
        return None
    declarator = syntax.parents.get(id(definitions[0]))
    declaration = syntax.parents.get(id(declarator)) if isinstance(declarator, dict) else None
    if (
        not isinstance(declaration, dict)
        or declaration.get("type") != "VariableDeclaration"
        or declaration.get("kind") != "const"
    ):
        return None
    value_span, use_span = span(definitions[0]), span(identifier)
    if value_span is None or use_span is None or value_span[0] > use_span[0]:
        return None
    return definitions[0]


def _static_text(syntax: Any, node: Any) -> tuple[tuple[int, int], str] | None:
    """A string literal, or a binding that provably holds one: its key and text."""
    node = syntax.unwrap(node)
    if isinstance(node, dict) and node.get("type") == "Identifier":
        node = syntax.unwrap(_bound_value(syntax, node))
    key = _literal_key(node)
    if key is None:
        return None
    if node.get("type") == "TemplateLiteral":
        cooked = (node["quasis"][0].get("value") or {}).get("cooked")
        return (key, cooked) if isinstance(cooked, str) else None
    return key, node["value"]


def _global_callee(syntax: Any, callee: Any) -> str:
    """The global function a callee names (`eval`, `window.atob`), or ``""``."""
    from bundleInspector.rules.source_syntax import name

    callee = syntax.unwrap(callee)
    if not isinstance(callee, dict):
        return ""
    if callee.get("type") == "SequenceExpression" and callee.get("expressions"):
        # `(0, eval)(code)`: an indirect call of the same global.
        callee = syntax.unwrap(callee["expressions"][-1])
        if not isinstance(callee, dict):
            return ""
    if callee.get("type") == "Identifier":
        scope = syntax.scopes.get(id(callee))
        identifier = name(callee)
        return identifier if scope is not None and scope.owner(identifier) is None else ""
    if (
        callee.get("type") == "MemberExpression"
        and not callee.get("computed")
        and syntax.is_global_object(callee.get("object"))
    ):
        return name(callee.get("property"))
    return ""


def _decoder_argument(syntax: Any, node: Any) -> Any:
    """The value a decoder call decodes: ``L`` of `atob(L)` or `Buffer.from(L, "base64")`."""
    from bundleInspector.rules.source_syntax import name

    node = syntax.unwrap(node)
    if not isinstance(node, dict) or node.get("type") != "CallExpression":
        return None
    args = node.get("arguments") or []
    if not args:
        return None
    if _global_callee(syntax, node.get("callee")) in _GLOBAL_DECODERS:
        return args[0]
    buffer = syntax.unwrap(node.get("callee"))
    encoding = args[1] if len(args) == 2 else None
    if (
        isinstance(buffer, dict)
        and buffer.get("type") == "MemberExpression"
        and not buffer.get("computed")
        and name(buffer.get("property")) == "from"
        and _global_callee(syntax, buffer.get("object")) == "Buffer"
        and isinstance(encoding, dict)
        and encoding.get("value") in ("base64", "base64url")
    ):
        return args[0]
    return None


def _decoded_literal(syntax: Any, node: Any) -> tuple[int, int] | None:
    """The literal a decoder call decodes: `atob(L)` or `Buffer.from(L, "base64").toString()`."""
    from bundleInspector.rules.source_syntax import name

    node = syntax.unwrap(node)
    if not isinstance(node, dict) or node.get("type") != "CallExpression":
        return None
    argument = None
    if _global_callee(syntax, node.get("callee")) in _GLOBAL_DECODERS:
        argument = _decoder_argument(syntax, node)
    else:
        callee = syntax.unwrap(node.get("callee"))
        if (
            isinstance(callee, dict)
            and callee.get("type") == "MemberExpression"
            and not callee.get("computed")
            and name(callee.get("property")) == "toString"
        ):
            argument = _decoder_argument(syntax, callee.get("object"))
    text = _static_text(syntax, argument) if argument is not None else None
    return text[0] if text is not None else None


def _function_names(syntax: Any, function: dict[str, Any]) -> set[str]:
    """The names a function is called by: its own, or the binding or property that holds it."""
    from bundleInspector.rules.source_syntax import name

    names = {name(function.get("id"))}
    parent = syntax.parents.get(id(function))
    if isinstance(parent, dict):
        kind = parent.get("type")
        if kind == "VariableDeclarator" and parent.get("init") is function:
            names.add(name(parent.get("id")))
        elif (
            kind in ("Property", "MethodDefinition")
            and parent.get("value") is function
            and not parent.get("computed")
        ):
            names.add(name(parent.get("key")))
        elif kind == "AssignmentExpression" and parent.get("right") is function:
            left = parent.get("left")
            if isinstance(left, dict) and left.get("type") == "Identifier":
                names.add(name(left))
            elif isinstance(left, dict) and left.get("type") == "MemberExpression" and not left.get("computed"):
                names.add(name(left.get("property")))
    names.discard("")
    return names


def decoder_parameter_literals(
    ir: IntermediateRepresentation, context: AnalysisContext
) -> set[tuple[int, int]]:
    """String literals passed to a parameter that the called function decodes (F04 §8.2).

    `function run(v){ ... atob(v) ... } run("<x>")`: whether and when `atob(v)` runs is the
    static `atob` lane's to decide, so the rescan leaves `"<x>"` to it, as it does a literal
    written inside `atob(...)`. A call matches a decoding function by name (its declaration,
    binding, property or class method), which may also match a same-named function that does
    not decode: such a literal is then left to the `atob` lane as well. Keyed by (line, column).
    """
    source = context.source_content
    if "atob" not in source and "Buffer" not in source:
        return set()
    from bundleInspector.rules.source_syntax import SyntaxBudgetExceeded, name, source_syntax

    syntax = source_syntax(ir, context)
    if syntax is None:
        return set()
    try:
        functions: dict[int, tuple[dict[str, Any], dict[str, int]]] = {}
        for kind in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            for node in syntax.nodes_by_type.get(kind, []):
                syntax.spend()
                params: dict[str, int] = {}
                for index, param in enumerate(node.get("params") or []):
                    if isinstance(param, dict) and param.get("type") == "AssignmentPattern":
                        param = param.get("left")
                    if isinstance(param, dict) and param.get("type") == "Identifier":
                        params.setdefault(name(param), index)
                scope = syntax.scopes.get(id(node))
                if params and scope is not None:
                    functions[id(scope)] = (node, params)
        decoding: dict[str, set[int]] = {}
        for node in syntax.nodes_by_type.get("CallExpression", []):
            syntax.spend()
            argument = syntax.unwrap(_decoder_argument(syntax, node))
            if not isinstance(argument, dict) or argument.get("type") != "Identifier":
                continue
            scope = syntax.scopes.get(id(argument))
            owner = scope.owner(name(argument)) if scope is not None else None
            entry = functions.get(id(owner)) if owner is not None else None
            if entry is not None and name(argument) in entry[1]:
                for function_name in _function_names(syntax, entry[0]):
                    decoding.setdefault(function_name, set()).add(entry[1][name(argument)])
        keys: set[tuple[int, int]] = set()
        if not decoding:
            return keys
        for kind in ("CallExpression", "NewExpression"):
            for node in syntax.nodes_by_type.get(kind, []):
                syntax.spend()
                callee = syntax.unwrap(node.get("callee"))
                if not isinstance(callee, dict):
                    continue
                if callee.get("type") == "MemberExpression" and not callee.get("computed"):
                    callee_name = name(callee.get("property"))
                else:
                    callee_name = name(callee) if callee.get("type") == "Identifier" else ""
                args = node.get("arguments") or []
                for index in sorted(decoding.get(callee_name, ())):
                    text = _static_text(syntax, args[index]) if index < len(args) else None
                    if text is not None:
                        keys.add(text[0])
        return keys
    except SyntaxBudgetExceeded:
        return set()


def executed_literals(
    ir: IntermediateRepresentation, context: AnalysisContext
) -> dict[tuple[int, int], str]:
    """String literals whose decoded payload the program provably executes (F04 §9.2).

    Keyed by the literal's (line, column); the value is `EXECUTION_EVAL` or
    `EXECUTION_DATA_URI`. Only global, unshadowed sinks count. Without a complete syntax index
    (a partial parse, an exhausted budget) nothing is proven and the payloads keep their cap.
    """
    if not any(word in context.source_content for word in _EXECUTION_WORDS):
        return {}
    from bundleInspector.rules.source_syntax import (
        SyntaxBudgetExceeded,
        name,
        source_syntax,
    )

    syntax = source_syntax(ir, context)
    if syntax is None:
        return {}
    proven: dict[tuple[int, int], str] = {}

    def data_uri(node: Any) -> None:
        text = _static_text(syntax, node)
        if text is not None and text[1][:5].lower() == "data:":
            proven.setdefault(text[0], EXECUTION_DATA_URI)

    try:
        for kind in ("CallExpression", "NewExpression"):
            for node in syntax.nodes_by_type.get(kind, []):
                syntax.spend()
                callee = _global_callee(syntax, node.get("callee"))
                args = node.get("arguments") or []
                if not args:
                    continue
                if kind == "CallExpression" and (node.get("callee") or {}).get("type") == "Import":
                    # `import(url)`, as the parser represents a dynamic import.
                    data_uri(args[0])
                elif callee == "Function" or (kind == "CallExpression" and callee in _EVAL_SINKS):
                    # `Function(...)` and `new Function(...)` take the body last.
                    code = args[-1] if callee == "Function" else args[0]
                    key = _decoded_literal(syntax, code)
                    if key is not None:
                        proven[key] = EXECUTION_EVAL
                elif kind == "NewExpression" and callee in _WORKER_CONSTRUCTORS:
                    data_uri(args[0])
                elif kind == "CallExpression" and len(args) == 2:
                    member = syntax.unwrap(node.get("callee"))
                    if (
                        isinstance(member, dict)
                        and member.get("type") == "MemberExpression"
                        and name(member.get("property")) == "setAttribute"
                        and isinstance(args[0], dict)
                        and args[0].get("value") == "src"
                    ):
                        data_uri(args[1])
        for node in syntax.nodes_by_type.get("ImportExpression", []):
            syntax.spend()
            data_uri(node.get("source"))
        for node in syntax.nodes_by_type.get("AssignmentExpression", []):
            syntax.spend()
            left = node.get("left")
            if (
                node.get("operator") == "="
                and isinstance(left, dict)
                and left.get("type") == "MemberExpression"
                and not left.get("computed")
                and name(left.get("property")) == "src"
            ):
                data_uri(node.get("right"))
    except SyntaxBudgetExceeded:
        return {}
    return proven


def collect_candidates(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    config: Base64RescanConfig,
    *,
    transformed_values: Collection[str] = (),
) -> Iterator[Carrier]:
    """The base64 carriers of ``ir`` that this pass decodes, in source order.

    Left out (F04 §8): what the static `atob`/`Buffer.from` lanes decode -- their literal
    arguments and candidates, the literals inside a blocked `atob` expression, the literals a
    called function decodes (`decoder_parameter_literals`) and ``transformed_values``, the
    encoded values those lanes already reported -- and the text argument of a
    `Buffer.from(L, "<encoding>")` that names another encoding, which declares ``L`` text.
    A payload the program provably evaluates (`executed_literals`) is still decoded as code.
    """
    executed = executed_literals(ir, context)
    decoder_arguments = decoder_parameter_literals(ir, context)
    excluded: set[str] = set(transformed_values)
    blocked: list[tuple[int, int]] = []
    for call in ir.function_calls:
        args = call.arguments
        if call.name == "atob" or (
            call.full_name == "Buffer.from"
            and len(args) >= 2
            and isinstance(args[1], dict)
            and isinstance(args[1].get("value"), str)
        ):
            if args and isinstance(args[0], dict) and isinstance(args[0].get("value"), str):
                excluded.add(args[0]["value"])
    if ir.function_calls:
        # Every detector reads this analysis of the input, so it is already cached here. It
        # also names `atob` spelled indirectly (`window["at" + "ob"]`), so it is not gated on
        # the word `atob` appearing in the source.
        from bundleInspector.rules.detectors.public_config import public_static_analysis

        existing = public_static_analysis(ir, context)
        excluded.update(
            item.encoded_value
            for items in (existing.atob_candidates, existing._degraded_atob_candidates)
            for item in items
        )
        for start, end in sorted(existing.blocked_atob_expression_ranges):
            if blocked and start <= blocked[-1][1]:
                blocked[-1] = (blocked[-1][0], max(blocked[-1][1], end))
            else:
                blocked.append((start, end))
    starts = [start for start, _ in blocked]
    for literal in sorted(ir.string_literals, key=lambda item: (item.line, item.column)):
        value = literal.value
        position = literal.source_start
        execution = executed.get((literal.line, literal.column))
        index = bisect_right(starts, position) - 1 if starts and position is not None else -1
        if execution != EXECUTION_EVAL and (
            value in excluded
            or (literal.line, literal.column) in decoder_arguments
            or (index >= 0 and position is not None and position < blocked[index][1])
        ):
            # The static `atob` lane reports what this literal decodes to (F04 §8); only a
            # payload the program executes is analyzed again as code here.
            continue
        for encoded, offset, container in _parts(value, config):
            if execution != EXECUTION_EVAL and encoded in excluded:
                # A carrier inside the literal (`"Basic <x>"`, an `atob("<x>")` in evaluated
                # code) whose value a static decoding lane already owns.
                continue
            # Escapes/line continuations can change source columns. Anchor at the literal if
            # the cooked offset cannot be proved by the raw spelling.
            column = literal.column
            if container and literal.raw and value in literal.raw and "\n" not in value[:offset]:
                column += 1 + offset
            proof = (
                execution
                if (execution == EXECUTION_EVAL and container is None)
                or (execution == EXECUTION_DATA_URI and container == "data_uri")
                else None
            )
            yield Carrier(encoded, literal.line, column, container, value, literal.column, proof)


@dataclass(slots=True)
class _Payload:
    carrier: Carrier
    text: str
    program: str
    encoding: str
    mode: str
    depth: int
    digest: str


def _program(text: str) -> tuple[str, str, dict[str, Any] | None]:
    if text.lstrip().startswith(("{", "[")):
        try:
            if isinstance(json.loads(text), (dict, list)):
                return "json", "(" + text + ");", None
        except (ValueError, RecursionError):
            pass
    if re.search(r"[=({;]|\b(?:var|let|const|class|function)\b", text):
        parsed = parse_js(text, partial_on_error=False, language_hint="javascript")
        if parsed.success and not parsed.partial and parsed.ast:
            for node in parsed.ast.get("body", []):
                expression = node.get("expression") or node
                if expression.get("type") in {
                    "CallExpression",
                    "NewExpression",
                    "AssignmentExpression",
                    "FunctionDeclaration",
                    "VariableDeclaration",
                    "ClassDeclaration",
                    "ArrowFunctionExpression",
                }:
                    return "code", text, parsed.ast
    return "text", json.dumps(text, ensure_ascii=True) + ";", None


class Base64Rescanner:
    """One input's rescan: ``engine`` is the input's own engine, which owns the threshold, the
    configuration and the child engine (`RuleEngine.base64_child_engine`) that analyzes the
    decoded programs."""

    def __init__(self, engine: RuleEngine, context: AnalysisContext):
        self.engine = engine
        self.context = context
        self.config = engine.config.base64_rescan
        self.candidates = self.decoded_bytes = self.code_payloads = 0
        self.losses: Counter[tuple[str, str, int]] = Counter()
        self.children: list[Finding] = []
        self.seen: set[tuple[object, ...]] = set()
        self.batch: list[_Payload] = []
        self.batch_size = 0
        self.carriers: dict[tuple[int, int, str], Counter[str]] = {}

    def _prepare(self, carrier: Carrier, value: str, depth: int) -> None:
        cfg = self.config
        self.candidates += 1
        multiplier = cap_multiplier(
            self.context, first_party_unbounded=self.engine.first_party_unbounded,
        )
        candidate_limit = cfg.max_candidates_per_asset * multiplier
        byte_limit = cfg.max_decoded_bytes_per_asset * multiplier
        if self.candidates > candidate_limit:
            self.losses["decode", "base64_rescan_candidate_cap", candidate_limit] += 1
            return
        decoded = decode_base64_text(value, max_input_chars=cfg.max_literal_bytes)
        if decoded.status in {"input_limit", "output_limit"}:
            self.losses["decode", "base64_rescan_literal_too_large", cfg.max_literal_bytes] += 1
            return
        if decoded.status != "resolved":
            return
        if depth > cfg.max_depth:
            self.losses["decode", "base64_rescan_depth_limit", cfg.max_depth] += 1
            return
        if self.decoded_bytes + decoded.byte_length > byte_limit:
            self.losses["decode", "base64_rescan_decoded_bytes_cap", byte_limit] += 1
            return
        self.decoded_bytes += decoded.byte_length
        if _plausible(decoded.value, cfg.min_length):
            self._prepare(carrier, decoded.value, depth + 1)
        mode, program, ast = _program(decoded.value)
        payload = _Payload(
            carrier,
            decoded.value,
            program,
            decoded.encoding,
            mode,
            depth,
            hashlib.sha256(decoded.value.encode("utf-8")).hexdigest(),
        )
        if mode == "code":
            if self.code_payloads >= cfg.max_code_payloads_per_asset:
                self.losses[
                    "analyze", "base64_rescan_code_payload_cap", cfg.max_code_payloads_per_asset
                ] += 1
                return
            self.code_payloads += 1
            self._analyze([payload], ast)
        else:
            size = len(program.encode("utf-8"))
            if self.batch and (len(self.batch) >= 512 or self.batch_size + size > 1 << 20):
                self._flush()
            self.batch.append(payload)
            self.batch_size += size

    def _analyze(self, batch: list[_Payload], ast: dict[str, Any] | None) -> None:
        if soft_deadline_passed():
            self.losses["analyze", "base64_rescan_deadline", 0] += len(batch)
            return
        program = "\n".join(p.program for p in batch)
        first = batch[0].carrier
        child = AnalysisContext(
            f"{self.context.file_url}#base64:{first.line}:{first.column}",
            hashlib.sha256(program.encode()).hexdigest(),
            program,
            self.context.is_first_party,
        )
        starts, next_line = [], 1
        for payload in batch:
            starts.append(next_line)
            next_line += payload.program.count("\n") + 1
        code = batch[0].mode == "code"
        try:
            with self.engine._replay_deadline(), activate_collector(None):
                if ast is None:
                    parsed = parse_js(program, partial_on_error=False, language_hint="javascript")
                    ast = parsed.ast if parsed.success and not parsed.partial else None
                if not ast:
                    self.losses["analyze", "base64_rescan_parse_failed", 0] += len(batch)
                    return
                findings = self.engine.base64_child_engine().analyze(
                    build_ir(ast, child.file_url, child.file_hash), child
                )
        except AnalysisDeadlineReached:
            self.losses["analyze", "base64_rescan_deadline", 0] += len(batch)
            return
        for event in child.metadata.get("analysis_incomplete", []):
            if isinstance(event, dict):
                if is_informational_event(event):
                    # The child engine has already filtered these rows. A request in a decoded
                    # program is a request (Lane A/B, F04 §9.2); in JSON or text it is only a
                    # static clue in the parent.
                    lanes: Counter[str] = Counter()
                    native_lanes = event.get("filtered_by_lane")
                    if isinstance(native_lanes, dict):
                        for lane, count in native_lanes.items():
                            if isinstance(lane, str) and type(count) is int and count > 0:
                                remapped = not code and lane in {"lane_a", "lane_b"}
                                lanes["lane_c" if remapped else lane] += count
                    self.engine._merge_threshold_counts(
                        self.context,
                        self.engine._threshold_label(),
                        event.get("filtered_count", 0),
                        {**event, "filtered_by_lane": lanes},
                    )
                    continue
                safe = {
                    k: event[k]
                    for k in (
                        "component",
                        "reason",
                        "phase",
                        "partial_results",
                        "coverage_preserved",
                        "affected_count",
                        "limit",
                    )
                    if k in event and isinstance(event[k], (str, int, bool))
                }
                self.engine._append_analysis_event(self.context, safe)
        by_payload: dict[int, list[Finding]] = {}
        for finding in findings:
            idx = bisect_right(starts, finding.evidence.line) - 1
            if idx >= 0:
                by_payload.setdefault(idx, []).append(finding)
        for idx, items in by_payload.items():
            secret_values = [f.extracted_value for f in items if f.category == Category.SECRET]
            for finding in items:
                self._project(batch[idx], finding, starts[idx], secret_values)

    def _project(self, p: _Payload, f: Finding, first_line: int, secrets: list[str]) -> None:
        secret = f.category == Category.SECRET
        if f.value_type == "potential_secret" and not f.metadata.get("credential_slot"):
            return
        if p.mode != "code" and f.value_type in {"api_endpoint", "websocket_url"}:
            return
        if not secret and any(value and value in f.extracted_value for value in secrets):
            return
        carrier = p.carrier
        line, col = carrier.line, carrier.column
        found = f.extracted_value
        start = 0
        if p.mode != "text":
            for _ in range(f.evidence.line - first_line):
                start = p.text.find("\n", start) + 1
            start += max(
                0, f.evidence.column - int(p.mode == "json" and f.evidence.line == first_line)
            )
        match = p.text.find(found, start)
        if match < 0:
            match = p.text.find(found)
        declared = f.metadata.get("resolved_match_start")
        if (
            p.mode == "text"
            and type(declared) is int
            and declared >= 0
            and p.text.startswith(found, declared)
        ):
            match = declared
        key = (f.rule_id, f.value_type, found, line, col, p.depth, match)
        if key in self.seen:
            return
        self.seen.add(key)
        detail: dict[str, Any] = {
            "encoding": p.encoding,
            "mode": p.mode,
            "container": carrier.container,
            "depth": p.depth,
            "literal_line": line,
            "literal_column": col,
            "literal_length": len(carrier.encoded),
            "decoded_length": len(p.text),
            "decoded_sha256": p.digest,
        }
        if match >= 0:
            detail.update(match_start=match, match_end=match + len(found))
        # F04 §9.2: a payload the program provably executes keeps its confidence; any other is
        # capped at MEDIUM under the assumption that the runtime decodes (and runs) it.
        execution = carrier.execution if p.mode == "code" and p.depth == 1 else None
        if execution == EXECUTION_EVAL:
            assumptions = ["decoded_payload_eval_proven"]
        elif execution == EXECUTION_DATA_URI:
            assumptions = []
        elif p.mode == "code":
            assumptions = ["decoded_payload_executed"]
        else:
            assumptions = ["encoded_literal_decoded_by_runtime"]
        metadata: dict[str, Any] = {
            "decoded_payload": detail,
            "is_first_party": self.context.is_first_party,
        }
        if assumptions:
            metadata["analysis_assumptions"] = assumptions
        tags = ["decoded-base64"]
        if secret:
            tags += ["encoded-source", "static-transform-base64-literal"]
            metadata.update(static_transform="base64_literal", decoded_value_length=len(p.text))
            if match >= 0:
                metadata.update(
                    transformed_match_start=match, transformed_match_end=match + len(found)
                )
            # `extracted_value` already holds the credential the detector matched in the decoded
            # text, and it is kept: a credential a bundle carries base64-encoded is reported the
            # same way as one written literally, so an operator reads what was actually found
            # instead of a digest they cannot act on. The encoded literal itself is not copied in
            # -- `literal_line`, `literal_column` and `literal_length` already locate it in the
            # source. Two occurrences of one credential inside a payload stay distinct through
            # this pass's own `seen` key, which carries the match offset (see `_project`).
            f.title = f"Encoded {f.value_type}"
        else:
            # F04 §9.1: an endpoint, domain, flag, configuration, route or custom-rule finding
            # reports the decoded value, as the static `atob` lane reports a decoded URL, with
            # the decoded text around it (±120 characters) as its evidence.
            f.title = "Encoded " + f.value_type.replace("_", " ")
            if match >= 0:
                window = max(0, match - _DECODED_SNIPPET_CONTEXT)
                detail["decoded_snippet"] = p.text[
                    window : match + len(found) + _DECODED_SNIPPET_CONTEXT
                ]
                detail["snippet_start"] = window
        if f.metadata.get("method") in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            metadata["method"] = f.metadata["method"]
        evidence = Evidence(
            file_url=self.context.file_url, file_hash=self.context.file_hash, line=line, column=col
        )
        if not secret:
            # The parent source around the encoded literal (F04 §7.3). A credential finding
            # keeps none: the encoded literal that spells the credential stays out of it.
            evidence.snippet, evidence.snippet_lines = self.context.get_snippet(line, column=col)
            evidence.snippet_column_offset = self.context.snippet_column_offset(line, col)
            evidence.snippet_column_utf16 = self.context.snippet_uses_utf16(line, col)
        f.evidence = evidence
        f.masked_value = None
        f.description = ""
        f.metadata, f.tags, f.source_protection_intervals = metadata, tags, ()
        if f.confidence == Confidence.HIGH and execution is None:
            f.confidence = Confidence.MEDIUM
        if self.engine._meets_confidence_threshold(f):
            self.children.append(f)
            if p.mode in {"json", "code"}:
                parent_key = (line, carrier.parent_column, carrier.parent_value)
                self.carriers.setdefault(parent_key, Counter())[f.value_type] += 1
        else:
            self.engine._record_threshold_removals(
                self.context, self.engine._threshold_label(), [f]
            )

    def _flush(self) -> None:
        batch, self.batch = self.batch, []
        self.batch_size = 0
        if batch:
            self._analyze(batch, None)

    def run(self, ir: IntermediateRepresentation, findings: list[Finding]) -> None:
        # F04 §8.2: a value the static `atob`/`Buffer.from` lanes reported is theirs; this pass
        # does not report it again from another occurrence of the same literal.
        transformed = frozenset(
            f.extracted_value
            for f in findings
            if f.metadata.get("static_transform") in _STATIC_DECODER_TRANSFORMS
        )
        try:
            for carrier in collect_candidates(
                ir, self.context, self.config, transformed_values=transformed
            ):
                if soft_deadline_passed():
                    self.losses["decode", "base64_rescan_deadline", 0] += 1
                    break
                self._prepare(carrier, carrier.encoded, 1)
            self._flush()
        except AnalysisDeadlineReached:
            self.losses["analyze", "base64_rescan_deadline", 0] += 1 + len(self.batch)
        except MemoryError:
            raise
        except Exception:
            # A malformed child can degrade this pass without dropping any parent finding.
            self.losses["analyze", "base64_rescan_failed", 0] += 1 + len(self.batch)
        for f in findings:
            types = self.carriers.get((f.evidence.line, f.evidence.column, f.extracted_value))
            if f.value_type == "potential_secret" and types:
                f.metadata["base64_children"] = {
                    "count": sum(types.values()),
                    "value_types": sorted(types),
                }
        findings.extend(self.children)
        for (phase, reason, limit), count in self.losses.items():
            self.engine._append_analysis_event(
                self.context,
                {
                    "component": "base64_rescan",
                    "phase": phase,
                    "reason": reason,
                    "partial_results": True,
                    "limit": limit,
                    "affected_count": count,
                },
            )
