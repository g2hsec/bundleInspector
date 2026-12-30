"""
JavaScript AST parser.

Parses JavaScript into AST with error tolerance.
"""

from __future__ import annotations

import bisect
import functools
import json
import re
import time
from array import array
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bundleInspector.parser.esprima_characters import import_esprima

try:
    esprima = import_esprima()
    ESPRIMA_AVAILABLE = True
except ImportError:
    ESPRIMA_AVAILABLE = False

try:
    import pyjsparser
    PYJSPARSER_AVAILABLE = True
except ImportError:
    PYJSPARSER_AVAILABLE = False

from bundleInspector.core.analysis_deadline import ANALYSIS_DEADLINE_REASON, current_deadline
from bundleInspector.core.text_decode import loads_json_text
from bundleInspector.parser import native_acorn, tree_sitter_backend
from bundleInspector.parser.ast_identity import ParsedTree, remember_parsed_tree
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_SHA256_METADATA_KEY,
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    attach_ast_source_coordinate_metadata,
    capture_ast_seal,
    js_numeric_literal_value,
)
from bundleInspector.parser.lexical_context import (
    LexicalGoal,
    code_context_offsets,
    is_line_terminator,
    line_comment_end,
    string_end,
    template_run_end,
)
from bundleInspector.parser.text_mode import (
    INPUT_SIZE,
    TEXT_ANALYSIS_KEY,
    active_text_analysis,
    exceeds_process_memory,
)
from bundleInspector.parser.tree_sitter_backend import LanguageHint

# ECMAScript line terminators exactly as esprima's scanner counts lines: CRLF is one break.
_ESPRIMA_LINE_BREAK = re.compile(r"\r\n|\r|\n|\u2028|\u2029")
# Per-parse line-start table, cached on the esprima Parser instance by `_exact_esprima_start_node`.
_ESPRIMA_LINE_STARTS_ATTRIBUTE = "_bundleinspector_line_starts"
# Marks the installed corrected `Parser.startNode`, whose `__wrapped__` is esprima's own method.
_ESPRIMA_EXACT_START_MARK = "_bundleinspector_exact_start_node"


def _esprima_line_starts(text: str) -> array[int]:
    """Return the offset of every line start of ``text`` in esprima's line model (O(n), C speed)."""
    line_starts = array("q", [0])
    line_starts.extend(match.end() for match in _ESPRIMA_LINE_BREAK.finditer(text))
    return line_starts


def _exact_esprima_start_node(original: Callable[..., Any]) -> Callable[..., Any]:
    """Return esprima's ``Parser.startNode`` with exact positions for multi-line first tokens.

    esprima 4.0.x derives the start line/column of a node from the line state that its scanner
    recorded on the node's first token, and the scanner records that state at the token's END. A
    token that spans line terminators (template text with a raw or escaped line break, a string
    with a line continuation) therefore gives every node it opens through ``startNode`` (call,
    member, tagged-template, binary, logical, conditional and sequence expressions) a wrong start
    line and column (often a negative column), while ``range`` and ``loc.end`` stay exact. The
    source-coordinate binding rightly rejects such a loc/range disagreement, which made the
    unhinted parse path drop every finding of a file containing e.g. a multi-line template used as
    a call receiver or as the left operand of ``+``.

    Single-line tokens keep esprima's own marker unchanged. For a multi-line token the start line
    and column are recomputed from its exact start offset with the scanner's line model, using a
    line-start table that is built once per parse and only when such a token opens a node.
    """

    @functools.wraps(original)
    def start_node(self: Any, token: Any, *args: Any, **kwargs: Any) -> Any:
        marker = original(self, token, *args, **kwargs)
        start = token.start
        if start < token.lineStart:
            line_starts = getattr(self, _ESPRIMA_LINE_STARTS_ATTRIBUTE, None)
            if line_starts is None:
                # `scanner.source` is the parsed text plus a NUL sentinel, which is no terminator.
                line_starts = _esprima_line_starts(self.scanner.source)
                setattr(self, _ESPRIMA_LINE_STARTS_ATTRIBUTE, line_starts)
            row = bisect.bisect_right(line_starts, start) - 1
            marker.line = row + 1
            marker.column = start - line_starts[row]
        return marker

    setattr(start_node, _ESPRIMA_EXACT_START_MARK, True)
    return start_node


def _install_exact_esprima_start_positions(parser_class: Any) -> None:
    """Install `_exact_esprima_start_node` on esprima's ``Parser`` exactly once.

    esprima is used only through this module. Re-importing the module re-wraps esprima's own method
    rather than an already corrected one, so the correction never stacks.
    """
    current = getattr(parser_class, "startNode", None)
    if current is None:
        return
    if getattr(current, _ESPRIMA_EXACT_START_MARK, False):
        current = getattr(current, "__wrapped__", current)
    parser_class.startNode = _exact_esprima_start_node(current)


if ESPRIMA_AVAILABLE:
    _install_exact_esprima_start_positions(esprima.parser.Parser)


# Hints whose grammar (tree-sitter-javascript) rejects valid JavaScript that the unhinted chain
# reads; a syntax-partial tree of one of them is re-read by the unhinted chain (FIX-RX3).
_SYNTAX_FALLBACK_HINTS: frozenset[str] = frozenset({"javascript", "jsx"})
# The hinted fallback's esprima token loop reads the clock once per this many tokens.
_ESPRIMA_CUT_SAMPLE_MASK = 1023


class _FallbackCut(BaseException):
    """The hinted-syntax fallback reached its cut instant under an active work deadline.

    A ``BaseException`` so that no ``except Exception`` on the way (esprima's attempt handling in
    ``_parse_esprima_complete``) can turn it into an ordinary parse failure.
    """


def _check_fallback_cut(cut_ns: int | None) -> None:
    if cut_ns is not None and time.monotonic_ns() >= cut_ns:
        raise _FallbackCut


def _cut_esprima_parse(
    source: str,
    options: dict[str, Any],
    *,
    module: bool,
    cut_ns: int,
) -> Any:
    """``esprima.parseScript`` / ``esprima.parseModule`` whose token loop stops at ``cut_ns``.

    The steps of ``esprima.parse`` for the options this module passes (no delegate, comments or
    tokens; ``tolerant`` keeps its errors list), on esprima's own ``Parser``: the AST is the one
    ``esprima.parseScript`` / ``parseModule`` returns. Only ``nextToken`` of this one parser
    instance additionally checks the clock (every ``_ESPRIMA_CUT_SAMPLE_MASK + 1`` tokens).
    """
    parser_options = dict(options)
    parser_options["sourceType"] = "module" if module else "script"
    parser = esprima.parser.Parser(source, options=parser_options, delegate=None)
    next_token = parser.nextToken
    tokens = 0

    def cut_next_token() -> Any:
        nonlocal tokens
        tokens += 1
        if not tokens & _ESPRIMA_CUT_SAMPLE_MASK and time.monotonic_ns() >= cut_ns:
            raise _FallbackCut
        return next_token()

    parser.nextToken = cut_next_token
    ast = parser.parseModule() if module else parser.parseScript()
    if parser.config.tolerant:
        ast.errors = parser.errorHandler.errors
    return ast


@dataclass
class ParseResult:
    """Result of parsing JavaScript."""
    success: bool
    ast: dict[str, Any] | None
    errors: list[str]
    partial: bool  # True if only partial parsing succeeded
    parser_used: str
    completeness: str = "complete"  # complete | partial | failed
    capability_gaps: tuple[str, ...] = ()
    truncation_reasons: tuple[str, ...] = ()


class JSParser:
    """
    JavaScript AST parser with error tolerance.

    Supports multiple parser backends and falls back gracefully.
    """

    def __init__(
        self,
        tolerant: bool = True,
        partial_on_error: bool = True,
        temp_dir: Path | None = None,
    ):
        """
        Initialize parser.

        Args:
            tolerant: Whether to use error-tolerant parsing
            partial_on_error: When a full parse fails, fall back to a best-effort PARTIAL/regex parse
                (DQ-P13). Default True preserves prior behavior; False returns a failed ParseResult
                instead of a partial one.
        """
        self.tolerant = tolerant
        self.partial_on_error = partial_on_error
        self.temp_dir = temp_dir
        self._parser = self._select_parser()

    @classmethod
    def from_parser_config(
        cls,
        parser_config: Any,
        *,
        temp_dir: Path | None = None,
    ) -> JSParser:
        """DQ-P13: build a JSParser honoring a ParserConfig (duck-typed)."""
        return cls(
            tolerant=getattr(parser_config, "tolerant", True),
            partial_on_error=getattr(parser_config, "partial_on_error", True),
            temp_dir=temp_dir,
        )

    def _select_parser(self) -> str:
        """Select available parser."""
        if ESPRIMA_AVAILABLE:
            return "esprima"
        elif PYJSPARSER_AVAILABLE:
            return "pyjsparser"
        else:
            return "regex"  # Fallback to regex-based extraction

    def parse(
        self,
        source: str,
        *,
        language_hint: LanguageHint | None = None,
    ) -> ParseResult:
        """
        Parse JavaScript source code.

        Args:
            source: JavaScript source code
            language_hint: Optional explicit JavaScript/JSX/TypeScript/TSX grammar. Existing
                callers remain source-compatible because the hint is keyword-only.

        Returns:
            ParseResult with AST and metadata
        """
        with capture_ast_seal() as sealed:
            result = self._parse(source, language_hint=language_hint)
            digest = sealed.of(result.ast)
        if result.ast is not None and digest is not None and digest.sha256 is not None:
            remember_parsed_tree(
                result.ast,
                ParsedTree(
                    source_sha256=result.ast[AST_SOURCE_SHA256_METADATA_KEY],
                    language_hint=language_hint,
                    structural_sha256=digest.sha256,
                    structural_work=digest.work,
                ),
                seal=AST_STRUCTURAL_SHA256_METADATA_KEY,
            )
        return result

    def text_analysis_reason(self, source: str) -> str | None:
        """Why this source is read as text only (`parser.text_mode`), or ``None`` to parse it."""
        return active_text_analysis() or (
            INPUT_SIZE if exceeds_process_memory(source, self._scan_js_literals) else None
        )

    def _parse(self, source: str, *, language_hint: LanguageHint | None) -> ParseResult:
        text_reason = self.text_analysis_reason(source)
        if text_reason is not None:
            return self._read_as_text(source, text_reason)
        if language_hint is not None:
            prepared = tree_sitter_backend.prepare_tree_sitter(
                source,
                language_hint=language_hint,
            )
            structural: tree_sitter_backend.TreeSitterParseResult | None
            if isinstance(prepared, tree_sitter_backend.TreeSitterPreparation):
                fallback_record: dict[str, str] | None = None
                if (
                    language_hint in _SYNTAX_FALLBACK_HINTS
                    and prepared.syntax_error
                    and not prepared.truncated
                ):
                    fallback, fallback_record = self._hinted_syntax_fallback(
                        source,
                        language_hint,
                        prepared,
                    )
                    if fallback is not None:
                        return fallback
                structural = prepared.convert(hinted_fallback=fallback_record)
            else:
                structural = prepared
            if structural is not None and structural.success:
                return self._tree_sitter_result(structural)

        # Optional native (acorn) fast path -- opt-in via BUNDLEINSPECTOR_NATIVE_PARSER.
        # Returns an ESTree AST equivalent to esprima's on parseable input (and a more
        # complete one on modern syntax). Any failure yields None -> esprima fallback,
        # so detection can never degrade relative to the default parser.
        native_ast = native_acorn.parse_source(source, temp_dir=self.temp_dir)
        if native_ast is not None:
            return self._with_source_coordinate_metadata(
                ParseResult(
                    success=True,
                    ast=native_ast,
                    errors=[],
                    partial=False,
                    parser_used="acorn",
                    completeness="complete",
                ),
                source,
            )

        early_structural: tree_sitter_backend.TreeSitterParseResult | None = None
        early_structural_parsed = False
        if self._parser == "esprima":
            complete_result, complete_error = self._parse_esprima_complete(source)
            if complete_result is not None:
                legacy_result = complete_result
            else:
                if language_hint is None:
                    # Without a complete parse the legacy chain can only recover a syntax-lowered,
                    # partial or failed result, and none of those wins over a clean structural
                    # projection. Decide that case first so the recovery chain only runs when
                    # its result can still be selected below.
                    early_structural = tree_sitter_backend.parse_tree_sitter(
                        source,
                        language_hint=None,
                    )
                    early_structural_parsed = True
                    if (
                        early_structural is not None
                        and early_structural.success
                        and not early_structural.partial
                    ):
                        return self._tree_sitter_result(early_structural)
                legacy_result = self._parse_esprima_recovery(source, complete_error)
        elif self._parser == "pyjsparser":
            legacy_result = self._parse_pyjsparser(source)
        else:
            legacy_result = self._parse_regex_fallback(source)

        # A complete legacy ESTree remains the least disruptive result for unhinted plain JS. When
        # it had to lower syntax, recover fragments, or fall back lexically, prefer the structural
        # backend: this is the production path that restores modern JS/JSX/TS/TSX semantics.
        if language_hint is None and legacy_result.completeness == "complete":
            return self._with_source_coordinate_metadata(legacy_result, source)

        structural = (
            early_structural
            if early_structural_parsed
            else tree_sitter_backend.parse_tree_sitter(
                source,
                language_hint=language_hint,
            )
        )
        if (
            structural is not None
            and structural.success
            and (
                not structural.partial
                or legacy_result.parser_used == "regex"
                or not legacy_result.success
            )
        ):
            return self._tree_sitter_result(structural)

        if language_hint is not None:
            reason = tree_sitter_backend.tree_sitter_availability_reason()
            errors = list(legacy_result.errors)
            errors.append(f"Requested {language_hint} structural backend unavailable: {reason}")
            gaps = tuple(dict.fromkeys((*legacy_result.capability_gaps, reason)))
            return self._with_source_coordinate_metadata(
                ParseResult(
                    success=legacy_result.success,
                    ast=legacy_result.ast,
                    errors=errors,
                    partial=legacy_result.partial,
                    parser_used=legacy_result.parser_used,
                    completeness=legacy_result.completeness,
                    capability_gaps=gaps,
                    truncation_reasons=legacy_result.truncation_reasons,
                ),
                source,
            )
        return self._with_source_coordinate_metadata(legacy_result, source)

    @staticmethod
    def _with_source_coordinate_metadata(
        result: ParseResult,
        source: str,
    ) -> ParseResult:
        if result.ast is not None:
            attach_ast_source_coordinate_metadata(
                result.ast,
                source,
                (
                    "utf16_code_unit"
                    if result.parser_used == "acorn"
                    else "unicode_code_point"
                ),
            )
        return result

    def _tree_sitter_result(
        self,
        result: tree_sitter_backend.TreeSitterParseResult,
    ) -> ParseResult:
        """Adapt the standalone backend result without coupling it back to this module.

        ``parse_tree_sitter`` already sealed the AST's source-coordinate metadata (Unicode code
        point space) for this exact source, and this adapter does not modify the AST, so the
        result needs no second seal: re-attaching would recompute the identical metadata,
        structural digest and admission node count.
        """

        if result.partial and not self.partial_on_error:
            return ParseResult(
                success=False,
                ast=None,
                errors=list(result.errors),
                partial=False,
                parser_used=result.parser_used,
                completeness="failed",
                capability_gaps=result.capability_gaps,
                truncation_reasons=result.truncation_reasons,
            )
        return ParseResult(
            success=result.success,
            ast=result.ast,
            errors=list(result.errors),
            partial=result.partial,
            parser_used=result.parser_used,
            completeness="partial" if result.partial else "complete",
            capability_gaps=result.capability_gaps,
            truncation_reasons=result.truncation_reasons,
        )

    def _hinted_syntax_fallback(
        self,
        source: str,
        language_hint: LanguageHint,
        prepared: tree_sitter_backend.TreeSitterPreparation,
    ) -> tuple[ParseResult | None, dict[str, str] | None]:
        """The unhinted chain's result for a hinted JS/JSX tree with a syntax error (FIX-RX3).

        tree-sitter-javascript rejects valid JavaScript that the unhinted chain reads: reserved words
        as module export names (``export{x as new}``, ``import{new as y}``) and as JSX attribute
        names (``<div class="x">``). The hinted parse of such a file was partial while remote
        ``scan`` of the same bytes was complete. This runs the unhinted chain (what ``scan`` runs)
        and returns its result when, and only when, that result is complete: ``(result, None)``.
        Otherwise ``(None, record)``: ``record`` is None when the unhinted result is not complete
        either (the honest hinted partial is kept unchanged) and a ``hinted_fallback`` record
        when an active work deadline cut the attempt (``outcome: analysis_deadline``).

        Bounds: the caller only gets here within the parse budget (the CST syntax scan was not
        truncated); the attempt reuses the hinted JavaScript-grammar tree as the unhinted chain's
        first candidate and never projects a tree whose result could not be complete; under an
        active work deadline it stops at half of the time left before the soft instant, so the
        hinted projection and the rules keep the rest of the window.
        """
        record = {"requested_language": language_hint, "reason": "hinted_syntax_error"}
        cut_ns: int | None = None
        deadline = current_deadline()
        if deadline is not None:
            now_ns = time.monotonic_ns()
            if now_ns >= deadline.soft_ns:
                return None, {
                    **record,
                    "outcome": ANALYSIS_DEADLINE_REASON,
                    "backend": f"tree-sitter-{language_hint}",
                }
            cut_ns = now_ns + (deadline.soft_ns - now_ns) // 2
        try:
            result = self._complete_unhinted_parse(
                source,
                record,
                cut_ns=cut_ns,
                javascript=prepared,
            )
        except _FallbackCut:
            return None, {
                **record,
                "outcome": ANALYSIS_DEADLINE_REASON,
                "backend": f"tree-sitter-{language_hint}",
            }
        return result, None

    def _complete_unhinted_parse(
        self,
        source: str,
        record: dict[str, str],
        *,
        cut_ns: int | None,
        javascript: tree_sitter_backend.TreeSitterPreparation,
    ) -> ParseResult | None:
        """``parse(source)`` without a hint when that result is complete, else None.

        The steps of the unhinted chain in ``parse`` in the same order, up to the last step that can
        still yield a complete result: native acorn, the complete esprima parse (or the configured
        legacy parser), then the unhinted structural parse. The recovery steps after it never yield
        a complete result and are not run. The returned AST is the chain's AST plus the
        ``parse_completeness["hinted_fallback"]`` record (``outcome: unhinted_complete``, the
        backend), recorded before the source-coordinate seal. Keep in step with ``parse``.
        """

        def fallback_record(parser_used: str) -> dict[str, str]:
            return {**record, "outcome": "unhinted_complete", "backend": parser_used}

        _check_fallback_cut(cut_ns)
        native_ast = native_acorn.parse_source(source, temp_dir=self.temp_dir)
        if native_ast is not None:
            return self._recorded_complete_result(
                ParseResult(
                    success=True,
                    ast=native_ast,
                    errors=[],
                    partial=False,
                    parser_used="acorn",
                    completeness="complete",
                ),
                source,
                fallback_record("acorn"),
            )
        if self._parser == "esprima":
            complete_result, _error = self._parse_esprima_complete(source, cut_ns=cut_ns)
            if complete_result is not None:
                return self._recorded_complete_result(
                    complete_result,
                    source,
                    fallback_record(complete_result.parser_used),
                )
        else:
            legacy_result = (
                self._parse_pyjsparser(source)
                if self._parser == "pyjsparser"
                else self._parse_regex_fallback(source)
            )
            if legacy_result.completeness == "complete":
                return self._recorded_complete_result(
                    legacy_result,
                    source,
                    fallback_record(legacy_result.parser_used),
                )
        _check_fallback_cut(cut_ns)
        prepared = tree_sitter_backend.prepare_tree_sitter(source, javascript=javascript)
        if not isinstance(prepared, tree_sitter_backend.TreeSitterPreparation):
            return None
        if prepared.syntax_partial:
            return None
        _check_fallback_cut(cut_ns)
        structural = prepared.convert(
            hinted_fallback=fallback_record(f"tree-sitter-{prepared.language}"),
        )
        if not structural.success or structural.partial:
            return None
        return self._tree_sitter_result(structural)

    def _recorded_complete_result(
        self,
        result: ParseResult,
        source: str,
        record: dict[str, str],
    ) -> ParseResult:
        """Record the hinted fallback on a complete legacy/native AST, then seal its coordinates."""
        if isinstance(result.ast, dict):
            existing = result.ast.get("parse_completeness")
            completeness = dict(existing) if isinstance(existing, dict) else {"status": "complete"}
            completeness["hinted_fallback"] = dict(record)
            result.ast["parse_completeness"] = completeness
        return self._with_source_coordinate_metadata(result, source)

    def _parse_esprima_complete(
        self,
        source: str,
        *,
        cut_ns: int | None = None,
    ) -> tuple[ParseResult | None, str]:
        """Parse the whole source with esprima, as a script first and then as a module.

        Returns ``(result, "")`` for a complete parse. When both goals fail (or the AST
        conversion raises), returns ``(None, message)`` with the message of the error that ended
        the attempt; ``_parse_esprima_recovery`` turns it into the legacy recovery result.
        ``cut_ns`` (the hinted fallback under a work deadline) makes the token loop raise
        ``_FallbackCut`` at that instant; without it the parse is ``esprima.parseScript`` /
        ``esprima.parseModule`` unchanged.
        """
        try:
            options = {
                "tolerant": self.tolerant,
                "loc": True,
                "range": True,
                "tokens": False,
                "comment": False,
            }

            # Try as script first
            try:
                ast = (
                    esprima.parseScript(source, options)
                    if cut_ns is None
                    else _cut_esprima_parse(source, options, module=False, cut_ns=cut_ns)
                )
                ast_dict = self._esprima_complete_ast(ast, source)
                return (
                    ParseResult(
                        success=True,
                        ast=ast_dict,
                        errors=[],
                        partial=False,
                        parser_used="esprima",
                    ),
                    "",
                )
            except esprima.Error:
                # Try as module
                try:
                    ast = (
                        esprima.parseModule(source, options)
                        if cut_ns is None
                        else _cut_esprima_parse(source, options, module=True, cut_ns=cut_ns)
                    )
                    ast_dict = self._esprima_complete_ast(ast, source)
                    return (
                        ParseResult(
                            success=True,
                            ast=ast_dict,
                            errors=[],
                            partial=False,
                            parser_used="esprima",
                        ),
                        "",
                    )
                except esprima.Error:
                    raise

        except Exception as e:
            return None, str(e)

    def _esprima_complete_ast(self, ast: Any, source: str) -> Any:
        """Convert a complete esprima parse of ``source`` into the dict AST.

        esprima numbers the lines of a zero-length input from 0 (its scanner starts at line 0 when
        the code is empty), while ESTree lines are 1-based, as every other backend and the
        source-coordinate binding count them. The empty Program is the only node of such a parse,
        so its location is the one position of the empty source.
        """
        ast_dict = self._esprima_to_dict(ast)
        if not source and isinstance(ast_dict, dict) and isinstance(ast_dict.get("loc"), dict):
            ast_dict["loc"] = {
                "start": {"line": 1, "column": 0},
                "end": {"line": 1, "column": 0},
            }
        return ast_dict

    def _parse_esprima_recovery(self, source: str, error: str) -> ParseResult:
        """Recover a legacy result after the complete esprima parse failed with ``error``.

        Tries the syntax-lowered source, then (tolerant + partial_on_error) the blank-line chunk
        recovery with its lexical fallback; otherwise reports the failure. Never returns a
        ``complete`` result.
        """
        normalized = self._normalize_modern_syntax_for_esprima(source)
        if normalized != source:
            normalized_result = self._try_parse_esprima_source(
                normalized,
                parser_used="esprima-normalized",
            )
            if normalized_result is not None:
                return normalized_result
        if self.tolerant and self.partial_on_error:
            return self._partial_parse_esprima(source, error)
        return ParseResult(
            success=False,
            ast=None,
            errors=[error],
            partial=False,
            parser_used="esprima",
            completeness="failed",
        )

    def _try_parse_esprima_source(
        self,
        source: str,
        parser_used: str,
    ) -> ParseResult | None:
        """Try parsing a source string as script/module with esprima."""
        options = {
            "tolerant": self.tolerant,
            "loc": True,
            "range": True,
            "tokens": False,
            "comment": False,
        }
        for parser_fn in (esprima.parseScript, esprima.parseModule):
            try:
                ast = parser_fn(source, options)
                ast_dict = self._esprima_to_dict(ast)
                syntax_lowered = parser_used == "esprima-normalized"
                if syntax_lowered:
                    ast_dict["partial"] = True
                    ast_dict["parser_capability"] = "syntax_lowered"
                return ParseResult(
                    success=True,
                    ast=ast_dict,
                    errors=(
                        ["Parser syntax lowering applied; semantics may be incomplete"]
                        if syntax_lowered
                        else []
                    ),
                    partial=syntax_lowered,
                    parser_used=parser_used,
                    completeness="partial" if syntax_lowered else "complete",
                    capability_gaps=("modern_syntax_lowered",) if syntax_lowered else (),
                )
            except esprima.Error:
                continue
            except Exception:
                # RecursionError (deep AST -> _esprima_to_dict) or any other unexpected
                # failure must fall through to the next parser / the regex fallback, never
                # abort the parse stage and the whole scan.
                continue
        return None

    def _normalize_modern_syntax_for_esprima(self, source: str) -> str:
        """Best-effort syntax normalization for parser-unsupported operators."""
        result: list[str] = []
        state = "code"
        string_quote = ""
        template_expr_stack: list[int] = []
        regex_in_char_class = False
        lexical_goal = LexicalGoal()
        i = 0

        while i < len(source):
            char = source[i]
            next_char = source[i + 1] if i + 1 < len(source) else ""

            if state == "code":
                if char == "/" and next_char == "/":
                    result.append("//")
                    state = "line_comment"
                    i += 2
                    continue
                if char == "/" and next_char == "*":
                    result.append("/*")
                    state = "block_comment"
                    i += 2
                    continue
                if char == "/" and lexical_goal.can_start_regex(source, i):
                    result.append(char)
                    state = "regex"
                    regex_in_char_class = False
                    i += 1
                    continue
                if char in {"'", '"', "`"}:
                    string_quote = char
                    result.append(char)
                    state = "string"
                    i += 1
                    continue
                is_template_boundary = bool(
                    template_expr_stack
                    and char == "}"
                    and template_expr_stack[-1] == 1
                )
                if not is_template_boundary:
                    lexical_goal.observe_code_char(source, i)
                if char == "?" and next_char == "?" and i + 2 < len(source) and source[i + 2] == "=":
                    result.append(" = ")
                    i += 3
                    continue
                # Logical-assignment operators `||=` / `&&=` (ES2021) are unparseable by esprima.
                # Width-preserving downgrade to a plain assignment (mirrors `??=` above): `a ||= b`
                # -> `a  =  b` keeps the assignment SHAPE so kill/gen taint tracking and helper
                # analysis survive, instead of the whole (often single-line minified) bundle
                # collapsing to the string-only regex fallback that ZEROES every AST detector.
                # `|=`/`&=` (bitwise, 2 chars) and plain `||`/`&&` are left for esprima -- the
                # `next_char == char and source[i + 2] == "="` guard matches only the 3-char forms.
                if char in ("|", "&") and next_char == char and i + 2 < len(source) and source[i + 2] == "=":
                    result.append(" = ")
                    i += 3
                    continue
                if char == "?" and next_char == "?":
                    # Preserve width while downgrading to an older logical operator
                    # so esprima can still recover a usable AST for helper analysis.
                    result.append("||")
                    i += 2
                    continue
                # Optional chaining `?.` (ES2020) -- esprima cannot parse it, so a single-line
                # minified bundle that uses it fails the full parse and collapses to the string-only
                # regex fallback, ZEROING every AST detector (endpoints/sinks/taint/flags/debug).
                # Downgrade `?.` to plain member access, width-preserving (absolute char offsets are
                # relied on by enh1 access-control gating). GUARD: `a?.5:b` is the ternary operator
                # with a fractional literal, NOT optional chaining -- leave it for esprima.
                if char == "?" and next_char == ".":
                    after = source[i + 2] if i + 2 < len(source) else ""
                    if after.isdigit():
                        result.append(char)          # ternary `?.5` -> leave `?` intact
                        i += 1
                        continue
                    if after in ("(", "["):          # `?.(` optional call / `?.[` computed
                        result.append("  ")          # 2 spaces ('.' before ( / [ is illegal)
                        i += 2
                        continue
                    result.append(" ")               # `?.id` -> ` .id`
                    i += 1
                    continue
                if template_expr_stack:
                    if char == "{":
                        template_expr_stack[-1] += 1
                    elif char == "}":
                        template_expr_stack[-1] -= 1
                        if template_expr_stack[-1] == 0:
                            template_expr_stack.pop()
                            result.append(char)
                            state = "string"
                            string_quote = "`"
                            lexical_goal.note_operand()
                            i += 1
                            continue
                result.append(char)
                i += 1
                continue

            if state == "string":
                if string_quote == "`" and char == "$" and next_char == "{":
                    result.append("${")
                    template_expr_stack.append(1)
                    state = "code"
                    lexical_goal.enter_template_expression()
                    i += 2
                    continue
                result.append(char)
                if char == "\\" and i + 1 < len(source):
                    result.append(source[i + 1])
                    i += 2
                    continue
                if char == string_quote:
                    state = "code"
                    lexical_goal.note_operand()
                i += 1
                continue

            if state == "regex":
                result.append(char)
                if is_line_terminator(char):
                    state = "code"
                    lexical_goal.note_operand()
                    i += 1
                    continue
                if (
                    char == "\\"
                    and i + 1 < len(source)
                    and not is_line_terminator(source[i + 1])
                ):
                    result.append(source[i + 1])
                    i += 2
                    continue
                if char == "[":
                    regex_in_char_class = True
                    i += 1
                    continue
                if char == "]" and regex_in_char_class:
                    regex_in_char_class = False
                    i += 1
                    continue
                if char == "/" and not regex_in_char_class:
                    state = "code"
                    lexical_goal.note_operand()
                i += 1
                continue

            if state == "line_comment":
                result.append(char)
                if is_line_terminator(char):
                    state = "code"
                i += 1
                continue

            if state == "block_comment":
                result.append(char)
                if char == "*" and next_char == "/":
                    result.append("/")
                    state = "code"
                    i += 2
                    continue
                i += 1
                continue

        return "".join(result)

    def _partial_parse_esprima(
        self,
        source: str,
        error: str,
    ) -> ParseResult:
        """Attempt partial parsing when full parsing fails."""
        # Split into blank-line-separated chunks and parse what we can. A capturing split keeps the
        # delimiters so CRLF sources (\r\n\r\n) recover too -- plain source.split("\n\n") finds no
        # delimiter in CRLF and returns the whole (already-failing) source as one chunk, recovering
        # nothing. Even parts are chunks, odd parts are the matched blank-line delimiters (DQ-P05).
        parts = re.split(r"(\r\n\r\n|\n\n|\r\r)", source)
        body = []
        errors = [error]
        chunk_starts: set[int] = set()
        running_offset = 0
        for part_index, part in enumerate(parts):
            if part_index % 2 == 0:
                chunk_starts.add(running_offset)
            running_offset += len(part)
        code_chunk_starts = code_context_offsets(source, chunk_starts)

        # Each chunk is parsed INDEPENDENTLY, so esprima's loc.line and range start at the chunk, not
        # the original source. Translate them back to ABSOLUTE positions with ONE line-start table
        # of the whole source in esprima's own line model (\r\n as one break; lone \r, \n, U+2028,
        # U+2029 each as one) -- else a CR-only / \r\r-delimited source would mislabel every
        # recovered node's line (DQ-P05). A chunk's line offset is the row of its start offset: a
        # chunk starts right after a blank-line delimiter, so its first line starts at the chunk and
        # columns need no shift (a chunk after a `\r\r` delimiter that splits a CRLF pair begins
        # with that `\n`, so its first line holds no node). The table is built once in O(n) and
        # each chunk costs one O(log n) lookup, so many blank-line chunks stay linear (a reachable
        # ReDoS on the default partial-parse path when recounted per chunk).
        line_starts = _esprima_line_starts(source)
        char_offset = 0
        for i, part in enumerate(parts):
            # Odd parts are the captured blank-line delimiters (2 chars for \n\n/\r\r, 4 for
            # \r\n\r\n); a chunk that starts inside a comment or literal is not code.
            if i % 2 == 1 or char_offset not in code_chunk_starts:
                char_offset += len(part)
                continue
            chunk = part
            line_offset = bisect.bisect_right(line_starts, char_offset) - 1
            try:
                chunk_ast = esprima.parseScript(
                    chunk,
                    {"tolerant": True, "loc": True, "range": True}
                )
                chunk_dict = self._esprima_to_dict(chunk_ast)
                self._offset_ast_positions(chunk_dict, line_offset, char_offset)
                body.extend(chunk_dict.get("body", []))
            except Exception:
                pass
            char_offset += len(chunk)

        if body:
            # The recovered Program spans the whole source, like the structural backend's partial
            # Program: its range and loc bind the recovered chunks to the exact input (source
            # coordinate seal, binding authority), and the text outside every recovered statement
            # stays inside the Program range.
            end_row = len(line_starts) - 1
            return ParseResult(
                success=True,
                ast={
                    "type": "Program",
                    "body": body,
                    "partial": True,
                    "range": [0, len(source)],
                    "loc": {
                        "start": {"line": 1, "column": 0},
                        "end": {"line": end_row + 1, "column": len(source) - line_starts[end_row]},
                    },
                },
                errors=errors,
                partial=True,
                parser_used="esprima",
                completeness="partial",
                capability_gaps=("unparsed_source_regions",),
            )

        # Last resort: regex fallback
        return self._parse_regex_fallback(source)

    def _offset_ast_positions(self, node: Any, line_offset: int, char_offset: int) -> None:
        """Translate a chunk-local AST's loc.line and range offsets to ABSOLUTE positions in the
        original source. Used by partial parsing, which parses each blank-line-separated chunk
        independently. Iterative (explicit stack) to avoid RecursionError on deep/obfuscated ASTs;
        an id()-guarded `seen` set offsets each node exactly once (and neutralizes the cycle-
        collapsed `{}` sentinels _esprima_to_dict emits)."""
        if line_offset == 0 and char_offset == 0:
            return
        stack: list = [node]
        seen: set[int] = set()
        while stack:
            cur = stack.pop()
            if isinstance(cur, list):
                stack.extend(cur)
                continue
            if not isinstance(cur, dict):
                continue
            nid = id(cur)
            if nid in seen:
                continue
            seen.add(nid)
            loc = cur.get("loc")
            if isinstance(loc, dict):
                for k in ("start", "end"):
                    p = loc.get(k)
                    if isinstance(p, dict) and isinstance(p.get("line"), int):
                        p["line"] += line_offset
            rng = cur.get("range")
            if isinstance(rng, list) and len(rng) >= 2:
                try:
                    rng[0] = int(rng[0]) + char_offset
                    rng[1] = int(rng[1]) + char_offset
                except (TypeError, ValueError):
                    pass
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)

    def _esprima_to_dict(self, node: Any, _seen: set[int] | None = None) -> Any:
        """Convert esprima node to dictionary."""
        if node is None:
            return None
        if isinstance(node, (int, float, bool, str)):
            return node

        if _seen is None:
            _seen = set()

        node_id = id(node)
        if node_id in _seen:
            return {}
        _seen.add(node_id)

        if hasattr(node, "toDict"):
            return self._sanitize_esprima_data(node.toDict())

        if isinstance(node, dict):
            return self._sanitize_esprima_data(node)

        # Manual conversion for esprima nodes
        result: dict[str, Any] = {}
        for key in dir(node):
            if key.startswith("_"):
                continue

            value = getattr(node, key)

            if callable(value):
                continue

            if hasattr(value, "__iter__") and not isinstance(value, (str, dict)):
                result[key] = [self._esprima_to_dict(item, _seen) for item in value]
            elif hasattr(value, "toDict") or hasattr(value, "type"):
                result[key] = self._esprima_to_dict(value, _seen)
            else:
                result[key] = value

        return self._sanitize_esprima_data(result)

    def _sanitize_esprima_data(self, value: Any) -> Any:
        """Convert parser output into JSON-safe AST data."""
        if value is None or isinstance(value, (int, float, bool, str)):
            return value
        if isinstance(value, re.Pattern):
            # Regex literals are already represented by sibling `raw` and
            # `regex` fields. Keeping the compiled Python object breaks AST
            # persistence and checkpoint serialization.
            return None
        if isinstance(value, dict):
            sanitized = {
                key: self._sanitize_esprima_data(item)
                for key, item in value.items()
            }
            if sanitized.get("type") == "Literal" and type(sanitized.get("value")) is int:
                # esprima keeps hex/octal/binary literals as exact ints of any size; one beyond the
                # double range would make later float()/repr() of the AST raise (JS: Infinity).
                sanitized["value"] = js_numeric_literal_value(sanitized["value"])
            return sanitized
        if isinstance(value, (list, tuple)):
            return [self._sanitize_esprima_data(item) for item in value]
        if isinstance(value, set):
            return [self._sanitize_esprima_data(item) for item in sorted(value, key=repr)]
        return None

    def _parse_pyjsparser(self, source: str) -> ParseResult:
        """Parse using pyjsparser."""
        try:
            parser = pyjsparser.PyJsParser()
            ast = parser.parse(source)

            return ParseResult(
                success=True,
                ast=ast,
                errors=[],
                partial=False,
                parser_used="pyjsparser",
                completeness="complete",
            )

        except Exception as e:
            if self.tolerant and self.partial_on_error:
                return self._parse_regex_fallback(source)

            return ParseResult(
                success=False,
                ast=None,
                errors=[str(e)],
                partial=False,
                parser_used="pyjsparser",
                completeness="failed",
            )

    # Security limits for regex fallback
    MAX_STRINGS_EXTRACTED = 10000
    # All string literals of a source that is analyzed as text only. With more of them the pseudo-tree
    # exceeds the detectors' work limit (4,000,000; a literal takes 47), and no secret is found at all.
    MAX_TEXT_ANALYSIS_STRINGS = 80000
    MAX_STRING_LENGTH = 10000

    def _read_as_text(self, source: str, reason: str) -> ParseResult:
        """The string literals of a source that is not parsed (`parser.text_mode`)."""
        if not self.partial_on_error:
            return ParseResult(
                success=False,
                ast=None,
                errors=[f"Not parsed ({reason})"],
                partial=False,
                parser_used="regex",
                completeness="failed",
            )
        result = self._parse_regex_fallback(source, text_analysis=True)
        assert result.ast is not None
        result.ast["parse_completeness"][TEXT_ANALYSIS_KEY] = reason
        result.errors[0] = f"Analyzed as text only ({reason}) - structural AST unavailable"
        return self._with_source_coordinate_metadata(result, source)

    def _parse_regex_fallback(self, source: str, *, text_analysis: bool = False) -> ParseResult:
        """
        Fallback parser using regex for string extraction.

        This doesn't produce a real AST but extracts useful data.
        Security: Limited to prevent memory exhaustion attacks: ``MAX_STRINGS_EXTRACTED`` literals
        per quote. A ``text_analysis`` reads up to ``MAX_TEXT_ANALYSIS_STRINGS`` in all, and the
        second half of them only from values that it has not seen: two thirds of the literals of a
        bundle repeat an earlier one.
        """
        max_strings = self.MAX_TEXT_ANALYSIS_STRINGS if text_analysis else self.MAX_STRINGS_EXTRACTED
        seen: set[int] = set()
        # Extract string literals with limits: (literal node, source start, source end).
        strings: list[tuple[dict[str, Any], int, int]] = []

        # Precompute newline offsets ONCE so a literal's line/column is an O(log lines) bisect rather
        # than self._get_loc's per-literal source[:offset].split("\n") (O(offset)) -> which, called
        # per extracted string on a single-line minified bundle, is O(n^2).
        line_end_positions = [
            match.end() - 1
            for match in re.finditer(r"\r\n|\r|\n|\u2028|\u2029", source)
        ]

        def position(offset: int) -> dict[str, int]:
            line = bisect.bisect_right(line_end_positions, offset - 1) + 1
            column = offset - (line_end_positions[line - 2] + 1) if line > 1 else offset
            return {"line": line, "column": column}

        def loc_for(start: int, end: int) -> dict[str, dict[str, int]]:
            # Exact start AND end, so the pseudo-AST binds to its source like every parser output
            # (a fresh object per node: no aliased coordinates across nodes).
            return {"start": position(start), "end": position(end)}

        # Scan once in lexical source order, excluding comments and regex bodies. Keep independent
        # per-quote budgets so a flood of one quote type cannot starve another, while retained nodes
        # still preserve source order (DQ-P03/P04).
        counts = {'"': 0, "'": 0, "`": 0}
        truncation_reasons: set[str] = set()
        for start, end, quote in self._scan_js_literals(source):
            read = len(strings) if text_analysis else counts[quote]
            if read >= max_strings:
                truncation_reasons.add(f"{quote}-literal count cap {max_strings}")
                continue
            raw = source[start:end]
            if text_analysis:
                identity = hash(raw)
                if identity in seen and read * 2 >= max_strings:
                    truncation_reasons.add(f"repeated literals after {max_strings // 2}")
                    continue
                seen.add(identity)
            raw_value = raw[1:-1]
            value = raw_value
            if len(value) > self.MAX_STRING_LENGTH:
                value = value[:self.MAX_STRING_LENGTH] + "..."
                truncation_reasons.add(f"literal length cap {self.MAX_STRING_LENGTH}")
            strings.append(({
                "type": "Literal",
                "value": value,
                "raw": raw[:self.MAX_STRING_LENGTH],
                "loc": loc_for(start, end),
                "range": [start, end],
            }, start, end))
            counts[quote] += 1

            # Preserve the established JSON-in-a-JS-string recovery without returning to
            # context-free quote matching. Only syntactically valid JSON is expanded, so examples
            # in comments/ordinary prose remain excluded while serialized endpoint values survive.
            if quote != '"' and len(raw_value) <= self.MAX_STRING_LENGTH:
                for nested_value in self._json_string_values(raw_value):
                    if (len(strings) if text_analysis else counts['"']) >= max_strings:
                        truncation_reasons.add(f'"-literal count cap {max_strings}')
                        break
                    nested = nested_value
                    if len(nested) > self.MAX_STRING_LENGTH:
                        nested = nested[:self.MAX_STRING_LENGTH] + "..."
                        truncation_reasons.add(f"literal length cap {self.MAX_STRING_LENGTH}")
                    strings.append(({
                        "type": "Literal",
                        "value": nested,
                        "raw": json.dumps(nested_value)[:self.MAX_STRING_LENGTH],
                        "loc": loc_for(start, end),
                        "range": [start, end],
                    }, start, end))
                    counts['"'] += 1

        # Create a pseudo-AST with extracted strings. Each pseudo-statement spans exactly its
        # literal, and the Program spans the whole source like the other partial Programs, so the
        # source-coordinate binding authenticates it with partial authority (`regex_fallback`)
        # instead of discarding every extracted literal.
        body = [
            {
                "type": "ExpressionStatement",
                "expression": literal,
                "loc": loc_for(start, end),
                "range": [start, end],
            }
            for literal, start, end in strings
        ]

        errors = ["Used lexical fallback - structural AST unavailable"]
        for reason in sorted(truncation_reasons):
            errors.append(f"String extraction truncated: {reason}")

        capability_gaps = ["structural_ast_unavailable", "control_flow_unavailable"]
        if not native_acorn.native_parser_available():
            capability_gaps.append(
                f"native_acorn_{native_acorn.native_parser_availability_reason()}"
            )
        completeness = {
            "state": "partial",
            "capability_gaps": capability_gaps,
            "truncation_reasons": sorted(truncation_reasons),
        }

        return ParseResult(
            success=True,
            ast={
                "type": "Program",
                "body": body,
                "partial": True,
                "regex_fallback": True,
                "parse_completeness": completeness,
                "range": [0, len(source)],
                "loc": loc_for(0, len(source)),
            },
            errors=errors,
            partial=True,
            parser_used="regex",
            completeness="partial",
            capability_gaps=tuple(capability_gaps),
            truncation_reasons=tuple(sorted(truncation_reasons)),
        )

    def _scan_js_literals(self, source: str) -> Iterator[tuple[int, int, str]]:
        """Yield exact lexical literals while scanning template interpolations as code.

        Dynamic template raw text is not an exact runtime string and is therefore not emitted as a
        literal. Its `${...}` regions are still scanned, including nested static templates.
        """
        length = len(source)
        cursor = 0
        state = "code"
        template_frames: list[dict[str, int | bool]] = []
        interpolation_depths: list[int] = []
        lexical_goal = LexicalGoal()
        while cursor < length:
            if state == "template":
                char = source[cursor]
                next_char = source[cursor + 1] if cursor + 1 < length else ""
                if char == "\\" and cursor + 1 < length:
                    cursor += 2
                    continue
                if char == "$" and next_char == "{":
                    template_frames[-1]["dynamic"] = True
                    interpolation_depths.append(0)
                    state = "code"
                    lexical_goal.enter_template_expression()
                    cursor += 2
                    continue
                if char == "`":
                    cursor += 1
                    frame = template_frames.pop()
                    if not frame["dynamic"]:
                        yield int(frame["start"]), cursor, "`"
                    state = "code"
                    lexical_goal.note_operand()
                    continue
                cursor = template_run_end(source, cursor + 1)
                continue

            char = source[cursor]
            if char == "/" and source.startswith("//", cursor):
                cursor = line_comment_end(source, cursor + 2)
                continue
            if char == "/" and source.startswith("/*", cursor):
                close = source.find("*/", cursor + 2)
                cursor = length if close < 0 else close + 2
                continue

            if char == "/" and lexical_goal.can_start_regex(source, cursor):
                cursor += 1
                in_class = False
                while cursor < length:
                    current = source[cursor]
                    if (
                        current == "\\"
                        and cursor + 1 < length
                        and not is_line_terminator(source[cursor + 1])
                    ):
                        cursor += 2
                        continue
                    if is_line_terminator(current):
                        lexical_goal.note_operand()
                        break
                    if current == "[":
                        in_class = True
                    elif current == "]":
                        in_class = False
                    elif current == "/" and not in_class:
                        cursor += 1
                        while cursor < length and source[cursor].isalpha():
                            cursor += 1
                        lexical_goal.note_operand()
                        break
                    cursor += 1
                continue

            if interpolation_depths:
                if char == "{":
                    interpolation_depths[-1] += 1
                    lexical_goal.observe_code_char(source, cursor)
                    cursor += 1
                    continue
                if char == "}":
                    if interpolation_depths[-1] == 0:
                        interpolation_depths.pop()
                        state = "template"
                        lexical_goal.note_operand()
                        cursor += 1
                        continue
                    interpolation_depths[-1] -= 1
                    lexical_goal.observe_code_char(source, cursor)
                    cursor += 1
                    continue

            if char == "`":
                template_frames.append({"start": cursor, "dynamic": False})
                state = "template"
                cursor += 1
                continue
            if char not in {'"', "'"}:
                cursor = lexical_goal.consume(source, cursor)
                continue
            start, end = cursor, string_end(source, cursor + 1, char)
            if end is None:
                return
            cursor = end
            lexical_goal.note_operand()
            yield start, cursor, char

    @staticmethod
    def _json_string_values(value: str) -> Iterator[str]:
        """Yield JSON object keys and string leaves in deterministic document order."""
        stripped = value.strip()
        if not stripped or stripped[0] not in "[{":
            return
        try:
            # `loads_json_text`: one number with more digits than Python converts no longer
            # hides every string of the document.
            decoded = loads_json_text(stripped)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return
        stack = [decoded]
        while stack:
            current = stack.pop()
            if isinstance(current, str):
                yield current
            elif isinstance(current, list):
                stack.extend(reversed(current))
            elif isinstance(current, dict):
                ordered: list[Any] = []
                for key, item in current.items():
                    ordered.extend((key, item))
                stack.extend(reversed(ordered))

    @staticmethod
    def _scan_quoted_literals(source: str, quote: str) -> Iterator[tuple[int, int]]:
        """Yield (start, end_exclusive) for each `quote...quote` literal, context-free per quote type
        -- the SAME extraction set as the old re.finditer(r'Q([^Q\\]|\\.)*Q') but in a single LINEAR
        pass. The regex re-scanned to EOF from EVERY quote anchor, so an unterminated / escaped-quote
        run (reachable on the default regex-fallback path when esprima fails first) was O(n^2). Body
        rules mirror the regex: an ordinary char (incl. a RAW newline) is body; `\\` + a NON-newline
        is an escape pair (the regex's `\\.` -- `.` is non-DOTALL, so it never spans a newline); `\\`
        at EOF or before a newline is a BARRIER the regex body cannot consume, and no quote precedes
        it (else that quote would have closed the string), so no literal of this type starts before
        the barrier -- skip past it in O(1). i only advances, so the whole scan is O(n)."""
        n = len(source)
        i = 0
        while i < n:
            if source[i] != quote:
                i += 1
                continue
            j = i + 1
            barrier = -1
            while j < n:
                c = source[j]
                if c == "\\":
                    if j + 1 < n and source[j + 1] != "\n":
                        j += 2          # `\\.` escape pair (non-newline follower)
                        continue
                    barrier = j         # `\\` at EOF or before a newline -> regex body stops here
                    break
                if c == quote:
                    break               # closing quote
                j += 1
            if j < n and source[j] == quote:
                yield i, j + 1
                i = j + 1
            elif barrier >= 0:
                i = barrier + 1         # no literal starts in (i, barrier]; resume past the barrier
            else:
                return                  # unterminated to EOF: no closing quote of this type remains

    def _get_loc(self, source: str, offset: int) -> dict:
        """Get line/column location from character offset."""
        lines = source[:offset].split("\n")
        line = len(lines)
        column = len(lines[-1]) if lines else 0

        return {
            "start": {"line": line, "column": column},
            "end": {"line": line, "column": column},
        }


def parse_js(
    source: str,
    tolerant: bool = True,
    partial_on_error: bool = True,
    *,
    language_hint: LanguageHint | None = None,
) -> ParseResult:
    """
    Convenience function to parse JavaScript.

    Args:
        source: JavaScript source code
        tolerant: Whether to use error-tolerant parsing
        partial_on_error: On a full-parse failure, fall back to a partial/regex parse (DQ-P13)
        language_hint: Optional explicit JavaScript/JSX/TypeScript/TSX grammar

    Returns:
        ParseResult with AST
    """
    parser = JSParser(tolerant=tolerant, partial_on_error=partial_on_error)
    return parser.parse(source, language_hint=language_hint)
