"""Small shared lexical-goal tracker for parser fallback and source masking."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

LINE_TERMINATORS = frozenset({"\r", "\n", "\u2028", "\u2029"})

_CONTROL_HEADERS = frozenset({"if", "while", "for", "with", "switch", "catch"})
_STATEMENT_BLOCK_PREFIXES = frozenset({
    "",
    ";",
    "{",
    "control_close",
    "do",
    "else",
    "finally",
    "function_decl_close",
    "statement_close",
    "try",
})
_REGEX_PREFIX_WORDS = frozenset({
    "await",
    "case",
    "delete",
    "do",
    "else",
    "in",
    "instanceof",
    "new",
    "return",
    "throw",
    "typeof",
    "void",
    "yield",
})
_REGEX_PREFIX_TOKENS = frozenset({
    "",
    "(",
    "[",
    "{",
    ",",
    ";",
    ":",
    "=",
    "?",
    "!",
    "&",
    "|",
    "^",
    "~",
    "+",
    "-",
    "*",
    "/",
    "%",
    "<",
    ">",
    "control_close",
    "statement_close",
    "expression_start",
    *_REGEX_PREFIX_WORDS,
})
_SIGNIFICANT_WORDS = (
    _CONTROL_HEADERS
    | _STATEMENT_BLOCK_PREFIXES
    | _REGEX_PREFIX_WORDS
    | {"async", "class", "default", "export", "function"}
)
_DECLARATION_PREFIXES = frozenset({"", ";", "{", "default", "export", "statement_close"})


_WORD = re.compile(r"[\w$]*")
_LINE_COMMENT = re.compile("[^\r\n\u2028\u2029]*")
_STRING_RUN = {quote: re.compile(rf"[^{quote}\\]*") for quote in "'\"`"}
_TEMPLATE_RUN = re.compile(r"[^`$\\]*")


def is_line_terminator(char: str) -> bool:
    """Return whether one code point terminates ECMAScript line comments/regex literals."""
    return char in LINE_TERMINATORS


def line_comment_end(source: str, start: int) -> int:
    """Return the first ECMAScript line-terminator offset, or ``len(source)``."""
    found = _LINE_COMMENT.match(source, start)
    return start if found is None else max(start, found.end())


def string_end(source: str, start: int, quote: str) -> int | None:
    """The offset after the ``quote`` that closes the string whose content begins at ``start``.

    ``None`` when nothing closes it. Line terminators and ``${`` are ordinary content.
    """
    run, cursor, length = _STRING_RUN[quote], start, len(source)
    while cursor < length:
        cursor = run.match(source, cursor).end()  # type: ignore[union-attr]
        if cursor < length and source[cursor] == quote:
            return cursor + 1
        cursor += 2
    return None


def template_run_end(source: str, start: int) -> int:
    """The first backtick, ``$`` or backslash of template text from ``start``, or its end."""
    return _TEMPLATE_RUN.match(source, start).end()  # type: ignore[union-attr]


@dataclass
class LexicalGoal:
    """Track enough forward token context to distinguish regex literals from division.

    Callers remain responsible for skipping strings, templates, comments and regex bodies. They feed
    only executable code characters through :meth:`observe_code_char` and mark skipped literals as
    operands. The tracker is linear: every call performs O(1) work except the first character of an
    identifier, whose forward scan is skipped by subsequent calls through ``_identifier_end``.
    """

    last_token: str = ""
    _paren_kinds: list[str] = field(default_factory=list)
    _brace_kinds: list[str] = field(default_factory=list)
    _identifier_end: int = 0
    _async_context: str | None = None
    _pending_classes: list[tuple[str, int]] = field(default_factory=list)

    def can_start_regex(self, source: str, index: int) -> bool:
        """Return whether `/` at ``index`` begins a regex in the current lexical goal."""
        if (
            index > 0
            and source[index - 1] == "<"
            and index + 1 < len(source)
            and (source[index + 1].isalpha() or source[index + 1] in "_$>")
        ):
            return False
        return self.last_token in _REGEX_PREFIX_TOKENS

    def note_operand(self) -> None:
        """Record a skipped literal/template/regex as one completed expression operand."""
        self.last_token = "operand"

    def enter_template_expression(self) -> None:
        """Enter `${...}` code without adding its delimiter to ordinary brace balance."""
        self.last_token = "expression_start"

    def consume(self, source: str, index: int) -> int:
        """Observe the executable character at ``index``; the next one that can matter follows.

        The rest of an identifier says nothing more, so it is skipped.
        """
        self.observe_code_char(source, index)
        return max(index + 1, self._identifier_end)

    def observe_code_char(self, source: str, index: int) -> None:
        """Consume one ordinary executable-code character at ``index``."""
        char = source[index]
        if char.isspace():
            return

        is_identifier_char = char.isalnum() or char in "_$"
        if is_identifier_char:
            if index < self._identifier_end:
                return
            if char.isdigit():
                self.last_token = "operand"
                return
            end = _WORD.match(source, index).end()  # type: ignore[union-attr]
            token = source[index:end]
            self._identifier_end = end
            if token == "async":
                self._async_context = self.last_token
                self.last_token = "async"
                return
            if token == "function":
                context = self._async_context if self.last_token == "async" else self.last_token
                kind = "function_decl" if context in _DECLARATION_PREFIXES else "function_expr"
                self.last_token = kind
                self._async_context = None
                return
            self._async_context = None
            if token == "class":
                kind = "statement" if self.last_token in _DECLARATION_PREFIXES else "expression"
                self._pending_classes.append((kind, len(self._paren_kinds)))
                self.last_token = "class"
                return
            if self.last_token in {"function_decl", "function_expr"}:
                return
            if self.last_token == ".":
                self.last_token = "operand"
            else:
                self.last_token = token if token in _SIGNIFICANT_WORDS else "operand"
            return

        if char == "(":
            if self.last_token in {"function_decl", "function_expr"}:
                kind = self.last_token
            else:
                kind = "control" if self.last_token in _CONTROL_HEADERS else "ordinary"
            self._paren_kinds.append(kind)
            self.last_token = "("
            return
        if char == ")":
            kind = self._paren_kinds.pop() if self._paren_kinds else "ordinary"
            if kind == "control":
                self.last_token = "control_close"
            elif kind == "function_decl":
                self.last_token = "function_decl_close"
            elif kind == "function_expr":
                self.last_token = "function_expr_close"
            else:
                self.last_token = "operand"
            return
        if char == "{":
            if self._pending_classes and self._pending_classes[-1][1] == len(self._paren_kinds):
                kind, _ = self._pending_classes.pop()
            else:
                kind = "statement" if self.last_token in _STATEMENT_BLOCK_PREFIXES else "expression"
            self._brace_kinds.append(kind)
            self.last_token = "{"
            return
        if char == "}":
            kind = self._brace_kinds.pop() if self._brace_kinds else "expression"
            self.last_token = "statement_close" if kind == "statement" else "operand"
            return
        if char in "]":
            self.last_token = "operand"
            return
        if char in "+-" and index > 0 and source[index - 1] == char:
            self.last_token = "operand"
            return
        if char == ".":
            self.last_token = "."
            return
        if char == "*" and self.last_token in {"function_decl", "function_expr"}:
            return
        if char in "[,:;=?!&|^~+-*/%<>":
            self.last_token = char
            return
        self.last_token = "operand"


def code_context_offsets(source: str, offsets: set[int]) -> set[int]:
    """Return candidate offsets where a JS token may start, excluding inert lexical text."""
    code_offsets: set[int] = set()
    state = "code"
    interpolation_depths: list[int] = []
    lexical_goal = LexicalGoal()
    index = 0
    length = len(source)
    while index <= length:
        if index in offsets and state == "code":
            code_offsets.add(index)
        if index == length:
            break
        char = source[index]
        next_char = source[index + 1] if index + 1 < length else ""

        if state in {"single", "double"}:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == ("'" if state == "single" else '"'):
                state = "code"
                lexical_goal.note_operand()
            index += 1
            continue
        if state == "template":
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == "`":
                state = "code"
                lexical_goal.note_operand()
                index += 1
                continue
            if char == "$" and next_char == "{":
                interpolation_depths.append(0)
                state = "code"
                lexical_goal.enter_template_expression()
                index += 2
                continue
            index += 1
            continue
        if state == "line_comment":
            if is_line_terminator(char):
                state = "code"
            index += 1
            continue
        if state == "block_comment":
            if char == "*" and next_char == "/":
                state = "code"
                index += 2
            else:
                index += 1
            continue

        if char == "/" and next_char == "/":
            state = "line_comment"
            index += 2
            continue
        if char == "/" and next_char == "*":
            state = "block_comment"
            index += 2
            continue
        if char == "'":
            state = "single"
            index += 1
            continue
        if char == '"':
            state = "double"
            index += 1
            continue
        if char == "`":
            state = "template"
            index += 1
            continue
        if char == "/" and lexical_goal.can_start_regex(source, index):
            index += 1
            in_class = False
            while index < length:
                current = source[index]
                if (
                    current == "\\"
                    and index + 1 < length
                    and not is_line_terminator(source[index + 1])
                ):
                    index += 2
                    continue
                if is_line_terminator(current):
                    lexical_goal.note_operand()
                    break
                if current == "[":
                    in_class = True
                elif current == "]":
                    in_class = False
                elif current == "/" and not in_class:
                    index += 1
                    while index < length and source[index].isalpha():
                        index += 1
                    lexical_goal.note_operand()
                    break
                index += 1
            continue
        if interpolation_depths:
            if char == "{":
                interpolation_depths[-1] += 1
            elif char == "}":
                if interpolation_depths[-1] == 0:
                    interpolation_depths.pop()
                    state = "template"
                    lexical_goal.note_operand()
                    index += 1
                    continue
                interpolation_depths[-1] -= 1
        lexical_goal.observe_code_char(source, index)
        index += 1
    return code_offsets
