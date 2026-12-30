"""Bounded JavaScript string/template decoding with ordered source provenance."""

from __future__ import annotations

import hashlib
import math
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Literal, cast

from bundleInspector.core.admission_dimensions import current_ast_count_capture
from bundleInspector.parser.ast_identity import tree_structural_digest
from bundleInspector.parser.lexical_context import (
    LexicalGoal,
    is_line_terminator,
    line_comment_end,
)
from bundleInspector.storage.models import DecodedSourceSpan

SourceOffsetKind = Literal["codepoint", "utf16"]
SpanKind = Literal["identity", "escape"]
DecodeMode = Literal["string", "template"]
AuthoritativeSourceCoordinateSpace = Literal[
    "unicode_code_point",
    "utf16_code_unit",
]

JS_STRING_CODEC_VERSION = 1
AST_SOURCE_COORDINATE_METADATA_KEY = "_bundleinspector_source_coordinates"
AST_SOURCE_COORDINATE_METADATA_VERSION = 1
AST_SOURCE_SHA256_METADATA_KEY = "_bundleinspector_source_sha256"
AST_STRUCTURAL_SHA256_METADATA_KEY = "_bundleinspector_ast_structural_sha256"
MAX_AST_STRUCTURAL_DIGEST_WORK = 4_000_000

# This accepts the large leading-zero braced escapes supported by Esprima while bounding
# pathological literals. Callers still retain the parser-provided value when provenance is capped.
MAX_JS_LITERAL_SOURCE_CHARACTERS = 262_144
MAX_JS_LITERAL_PROVENANCE_SPANS = 16_384
MAX_JS_LITERAL_SCAN_RESULTS = 4096

_LOG10_2 = math.log10(2)


def int_has_decimal_text(value: int) -> bool:
    """Return whether Python converts ``value`` to decimal text.

    CPython refuses ``str()``/``repr()`` of an int with more decimal digits than
    ``sys.get_int_max_str_digits()`` (ValueError, the CVE-2020-10735 guard; 4300 by default).
    Target code can spell such a value as a short hex/octal/binary literal (``0x`` followed by
    5,000 digits: the int itself is built in linear time). ``js_numeric_literal_value`` uses this
    to decide whether a BigInt literal's exact int can stay in the AST.
    """
    limit_of = getattr(sys, "get_int_max_str_digits", None)
    limit = limit_of() if limit_of is not None else 0
    if not limit:
        return True
    bits = abs(value).bit_length()
    # A `bits`-bit value has between floor((bits - 1) * log10 2) + 1 and floor(bits * log10 2) + 1
    # decimal digits. One extra bit of margin on each side absorbs float rounding; only the narrow
    # band between the two bounds is decided by the conversion itself.
    if math.floor((bits + 1) * _LOG10_2) + 1 <= limit:
        return True
    if bits >= 2 and math.floor((bits - 2) * _LOG10_2) + 1 > limit:
        return False
    try:
        str(value)
    except ValueError:
        return False
    return True


def js_numeric_literal_value(value: int | float, *, bigint: bool = False) -> int | float:
    """Return the AST ``value`` of a numeric literal: never an int no double or text can hold.

    A Number literal is an IEEE double: an integer whose value rounds beyond the largest double
    (about 1.8e308; ``float()`` raises OverflowError) is Infinity in JavaScript, and an exact int
    of that size makes every ``float()`` / ``repr()`` consumer of the AST raise. A BigInt literal
    is exact, so its int is kept unless Python cannot even print it (``int_has_decimal_text``);
    then its exact digits stay in the ``bigint`` field and ``value`` gets an infinite stand-in,
    which keeps truthiness and ordering. Every int within those bounds is returned unchanged.
    """
    if type(value) is not int:
        return value
    if bigint:
        if int_has_decimal_text(value):
            return value
    elif abs(value).bit_length() < 1024:
        return value
    else:
        try:
            float(value)
        except OverflowError:
            pass
        else:
            return value
    return -math.inf if value < 0 else math.inf


@dataclass(frozen=True, slots=True)
class ASTStructuralDigest:
    """Bounded canonical AST identity excluding only its own root seal field."""

    sha256: str | None
    work: int
    reason: Literal["work_cap", "cycle", "invalid_structure"] | None


def ast_structural_digest(
    ast: dict[str, Any], *, max_work: int | None = MAX_AST_STRUCTURAL_DIGEST_WORK,
) -> ASTStructuralDigest:
    """`canonical_ast_structural_digest` of a tree a parser built, in a third of the time.

    Digest and work are the same. A tree above ``max_work`` reports one unit more than that, not the
    unit at which the canonical walk would stop.
    """
    plain = tree_structural_digest(ast, max_work=max_work, seal=AST_STRUCTURAL_SHA256_METADATA_KEY)
    if plain is None:
        return canonical_ast_structural_digest(ast, max_work=max_work)
    if plain == "work_cap":
        return ASTStructuralDigest(None, (max_work or 0) + 1, "work_cap")
    sha256, work, nodes = plain
    capture = current_ast_count_capture()
    if capture is not None:
        try:
            capture.record(ast, nodes, sha256)
        except BaseException:
            capture.close()
    return ASTStructuralDigest(sha256, work, None)


def _ast_structural_scalar_work(value: Any) -> int:
    if isinstance(value, str):
        size = len(value.encode("utf-8", errors="surrogatepass"))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        size = len(repr(value))
    else:
        size = 0
    return 1 + size // 64


def canonical_ast_structural_digest(
    ast: dict[str, Any],
    *,
    max_work: int | None = MAX_AST_STRUCTURAL_DIGEST_WORK,
) -> ASTStructuralDigest:
    """Hash every ordered AST field with bounded, cycle-safe iterator frames."""

    digest = hashlib.sha256()
    seen: dict[int, int] = {}
    active: set[int] = set()
    root_identity = id(ast)
    work = 0
    stack: list[tuple[str, Any]] = [("value", ast)]
    # Reuse only the serialization of small, immutable field names within this call.
    # Every occurrence is still charged; no AST identity, traversal or seal is cached.
    key_tokens: dict[str, tuple[bytes, int]] = {}
    count_capture = current_ast_count_capture()
    counted_nodes = 0
    count_exact = type(ast) is dict

    def charge(units: int) -> bool:
        nonlocal work
        work += units
        return max_work is None or work <= max_work

    while stack:
        # Keep each lazy container iterator in place until exhausted. Its next
        # child is processed directly, without two temporary frames per value.
        action, current = stack[-1]
        if action == "dict_next":
            iterator, identity = current
            try:
                key, value = next(iterator)
            except StopIteration:
                stack.pop()
                active.remove(identity)
                digest.update(b"}")
                continue
            cached_key = key_tokens.get(key) if type(key) is str else None
            if count_capture is not None:
                if type(key) is not str:
                    count_exact = False
                elif key == "type" and type(value) is str:
                    counted_nodes += 1
            if cached_key is not None:
                token, key_work = cached_key
                if not charge(key_work):
                    return ASTStructuralDigest(None, work, "work_cap")
                digest.update(token)
            else:
                # Subclasses retain the original two-call encode behavior and order.
                encoded_key = key.encode("utf-8", errors="surrogatepass") if type(key) is str else None
                key_work = (
                    1 + len(encoded_key) // 64
                    if encoded_key is not None
                    else _ast_structural_scalar_work(key)
                )
                if not charge(key_work):
                    return ASTStructuralDigest(None, work, "work_cap")
                if encoded_key is None:
                    encoded_key = key.encode("utf-8", errors="surrogatepass")
                prefix = b"K" + str(len(encoded_key)).encode("ascii") + b":"
                if type(key) is str and len(encoded_key) <= 256 and len(key_tokens) < 128:
                    token = prefix + encoded_key
                    key_tokens[key] = (token, key_work)
                    digest.update(token)
                else:
                    digest.update(prefix)
                    digest.update(encoded_key)
            current = value
        elif action == "list_next":
            iterator, identity = current
            try:
                index, value = next(iterator)
            except StopIteration:
                stack.pop()
                active.remove(identity)
                digest.update(b"]")
                continue
            digest.update(f"I{index};".encode("ascii"))
            current = value
        else:
            stack.pop()

        current_type = type(current)
        if count_capture is not None and current_type not in (dict, list, str, int, float, bool, type(None)):
            count_exact = False
        if current_type is str:
            encoded = current.encode("utf-8", errors="surrogatepass")
            if not charge(1 + len(encoded) // 64):
                return ASTStructuralDigest(None, work, "work_cap")
            digest.update(f"S{len(encoded)}:".encode("ascii"))
            digest.update(encoded)
            continue

        # Exact built-ins have fixed work rules. Keep subclasses on the generic
        # path so their encode/repr hooks and cap-check ordering stay unchanged.
        if current_type is dict or current_type is list:
            scalar_work = 1
        elif current_type is int or current_type is float:
            try:
                representation = repr(current)
            except ValueError:
                # Only an int without decimal text (`int_has_decimal_text`) gets here; parsers
                # never emit one (`js_numeric_literal_value`), so this keeps the seal total for any
                # other AST-shaped mapping. Decimal text never contains "x": no collision.
                representation = "x" + format(current, "x")
            if not charge(1 + len(representation) // 64):
                return ASTStructuralDigest(None, work, "work_cap")
            prefix = b"Z" if current_type is int else b"F"
            digest.update(prefix + representation.encode("ascii") + b";")
            continue
        elif current is None or current_type is bool:
            if not charge(1):
                return ASTStructuralDigest(None, work, "work_cap")
            digest.update(b"N;" if current is None else b"B1;" if current else b"B0;")
            continue
        else:
            scalar_work = _ast_structural_scalar_work(current)
        if not charge(scalar_work):
            return ASTStructuralDigest(None, work, "work_cap")
        if isinstance(current, dict):
            identity = id(current)
            if identity in active:
                return ASTStructuralDigest(None, work, "cycle")
            reference = seen.get(identity)
            if reference is not None:
                digest.update(f"R{reference};".encode("ascii"))
                continue
            excludes_seal = (
                identity == root_identity and AST_STRUCTURAL_SHA256_METADATA_KEY in current
            )
            key_count = len(current) - int(excludes_seal)
            remaining = None if max_work is None else max_work - work
            if remaining is not None and key_count * 2 > remaining:
                return ASTStructuralDigest(None, work + remaining + 1, "work_cap")
            if not all(isinstance(key, str) for key in current):
                return ASTStructuralDigest(None, work, "invalid_structure")
            keys = sorted(
                key
                for key in current
                if not (identity == root_identity and key == AST_STRUCTURAL_SHA256_METADATA_KEY)
            )
            seen[identity] = len(seen)
            active.add(identity)
            digest.update(f"D{len(keys)}{{".encode("ascii"))
            stack.append(
                (
                    "dict_next",
                    (
                        iter(
                            zip(
                                keys,
                                map(current.__getitem__, keys),
                                strict=True,
                            )
                        ),
                        identity,
                    ),
                )
            )
            continue
        if isinstance(current, list):
            identity = id(current)
            if identity in active:
                return ASTStructuralDigest(None, work, "cycle")
            reference = seen.get(identity)
            if reference is not None:
                digest.update(f"R{reference};".encode("ascii"))
                continue
            remaining = None if max_work is None else max_work - work
            if remaining is not None and len(current) > remaining:
                return ASTStructuralDigest(None, work + remaining + 1, "work_cap")
            seen[identity] = len(seen)
            active.add(identity)
            digest.update(f"L{len(current)}[".encode("ascii"))
            stack.append(("list_next", (iter(enumerate(current)), identity)))
            continue
        if current is None:
            digest.update(b"N;")
        elif isinstance(current, bool):
            digest.update(b"B1;" if current else b"B0;")
        elif isinstance(current, int):
            digest.update(f"Z{current};".encode("ascii"))
        elif isinstance(current, float):
            digest.update(b"F" + repr(current).encode("ascii") + b";")
        elif isinstance(current, str):
            encoded = current.encode("utf-8", errors="surrogatepass")
            digest.update(f"S{len(encoded)}:".encode("ascii"))
            digest.update(encoded)
        else:
            return ASTStructuralDigest(None, work, "invalid_structure")
    digest.update(f"W{work};".encode("ascii"))
    fingerprint = digest.hexdigest()
    result = ASTStructuralDigest(fingerprint, work, None)
    if count_capture is not None and count_exact:
        try:
            count_capture.record(ast, counted_nodes, fingerprint)
        except BaseException:
            count_capture.close()
    return result


@dataclass(frozen=True, slots=True)
class JSStringDecodeResult:
    """Result of one non-recursive JavaScript literal decode."""

    value: str
    source_spans: tuple[DecodedSourceSpan, ...]
    valid: bool
    complete: bool
    provenance_complete: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class JSLiteralDecode:
    """One lexically proven, non-dynamic JavaScript literal decode."""

    source_start: int
    source_end: int
    mode: Literal["string", "template"]
    raw: str
    result: JSStringDecodeResult


class JSStringCodecLimitError(ValueError):
    """Raised before a caller can accept capped or lexically incomplete scan results."""


class _DecodeBuilder:
    def __init__(self, max_source_spans: int, *, mode: DecodeMode) -> None:
        self.parts: list[str] = []
        self.spans: list[tuple[int, int, int, int, SpanKind]] = []
        self.value_length = 0
        self.max_source_spans = max_source_spans
        self.provenance_complete = True
        self.mode = mode

    def append(
        self,
        value: str,
        source_start: int,
        source_end: int,
        *,
        kind: SpanKind,
    ) -> None:
        if not value:
            return
        value_start = self.value_length
        value_end = value_start + len(value)
        self.parts.append(value)
        if not self.provenance_complete:
            self.value_length = value_end
            return
        span = (value_start, value_end, source_start, source_end, kind)
        if self._can_merge(span):
            previous = self.spans[-1]
            self.spans[-1] = (
                previous[0],
                span[1],
                previous[2],
                span[3],
                span[4],
            )
        elif len(self.spans) < self.max_source_spans:
            self.spans.append(span)
        else:
            self.spans.clear()
            self.provenance_complete = False
        self.value_length = value_end

    def finish(
        self,
        *,
        valid: bool,
        complete: bool = True,
        reason: str | None = None,
    ) -> JSStringDecodeResult:
        return JSStringDecodeResult(
            value="".join(self.parts),
            source_spans=(
                tuple(
                    DecodedSourceSpan(
                        value_start=span[0],
                        value_end=span[1],
                        source_start=span[2],
                        source_end=span[3],
                        kind=span[4],
                        mode=self.mode,
                    )
                    for span in self.spans
                )
                if complete and self.provenance_complete
                else ()
            ),
            valid=valid,
            complete=complete,
            provenance_complete=complete and self.provenance_complete,
            reason=reason or ("span_limit" if complete and not self.provenance_complete else None),
        )

    def _can_merge(self, current: tuple[int, int, int, int, SpanKind]) -> bool:
        if not self.spans:
            return False
        previous = self.spans[-1]
        return (
            previous[1] == current[0]
            and previous[3] == current[2]
            and previous[4] == current[4]
            and previous[1] - previous[0] == previous[3] - previous[2]
            and current[1] - current[0] == current[3] - current[2]
        )


def decode_js_string_literal(
    raw: str,
    *,
    source_start: int = 0,
    source_offset_kind: SourceOffsetKind = "codepoint",
    max_source_characters: int = MAX_JS_LITERAL_SOURCE_CHARACTERS,
    max_source_spans: int = MAX_JS_LITERAL_PROVENANCE_SPANS,
    preserve_lone_surrogate_escapes: bool = False,
) -> JSStringDecodeResult:
    """Decode one quoted JavaScript string literal exactly once."""

    _validate_decode_arguments(
        source_start=source_start,
        source_offset_kind=source_offset_kind,
        max_source_characters=max_source_characters,
        max_source_spans=max_source_spans,
    )
    if len(raw) < 2 or raw[0] not in {'"', "'"} or raw[-1] != raw[0]:
        return JSStringDecodeResult(
            value=raw,
            source_spans=(),
            valid=False,
            complete=True,
            provenance_complete=False,
            reason="invalid_delimiter",
        )
    return _decode_body(
        raw[1:-1],
        source_start=source_start + 1,
        source_offset_kind=source_offset_kind,
        template=False,
        max_source_characters=max_source_characters,
        max_source_spans=max_source_spans,
        preserve_lone_surrogate_escapes=preserve_lone_surrogate_escapes,
    )


def decode_js_template_element(
    raw: str,
    *,
    source_start: int = 0,
    source_offset_kind: SourceOffsetKind = "codepoint",
    max_source_characters: int = MAX_JS_LITERAL_SOURCE_CHARACTERS,
    max_source_spans: int = MAX_JS_LITERAL_PROVENANCE_SPANS,
    preserve_lone_surrogate_escapes: bool = False,
) -> JSStringDecodeResult:
    """Decode one raw template element (without delimiters or substitutions)."""

    _validate_decode_arguments(
        source_start=source_start,
        source_offset_kind=source_offset_kind,
        max_source_characters=max_source_characters,
        max_source_spans=max_source_spans,
    )
    return _decode_body(
        raw,
        source_start=source_start,
        source_offset_kind=source_offset_kind,
        template=True,
        max_source_characters=max_source_characters,
        max_source_spans=max_source_spans,
        preserve_lone_surrogate_escapes=preserve_lone_surrogate_escapes,
    )


class ASTSealCapture:
    """The last tree sealed inside one `capture_ast_seal` block, with its digest."""

    def __init__(self) -> None:
        self._ast: dict[str, Any] | None = None
        self._digest: ASTStructuralDigest | None = None

    def record(self, ast: dict[str, Any], digest: ASTStructuralDigest) -> None:
        self._ast, self._digest = ast, digest

    def of(self, ast: object) -> ASTStructuralDigest | None:
        return self._digest if ast is not None and ast is self._ast else None


_AST_SEAL_CAPTURE: ContextVar[ASTSealCapture | None] = ContextVar("bundleinspector_ast_seal", default=None)


@contextmanager
def capture_ast_seal() -> Iterator[ASTSealCapture]:
    """Let a parser learn the digest its backend sealed the returned tree with."""
    capture = ASTSealCapture()
    token = _AST_SEAL_CAPTURE.set(capture)
    try:
        yield capture
    finally:
        _AST_SEAL_CAPTURE.reset(token)


def attach_ast_source_coordinate_metadata(
    ast: dict[str, Any],
    source: str,
    coordinate_space: AuthoritativeSourceCoordinateSpace,
) -> None:
    """Attach parser-owned coordinate metadata to one Program AST."""

    if ast.get("type") != "Program":
        return
    if coordinate_space not in {"unicode_code_point", "utf16_code_unit"}:
        raise ValueError("unsupported AST source coordinate space")
    codepoint_length = len(source)
    utf16_length = len(source.encode("utf-16-le", "surrogatepass")) // 2
    program_range = ast.get("range")
    recorded_program_range = (
        list(program_range)
        if (
            isinstance(program_range, (list, tuple))
            and len(program_range) == 2
            and all(
                isinstance(offset, int) and not isinstance(offset, bool) for offset in program_range
            )
        )
        else None
    )
    ast[AST_SOURCE_COORDINATE_METADATA_KEY] = {
        "version": AST_SOURCE_COORDINATE_METADATA_VERSION,
        "coordinate_space": coordinate_space,
        "unicode_code_point_length": codepoint_length,
        "utf16_code_unit_length": utf16_length,
        "coordinate_unit_length": (
            codepoint_length if coordinate_space == "unicode_code_point" else utf16_length
        ),
        "program_range": recorded_program_range,
    }
    ast[AST_SOURCE_SHA256_METADATA_KEY] = hashlib.sha256(
        source.encode("utf-8", errors="surrogatepass")
    ).hexdigest()
    structural_digest = ast_structural_digest(ast)
    if structural_digest.sha256 is not None:
        ast[AST_STRUCTURAL_SHA256_METADATA_KEY] = structural_digest.sha256
        capture = _AST_SEAL_CAPTURE.get()
        if capture is not None:
            capture.record(ast, structural_digest)
    else:
        ast.pop(AST_STRUCTURAL_SHA256_METADATA_KEY, None)


def authoritative_ast_source_coordinate_space(
    ast: dict[str, Any],
) -> AuthoritativeSourceCoordinateSpace | None:
    """Validate parser-owned coordinate metadata against its recorded Program range."""

    metadata = ast.get(AST_SOURCE_COORDINATE_METADATA_KEY)
    if not isinstance(metadata, dict) or set(metadata) != {
        "version",
        "coordinate_space",
        "unicode_code_point_length",
        "utf16_code_unit_length",
        "coordinate_unit_length",
        "program_range",
    }:
        return None
    if metadata.get("version") != AST_SOURCE_COORDINATE_METADATA_VERSION:
        return None
    coordinate_space = metadata.get("coordinate_space")
    if coordinate_space not in {"unicode_code_point", "utf16_code_unit"}:
        return None
    codepoint_length = metadata.get("unicode_code_point_length")
    utf16_length = metadata.get("utf16_code_unit_length")
    coordinate_unit_length = metadata.get("coordinate_unit_length")
    if (
        isinstance(codepoint_length, bool)
        or not isinstance(codepoint_length, int)
        or codepoint_length < 0
        or isinstance(utf16_length, bool)
        or not isinstance(utf16_length, int)
        or utf16_length < codepoint_length
        or isinstance(coordinate_unit_length, bool)
        or not isinstance(coordinate_unit_length, int)
    ):
        return None
    source_range = ast.get("range")
    if (
        not isinstance(source_range, (list, tuple))
        or len(source_range) != 2
        or isinstance(source_range[0], bool)
        or not isinstance(source_range[0], int)
        or isinstance(source_range[1], bool)
        or not isinstance(source_range[1], int)
        or source_range[0] < 0
        or source_range[1] < source_range[0]
    ):
        return None
    expected_coordinate_length = (
        codepoint_length if coordinate_space == "unicode_code_point" else utf16_length
    )
    if (
        coordinate_unit_length != expected_coordinate_length
        or source_range[1] > coordinate_unit_length
        or metadata.get("program_range") != list(source_range)
    ):
        return None
    return cast(AuthoritativeSourceCoordinateSpace, coordinate_space)


def _grouped_source_forms(forms: set[str], *, max_depth: int = 4) -> set[str]:
    grouped = set(forms)
    frontier = set(forms)
    for _ in range(max_depth):
        frontier = {f"({item})" for item in frontier}
        grouped.update(frontier)
    return grouped


def _static_string_raw_tag_forms() -> frozenset[str]:
    """Return the deliberately bounded, no-dataflow ``String.raw`` tag grammar."""

    string_objects = _grouped_source_forms({"String"})
    for root in ("globalThis", "window", "self", "global"):
        roots = _grouped_source_forms({root})
        global_string_objects = {
            f"{item}{accessor}"
            for item in roots
            for accessor in (
                ".String",
                "?.String",
                "[String]",
                "?.[String]",
            )
        }
        string_objects.update(_grouped_source_forms(global_string_objects))
    raw_tags = {
        f"{item}{accessor}"
        for item in string_objects
        for accessor in (
            ".raw",
            "?.raw",
            "[raw]",
            "?.[raw]",
        )
    }
    return frozenset(_grouped_source_forms(raw_tags))


_STATIC_STRING_RAW_TAG_FORMS = _static_string_raw_tag_forms()


def iter_js_literal_decodes(
    source: str,
    *,
    source_start: int = 0,
    max_source_characters: int = MAX_JS_LITERAL_SOURCE_CHARACTERS,
    max_literals: int = MAX_JS_LITERAL_SCAN_RESULTS,
) -> Iterator[JSLiteralDecode]:
    """Yield bounded literal decodes while excluding comments, regex and dynamic raw text.

    The iterator raises :class:`JSStringCodecLimitError` on an input/count cap. Callers that
    require fail-closed behavior must materialize the iterator before acting on any result.
    """

    if isinstance(source_start, bool) or not isinstance(source_start, int) or source_start < 0:
        raise ValueError("source_start must be a non-negative integer")
    if (
        isinstance(max_source_characters, bool)
        or not isinstance(max_source_characters, int)
        or max_source_characters < 0
    ):
        raise ValueError("max_source_characters must be non-negative")
    if isinstance(max_literals, bool) or not isinstance(max_literals, int) or max_literals < 0:
        raise ValueError("max_literals must be non-negative")
    if len(source) > max_source_characters:
        raise JSStringCodecLimitError("javascript literal scan source_limit")

    length = len(source)
    cursor = 0
    state = "code"
    template_frames: list[dict[str, int | bool]] = []
    interpolation_depths: list[int] = []
    lexical_goal = LexicalGoal()
    recent_code: list[str] = []
    emitted = 0

    def note_recent(char: str) -> None:
        if char.isspace():
            if recent_code and recent_code[-1] != " ":
                recent_code.append(" ")
            return
        recent_code.append(char)
        if len(recent_code) > 256:
            del recent_code[:-256]

    def note_operand() -> None:
        lexical_goal.note_operand()
        recent_code[:] = ["#"]

    def tagged_with_string_raw() -> bool:
        code = "".join(recent_code)
        compact_char_indices = [index for index, char in enumerate(code) if not char.isspace()]
        compact = "".join(code[index] for index in compact_char_indices)
        for suffix in _STATIC_STRING_RAW_TAG_FORMS:
            if not compact.endswith(suffix):
                continue
            compact_start = len(compact) - len(suffix)
            source_start_index = compact_char_indices[compact_start]
            prefix = code[:source_start_index]
            if not prefix:
                return True
            previous = prefix.rstrip()[-1]
            if previous in ".$?]":
                continue
            if prefix[-1].isspace() or not (previous.isalnum() or previous in "_$"):
                return True
        return False

    while cursor < length:
        if state == "template":
            char = source[cursor]
            next_char = source[cursor + 1] if cursor + 1 < length else ""
            if char == "\\" and cursor + 1 < length:
                cursor += (
                    3
                    if next_char == "\r" and cursor + 2 < length and source[cursor + 2] == "\n"
                    else 2
                )
                continue
            if char == "$" and next_char == "{":
                template_frames[-1]["dynamic"] = True
                interpolation_depths.append(0)
                state = "code"
                lexical_goal.enter_template_expression()
                recent_code[:] = ["#"]
                cursor += 2
                continue
            if char == "`":
                cursor += 1
                frame = template_frames.pop()
                if not frame["dynamic"] and not frame["string_raw"]:
                    if emitted >= max_literals:
                        raise JSStringCodecLimitError("javascript literal scan literal_limit")
                    token_start = int(frame["start"])
                    raw = source[token_start:cursor]
                    yield JSLiteralDecode(
                        source_start=source_start + token_start,
                        source_end=source_start + cursor,
                        mode="template",
                        raw=raw,
                        result=decode_js_template_element(
                            raw[1:-1],
                            source_start=source_start + token_start + 1,
                        ),
                    )
                    emitted += 1
                state = "code"
                note_operand()
                continue
            cursor += 1
            continue

        if source.startswith("//", cursor):
            note_recent(" ")
            cursor = line_comment_end(source, cursor + 2)
            continue
        if source.startswith("/*", cursor):
            close = source.find("*/", cursor + 2)
            if close < 0:
                raise JSStringCodecLimitError("javascript literal scan unterminated_block_comment")
            note_recent(" ")
            cursor = close + 2
            continue

        char = source[cursor]
        if char == "/" and lexical_goal.can_start_regex(source, cursor):
            cursor += 1
            in_class = False
            regex_closed = False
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
                    raise JSStringCodecLimitError("javascript literal scan unterminated_regex")
                if current == "[":
                    in_class = True
                elif current == "]":
                    in_class = False
                elif current == "/" and not in_class:
                    cursor += 1
                    while cursor < length and source[cursor].isalpha():
                        cursor += 1
                    note_operand()
                    regex_closed = True
                    break
                cursor += 1
            if not regex_closed:
                raise JSStringCodecLimitError("javascript literal scan unterminated_regex")
            continue

        if interpolation_depths:
            if char == "{":
                interpolation_depths[-1] += 1
                lexical_goal.observe_code_char(source, cursor)
                note_recent(char)
                cursor += 1
                continue
            if char == "}":
                if interpolation_depths[-1] == 0:
                    interpolation_depths.pop()
                    state = "template"
                    note_operand()
                    cursor += 1
                    continue
                interpolation_depths[-1] -= 1
                lexical_goal.observe_code_char(source, cursor)
                note_recent(char)
                cursor += 1
                continue

        if char == "`":
            template_frames.append(
                {
                    "start": cursor,
                    "dynamic": False,
                    "string_raw": tagged_with_string_raw(),
                }
            )
            state = "template"
            recent_code.clear()
            cursor += 1
            continue
        if char not in {'"', "'"}:
            lexical_goal.observe_code_char(source, cursor)
            note_recent(char)
            cursor += 1
            continue

        quote = char
        token_start = cursor
        property_prefix = "".join(recent_code)
        cursor += 1
        string_closed = False
        while cursor < length:
            current = source[cursor]
            if current == "\\" and cursor + 1 < length:
                cursor += (
                    3
                    if source[cursor + 1] == "\r"
                    and cursor + 2 < length
                    and source[cursor + 2] == "\n"
                    else 2
                )
                continue
            if current in "\r\n":
                # Since ES2019 (JSON superset) U+2028/U+2029 may appear raw inside a string
                # literal; only CR and LF still end it unterminated.
                raise JSStringCodecLimitError("javascript literal scan unterminated_string")
            if current == quote:
                cursor += 1
                string_closed = True
                if emitted >= max_literals:
                    raise JSStringCodecLimitError("javascript literal scan literal_limit")
                raw = source[token_start:cursor]
                decoded_result = decode_js_string_literal(
                    raw,
                    source_start=source_start + token_start,
                )
                yield JSLiteralDecode(
                    source_start=source_start + token_start,
                    source_end=source_start + cursor,
                    mode="string",
                    raw=raw,
                    result=decoded_result,
                )
                emitted += 1
                lexical_goal.note_operand()
                if (
                    property_prefix.rstrip().endswith("[")
                    and decoded_result.complete
                    and decoded_result.valid
                    and decoded_result.value in {"String", "raw"}
                ):
                    for property_char in decoded_result.value:
                        note_recent(property_char)
                else:
                    recent_code[:] = ["#"]
                break
            cursor += 1
        if not string_closed:
            raise JSStringCodecLimitError("javascript literal scan unterminated_string")

    if template_frames or interpolation_depths or state == "template":
        raise JSStringCodecLimitError("javascript literal scan unterminated_template")


def shift_decoded_source_spans(
    spans: tuple[DecodedSourceSpan, ...],
    value_offset: int,
) -> tuple[DecodedSourceSpan, ...]:
    """Shift decoded-value coordinates while preserving absolute source coordinates."""

    if value_offset == 0:
        return spans
    return tuple(
        DecodedSourceSpan(
            value_start=span.value_start + value_offset,
            value_end=span.value_end + value_offset,
            source_start=span.source_start,
            source_end=span.source_end,
            kind=span.kind,
            mode=span.mode,
        )
        for span in spans
    )


def slice_decoded_source_spans(
    spans: tuple[DecodedSourceSpan, ...],
    value_start: int,
    value_end: int,
) -> tuple[DecodedSourceSpan, ...]:
    """Project an exact decoded-value subrange onto its ordered source segments."""

    if value_start < 0 or value_end <= value_start:
        return ()
    projected: list[DecodedSourceSpan] = []
    for span in spans:
        overlap_start = max(value_start, span.value_start)
        overlap_end = min(value_end, span.value_end)
        if overlap_start >= overlap_end:
            continue
        value_width = span.value_end - span.value_start
        source_width = span.source_end - span.source_start
        if value_width == source_width:
            source_start = span.source_start + overlap_start - span.value_start
            source_end = span.source_start + overlap_end - span.value_start
        else:
            # Escape/normalization recipes emit an indivisible decoded scalar. A selected
            # portion therefore conservatively owns the complete lexical recipe.
            source_start = span.source_start
            source_end = span.source_end
        projected.append(
            DecodedSourceSpan(
                value_start=overlap_start,
                value_end=overlap_end,
                source_start=source_start,
                source_end=source_end,
                kind=span.kind,
                mode=span.mode,
            )
        )
    return tuple(projected)


def _decode_body(
    body: str,
    *,
    source_start: int,
    source_offset_kind: SourceOffsetKind,
    template: bool,
    max_source_characters: int,
    max_source_spans: int,
    preserve_lone_surrogate_escapes: bool,
) -> JSStringDecodeResult:
    if len(body) > max_source_characters:
        return JSStringDecodeResult(
            value="",
            source_spans=(),
            valid=True,
            complete=False,
            provenance_complete=False,
            reason="source_limit",
        )

    mode: DecodeMode = "template" if template else "string"
    builder = _DecodeBuilder(max_source_spans, mode=mode)
    valid = True
    index = 0
    source_cursor = source_start
    while index < len(body):
        char = body[index]
        char_width = _source_width(char, source_offset_kind)
        if char != "\\":
            # ES2019 (JSON superset): a raw U+2028/U+2029 is a valid string literal character and
            # stays in the value as itself; a raw CR or LF is still a syntax error.
            if not template and char in "\r\n":
                valid = False
            if template and char in "\r\n":
                consumed = 1
                if char == "\r" and index + 1 < len(body) and body[index + 1] == "\n":
                    consumed = 2
                builder.append(
                    "\n",
                    source_cursor,
                    source_cursor + consumed,
                    kind="escape",
                )
                index += consumed
                source_cursor += consumed
                continue
            builder.append(
                char,
                source_cursor,
                source_cursor + char_width,
                kind="identity",
            )
            index += 1
            source_cursor += char_width
            continue

        if index + 1 >= len(body):
            valid = False
            builder.append("\\", source_cursor, source_cursor + 1, kind="escape")
            index += 1
            source_cursor += 1
            continue

        escaped = body[index + 1]
        escaped_width = _source_width(escaped, source_offset_kind)
        token_start = source_cursor
        if escaped in "\r\n\u2028\u2029":
            consumed = 2
            source_width = 1 + escaped_width
            if escaped == "\r" and index + 2 < len(body) and body[index + 2] == "\n":
                consumed = 3
                source_width += 1
            index += consumed
            source_cursor += source_width
            continue

        if escaped in "01234567":
            if template and (escaped != "0" or _next_is_decimal(body, index + 2)):
                valid = False
                builder.append(escaped, token_start, token_start + 2, kind="escape")
                index += 2
                source_cursor += 2
                continue
            max_digits = 3 if escaped in "0123" else 2
            end = index + 1
            while end < len(body) and end < index + 1 + max_digits and body[end] in "01234567":
                end += 1
            digits = body[index + 1 : end]
            builder.append(
                chr(int(digits, 8)),
                token_start,
                token_start + 1 + len(digits),
                kind="escape",
            )
            consumed = 1 + len(digits)
            index += consumed
            source_cursor += consumed
            continue

        if escaped in "89":
            if template:
                valid = False
            builder.append(escaped, token_start, token_start + 2, kind="escape")
            index += 2
            source_cursor += 2
            continue

        simple = {
            "b": "\b",
            "f": "\f",
            "n": "\n",
            "r": "\r",
            "t": "\t",
            "v": "\v",
            "\\": "\\",
            "'": "'",
            '"': '"',
            "`": "`",
        }
        if escaped in simple:
            builder.append(
                simple[escaped],
                token_start,
                token_start + 1 + escaped_width,
                kind="escape",
            )
            index += 2
            source_cursor += 1 + escaped_width
            continue

        if escaped == "x":
            digits = body[index + 2 : index + 4]
            if len(digits) == 2 and all(_is_hex(char) for char in digits):
                builder.append(
                    chr(int(digits, 16)),
                    token_start,
                    token_start + 4,
                    kind="escape",
                )
                index += 4
                source_cursor += 4
                continue
            valid = False
            builder.append("x", token_start, token_start + 2, kind="escape")
            index += 2
            source_cursor += 2
            continue

        if escaped == "u":
            unicode_result = _unicode_escape(
                body,
                index,
                preserve_lone_surrogate_escapes=preserve_lone_surrogate_escapes,
            )
            if unicode_result is not None:
                value, consumed, unicode_valid = unicode_result
                builder.append(
                    value,
                    token_start,
                    token_start + consumed,
                    kind="escape",
                )
                valid = valid and unicode_valid
                index += consumed
                source_cursor += consumed
                continue
            valid = False
            builder.append("u", token_start, token_start + 2, kind="escape")
            index += 2
            source_cursor += 2
            continue

        # JavaScript identity escape: decode exactly one level and retain its source recipe.
        builder.append(
            escaped,
            token_start,
            token_start + 1 + escaped_width,
            kind="escape",
        )
        index += 2
        source_cursor += 1 + escaped_width

    return builder.finish(valid=valid)


def _unicode_escape(
    body: str,
    index: int,
    *,
    preserve_lone_surrogate_escapes: bool,
) -> tuple[str, int, bool] | None:
    cursor = index + 2
    if cursor < len(body) and body[cursor] == "{":
        digit_start = cursor + 1
        digit_end = digit_start
        while digit_end < len(body) and _is_hex(body[digit_end]):
            digit_end += 1
        if digit_end == digit_start or digit_end >= len(body) or body[digit_end] != "}":
            return None
        digits = body[digit_start:digit_end]
        significant = digits.lstrip("0") or "0"
        if len(significant) > 6:
            return None
        codepoint = int(significant, 16)
        if codepoint > 0x10FFFF:
            return None
        consumed = digit_end - index + 1
        if 0xD800 <= codepoint <= 0xDFFF and preserve_lone_surrogate_escapes:
            return body[index : index + consumed], consumed, True
        return chr(codepoint), consumed, True

    digits = body[cursor : cursor + 4]
    if len(digits) != 4 or not all(_is_hex(char) for char in digits):
        return None
    codepoint = int(digits, 16)
    consumed = 6
    if 0xD800 <= codepoint <= 0xDBFF:
        following = body[index + consumed : index + consumed + 6]
        if (
            len(following) == 6
            and following[:2] == r"\u"
            and all(_is_hex(char) for char in following[2:])
        ):
            low = int(following[2:], 16)
            if 0xDC00 <= low <= 0xDFFF:
                combined = 0x10000 + ((codepoint - 0xD800) << 10) + low - 0xDC00
                return chr(combined), 12, True
    if 0xD800 <= codepoint <= 0xDFFF and preserve_lone_surrogate_escapes:
        return body[index : index + consumed], consumed, True
    return chr(codepoint), consumed, True


def _source_width(char: str, source_offset_kind: SourceOffsetKind) -> int:
    return 2 if source_offset_kind == "utf16" and ord(char) > 0xFFFF else 1


def _next_is_decimal(body: str, index: int) -> bool:
    return index < len(body) and "0" <= body[index] <= "9"


def _is_hex(char: str) -> bool:
    return "0" <= char <= "9" or "a" <= char.lower() <= "f"


def _validate_decode_arguments(
    *,
    source_start: int,
    source_offset_kind: SourceOffsetKind,
    max_source_characters: int,
    max_source_spans: int,
) -> None:
    if isinstance(source_start, bool) or not isinstance(source_start, int) or source_start < 0:
        raise ValueError("source_start must be a non-negative integer")
    if source_offset_kind not in {"codepoint", "utf16"}:
        raise ValueError("source_offset_kind must be 'codepoint' or 'utf16'")
    if (
        isinstance(max_source_characters, bool)
        or not isinstance(max_source_characters, int)
        or max_source_characters < 0
    ):
        raise ValueError("max_source_characters must be non-negative")
    if (
        isinstance(max_source_spans, bool)
        or not isinstance(max_source_spans, int)
        or max_source_spans < 0
    ):
        raise ValueError("max_source_spans must be non-negative")
