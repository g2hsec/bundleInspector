"""Static inspection of text carriers in a local JavaScript input."""

from __future__ import annotations

import hashlib
import json
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from bundleInspector.config import Base64RescanConfig
from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached, soft_deadline_passed
from bundleInspector.core.informational_events import is_informational_event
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


@dataclass(frozen=True, slots=True)
class Carrier:
    encoded: str
    line: int
    column: int
    container: str | None
    parent_value: str
    parent_column: int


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


def collect_candidates(
    ir: IntermediateRepresentation, context: AnalysisContext, config: Base64RescanConfig
) -> Iterator[Carrier]:
    excluded: set[str] = set()
    blocked: list[tuple[int, int]] = []
    for call in ir.function_calls:
        args = call.arguments
        if call.name == "atob" or (
            call.full_name == "Buffer.from"
            and len(args) >= 2
            and isinstance(args[1], dict)
            and args[1].get("value") in ("base64", "base64url")
        ):
            if args and isinstance(args[0], dict) and isinstance(args[0].get("value"), str):
                excluded.add(args[0]["value"])
    if "atob" in context.source_content:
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
        index = bisect_right(starts, position) - 1 if starts and position is not None else -1
        if value in excluded or (
            index >= 0 and position is not None and position < blocked[index][1]
        ):
            continue
        for encoded, offset, container in _parts(value, config):
            # Escapes/line continuations can change source columns. Anchor at the literal if
            # the cooked offset cannot be proved by the raw spelling.
            column = literal.column
            if container and literal.raw and value in literal.raw and "\n" not in value[:offset]:
                column += 1 + offset
            yield Carrier(encoded, literal.line, column, container, value, literal.column)


@dataclass(slots=True)
class _Payload:
    carrier: Carrier
    text: str
    program: str
    encoding: str
    mode: str
    depth: int
    digest: str


def _show_decoded_value(finding: Finding) -> bool:
    """Limit decoded previews to ordinary host/path evidence without adjacent field values."""
    value = finding.extracted_value
    if (
        finding.category not in {Category.ENDPOINT, Category.DOMAIN}
        or not value
        or len(value) > 8192
        or any(c in value for c in "?#@=\\\r\n\t \"'<>")
    ):
        return False
    try:
        parsed = urlsplit(value)
        return parsed.scheme in {"", "http", "https", "wss", "ws"} and parsed.username is None
    except ValueError:
        return False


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
        multiplier = 4 if self.context.is_first_party else 1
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
        try:
            with self.engine._replay_deadline():
                if ast is None:
                    parsed = parse_js(program, partial_on_error=False, language_hint="javascript")
                    ast = parsed.ast if parsed.success and not parsed.partial else None
                if not ast:
                    self.losses["analyze", "base64_rescan_parse_failed", 0] += len(batch)
                    return
                findings = self.engine.analyze(
                    build_ir(ast, child.file_url, child.file_hash), child
                )
        except AnalysisDeadlineReached:
            self.losses["analyze", "base64_rescan_deadline", 0] += len(batch)
            return
        for event in child.metadata.get("analysis_incomplete", []):
            if isinstance(event, dict):
                if is_informational_event(event):
                    # The child engine has already filtered these rows. Their locations are
                    # static clues in the parent, even for calls in a decoded program.
                    lanes: Counter[str] = Counter()
                    native_lanes = event.get("filtered_by_lane")
                    if isinstance(native_lanes, dict):
                        for lane, count in native_lanes.items():
                            if isinstance(lane, str) and type(count) is int and count > 0:
                                lanes["lane_c" if lane in {"lane_a", "lane_b"} else lane] += count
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
        metadata: dict[str, Any] = {
            "decoded_payload": detail,
            "is_first_party": self.context.is_first_party,
            "analysis_assumptions": [
                "decoded_payload_executed"
                if p.mode == "code"
                else "encoded_literal_decoded_by_runtime"
            ],
        }
        tags = ["decoded-base64"]
        if secret:
            tags += ["encoded-source", "static-transform-base64-literal"]
            metadata.update(static_transform="base64_literal", decoded_value_length=len(p.text))
            if match >= 0:
                metadata.update(
                    transformed_match_start=match, transformed_match_end=match + len(found)
                )
            # Identify the occurrence without putting a reversible credential in the report.
            f.extracted_value = f"[encoded credential {p.digest[:16]}@{match}]"
            f.title = f"Encoded {f.value_type}"
        else:
            # Other fields can hold credentials even when secret detectors are disabled.
            f.title = "Encoded " + f.value_type.replace("_", " ")
            if not _show_decoded_value(f):
                f.extracted_value = f"[encoded {f.value_type} {p.digest[:16]}@{match}]"
            elif match >= 0:
                detail["decoded_snippet"] = p.text[match : match + min(len(found), 240)]
                detail["snippet_start"] = match
        if f.metadata.get("method") in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            metadata["method"] = f.metadata["method"]
        f.evidence = Evidence(
            file_url=self.context.file_url, file_hash=self.context.file_hash, line=line, column=col
        )
        f.masked_value = None
        f.description = ""
        f.metadata, f.tags, f.source_protection_intervals = metadata, tags, ()
        if f.confidence == Confidence.HIGH:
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
        try:
            for carrier in collect_candidates(ir, self.context, self.config):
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
