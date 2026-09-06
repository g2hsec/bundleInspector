"""
Feature flag detector.

Detects feature flags, A/B tests, and hidden functionality.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping

from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.public_config import (
    public_static_analysis,
    source_bound_ir_view,
)
from bundleInspector.rules.semantic_evidence import (
    VerifiedSDKFlagRead,
    verified_flag_static_evidence,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    FunctionCall,
    GuardCondition,
    Identifier,
    IntermediateRepresentation,
    Severity,
    StringLiteral,
)

_FLAG_KEYWORDS = (
    "feature_flag",
    "feature-flag",
    "featureflag",
    "feature_toggle",
    "feature-toggle",
    "toggle",
    "experiment",
    "variant",
    "ab_test",
    "abtest",
    "a_b_test",
    "rollout",
    "canary",
    "beta_feature",
    "alpha_feature",
    "preview_feature",
    "hidden_feature",
    "internal_only",
    "admin_only",
    "debug_mode",
    "dev_mode",
    "dev_only",
)
_FLAG_KEY_SHAPE = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$", re.IGNORECASE)


def _flag_key_tokens(value: str) -> tuple[str, ...]:
    expanded = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value or "")
    return tuple(part.lower() for part in re.split(r"[._-]+", expanded) if part)


_FLAG_KEYWORD_TOKENS = tuple((keyword, _flag_key_tokens(keyword)) for keyword in _FLAG_KEYWORDS)


def match_feature_flag_key(value: str) -> str | None:
    """Return the canonical matched keyword when value has feature-flag key semantics."""
    if len(value) < 3 or _FLAG_KEY_SHAPE.fullmatch(value) is None:
        return None

    value_tokens = _flag_key_tokens(value)
    if len(value_tokens) == 1 and value_tokens[0] in {"toggle", "variant"}:
        return None
    for keyword, keyword_tokens in _FLAG_KEYWORD_TOKENS:
        width = len(keyword_tokens)
        if any(
            value_tokens[index : index + width] == keyword_tokens
            for index in range(len(value_tokens) - width + 1)
        ):
            return keyword
    return None


class FlagDetector(BaseRule):
    """
    Detect feature flags and hidden functionality.

    Looks for:
    - Feature flag patterns
    - A/B test configurations
    - Remote config fetches
    - Conditional feature enablement
    """

    id = "flag-detector"
    name = "Feature Flag Detector"
    description = "Detects feature flags and hidden functionality"
    category = Category.FLAG
    severity = Severity.LOW

    # Flag-related keywords in variable/function names
    FLAG_KEYWORDS = _FLAG_KEYWORDS

    # Common feature flag SDKs
    FLAG_SDKS = [
        "launchdarkly",
        "optimizely",
        "splitio",
        "configcat",
        "unleash",
        "flipper",
        "growthbook",
        "flagsmith",
        "featureflag",
    ]

    # DQ-D05: a flag key is a single token (identifier / snake / kebab / dotted), never prose. This
    # shape gate drops sentences like "This experiment shows..." that merely contain a keyword.
    _FLAG_KEY_SHAPE = _FLAG_KEY_SHAPE
    _AMBIGUOUS_FLAG_KEYWORDS = frozenset({"toggle", "variant"})
    _CONDITIONAL_GUARD_KINDS = frozenset({"if", "ternary", "logical", "early_return"})
    _MAX_CONDITIONAL_GUARDS = 2_048
    _MAX_CONDITIONAL_GUARD_TOKENS = 16_384
    _FLAG_FUNCTIONS = frozenset(
        {
            "isfeatureenabled",
            "isflagon",
            "hasfeature",
            "getvariant",
            "getexperiment",
        }
    )

    @staticmethod
    def _tokens(value: str) -> list[str]:
        return list(_flag_key_tokens(value))

    @classmethod
    def _bounded_conditional_guards(
        cls,
        ir: IntermediateRepresentation,
    ) -> tuple[GuardCondition, ...]:
        """Return existing parser-owned guard witnesses within explicit work bounds."""
        if len(ir.guard_conditions) > cls._MAX_CONDITIONAL_GUARDS:
            return ()
        token_work = 0
        guards: list[GuardCondition] = []
        for guard in ir.guard_conditions:
            token_work += len(guard.tokens)
            if token_work > cls._MAX_CONDITIONAL_GUARD_TOKENS:
                return ()
            if (
                guard.node_kind in cls._CONDITIONAL_GUARD_KINDS
                and guard.test_start > 0
                and guard.test_end >= guard.test_start
                and guard.tokens
            ):
                guards.append(guard)
        return tuple(guards)

    @staticmethod
    def _guard_references_name(guard: GuardCondition, name: str) -> bool:
        normalized = name.casefold()
        return any(
            isinstance(token, str)
            and (
                token.casefold() == normalized
                or token.casefold().endswith(f".{normalized}")
            )
            for token in guard.tokens
        )

    @staticmethod
    def _range_has_conditional_witness(
        *,
        source_start: int | None,
        source_end: int | None,
        line: int,
        guards: tuple[GuardCondition, ...],
    ) -> bool:
        for guard in guards:
            if (
                source_start is not None
                and source_end is not None
                and guard.test_start_off >= 0
                and guard.test_end_off > guard.test_start_off
            ):
                if guard.test_start_off <= source_start and source_end <= guard.test_end_off:
                    return True
                continue
            if guard.test_start <= line <= guard.test_end:
                return True
        return False

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Match feature flags in IR."""
        static_analysis = public_static_analysis(ir, context)
        if not static_analysis.source_binding_valid:
            return
        source_view = source_bound_ir_view(ir, context, analysis=static_analysis)
        if source_view is None:
            return
        conditional_guards = (
            self._bounded_conditional_guards(ir)
            if static_analysis.authority_valid and not source_view.partial
            else ()
        )
        property_names = frozenset(
            name for name in source_view.identifiers if match_feature_flag_key(name) is not None
        )
        lexical_call_names = frozenset(
            call.name.lower()
            for call in source_view.function_calls
            if isinstance(call.name, str) and self._looks_like_flag_call_name(call.name)
        )
        flag_evidence = (
            verified_flag_static_evidence(
                ir=ir,
                source_content=context.source_content,
                analysis_file_hash=context.file_hash,
                analysis_metadata=context.metadata,
                analysis_context=context,
                property_names=property_names,
                lexical_call_names=lexical_call_names,
            )
            if static_analysis.authority_valid
            else None
        )
        verified_sdk_reads: dict[tuple[int, int], list[VerifiedSDKFlagRead]] = {}
        if flag_evidence is not None:
            for read in flag_evidence.sdk_reads:
                verified_sdk_reads.setdefault((read.line, read.column), []).append(read)

        # A composed candidate is the authoritative value for its expression. Its direct literal
        # pieces must not independently emit partial or duplicate findings.
        for literal in source_view.direct_string_literals:
            literal_key = (literal.line, literal.column, literal.value)
            yield from self._check_literal(
                literal,
                include_feature_flag=(
                    literal_key not in static_analysis.composed_direct_literal_keys
                ),
                conditional_witness=self._range_has_conditional_witness(
                    source_start=literal.source_start,
                    source_end=literal.source_end,
                    line=literal.line,
                    guards=conditional_guards,
                ),
            )

        seen_composed: set[tuple[int, int, str]] = set()
        for candidate in static_analysis.candidates:
            if not candidate.composed:
                continue
            candidate_key = (candidate.source_start, candidate.source_end, candidate.value)
            if candidate_key in seen_composed:
                continue
            seen_composed.add(candidate_key)
            result = self._feature_flag_result(
                candidate.value,
                line=candidate.line,
                column=candidate.column,
                ast_node_type=candidate.ast_node_type,
                static_composed=True,
                conditional_witness=self._range_has_conditional_witness(
                    source_start=candidate.source_start,
                    source_end=candidate.source_end,
                    line=candidate.line,
                    guards=conditional_guards,
                ),
            )
            if result is not None:
                yield result

        if not static_analysis.authority_valid or source_view.partial:
            return

        for atob_candidate in static_analysis.atob_candidates:
            keyword = match_feature_flag_key(atob_candidate.decoded_value)
            if keyword is None:
                continue
            conditional_witness = self._range_has_conditional_witness(
                source_start=atob_candidate.source_start,
                source_end=atob_candidate.source_end,
                line=atob_candidate.line,
                guards=conditional_guards,
            )
            if keyword in self._AMBIGUOUS_FLAG_KEYWORDS and not conditional_witness:
                continue
            encoded_value = atob_candidate.encoded_value
            decoded_value = atob_candidate.decoded_value
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title=f"Feature Flag: {encoded_value[:50]}",
                description=f"Found potential encoded feature flag reference: {encoded_value}",
                extracted_value=encoded_value,
                value_type="feature_flag",
                line=atob_candidate.line,
                column=atob_candidate.column,
                ast_node_type="CallExpression",
                tags=["flag", keyword, "encoded-source", "static-transform-atob"],
                metadata={
                    "static_transform": "atob",
                    "decoded_value_length": len(decoded_value),
                    "decoded_value_sha256": hashlib.sha256(
                        decoded_value.encode("latin-1")
                    ).hexdigest(),
                },
            )

        if flag_evidence is not None:
            for property_key in flag_evidence.property_keys:
                result = self._feature_flag_result(
                    property_key.value,
                    line=property_key.line,
                    column=property_key.column,
                    ast_node_type="Property",
                    conditional_witness=any(
                        self._guard_references_name(guard, property_key.value)
                        for guard in conditional_guards
                    ),
                )
                if result is not None:
                    yield result

        # Generic call and identifier heuristics require a complete AST-rebuilt view.
        for call in source_view.function_calls:
            yield from self._check_call(
                call,
                verified_sdk_reads,
                (flag_evidence.lexically_bound_calls if flag_evidence is not None else frozenset()),
            )

        for name, identifiers in source_view.identifiers.items():
            yield from self._check_identifier(name, list(identifiers), conditional_guards)

    def _check_literal(
        self,
        literal: StringLiteral,
        *,
        include_feature_flag: bool = True,
        conditional_witness: bool = False,
    ) -> Iterator[RuleResult]:
        """Check string literals for flag patterns."""
        # Skip short strings
        if len(literal.value) < 3:
            return

        if include_feature_flag:
            result = self._feature_flag_result(
                literal.value,
                line=literal.line,
                column=literal.column,
                ast_node_type="Literal",
                conditional_witness=conditional_witness,
            )
            if result is not None:
                yield result

    def _feature_flag_result(
        self,
        value: str,
        *,
        line: int,
        column: int,
        ast_node_type: str,
        static_composed: bool = False,
        conditional_witness: bool = False,
    ) -> RuleResult | None:
        keyword = match_feature_flag_key(value)
        if keyword is None:
            return None
        if keyword in self._AMBIGUOUS_FLAG_KEYWORDS and not conditional_witness:
            return None
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            title=f"Feature Flag: {value[:50]}",
            description=f"Found potential feature flag reference: {value}",
            extracted_value=value,
            value_type="feature_flag",
            line=line,
            column=column,
            ast_node_type=ast_node_type,
            tags=["flag", keyword],
            metadata={"static_composed": True} if static_composed else {},
        )

    def _check_call(
        self,
        call: FunctionCall,
        verified_sdk_reads: Mapping[tuple[int, int], list[VerifiedSDKFlagRead]],
        lexically_bound_calls: frozenset[tuple[int, int, str]],
    ) -> Iterator[RuleResult]:
        """Check function calls for flag SDKs."""
        full_name = call.full_name.lower()
        name = call.name.lower()

        # Common function names that contain flag keywords but aren't flags
        EXCLUDE_NAMES = {"invariant", "environment", "development", "navigator"}
        if name in EXCLUDE_NAMES:
            return
        # Exclude calls on browser APIs (e.g., window.navigator.vibrate)
        # Only check the caller object names, not the entire chain, to avoid
        # false exclusions like "config.environment.getFlag()"
        EXCLUDE_OBJECTS = {"navigator"}
        parts = full_name.split(".")
        if any(part in EXCLUDE_OBJECTS for part in parts[:-1]):
            return

        argument_range = self._first_argument_range(call.arguments)
        for verified_read in verified_sdk_reads.get((call.line, call.column), ()):
            if argument_range != verified_read.argument_range or (
                name != verified_read.method and name != "[computed]"
            ):
                continue
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title=f"Feature Flag SDK: {verified_read.sdk.title()}",
                description=(
                    f"Found {verified_read.sdk} flag read via {call.name} "
                    f"for flag: {verified_read.flag_value}"
                ),
                extracted_value=verified_read.flag_value,
                value_type="flag_sdk",
                line=call.line,
                column=call.column,
                ast_node_type="CallExpression",
                tags=["flag", "sdk", verified_read.sdk],
                metadata={
                    "sdk": verified_read.sdk,
                    "flag": verified_read.flag_value,
                },
            )
            return

        if (call.line, call.column, name) in lexically_bound_calls:
            return

        # Check for common flag function patterns
        if self._looks_like_flag_call_name(name):
            flag_name = self._extract_flag_from_args(call.arguments)
            if not flag_name:
                return

            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title=f"Feature Flag Check: {call.name}",
                description=f"Found feature flag check for: {flag_name}",
                extracted_value=flag_name,
                value_type="flag_check",
                line=call.line,
                column=call.column,
                ast_node_type="CallExpression",
                tags=["flag"],
                metadata={"flag": flag_name},
            )

    @classmethod
    def _looks_like_flag_call_name(cls, name: str) -> bool:
        normalized = name.lower()
        return normalized in cls._FLAG_FUNCTIONS or any(
            re.search(rf"(?<![a-z]){keyword}(?![a-z])", normalized)
            for keyword in ("flag", "feature", "variant")
        )

    @staticmethod
    def _first_argument_range(arguments: list) -> tuple[int, int] | None:
        if not arguments or not isinstance(arguments[0], dict):
            return None
        raw_range = arguments[0].get("range")
        if (
            not isinstance(raw_range, (list, tuple))
            or len(raw_range) != 2
            or type(raw_range[0]) is not int
            or type(raw_range[1]) is not int
            or raw_range[1] <= raw_range[0]
        ):
            return None
        return raw_range[0], raw_range[1]

    def _check_identifier(
        self,
        name: str,
        identifiers: list[Identifier],
        conditional_guards: tuple[GuardCondition, ...],
    ) -> Iterator[RuleResult]:
        """Check identifier names for flag patterns."""
        # Skip common names
        if len(name) < 5:
            return

        # Check for admin/internal patterns
        token_sequences = {
            ("is", "admin"),
            ("admin", "mode"),
            ("admin", "only"),
            ("internal", "only"),
            ("dev", "mode"),
            ("debug", "mode"),
        }
        tokens = self._tokens(name)
        for pattern in token_sequences:
            width = len(pattern)
            if any(tuple(tokens[i : i + width]) == pattern for i in range(len(tokens) - width + 1)):
                witness = next(
                    (
                        (guard, identifier)
                        for guard in conditional_guards
                        if self._guard_references_name(guard, name)
                        for identifier in identifiers
                        if guard.test_start <= identifier.line <= guard.test_end
                    ),
                    None,
                )
                if witness is None:
                    return
                guard, identifier = witness
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    title=f"Admin/Debug Flag: {name}",
                    description=f"Found potential admin/debug flag: {name}",
                    extracted_value=name,
                    value_type="admin_flag",
                    line=identifier.line,
                    column=identifier.column,
                    ast_node_type="Identifier",
                    tags=["flag", "admin"],
                    metadata={
                        "gating_witness": True,
                        "guard_source": guard.node_kind,
                        "guard_polarity": guard.polarity,
                    },
                )
                break

    def _extract_flag_from_args(self, arguments: list) -> str:
        """Extract flag name from function arguments."""
        if not arguments:
            return ""

        first_arg = arguments[0]

        if first_arg.get("type") == "Literal":
            return str(first_arg.get("value", ""))

        return ""
