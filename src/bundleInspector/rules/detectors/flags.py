"""
Feature flag detector.

Detects feature flags, A/B tests, and hidden functionality.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping

from bundleInspector.core.url_utils import safe_urlsplit as urlsplit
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

    # Config endpoint patterns
    CONFIG_ENDPOINTS = [
        r"/(?:api/)?(?:feature[-_]?)?flags?",
        r"/(?:api/)?config(?:uration)?s?",
        r"/(?:api/)?experiments?",
        r"/(?:api/)?settings",
        r"/(?:api/)?toggles?",
        r"/(?:api/)?variants?",
    ]

    # DQ-D05: a flag key is a single token (identifier / snake / kebab / dotted), never prose. This
    # shape gate drops sentences like "This experiment shows..." that merely contain a keyword.
    _FLAG_KEY_SHAPE = _FLAG_KEY_SHAPE
    _CONFIG_SEGMENTS = frozenset(
        {
            "flag",
            "flags",
            "featureflag",
            "featureflags",
            "feature-flag",
            "feature-flags",
            "config",
            "configs",
            "configuration",
            "configurations",
            "experiment",
            "experiments",
            "setting",
            "settings",
            "toggle",
            "toggles",
            "variant",
            "variants",
        }
    )
    _STATIC_EXTENSIONS = (".js", ".mjs", ".cjs", ".css", ".map", ".json", ".png", ".svg")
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

    def _looks_like_config_endpoint(self, value: str) -> bool:
        parsed = urlsplit(
            value if value.startswith(("http://", "https://")) else f"https://host{value}"
        )
        path = (parsed.path or "").lower().rstrip("/")
        if not path or path.endswith(self._STATIC_EXTENSIONS):
            return False
        for segment in path.split("/"):
            base = re.sub(r"\.(?:do|action|jsp|php|aspx?)$", "", segment)
            if base in self._CONFIG_SEGMENTS:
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
                include_config_endpoint=(
                    literal_key not in static_analysis.composed_direct_literal_keys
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
            )
            if result is not None:
                yield result
                continue
            config_result = self._config_endpoint_result(
                candidate.value,
                line=candidate.line,
                column=candidate.column,
                ast_node_type=candidate.ast_node_type,
                static_composed=True,
            )
            if config_result is not None:
                yield config_result

        if not static_analysis.authority_valid or source_view.partial:
            return

        if flag_evidence is not None:
            for property_key in flag_evidence.property_keys:
                result = self._feature_flag_result(
                    property_key.value,
                    line=property_key.line,
                    column=property_key.column,
                    ast_node_type="Property",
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
            yield from self._check_identifier(name, list(identifiers))

    def _check_literal(
        self,
        literal: StringLiteral,
        *,
        include_feature_flag: bool = True,
        include_config_endpoint: bool = True,
    ) -> Iterator[RuleResult]:
        """Check string literals for flag patterns."""
        value = literal.value.lower()

        # Skip short strings
        if len(value) < 3:
            return

        if include_feature_flag:
            result = self._feature_flag_result(
                literal.value,
                line=literal.line,
                column=literal.column,
                ast_node_type="Literal",
            )
            if result is not None:
                yield result
                return

        # Check for config endpoints (skip if already matched as keyword). DQ-D05: the value must
        # look like a path/URL (no spaces), not arbitrary prose; a bare /settings or /config path is
        # only weak evidence, so it is reported at LOW.
        if not include_config_endpoint:
            return
        result = self._config_endpoint_result(
            literal.value,
            line=literal.line,
            column=literal.column,
            ast_node_type="Literal",
        )
        if result is not None:
            yield result

    def _config_endpoint_result(
        self,
        value: str,
        *,
        line: int,
        column: int,
        ast_node_type: str,
        static_composed: bool = False,
    ) -> RuleResult | None:
        """Return one complete config endpoint, never a component of a static composition."""

        stripped = value.lower().strip()
        # DQ-D05: the value must be an ABSOLUTE path/URL (no spaces; leads with '/' or http). A
        # relative form like "dashboard/settings" or "./config" is a route / require specifier /
        # asset path, not an API config endpoint -- those false-positived when the gate merely
        # required a '/'. A genuine relative API endpoint is still surfaced by the endpoint detector.
        if " " in stripped or not (stripped.startswith("/") or stripped.startswith("http")):
            return None
        if self._looks_like_config_endpoint(stripped):
            bare = (
                urlsplit(stripped if stripped.startswith("http") else f"https://host{stripped}")
                .path.rstrip("/")
                .rsplit("/", 1)[-1]
            )
            sev = (
                Severity.LOW if bare in ("settings", "config", "configuration") else Severity.MEDIUM
            )
            return RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=sev,
                confidence=Confidence.MEDIUM,
                title=f"Config Endpoint: {value[:50]}",
                description=f"Found feature/config endpoint: {value}",
                extracted_value=value,
                value_type="config_endpoint",
                line=line,
                column=column,
                ast_node_type=ast_node_type,
                tags=["flag", "endpoint"],
                metadata={"static_composed": True} if static_composed else {},
            )
        return None

    def _feature_flag_result(
        self,
        value: str,
        *,
        line: int,
        column: int,
        ast_node_type: str,
        static_composed: bool = False,
    ) -> RuleResult | None:
        keyword = match_feature_flag_key(value)
        if keyword is None:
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

            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title=f"Feature Flag Check: {call.name}",
                description="Found feature flag check"
                + (f" for: {flag_name}" if flag_name else ""),
                extracted_value=flag_name or call.full_name,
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

    def _check_identifier(self, name: str, identifiers: list) -> Iterator[RuleResult]:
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
                first = identifiers[0] if identifiers else None
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    title=f"Admin/Debug Flag: {name}",
                    description=f"Found potential admin/debug flag: {name}",
                    extracted_value=name,
                    value_type="admin_flag",
                    line=first.line if first else 0,
                    column=first.column if first else 0,
                    ast_node_type="Identifier",
                    tags=["flag", "admin"],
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
