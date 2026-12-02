"""
Debug endpoint detector.

Detects debug endpoints, diagnostic routes, and development artifacts.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from bundleInspector.normalizer.sourcemap import iter_source_directives
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.storage.models import (
    Category,
    Confidence,
    FunctionCall,
    IntermediateRepresentation,
    Severity,
    StringLiteral,
)


class DebugDetector(BaseRule):
    """
    Detect debug endpoints and development artifacts.

    Looks for:
    - Debug and diagnostic endpoints
    - Health check and metrics endpoints
    - Logging and diagnostic calls
    - Development-only code
    """

    id = "debug-detector"
    name = "Debug Endpoint Detector"
    description = "Detects debug endpoints and development artifacts"
    category = Category.DEBUG
    severity = Severity.MEDIUM

    # Debug endpoint patterns (path, type, severity)
    # Use word boundary (/dev/ or /dev$) to avoid matching /devices, /developers etc.
    DEBUG_ENDPOINTS = [
        (r"^/debug(?:/|$)", "debug_endpoint", Severity.HIGH),
        # `/_` marks an underscore-prefixed (often internal) path, but framework BUILD ASSETS
        # (/_next/, /_nuxt/) are public artifacts in every Next.js/Nuxt bundle -- exclude them so a
        # scan of any such app isn't flooded with MEDIUM "hidden endpoint" false positives.
        # The exact Next.js special page identifiers (/_app, /_document, /_error, /_not-found) are
        # framework page-module names that appear in every Next build manifest and client router;
        # Next refuses to serve them as URLs, so they are neither hidden nor reachable endpoints.
        (
            r"^/_(?!(?:next|nuxt)(?:[/-]|$))(?!(?:app|document|error|not-found)/?$)",
            "hidden_endpoint",
            Severity.MEDIUM,
        ),
        (r"^/test(?:/|$)", "test_endpoint", Severity.MEDIUM),
        (r"^/dev(?:/|$)", "dev_endpoint", Severity.MEDIUM),
        (r"^/health(?:/|$)", "health_endpoint", Severity.LOW),
        (r"^/status(?:/|$)", "status_endpoint", Severity.LOW),
        (r"^/metrics(?:/|$)", "metrics_endpoint", Severity.LOW),
        (r"^/info(?:/|$)", "info_endpoint", Severity.LOW),
        (r"^/actuator(?:/|$)", "actuator_endpoint", Severity.MEDIUM),
        (r"^/swagger(?:/|$)", "swagger_endpoint", Severity.LOW),
        (r"^/api-docs(?:/|$)", "api_docs_endpoint", Severity.LOW),
        (r"^/graphql(?:/|$)", "graphql_endpoint", Severity.INFO),
        (r"^/playground(?:/|$)", "playground_endpoint", Severity.MEDIUM),
        (r"^/console(?:/|$)", "console_endpoint", Severity.HIGH),
        (r"^/shell(?:/|$)", "shell_endpoint", Severity.CRITICAL),
        (r"^/eval(?:/|$)", "eval_endpoint", Severity.CRITICAL),
        (r"^/exec(?:/|$)", "exec_endpoint", Severity.CRITICAL),
        (r"(?:^|(?<=/))phpinfo(?:/|$)", "phpinfo_endpoint", Severity.HIGH),
        (r"(?:^|(?<=/))server-status(?:/|$)", "server_status_endpoint", Severity.MEDIUM),
        (r"(?:^|(?<=/))trace(?:/|$)", "trace_endpoint", Severity.MEDIUM),
        (r"(?:^|(?<=/))dump(?:/|$)", "dump_endpoint", Severity.HIGH),
        # `profiler`/`profiling` only -- the bare `e` alternative matched the ordinary user-facing
        # `/profile` route as a MEDIUM "Profiler Endpoint" false positive.
        (r"(?:^|(?<=/))profil(?:er|ing)(?:/|$)", "profiler_endpoint", Severity.MEDIUM),
    ]

    # Debug function calls
    DEBUG_FUNCTIONS = [
        "console.log",
        "console.debug",
        "console.trace",
        "console.dir",
        "console.table",
        "debugger",
    ]
    _SENSITIVE_LOG_TOKEN = re.compile(
        r"(?<![a-z0-9])(?:password|passwd|pwd|token|secret|api[_-]?key|private[_-]?key|"
        r"auth(?:orization)?|credential|session|cookie|bearer)(?![a-z0-9])",
        re.IGNORECASE,
    )

    # Development-only patterns
    DEV_PATTERNS = [
        # Only match equality checks (=== or ==), not inequality (!== or !=)
        (r"process\.env\.NODE_ENV\s*={2,3}\s*['\"]development['\"]", "dev_check"),
        (r"process\.env\.NODE_ENV\s*={2,3}\s*['\"]test['\"]", "test_check"),
        (r"__DEV__", "dev_flag"),
        (r"__DEBUG__", "debug_flag"),
        (r"\bDEBUG\s*=\s*true", "debug_enabled"),
        (r"\bDEVELOPMENT\s*[=:]\s*true", "dev_enabled"),
    ]

    _LINE_BREAK = re.compile(r"\r\n|[\r\n\u2028\u2029]")

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Match debug patterns in IR."""
        # Check string literals for debug endpoints
        for literal in ir.string_literals:
            yield from self._check_debug_endpoints(literal)

        # Check function calls for debug functions
        for call in ir.function_calls:
            yield from self._check_debug_calls(call, context)

        # Check source for debugger statements (DebuggerStatement is not a
        # CallExpression, so it won't appear in ir.function_calls)
        yield from self._check_debugger_statements(ir)

        # Check source for development patterns
        yield from self._check_dev_patterns(ir)

        # Check source for source-map disclosure directives
        yield from self._check_source_map(context)

    def _check_debug_endpoints(self, literal: StringLiteral) -> Iterator[RuleResult]:
        """Check for debug endpoints in strings."""
        value = literal.value
        # Bare method names such as "trace" and "dump" are not path evidence.
        # Relative request targets remain visible to the request-site detector.
        if not value.startswith(("/", "http://", "https://")):
            return
        try:
            path = urlsplit(value).path
        except ValueError:
            return

        for pattern, endpoint_type, severity in self.DEBUG_ENDPOINTS:
            if re.search(pattern, path, re.IGNORECASE):
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    title=f"Debug Path Clue: {endpoint_type.replace('_', ' ').title()}",
                    description=f"Debug/diagnostic-looking path: {value}. Request use and availability are unverified.",
                    extracted_value=value,
                    value_type=endpoint_type,
                    line=literal.line,
                    column=literal.column,
                    ast_node_type="Literal",
                    tags=["debug", endpoint_type],
                )
                break

    def _check_debug_calls(
        self,
        call: FunctionCall,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Check for debug function calls."""
        full_name = call.full_name

        # Check console methods with potential sensitive data
        if full_name.startswith("console."):
            # Check what's being logged
            has_sensitive = self._check_logged_data(call.arguments)

            if has_sensitive:
                yield RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    title=f"Debug Logging: {full_name}",
                    description="Found console logging with potentially sensitive data",
                    extracted_value=full_name,
                    value_type="debug_logging",
                    line=call.line,
                    column=call.column,
                    ast_node_type="CallExpression",
                    tags=["debug", "logging"],
                )

    def _iter_nodes(self, root: Any) -> Iterator[dict[str, Any]]:
        stack = [root]
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            yield node
            for key, value in node.items():
                if key in ("loc", "range", "raw"):
                    continue
                if isinstance(value, dict):
                    stack.append(value)
                elif isinstance(value, list):
                    stack.extend(item for item in reversed(value) if isinstance(item, dict))

    @staticmethod
    def _member_path(node: Any) -> str:
        parts = []
        cur = node
        while isinstance(cur, dict) and cur.get("type") == "MemberExpression":
            prop = cur.get("property") or {}
            parts.append(str(prop.get("name") or prop.get("value") or ""))
            cur = cur.get("object")
        if isinstance(cur, dict) and cur.get("type") == "Identifier":
            parts.append(cur.get("name", ""))
        return ".".join(reversed([part for part in parts if part]))

    def _check_debugger_statements(self, ir: IntermediateRepresentation) -> Iterator[RuleResult]:
        """DebuggerStatement is syntax, so use the AST instead of quote/comment heuristics."""
        for node in self._iter_nodes(ir.raw_ast or {}):
            if node.get("type") != "DebuggerStatement":
                continue
            start = (node.get("loc") or {}).get("start") or {}
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                title="Debugger Statement",
                description="Found debugger statement in code",
                extracted_value="debugger",
                value_type="debugger_statement",
                line=int(start.get("line") or 0),
                column=int(start.get("column") or 0),
                ast_node_type="DebuggerStatement",
                tags=["debug", "debugger"],
            )

    def _check_logged_data(self, arguments: list) -> bool:
        """Check if logged data might be sensitive."""
        for arg in arguments:
            # Check literals
            if arg.get("type") == "Literal":
                value = str(arg.get("value", ""))
                if self._SENSITIVE_LOG_TOKEN.search(value):
                    return True

            # Check identifiers
            if arg.get("type") == "Identifier":
                name = str(arg.get("name", ""))
                words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
                if self._SENSITIVE_LOG_TOKEN.search(words):
                    return True

        return False

    def _check_dev_patterns(self, ir: IntermediateRepresentation) -> Iterator[RuleResult]:
        """Detect development conditions structurally; comments/strings are not AST expressions."""
        seen = set()
        for node in self._iter_nodes(ir.raw_ast or {}):
            pattern_type = None
            extracted = ""
            t = node.get("type")
            if t == "Identifier" and node.get("name") in ("__DEV__", "__DEBUG__"):
                extracted = node["name"]
                pattern_type = "dev_flag" if extracted == "__DEV__" else "debug_flag"
            elif t in ("BinaryExpression", "LogicalExpression") and node.get("operator") in (
                "==",
                "===",
            ):
                left, right = node.get("left") or {}, node.get("right") or {}
                path = self._member_path(left)
                value = right.get("value") if right.get("type") == "Literal" else None
                if path == "process.env.NODE_ENV" and value in ("development", "test"):
                    extracted = f"{path} === {value!r}"
                    pattern_type = "dev_check" if value == "development" else "test_check"
            elif t in ("VariableDeclarator", "AssignmentExpression"):
                target = node.get("id") if t == "VariableDeclarator" else node.get("left")
                value = node.get("init") if t == "VariableDeclarator" else node.get("right")
                name = target.get("name") if isinstance(target, dict) else None
                if (
                    name in ("DEBUG", "DEVELOPMENT")
                    and isinstance(value, dict)
                    and value.get("value") is True
                ):
                    extracted = f"{name}=true"
                    pattern_type = "debug_enabled" if name == "DEBUG" else "dev_enabled"
            if pattern_type is None:
                continue
            start = (node.get("loc") or {}).get("start") or {}
            sig = (pattern_type, int(start.get("line") or 0), int(start.get("column") or 0))
            if sig in seen:
                continue
            seen.add(sig)
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title=f"Development Check: {pattern_type}",
                description=f"Found development/debug conditional: {extracted}",
                extracted_value=extracted,
                value_type=pattern_type,
                line=sig[1],
                column=sig[2],
                ast_node_type="Expression",
                tags=["debug", "development"],
            )

    def _check_source_map(
        self,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Check for `//# sourceMappingURL=` disclosure directives in source."""
        source = context.source_content or ""
        line, line_start, scanned = 1, 0, 0
        for offset, directive, target in iter_source_directives(source):
            for separator in self._LINE_BREAK.finditer(source, scanned, offset):
                line += 1
                line_start = separator.end()
            scanned = offset
            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                title="Source Map Reference" if directive.lower() == "sourcemappingurl" else "Source Name Reference",
                description=(
                    f"{directive} directive references {target}. "
                    "Resource availability and source disclosure are unverified."
                ),
                extracted_value=target,
                value_type="source_map_reference" if directive.lower() == "sourcemappingurl" else "source_name_reference",
                line=line,
                column=offset - line_start,
                ast_node_type="Line",
                tags=["debug", "source-reference"],
            )
