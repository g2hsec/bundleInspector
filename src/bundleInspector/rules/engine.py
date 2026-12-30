"""
Rule engine for running detection rules.
"""

from __future__ import annotations

import time
from asyncio import CancelledError
from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Final

import structlog

from bundleInspector.config import RuleConfig
from bundleInspector.core.analysis_deadline import (
    ANALYSIS_DEADLINE_REASON,
    AnalysisDeadlineReached,
    WorkDeadline,
    activate,
    current_deadline,
    deadline_seconds,
    finish_deadline_passed,
    soft_deadline_passed,
)
from bundleInspector.core.completeness_semantics import TEXT_ANALYSIS_COMPONENT
from bundleInspector.core.performance_metrics import (
    activate_collector,
    current_collector,
    measured_span,
    observe_analysis_asset,
)
from bundleInspector.core.text_decode import has_surrogate_code_point, usv_text
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.text_mode import recorded_text_analysis
from bundleInspector.rules.analysis_lease import analysis_lease
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.eval_consumption import (
    capture_eval_result_finding,
    eval_consumption_scope,
)
from bundleInspector.rules.partial_parse_recovery import (
    MAX_MASKED_CHARACTERS,
    MAX_REPLAYS,
    REPLAY_RULE_IDS,
    TAINT_RULE_ID,
    RecoveredFragment,
    combine_runs,
    data_flow_isolation,
    flow_within_runs,
    isolated_statement_runs,
    mark_replayed_finding,
    masked_source,
    plan_recovered_fragments,
    reparse_matches,
    replay_language_hint,
    split_runs,
)
from bundleInspector.rules.semantic_evidence import (
    TrustedEndpointFindingAuthority,
    TrustedRouteFindingAuthority,
    capture_trusted_endpoint_finding_authority,
    capture_trusted_route_finding_authority,
)
from bundleInspector.storage.models import Category, Finding, IntermediateRepresentation

if TYPE_CHECKING:
    from bundleInspector.core.performance_metrics import PerformanceCollector
    from bundleInspector.rules.context_filter import ContextFilter

logger = structlog.get_logger()

# The findings `rules.min_confidence` removes during the analysis that set it (the file's own
# analysis, or one recovered fragment's): the partial-parse replay counts every removal once.
_THRESHOLD_REMOVALS: ContextVar[list[Finding] | None] = ContextVar(
    "bundleinspector_threshold_removals", default=None,
)
_THRESHOLD_COUNT_KEYS = ("filtered_by_lane", "filtered_by_category", "filtered_by_rule")

# Endpoint-detector value types that report a `path:` literal as an HTTP location clue or as the
# target of a request (site); a ChunkAnalyzer `route_path` clue of the same occurrence repeats it.
_PATH_CLUE_OWNER_TYPES = frozenset({"api_path", "api_endpoint", "request_site_candidate"})

# Execution order of the built-in rules (FIX-T, R2-03). Under a work deadline the rules that run
# first are the ones that complete: the cheap, high-value tier, then the EndpointDetector (its
# provenance walk stops at the deadline's walk instant through its own budget path), then the
# linear Route / Sink / Upload tier, then TaintFlowDetector (the most expensive per finding, with its
# own degraded path). Every other rule (custom regex rules, injected rules) runs after them. Within
# a tier the registration order is kept. Each rule's findings are merged back in registration order
# before post-processing, so neither the findings nor their order depend on this table; with this
# table the order of the `analysis_incomplete` events is the registration-order one as well (a
# shared service records its events while its first consumer starts, ahead of any rule's own).
_RULE_RUN_TIERS: Final[Mapping[tuple[str, str], int]] = {
    ("bundleInspector.rules.detectors.secrets", "SecretDetector"): 0,
    ("bundleInspector.rules.detectors.public_config", "PublicConfigDetector"): 0,
    ("bundleInspector.rules.detectors.domains", "DomainDetector"): 0,
    ("bundleInspector.rules.detectors.flags", "FlagDetector"): 0,
    ("bundleInspector.rules.detectors.debug", "DebugDetector"): 0,
    ("bundleInspector.parser.chunk_analyzer", "ChunkAnalyzer"): 0,
    ("bundleInspector.rules.detectors.endpoints", "EndpointDetector"): 1,
    ("bundleInspector.rules.detectors.routes", "RouteDetector"): 2,
    ("bundleInspector.rules.detectors.sinks", "DomSinkDetector"): 2,
    ("bundleInspector.rules.detectors.uploads", "FileUploadDetector"): 2,
    ("bundleInspector.rules.detectors.taint", "TaintFlowDetector"): 3,
}
_OTHER_RULES_TIER: Final = 4


def _rule_run_order(rules: Sequence[BaseRule]) -> list[tuple[int, BaseRule]]:
    """Registration positions and rules in execution order (tier, then registration order)."""
    return sorted(
        enumerate(rules),
        key=lambda item: (
            _RULE_RUN_TIERS.get(
                (type(item[1]).__module__, type(item[1]).__qualname__), _OTHER_RULES_TIER
            ),
            item[0],
        ),
    )


def _pass_input_bytes(source: object) -> int | None:
    """Measure supplied text bytes, not bytes visited or retained by a detector."""
    return len(str.encode(source, "utf-8", "surrogatepass")) if isinstance(source, str) else None


def _has_surrogate_text(value: object) -> bool:
    """Whether a finding field or metadata value holds a surrogate code point anywhere."""
    if type(value) is str:
        return has_surrogate_code_point(value)
    if isinstance(value, dict):
        return any(
            _has_surrogate_text(key) or _has_surrogate_text(item) for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_has_surrogate_text(item) for item in value)
    return False


def _usv_copy(value: Any) -> Any:
    """Copy of a metadata value with every string converted by ``usv_text`` (same shape)."""
    if type(value) is str:
        return usv_text(value)
    if isinstance(value, dict):
        return {_usv_copy(key): _usv_copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_usv_copy(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_usv_copy(item) for item in value)
    if isinstance(value, frozenset):
        return frozenset(_usv_copy(item) for item in value)
    if isinstance(value, set):
        return {_usv_copy(item) for item in value}
    return value


def _usv_finding(finding: Finding) -> None:
    """Keep a finding to Unicode scalar values before anything reads or serializes it.

    On the legacy parse path a literal decoded from JS escapes keeps UTF-16 surrogate code points
    (`"\\uD800"`, or an escaped pair as two code points). No UTF-8 output can carry them: pydantic
    JSON, checkpoints, the finding store and the JSON/SARIF writers raise, and one such value would
    lose the whole report. Converting at the rule boundary (`usv_text`: a pair becomes its astral
    character, a lone surrogate U+FFFD, the browser's USVString conversion) gives the context filter
    and every later stage one consistent value. Fields and metadata without surrogates are untouched
    (the same objects).
    """
    for name in ("title", "description", "extracted_value", "value_type", "masked_value"):
        value = getattr(finding, name)
        if type(value) is str:
            normalized = usv_text(value)
            if normalized is not value:
                setattr(finding, name, normalized)
    evidence = finding.evidence
    for name in ("file_url", "snippet", "ast_node_type", "original_file_url"):
        value = getattr(evidence, name)
        if type(value) is str:
            normalized = usv_text(value)
            if normalized is not value:
                setattr(evidence, name, normalized)
    if _has_surrogate_text(finding.tags):
        finding.tags = [usv_text(tag) if type(tag) is str else tag for tag in finding.tags]
    if _has_surrogate_text(finding.metadata):
        finding.metadata = _usv_copy(finding.metadata)


def _record_aborted_pass(
    collector: PerformanceCollector | None, error: BaseException, bytes_count: int | None,
) -> None:
    """Observe one admitted pass without replacing its propagated native error."""
    if collector is None:
        return
    try:
        status = "cancelled" if isinstance(error, (CancelledError, KeyboardInterrupt)) else "failed"
        collector.work("pass", status, bytes_count=bytes_count)
        collector.incomplete("component_incomplete")
    except BaseException:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass


class RuleEngine:
    """
    Engine for running detection rules against parsed JS.
    """

    def __init__(self, config: RuleConfig | None = None):
        self.config = config or RuleConfig()
        self.rules: list[BaseRule] = []
        self._context_filter: ContextFilter | None = None
        self._defaults_registered: bool = False
        self._custom_rule_load_events: list[dict[str, object]] = []
        # Replay the detectors that abstain on a partial AST over its recovered fragments (P4).
        # The engines that replay one fragment never replay again (a fragment parses completely).
        self._partial_parse_replay: bool = True
        # How deep in base64 rescans this engine runs: 0 analyzes an input and rescans its
        # encoded literals (F-04); the child engine that analyzes a decoded payload is 1 and
        # never rescans (the rescanner itself follows nested payloads up to `max_depth`).
        self._base64_rescan_depth: int = 0
        self._base64_child: RuleEngine | None = None
        # `crawler.first_party_unbounded` (F-05): a first-party input's base64 rescan caps are
        # raised only while first-party collection is unbounded (F04 §10.2). The asset analyzer
        # that owns this engine sets it from the scan configuration.
        self.first_party_unbounded: bool = True

    def register(self, rule: BaseRule) -> None:
        """
        Register a rule with the engine.

        Args:
            rule: Rule to register
        """
        self.rules.append(rule)

    def register_defaults(self) -> None:
        """Register default detection rules (idempotent)."""
        if self._defaults_registered:
            return
        self._defaults_registered = True

        from bundleInspector.parser.chunk_analyzer import ChunkAnalyzer
        from bundleInspector.rules.context_filter import ContextFilter
        from bundleInspector.rules.detectors.debug import DebugDetector
        from bundleInspector.rules.detectors.domains import DomainDetector
        from bundleInspector.rules.detectors.endpoints import EndpointDetector
        from bundleInspector.rules.detectors.flags import FlagDetector
        from bundleInspector.rules.detectors.public_config import PublicConfigDetector
        from bundleInspector.rules.detectors.routes import RouteDetector
        from bundleInspector.rules.detectors.secrets import SecretDetector
        from bundleInspector.rules.detectors.sinks import DomSinkDetector
        from bundleInspector.rules.detectors.taint import TaintFlowDetector
        from bundleInspector.rules.detectors.uploads import FileUploadDetector

        self.register(EndpointDetector(self.config))
        self.register(SecretDetector(entropy_threshold=self.config.entropy_threshold))
        self.register(PublicConfigDetector())
        self.register(DomainDetector())
        self.register(FlagDetector())
        self.register(DebugDetector())
        self.register(ChunkAnalyzer())
        self.register(RouteDetector())
        self.register(DomSinkDetector())
        self.register(FileUploadDetector())
        self.register(TaintFlowDetector())

        # Initialize context filter for false positive reduction
        self._context_filter = ContextFilter()

        # Register optional user-provided regex rules
        if self.config.custom_rules_file:
            from bundleInspector.rules.custom import CustomRuleLoadDiagnostic, load_custom_rules

            diagnostics: list[CustomRuleLoadDiagnostic] = []
            try:
                for rule in load_custom_rules(
                    self.config.custom_rules_file,
                    diagnostics=diagnostics,
                ):
                    self.register(rule)
            except Exception as e:
                logger.warning(
                    "custom_rules_load_error",
                    path=str(self.config.custom_rules_file),
                    error=str(e),
                )
            self._custom_rule_load_events = [
                diagnostic.as_analysis_incomplete() for diagnostic in diagnostics
            ]

    def analyze(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> list[Finding]:
        """
        Run all rules against an IR.

        Args:
            ir: Intermediate representation
            context: Analysis context

        Returns:
            List of findings
        """
        with analysis_lease(ir, context, self.rules):
            return self._analyze(ir, context)

    def _analyze(self, ir: IntermediateRepresentation, context: AnalysisContext) -> list[Finding]:
        from bundleInspector.parser.js_string_codec import authoritative_ast_source_coordinate_space

        ast = getattr(ir, "raw_ast", None)
        try:
            context.__dict__["_snippet_utf16"] = (
                isinstance(ast, dict) and authoritative_ast_source_coordinate_space(ast) == "utf16_code_unit"
            )
        except (TypeError, ValueError):
            context.__dict__["_snippet_utf16"] = False
        if not self._partial_parse_replay:
            with eval_consumption_scope(ir, context):
                findings = self._analyze_rules(ir, context)
            self._record_hinted_parse_fallback(ir, context)
            self._record_text_analysis(ir, context)
            return self._apply_location_urls(ir, context, findings)
        # What `rules.min_confidence` removes from this file's own findings: a replayed
        # finding with the same key is already counted in the file's threshold note.
        removed: list[Finding] = []
        token = _THRESHOLD_REMOVALS.set(removed)
        try:
            with eval_consumption_scope(ir, context):
                findings = self._analyze_rules(ir, context)
        finally:
            _THRESHOLD_REMOVALS.reset(token)
        self._record_hinted_parse_fallback(ir, context)
        self._record_text_analysis(ir, context)
        findings = self._recover_partial_parse(ir, context, findings, removed)
        findings = self._apply_location_urls(ir, context, findings)
        return self._rescan_base64(ir, context, findings)

    def _rescan_base64(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        findings: list[Finding],
    ) -> list[Finding]:
        """Analyze the text this input's string literals encode in base64 (F04 §7.1).

        Runs after the input's own rules (partial-parse recovery and the location lane included)
        on every analysis path, and adds what the child engine finds in decoded payloads at the
        literals' positions.
        Losses are disclosed as ``base64_rescan`` events; nothing here drops a parent finding.
        """
        if (
            self._base64_rescan_depth
            or not self.config.base64_rescan.enabled
            or not ir.string_literals
        ):
            return findings
        from bundleInspector.rules.base64_rescan import Base64Rescanner

        Base64Rescanner(self, context).run(ir, findings)
        return findings

    def base64_child_engine(self) -> RuleEngine:
        """The engine that analyzes this engine's decoded base64 payloads.

        Built like a replay engine (`_new_replay_engine`): this engine's configuration and
        rules (the same instances, so custom rules and detector settings carry over) with its
        own context filter. It never rescans or replays: a decoded program parses completely.
        """
        child = self._base64_child
        if child is None or child.rules != self.rules:
            child = RuleEngine(self.config)
            child._partial_parse_replay = False
            child._defaults_registered = True
            child._base64_rescan_depth = self._base64_rescan_depth + 1
            child.first_party_unbounded = self.first_party_unbounded
            child.rules = list(self.rules)
            if self._context_filter is not None:
                child._context_filter = type(self._context_filter)()
            self._base64_child = child
        return child

    def _apply_location_urls(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        findings: list[Finding],
    ) -> list[Finding]:
        """Describe page-location URLs over the file's findings (F-03, ``rules.location_urls``).

        The lane adds ``base_url`` definitions and Ext.Direct request sites, and re-templates the
        endpoint detector's location-composed requests. It runs wherever the endpoint detector
        runs (enabled, in an enabled category), after the partial-parse recovery; its findings
        pass the configured ``rules.min_confidence``. A deadline or a failure keeps the findings
        the detectors produced, and is disclosed like any rule's.
        """
        from bundleInspector.rules.detectors.endpoints import EndpointDetector
        from bundleInspector.rules.location_urls import (
            LANE_ID,
            apply_location_lane,
            location_lane_applies,
        )

        if not any(
            type(rule) is EndpointDetector and rule.enabled
            and rule.category in self._enabled_categories()
            for rule in self.rules
        ):
            return findings
        if not location_lane_applies(context, findings):
            # A file the lane has nothing to describe in loses nothing when the deadline passes.
            return findings
        if soft_deadline_passed():
            self._record_deadline_event(context, rule_id=LANE_ID, phase="not_started")
            return findings
        try:
            return apply_location_lane(ir, context, findings, self)
        except AnalysisDeadlineReached:
            self._record_deadline_event(context, rule_id=LANE_ID, phase="interrupted")
            return findings
        except Exception as error:
            logger.warning("rule_error", rule_id=LANE_ID, error=str(error))
            self._record_rule_execution_error(
                context, rule_id=LANE_ID, phase="location_urls", error=error,
            )
            return findings

    def _enabled_categories(self) -> set[Category]:
        """The configured categories that name a category (case and whitespace normalized)."""
        enabled: set[Category] = set()
        for value in self.config.enabled_categories:
            try:
                enabled.add(Category(value.strip().lower() if isinstance(value, str) else value))
            except (ValueError, AttributeError):
                continue
        return enabled

    def _record_hinted_parse_fallback(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> None:
        """Disclose that a hinted parse was replaced by the unhinted chain (FIX-RX3).

        ``JSParser.parse`` records ``parse_completeness["hinted_fallback"]`` on the AST when a hinted
        JavaScript/JSX tree had a syntax error: ``outcome: unhinted_complete`` - the file was
        analysed on the complete AST of the unhinted chain (an analysis note, nothing is missing);
        ``outcome: analysis_deadline`` - the work deadline cut the attempt and the file stayed on
        its partial hinted AST.
        """
        ast = ir.raw_ast
        completeness = ast.get("parse_completeness") if isinstance(ast, dict) else None
        record = completeness.get("hinted_fallback") if isinstance(completeness, dict) else None
        if not isinstance(record, dict):
            return
        completed = record.get("outcome") == "unhinted_complete"
        self._append_analysis_event(
            context,
            {
                "component": "parser",
                "phase": "hinted_parse",
                "reason": "hinted_syntax_fallback" if completed else "hinted_syntax_fallback_cut",
                "partial_results": not completed,
                "coverage_preserved": completed,
                "requested_language": str(record.get("requested_language", "")),
                "backend": str(record.get("backend", "")),
            },
        )

    def _record_text_analysis(self, ir: IntermediateRepresentation, context: AnalysisContext) -> None:
        """Disclose that only the text of the file was analyzed (`parser.text_mode`)."""
        reason = recorded_text_analysis(ir.raw_ast)
        if reason is not None:
            self._append_analysis_event(
                context,
                {
                    "component": TEXT_ANALYSIS_COMPONENT, "phase": "parse", "reason": reason,
                    "partial_results": True, "coverage_preserved": False,
                },
            )

    def _recover_partial_parse(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        findings: list[Finding],
        threshold_removed: Sequence[Finding] = (),
    ) -> list[Finding]:
        """Add what the abstaining detectors find on the recovered fragments of a partial AST.

        Flag, route and taint detection need a complete program and abstain on a partial AST for
        the whole file. Each maximal run of statements that did parse is analysed again as a
        complete program of its own (``rules.partial_parse_recovery``); its findings are published
        under the ``partial_parse`` assumption. Any failure keeps the file's own findings (P4).
        """
        ast = ir.raw_ast
        if not isinstance(ast, dict) or not ast.get("partial") or ast.get("regex_fallback"):
            return findings
        rule_types = self._replay_rule_types()
        if not rule_types:
            return findings
        try:
            return self._replay_partial_parse(ast, context, findings, rule_types, threshold_removed)
        except Exception as error:
            logger.warning("partial_parse_recovery_error", error_type=type(error).__name__)
            self._append_analysis_event(
                context,
                {
                    "component": "partial_parse_recovery",
                    "phase": "fragment_replay",
                    "reason": "partial_parse_recovery_failed",
                    "partial_results": True,
                    "coverage_preserved": False,
                    "error_type": type(error).__name__,
                },
            )
            return findings

    def _replay_rule_types(self) -> dict[str, type[BaseRule]]:
        """Registered, enabled replay detectors whose category is enabled, by rule id."""
        enabled_categories = self._enabled_categories()
        return {
            rule.id: type(rule)
            for rule in self.rules
            if rule.id in REPLAY_RULE_IDS and rule.enabled and rule.category in enabled_categories
        }

    def _replay_partial_parse(
        self,
        ast: dict[str, Any],
        context: AnalysisContext,
        findings: list[Finding],
        rule_types: Mapping[str, type[BaseRule]],
        threshold_removed: Sequence[Finding] = (),
    ) -> list[Finding]:
        source = context.source_content
        plan = plan_recovered_fragments(ast, source)
        if plan.reason is not None or not plan.fragments:
            # Nothing to replay (no recovered statement, or coordinates that cannot be trusted):
            # the detectors' own abstention events stand, as for any partial parse before.
            return findings
        if (
            not plan.unclean_statements
            and not plan.unparsed_regions
            and ast.get("parser_capability") != "syntax_lowered"
        ):
            # Every statement parsed and no text is unparsed: the partial mark has a cause outside
            # the statement structure, so no recovered fragment can be told apart from it.
            return findings

        skipped: dict[str, int] = {}
        event: dict[str, Any] = {
            "component": "partial_parse_recovery",
            "phase": "fragment_replay",
            "reason": "partial_parse_fragment_replay",
            "partial_results": True,
            "coverage_preserved": False,
            "rules": sorted(rule_types),
            "statements": plan.statements,
            "unclean_statements": plan.unclean_statements,
            "unparsed_regions": plan.unparsed_regions,
            "fragments": len(plan.fragments),
            "replayed_fragments": 0,
            "data_flow_fragments": 0,
            "added_findings": 0,
            "skipped": skipped,
        }
        hint = replay_language_hint(ast)
        budget = min(MAX_REPLAYS, max(1, MAX_MASKED_CHARACTERS // max(1, len(source))))
        engines: dict[frozenset[str], RuleEngine] = {}
        known = {self._finding_key(finding) for finding in findings}
        added: list[Finding] = []
        # Findings a `low` run would publish that `rules.min_confidence` removes, each counted
        # once in the file's one threshold note (R3-06): a fragment's own removals and the
        # replayed findings the partial-parse mark lowers below it.
        below_threshold: list[Finding] = []
        counted = {self._finding_key(finding) for finding in threshold_removed}
        # (item, data-flow-only): the isolated statements of a fragment that is not isolated as a
        # whole are replayed again together, for data flows only, after every fragment.
        queue: list[tuple[RecoveredFragment, bool]] = [
            (fragment, False) for fragment in plan.fragments
        ]
        replays = 0
        fragment_events = 0
        while queue:
            if replays >= budget or soft_deadline_passed():
                reason = "replay_budget" if replays >= budget else ANALYSIS_DEADLINE_REASON
                skipped[reason] = skipped.get(reason, 0) + len(queue)
                break
            fragment, data_flow_only = queue.pop(0)
            replays += 1
            try:
                masked = masked_source(source, fragment.start, fragment.end, fragment.gaps)
                parsed = (
                    parse_js(masked, language_hint=hint) if hint is not None else parse_js(masked)
                )
                if not parsed.success or parsed.partial or not isinstance(parsed.ast, dict):
                    if len(fragment.statements) > 1:
                        # One of its statements does not parse on its own: replay them one by one.
                        queue[0:0] = [
                            (statement, data_flow_only)
                            for statement in self._fragment_statements(fragment)
                        ]
                        skipped["fragment_split"] = skipped.get("fragment_split", 0) + 1
                    else:
                        skipped["statement_unparsed"] = skipped.get("statement_unparsed", 0) + 1
                    continue
                if fragment.gaps and not reparse_matches(parsed.ast, fragment):
                    # Masking the statements between two runs let them parse as one statement (no
                    # semicolon, the next line starting with `(`): replay each run on its own.
                    queue[0:0] = [(run, data_flow_only) for run in split_runs(fragment)]
                    skipped["fragment_split"] = skipped.get("fragment_split", 0) + 1
                    continue
                rule_ids = (
                    frozenset({TAINT_RULE_ID}) & frozenset(rule_types)
                    if data_flow_only
                    else frozenset(rule_types)
                )
                isolation = (
                    data_flow_isolation(plan, fragment, parsed.ast)
                    if TAINT_RULE_ID in rule_ids
                    else None
                )
                # A fragment that is not isolated is analysed as usual, but its data flows are
                # withheld: code outside it could reach into, kill, sanitize or neutralize them.
                withhold_flows = isolation is not None
                if not rule_ids:
                    continue
                engine = engines.get(rule_ids)
                if engine is None:
                    engine = self._new_replay_engine(rule_ids, rule_types)
                    engines[rule_ids] = engine
                fragment_hash = f"{context.file_hash}#partial-parse:{fragment.start}-{fragment.end}"
                fragment_context = AnalysisContext(
                    file_url=context.file_url,
                    file_hash=fragment_hash,
                    source_content=masked,
                    is_first_party=context.is_first_party,
                )
                fragment_removed: list[Finding] = []
                token = _THRESHOLD_REMOVALS.set(fragment_removed)
                try:
                    with self._replay_deadline(), activate_collector(None):
                        replayed = engine.analyze(
                            build_ir(parsed.ast, context.file_url, fragment_hash),
                            fragment_context,
                        )
                finally:
                    _THRESHOLD_REMOVALS.reset(token)
                fragment_events += self._merge_fragment_events(
                    context,
                    fragment_context,
                    fragment,
                    exclude_component="taint_detector" if withhold_flows else None,
                )
                event["replayed_fragments"] += 1
                if TAINT_RULE_ID in rule_ids and not withhold_flows:
                    event["data_flow_fragments"] += 1
                withheld: list[Finding] = []
                for finding in replayed:
                    if withhold_flows and finding.rule_id == TAINT_RULE_ID:
                        withheld.append(finding)
                        continue
                    start_line, end_line = finding.evidence.snippet_lines
                    finding.evidence.file_hash = context.file_hash
                    finding.evidence.snippet = context.get_snippet_window(
                        start_line, end_line, line=finding.evidence.line,
                        column=finding.evidence.column if finding.evidence.snippet_column_offset else None,
                    )
                    mark_replayed_finding(
                        finding,
                        fragment,
                        data_flow=finding.rule_id == TAINT_RULE_ID,
                    )
                    key = self._finding_key(finding)
                    if key in known:
                        continue
                    if not self._meets_confidence_threshold(finding):
                        if key not in counted:
                            counted.add(key)
                            below_threshold.append(finding)
                        continue
                    known.add(key)
                    added.append(finding)
                for finding in fragment_removed:
                    # Below the threshold before the mark (which only lowers): counted when a
                    # `low` run would publish it, never when withheld or already reported.
                    if withhold_flows and finding.rule_id == TAINT_RULE_ID:
                        continue
                    key = self._finding_key(finding)
                    if key not in known and key not in counted:
                        counted.add(key)
                        below_threshold.append(finding)
                incomplete = isolation is not None and self._taint_incomplete(fragment_context)
                if isolation is not None and (withheld or incomplete):
                    # A flow was withheld (or the analysis could not tell): nothing found =
                    # nothing lost. A single statement is counted. A larger fragment's statements
                    # that are not isolated are counted; the others (their runs together) get one
                    # data-flow replay when it can recover something: a withheld flow lies within
                    # them (a replay of fewer statements finds no flow the whole fragment's
                    # analysis did not) or that analysis was incomplete.
                    if data_flow_only or len(fragment.statements) == 1:
                        skipped[isolation] = skipped.get(isolation, 0) + 1
                    else:
                        runs, run_skips = isolated_statement_runs(plan, fragment)
                        if runs and (
                            incomplete
                            or any(flow_within_runs(flow, runs) for flow in withheld)
                        ):
                            queue.append((combine_runs(runs), True))
                        for reason, count in run_skips.items():
                            skipped[reason] = skipped.get(reason, 0) + count
            except AnalysisDeadlineReached:
                # The finish instant passed in a replay step outside a detector (which contains
                # its own): keep what the replays added so far and disclose the rest.
                skipped[ANALYSIS_DEADLINE_REASON] = (
                    skipped.get(ANALYSIS_DEADLINE_REASON, 0) + 1 + len(queue)
                )
                break
        # Counted with the file's other threshold removals: one note per file (R3-06).
        self._record_threshold_removals(context, self._threshold_label(), below_threshold)
        event["added_findings"] = len(added)
        if added or skipped or fragment_events:
            # Disclosed when the replay changed or bounded the result: findings that rest on the
            # partial-parse assumption, skipped work, or an incomplete fragment analysis. A replay
            # that found and skipped nothing adds nothing to the detectors' own partial-AST events.
            self._append_analysis_event(context, event)
        if not added:
            return findings
        merged = self._collapse_overlapping_route_findings([*findings, *added])
        return self._collapse_covered_path_clues(merged)

    @staticmethod
    def _fragment_statements(fragment: RecoveredFragment) -> list[RecoveredFragment]:
        return [
            RecoveredFragment(
                start=start,
                end=end,
                start_line=start_line,
                end_line=end_line,
                statements=((start, end, start_line, end_line),),
            )
            for start, end, start_line, end_line in fragment.statements
        ]

    def _new_replay_engine(
        self,
        rule_ids: frozenset[str],
        rule_types: Mapping[str, type[BaseRule]],
    ) -> RuleEngine:
        """A fresh engine with only the given replay detectors and this engine's configuration."""
        engine = RuleEngine(self.config)
        engine._partial_parse_replay = False
        engine._defaults_registered = True
        engine.first_party_unbounded = self.first_party_unbounded
        for rule_id in REPLAY_RULE_IDS:
            if rule_id in rule_ids:
                engine.register(rule_types[rule_id]())
        if self._context_filter is not None:
            engine._context_filter = type(self._context_filter)()
        return engine

    @staticmethod
    def _merge_fragment_events(
        context: AnalysisContext,
        fragment_context: AnalysisContext,
        fragment: RecoveredFragment,
        *,
        exclude_component: str | None = None,
    ) -> int:
        """Disclose what the analysis of one fragment could not complete, under the file.

        Events of ``exclude_component`` (a detector whose results were withheld) are left out,
        and so is the fragment engine's confidence-threshold note: the replay counts the
        fragment's removals into the file's one note itself, without the withheld or duplicate
        ones (R3-06). Returns how many of the fragment's events were merged.
        """
        from bundleInspector.core.informational_events import is_informational_event

        events = fragment_context.metadata.get("analysis_incomplete")
        if not isinstance(events, list):
            return 0
        merged_count = 0
        for item in events:
            if is_informational_event(item):
                continue
            if isinstance(item, dict) and (
                exclude_component is None or item.get("component") != exclude_component
            ):
                merged = dict(item)
                merged["partial_parse_fragment"] = [fragment.start_line, fragment.end_line]
                RuleEngine._append_analysis_event(context, merged)
                merged_count += 1
        return merged_count

    @staticmethod
    def _replay_deadline() -> AbstractContextManager[None]:
        """The window of one replay: it ends at the soft instant of the asset's work deadline.

        A replay is extra work on a partial file; it must not use the reserve the asset's
        deadline keeps for finishing its own results (annotation, mapping), so its detectors stop
        by the outer soft instant. No outer deadline: none is added.
        """
        outer = current_deadline()
        if outer is None:
            return nullcontext()
        remaining_ns = outer.soft_ns - time.monotonic_ns()
        if remaining_ns <= 0:
            raise AnalysisDeadlineReached()
        return activate(WorkDeadline.ending_at(outer.soft_ns, remaining_ns / 1_000_000_000))

    @staticmethod
    def _taint_incomplete(context: AnalysisContext) -> bool:
        """Whether the data-flow analysis of a fragment stopped short (a cap, budget or deadline)."""
        events = context.metadata.get("analysis_incomplete")
        return isinstance(events, list) and any(
            isinstance(item, dict) and item.get("component") == "taint_detector" for item in events
        )

    @staticmethod
    def _append_analysis_event(context: AnalysisContext, event: dict[str, Any]) -> None:
        events = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(events, list) and event not in events:
            events.append(event)

    @staticmethod
    def _finding_key(finding: Finding) -> tuple[str, str, str, int, int]:
        return (
            finding.rule_id,
            finding.value_type,
            finding.extracted_value,
            finding.evidence.line,
            finding.evidence.column,
        )

    def _analyze_rules(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> list[Finding]:
        """Run the existing rule/filter pipeline inside one private receipt lifetime."""
        from bundleInspector.rules.detectors.endpoints import EndpointDetector
        from bundleInspector.rules.detectors.routes import RouteDetector

        collector = current_collector()
        # Observe eligible rule passes only; findings postprocessing is a later boundary.
        with (
            observe_analysis_asset(context),
            (collector._work_scope("pass") if collector is not None else nullcontext()) as mark_complete,
        ):
            findings_by_position: list[list[Finding]] = [[] for _ in self.rules]
            deadline_reached = False
            previous_pass_source = None
            pass_bytes = None
            trusted_endpoint_finding_authorities: dict[int, TrustedEndpointFindingAuthority] = {}
            trusted_route_finding_authorities: dict[int, TrustedRouteFindingAuthority] = {}
            if self._custom_rule_load_events:
                incomplete = context.metadata.setdefault("analysis_incomplete", [])
                if isinstance(incomplete, list):
                    for event in self._custom_rule_load_events:
                        if event not in incomplete:
                            incomplete.append(dict(event))
            enabled_categories = set()
            unknown_categories = []
            for c in self.config.enabled_categories:
                try:
                    # Normalize case/whitespace so " Endpoint " / "ENDPOINT" resolve instead of
                    # silently disabling the whole category (DQ-O06).
                    normalized = c.strip().lower() if isinstance(c, str) else c
                    enabled_categories.add(Category(normalized))
                except (ValueError, AttributeError):
                    unknown_categories.append(c)
            if unknown_categories and not getattr(self, "_warned_unknown_categories", False):
                # A typo here (e.g. "secrets" vs "secret") would otherwise silently
                # disable an entire finding category with zero signal to the user.
                self._warned_unknown_categories = True
                logger.warning(
                    "unknown_enabled_categories",
                    unknown=unknown_categories,
                    valid=[c.value for c in Category],
                )

            for position, rule in _rule_run_order(self.rules):
                # Skip disabled rules
                if not rule.enabled:
                    continue

                # Skip rules not in enabled categories
                if rule.category not in enabled_categories:
                    continue
                if deadline_reached or soft_deadline_passed():
                    # The work deadline's soft instant has passed: no rule starts any more. The
                    # findings of the rules that ran are kept; this one is named as not completed.
                    self._record_deadline_event(context, rule_id=rule.id, phase="not_started")
                    if collector is not None:
                        collector.incomplete("component_incomplete")
                    continue
                rule_findings = findings_by_position[position]
                trusted_endpoint_detector = type(rule) is EndpointDetector
                trusted_route_detector = type(rule) is RouteDetector
                collector = current_collector()
                pass_failed = False
                prior_events = context.metadata.get("analysis_incomplete", [])
                prior_event_count = len(prior_events) if isinstance(prior_events, list) else 0
                if collector is not None:
                    # Reuse only unchanged input; a rule may replace the context source.
                    try:
                        source = getattr(context, "source_content", None)
                        if source is not previous_pass_source:
                            previous_pass_source = source
                            pass_bytes = _pass_input_bytes(source)
                    except Exception:
                        pass_bytes = None
                        try:
                            collector.invalidate("incomplete_instrumentation")
                        except BaseException:
                            pass
                    collector.work("pass", "admitted", bytes_count=pass_bytes)

                # Obtain the result iterator. A failure constructing it (or a
                # generator raising mid-iteration) is contained to THIS rule.
                try:
                    with measured_span("detector", component=rule.id):
                        matcher = iter(rule.match(ir, context))
                except AnalysisDeadlineReached:
                    deadline_reached = True
                    self._record_deadline_event(context, rule_id=rule.id, phase="interrupted")
                    if collector is not None:
                        collector.work("pass", "partial", bytes_count=pass_bytes)
                        collector.incomplete("component_incomplete")
                    continue
                except Exception as e:
                    if collector is not None:
                        collector.work("pass", "failed", bytes_count=pass_bytes)
                        collector.incomplete("rule_execution_error")
                    logger.warning("rule_error", rule_id=rule.id, error=str(e))
                    self._record_rule_execution_error(
                        context,
                        rule_id=rule.id,
                        phase="matcher_creation",
                        error=e,
                    )
                    continue
                except BaseException as error:
                    _record_aborted_pass(collector, error, pass_bytes)
                    raise

                while True:
                    if finish_deadline_passed():
                        # Past the finish instant: keep what this rule produced so far and stop
                        # consuming it, so the asset's results are returned before the stop.
                        deadline_reached = True
                        self._record_deadline_event(context, rule_id=rule.id, phase="interrupted")
                        break
                    try:
                        with measured_span("detector", component=rule.id):
                            try:
                                result = next(matcher)
                            except StopIteration:
                                break
                    except AnalysisDeadlineReached:
                        # A detector's own finish-instant guard (core.analysis_deadline): its
                        # results already converted are kept, like a contained rule error.
                        deadline_reached = True
                        self._record_deadline_event(context, rule_id=rule.id, phase="interrupted")
                        break
                    except Exception as e:
                        pass_failed = True
                        # A generator can't be resumed after it raises, so stop this
                        # rule -- but results already collected are preserved.
                        logger.warning("rule_error", rule_id=rule.id, error=str(e))
                        self._record_rule_execution_error(
                            context,
                            rule_id=rule.id,
                            phase="matcher_iteration",
                            error=e,
                        )
                        break
                    except BaseException as error:
                        _record_aborted_pass(collector, error, pass_bytes)
                        raise

                    # A single malformed result must not discard the rule's other
                    # findings. Previously one bad AST node zeroed the whole
                    # detector for the file (silent detection drop).
                    try:
                        # A produced result is always converted: the work deadline is checked
                        # between results (above), never inside the conversion of one result.
                        with activate(None):
                            finding = rule.to_finding(result, context)
                            _usv_finding(finding)
                            endpoint_authority = (
                                capture_trusted_endpoint_finding_authority(finding)
                                if trusted_endpoint_detector
                                else None
                            )
                            route_authority = (
                                capture_trusted_route_finding_authority(finding)
                                if trusted_route_detector
                                else None
                            )
                            capture_eval_result_finding(
                                ir, context, rule, result, finding,
                                endpoint_authority=endpoint_authority,
                            )

                        rule_findings.append(finding)
                        if endpoint_authority is not None:
                            trusted_endpoint_finding_authorities[id(finding)] = endpoint_authority
                        if route_authority is not None:
                            trusted_route_finding_authorities[id(finding)] = route_authority
                    except Exception as e:
                        pass_failed = True
                        logger.warning("rule_result_error", rule_id=rule.id, error=str(e))
                        self._record_rule_execution_error(
                            context,
                            rule_id=rule.id,
                            phase="result_conversion",
                            error=e,
                        )
                        continue
                    except BaseException as error:
                        _record_aborted_pass(collector, error, pass_bytes)
                        raise

                if collector is not None:
                    events = context.metadata.get("analysis_incomplete", [])
                    partial = isinstance(events, list) and len(events) > prior_event_count
                    status = "partial" if partial or pass_failed else "completed"
                    collector.work("pass", status, bytes_count=pass_bytes)
                    if status == "partial":
                        collector.incomplete("component_incomplete")
            if mark_complete is not None:
                mark_complete()

        # Registration order, whatever the execution order was.
        findings = [finding for bucket in findings_by_position for finding in bucket]
        # Post-processing decides which findings are reported, so it always completes once the
        # rules have run: it is bounded and short, and the work deadline's finish-instant checks
        # (in the syntax queries the context filter shares with the detectors) are not armed here.
        with activate(None):
            return self._post_process(
                findings,
                ir,
                context,
                trusted_endpoint_finding_authorities,
                trusted_route_finding_authorities,
            )

    def _post_process(
        self,
        findings: list[Finding],
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        trusted_endpoint_finding_authorities: dict[int, TrustedEndpointFindingAuthority],
        trusted_route_finding_authorities: dict[int, TrustedRouteFindingAuthority],
    ) -> list[Finding]:
        findings = self._collapse_overlapping_route_findings(findings)

        # Apply context-based false positive filtering
        if self._context_filter:
            try:
                findings = self._context_filter.filter_findings(
                    findings,
                    ir=ir,
                    source_content=context.source_content,
                    file_url=context.file_url,
                    analysis_metadata=context.metadata,
                    analysis_file_hash=context.file_hash,
                    trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
                    trusted_route_finding_authorities=trusted_route_finding_authorities,
                    analysis_context=context,
                )
            except Exception as error:
                # The filter only lowers or removes findings, and it reads target-shaped
                # values. A failure there must not take every rule's findings of the file with
                # it (P4): they are kept unfiltered and the skipped filtering is disclosed.
                logger.warning("context_filter_error", error_type=type(error).__name__)
                self._record_context_filter_failure(context, error)

        # Context analysis is allowed to lower confidence (for example a provider credential in
        # documentation/sample code).  Applying the configured threshold before that adjustment
        # leaked post-filter LOW findings through a HIGH-only engine.  Threshold the final evidence
        # level instead, after every context downgrade has been applied.
        findings = self._apply_confidence_threshold(findings, context)

        # Only now, over the findings that are actually reported, may a `route_path` clue give way
        # to another finding that already reports its occurrence (never erases a literal, P4).
        findings = self._collapse_covered_path_clues(findings)

        # enh1: flag endpoints reachable only behind a client-side access-control guard.
        try:
            from bundleInspector.rules.access_control import annotate_client_side_gating

            annotate_client_side_gating(findings, ir, context.source_content, self.config)
        except Exception as e:
            logger.warning("access_control_error", error=str(e))

        return findings

    @staticmethod
    def _record_deadline_event(context: AnalysisContext, *, rule_id: str, phase: str) -> None:
        """Name a rule that did not complete before the work deadline (coverage loss).

        ``deadline_seconds`` is the configured length of the window, never a measured time, so the
        event is the same on every machine that hits the deadline at the same rule.
        """
        event: dict[str, object] = {
            "component": rule_id,
            "reason": ANALYSIS_DEADLINE_REASON,
            "phase": phase,
            "partial_results": True,
        }
        seconds = deadline_seconds()
        if seconds is not None:
            event["deadline_seconds"] = seconds
        incomplete = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(incomplete, list) and event not in incomplete:
            incomplete.append(event)

    @staticmethod
    def _record_rule_execution_error(
        context: AnalysisContext,
        *,
        rule_id: str,
        phase: str,
        error: Exception,
    ) -> None:
        """Disclose contained rule failures without exposing exception messages."""
        event: dict[str, object] = {
            "component": "rule_engine",
            "rule_id": rule_id,
            "phase": phase,
            "reason": "rule_execution_error",
            "partial_results": True,
            "error_type": type(error).__name__,
        }
        incomplete = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(incomplete, list) and event not in incomplete:
            incomplete.append(event)

    @staticmethod
    def _record_context_filter_failure(context: AnalysisContext, error: Exception) -> None:
        """Disclose context filtering that did not run, without exposing the exception message.

        Every finding of the file is still reported (unfiltered), so the event is an analysis
        note (``coverage_preserved``), not coverage loss.
        """
        event: dict[str, object] = {
            "component": "context_filter",
            "phase": "post_process",
            "reason": "context_filter_failed",
            "partial_results": True,
            "coverage_preserved": True,
            "error_type": type(error).__name__,
        }
        incomplete = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(incomplete, list) and event not in incomplete:
            incomplete.append(event)

    @staticmethod
    def _collapse_overlapping_route_findings(findings: list[Finding]) -> list[Finding]:
        """Prefer structural client-route evidence over a generic regex hit at one occurrence."""
        structural_occurrences = {
            (
                finding.evidence.file_url,
                finding.evidence.line,
                finding.extracted_value,
            )
            for finding in findings
            if finding.category == Category.ENDPOINT and finding.value_type == "client_route"
        }
        if not structural_occurrences:
            return findings
        return [
            finding
            for finding in findings
            if not (
                finding.category == Category.ENDPOINT
                and finding.value_type == "route_path"
                and (
                    finding.evidence.file_url,
                    finding.evidence.line,
                    finding.extracted_value,
                )
                in structural_occurrences
            )
        ]

    @staticmethod
    def _collapse_covered_path_clues(findings: list[Finding]) -> list[Finding]:
        """Drop a `route_path` clue whose occurrence another reported finding already names.

        Runs after context filtering and the confidence threshold, so the covering finding is one
        that is reported; a `path:` literal that nothing else reports always keeps its clue.

        * Route record whose nesting only RouteDetector resolved (children bound through an
          identifier or a spread): ChunkAnalyzer reports the record's raw relative `path` literal at
          the record line while the structural `client_route` reports the joined path there with the
          same literal in `raw_path`. Same file, line and literal = same occurrence. A clue that
          ChunkAnalyzer projected itself (`raw_path` metadata) is matched only by its joined value
          (`_collapse_overlapping_route_findings`).
        * Request-option object (`{method, path}`, `http.request({hostname, path})`): the endpoint
          detector reports the same literal as an `api_path` clue or as the target of a request
          (site) at the same file, line and value (OUT-02 / EP-09: one finding per occurrence).
        """
        literal_occurrences: set[tuple[str, int, str]] = set()
        for finding in findings:
            if finding.category != Category.ENDPOINT:
                continue
            location = (finding.evidence.file_url, finding.evidence.line)
            if finding.value_type == "client_route":
                metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
                raw_path = metadata.get("raw_path")
                if isinstance(raw_path, str) and raw_path:
                    literal_occurrences.add((*location, raw_path))
            elif (
                finding.rule_id == "endpoint-detector"
                and finding.value_type in _PATH_CLUE_OWNER_TYPES
            ):
                literal_occurrences.add((*location, finding.extracted_value))
        if not literal_occurrences:
            return findings
        return [
            finding
            for finding in findings
            if not (
                finding.category == Category.ENDPOINT
                and finding.value_type == "route_path"
                and "raw_path" not in (finding.metadata or {})
                and (
                    finding.evidence.file_url,
                    finding.evidence.line,
                    finding.extracted_value,
                )
                in literal_occurrences
            )
        ]

    def _apply_confidence_threshold(
        self, findings: list[Finding], context: AnalysisContext,
    ) -> list[Finding]:
        """Keep the findings that meet ``rules.min_confidence``; disclose what it removed (R3-06).

        The configured threshold stays authoritative, but nothing it removes vanishes silently:
        the removed findings are counted per rule, per category and per lane and recorded as one
        ``analysis_incomplete`` event of this file. The event is an analysis note
        (``core.completeness_semantics.PRECISION_NOTE_REASONS``), not coverage loss; it carries no
        ``coverage_preserved`` key and changes no other event. The note is informational
        (``core.informational_events``): it never makes a report, an asset or a stage partial.
        """
        kept: list[Finding] = []
        removed: list[Finding] = []
        for finding in findings:
            (kept if self._meets_confidence_threshold(finding) else removed).append(finding)
        collector = _THRESHOLD_REMOVALS.get()
        if collector is not None:
            # The partial-parse replay of this analysis deduplicates against them.
            collector.extend(removed)
        self._record_threshold_removals(context, self._threshold_label(), removed)
        return kept

    def _threshold_label(self) -> str:
        return str(self.config.min_confidence).strip().lower()

    @staticmethod
    def _record_threshold_removals(
        context: AnalysisContext,
        min_confidence: str,
        removed: Sequence[Finding],
    ) -> None:
        """Count findings ``rules.min_confidence`` removed into this file's ONE threshold note.

        A second count (the partial-parse replay's) is added to the note already recorded: the
        file keeps one event whose counts per rule, category and lane are the sums. Nothing is
        recorded while nothing was removed.
        """
        from bundleInspector.core.completeness_semantics import finding_lane

        if not removed:
            return
        tallies: dict[str, dict[str, int]] = {key: {} for key in _THRESHOLD_COUNT_KEYS}
        for finding in removed:
            for key, name in zip(_THRESHOLD_COUNT_KEYS, (
                finding_lane(finding),
                str(getattr(finding.category, "value", finding.category)),
                str(finding.rule_id or "unknown"),
            ), strict=True):
                tallies[key][name] = tallies[key].get(name, 0) + 1
        RuleEngine._merge_threshold_counts(context, min_confidence, len(removed), tallies)

    @staticmethod
    def _merge_threshold_counts(
        context: AnalysisContext, min_confidence: str, total: int, tallies: Mapping[str, Any],
    ) -> None:
        """Accumulate native or child-rule counts in the file's single threshold note."""
        from bundleInspector.core.informational_events import (
            CONFIDENCE_THRESHOLD_COMPONENT,
            CONFIDENCE_THRESHOLD_REASON,
            is_informational_event,
        )

        if type(total) is not int or total <= 0:
            return
        events = context.metadata.setdefault("analysis_incomplete", [])
        if not isinstance(events, list):
            return
        note = next((e for e in events if isinstance(e, dict) and is_informational_event(e)), None)
        if note is None:
            note = {
                "component": CONFIDENCE_THRESHOLD_COMPONENT,
                "phase": "post_process",
                "reason": CONFIDENCE_THRESHOLD_REASON,
                "min_confidence": min_confidence,
            }
            events.append(note)
        previous = note.get("filtered_count")
        note["filtered_count"] = (previous if type(previous) is int else 0) + total
        for key in _THRESHOLD_COUNT_KEYS:
            combined: dict[str, int] = {}
            for counts in (note.get(key), tallies.get(key)):
                if isinstance(counts, Mapping):
                    for name, count in counts.items():
                        if isinstance(name, str) and type(count) is int and count > 0:
                            combined[name] = combined.get(name, 0) + count
            note[key] = dict(sorted(combined.items()))

    def _meets_confidence_threshold(self, result: RuleResult | Finding) -> bool:
        """Check if result meets minimum confidence threshold."""
        min_conf = self.config.min_confidence.lower()

        confidence_order = ["low", "medium", "high"]

        try:
            result_idx = confidence_order.index(result.confidence.value.lower())
        except ValueError:
            return True

        try:
            min_idx = confidence_order.index(min_conf)
        except ValueError:
            # A bad min_confidence normally can't reach here (config validation rejects it), but a
            # direct runtime assignment (engine.config.min_confidence = "typo") bypasses pydantic.
            # Warn ONCE and fall back to the permissive 'low' threshold rather than silently
            # disabling filtering -- no finding is dropped, but the misconfig is no longer invisible.
            if not getattr(self, "_warned_bad_min_confidence", False):
                self._warned_bad_min_confidence = True
                logger.warning("invalid_min_confidence", value=min_conf, valid=confidence_order)
            min_idx = 0

        return result_idx >= min_idx

    def get_rules_by_category(self, category: Category) -> list[BaseRule]:
        """Get all rules for a specific category."""
        return [r for r in self.rules if r.category == category]

    def get_rule(self, rule_id: str) -> BaseRule | None:
        """Get a rule by ID."""
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None
