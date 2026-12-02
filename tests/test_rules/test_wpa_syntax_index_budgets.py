"""The syntax index is built once per input; every consumer queries it on its own allowance.

A detector's result must not depend on which rule ran before it. The index build has its
own allowance, linear in the admitted nodes. Each consumer then takes a session: its own
query allowance and its own lazily derived answers, over the one shared index. The
endpoint detector's completeness flag likewise reads its own inventory only.
"""

from __future__ import annotations

import hashlib

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import request_sites
from bundleInspector.rules import source_syntax as syntax_module
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.domains import DomainDetector
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.source_syntax import (
    SourceSyntax,
    SyntaxBudgetExceeded,
    record_syntax_incomplete,
    source_syntax,
    syntax_index,
)
from bundleInspector.storage.models import Category
from tests.fixtures.wpa_lane_support import assumed, candidates, events
from tests.test_rules.test_source_syntax_projection import TOKEN

_HOST = "staging.acme-corp.io"
# One file with work for three default-allowance consumers (secret roles, internal domains,
# credential source context) and for the request-site inventory.
_SOURCE = (
    f'const opaque="{TOKEN}";const options={{authorization:opaque}};\n'
    f'const h="{_HOST}";const cfg={{host:h}};connect(cfg);\n'
    'const base="/api/v2";function load(id){return fetch(base+"/items/"+id,{method:"PUT"})}\n'
    'if(false){fetch("/api/dead")}\n'
    'navigator.sendBeacon("/beacon/ping");\n'
)


def _prepare(source: str) -> tuple[object, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="budgets.js", file_hash=digest, source_content=source)
    return build_ir(parsed.ast, context.file_url, digest), context


def _syntax_events(context: AnalysisContext) -> list[str]:
    return [event["reason"] for event in events(context) if event.get("component") == "source_syntax"]


def _domains(ir: object, context: AnalysisContext) -> list[tuple[str, str]]:
    return [(row.extracted_value, row.value_type) for row in DomainDetector().match(ir, context)]


# ---------------------------------------------------------------------------------------------
# One index, one session per consumer
# ---------------------------------------------------------------------------------------------


def test_one_index_serves_every_consumer_session(monkeypatch) -> None:
    builds: list[int] = []
    build = SourceSyntax._index

    def counted(self: SourceSyntax) -> list[object]:
        builds.append(1)
        return build(self)

    monkeypatch.setattr(SourceSyntax, "_index", counted)
    ir, context = _prepare(_SOURCE)
    first, second = source_syntax(ir, context), source_syntax(ir, context)
    index = syntax_index(ir, context)
    inventory = request_sites.request_site_inventory(ir, context)

    assert builds == [1]
    assert first is not None and second is not None and index is not None and inventory is not None
    request = inventory.facts
    assert len({id(first), id(second), id(request), id(index)}) == 4
    nodes = len(index.nodes)
    for view in (first, second, request):
        assert view.root is index.root and view.nodes is index.nodes
        assert view.scopes is index.scopes and view.parents is index.parents
        assert view.writes is index.writes and view.decoders is index.decoders
        assert view.work == 0
    assert first.work_limit == second.work_limit == max(
        syntax_module.MAX_WORK, syntax_module.QUERY_WORK_PER_NODE * nodes,
    )
    assert request.work_limit == max(
        syntax_module.REQUEST_WORK_FLOOR, syntax_module.REQUEST_WORK_PER_NODE * nodes,
    )


def test_allowances_are_linear_in_the_indexed_nodes(monkeypatch) -> None:
    monkeypatch.setattr(syntax_module, "MAX_WORK", 10)
    monkeypatch.setattr(syntax_module, "REQUEST_WORK_FLOOR", 20)
    ir, context = _prepare(_SOURCE)
    index = syntax_index(ir, context)
    assert index is not None
    nodes = len(index.nodes)

    assert index.session().work_limit == syntax_module.QUERY_WORK_PER_NODE * nodes
    assert index.session(index.request_work_allowance()).work_limit == syntax_module.REQUEST_WORK_PER_NODE * nodes
    with index.session().request_allowance():
        pass
    session = index.session()
    with session.request_allowance():
        assert (session.work, session.work_limit) == (0, syntax_module.REQUEST_WORK_PER_NODE * nodes)
        session.spend(7)
    # A phase allowance ends with the phase; the session's own count is unchanged by it.
    assert (session.work, session.work_limit) == (0, syntax_module.QUERY_WORK_PER_NODE * nodes)


def test_build_work_is_charged_to_the_index_and_bounded_per_node(monkeypatch) -> None:
    ir, context = _prepare(_SOURCE)
    index = syntax_index(ir, context)
    assert index is not None
    allowance = syntax_module.BUILD_WORK_FLOOR + syntax_module.BUILD_WORK_PER_NODE * len(index.nodes)
    assert 0 < index.build_work <= allowance
    # No consumer starts with the build's work on its own count.
    assert index.work == 0 and index.session().work == 0

    # The build is bounded by its own allowance, not by a consumer's.
    monkeypatch.setattr(syntax_module, "BUILD_WORK_FLOOR", 0)
    monkeypatch.setattr(syntax_module, "BUILD_WORK_PER_NODE", 1)
    ir, context = _prepare(_SOURCE)
    assert source_syntax(ir, context) is None and syntax_index(ir, context) is None
    assert request_sites.request_site_inventory(ir, context) is None
    assert _syntax_events(context) == ["syntax_relation_work"]


def test_node_cap_is_one_disclosed_bound_for_every_consumer(monkeypatch) -> None:
    assert syntax_module.MAX_NODES >= 2_000_000
    monkeypatch.setattr(syntax_module, "MAX_NODES", 12)
    ir, context = _prepare(_SOURCE)

    assert source_syntax(ir, context) is None and syntax_index(ir, context) is None
    assert request_sites.request_site_inventory(ir, context) is None
    # Recorded once, however many consumers ask.
    assert _syntax_events(context) == ["syntax_node_inventory"]


# ---------------------------------------------------------------------------------------------
# No consumer changes what another one can resolve
# ---------------------------------------------------------------------------------------------


def test_spent_consumer_does_not_starve_the_next_detector() -> None:
    ir, context = _prepare(_SOURCE)
    expected = _domains(ir, context)
    assert expected == [(_HOST, "staging_domain")]
    assert _syntax_events(context) == []

    ir, context = _prepare(_SOURCE)
    earlier = source_syntax(ir, context)
    assert earlier is not None
    earlier.work = earlier.work_limit
    with pytest.raises(SyntaxBudgetExceeded, match="syntax_relation_work"):
        earlier.spend()

    # The bare host is reported only through the index (an alias of a network field).
    assert _domains(ir, context) == expected
    assert _syntax_events(context) == []
    # The spent session stays spent: the allowance is the consumer's, not the clock's.
    with pytest.raises(SyntaxBudgetExceeded):
        earlier.spend()


def _query_everything(facts: SourceSyntax) -> tuple[list[object], int]:
    """A fixed query script over the lazily derived facts; returns its answers and cost."""
    answers: list[object] = []
    for node in facts.nodes_by_type.get("Literal", ()):
        answers.append(facts.is_dead(node))
    for call in facts.nodes_by_type.get("CallExpression", ()):
        callee = call.get("callee")
        answers.append(facts.has_direct_write(callee))
        for argument in (call.get("arguments") or [])[:1]:
            shape = facts.request_shape(argument)
            answers.append((shape.value, shape.shape_kind, shape.conditional))
            stable = facts.request_shape(argument, stable=True)
            answers.append((stable.value, stable.shape_kind))
    for identifier in facts.nodes_by_type.get("Identifier", ()):
        initial = facts.initializer(identifier)
        answers.append(None if initial is None else initial.get("type"))
    return answers, facts.work


def test_answers_and_their_cost_do_not_depend_on_earlier_sessions() -> None:
    source = _SOURCE + (
        'const box={url:"/api/box",nested:{deep:"/api/deep"}};publish(box);fetch(box.url);\n'
        'class Client{constructor(){this.root="/api/client"}get(p){return fetch(this.root+p)}}\n'
        'function target(){return "/api/target"}fetch(target());\n'
    )
    ir, context = _prepare(source)
    alone = source_syntax(ir, context)
    assert alone is not None
    expected_answers, expected_cost = _query_everything(alone)
    assert expected_cost > 0 and any(answer is True for answer in expected_answers)

    # A later session neither inherits the earlier one's cached answers (its cost would
    # be lower) nor its spent work (its cost would be higher).
    later = source_syntax(ir, context)
    assert later is not None and later.work == 0
    assert _query_everything(later) == (expected_answers, expected_cost)

    # Nor does the request inventory, built in between on its own session, change it.
    inventory = request_sites.request_site_inventory(ir, context)
    assert inventory is not None and inventory.complete and inventory.facts is not later
    after_inventory = source_syntax(ir, context)
    assert after_inventory is not None
    assert _query_everything(after_inventory) == (expected_answers, expected_cost)


def _engine_rows(source: str, *, reverse: bool, sessions: list[SourceSyntax] | None = None):
    ir, context = _prepare(source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    rows = sorted(
        (
            finding.rule_id, str(finding.value_type), finding.extracted_value,
            finding.evidence.line, finding.evidence.column, finding.confidence.value,
            tuple(sorted(finding.tags or ())),
            tuple(finding.meaning.source_context_roles) if finding.category == Category.SECRET else (),
        )
        for finding in findings
    )
    recorded = sorted(
        (str(event.get("component")), str(event.get("phase")), str(event.get("reason")),
         event.get("coverage_preserved") is True)
        for event in events(context)
    )
    return rows, recorded


def test_engine_results_do_not_depend_on_rule_order_under_tight_allowances(monkeypatch) -> None:
    # Record what every consumer session and every request phase needs on its own.
    needs: list[int] = []
    views: list[SourceSyntax] = []
    open_session = SourceSyntax.session
    open_phase = SourceSyntax.request_allowance

    def recording_session(self: SourceSyntax, work_limit: int | None = None) -> SourceSyntax:
        view = open_session(self, work_limit)
        views.append(view)
        return view

    def recording_phase(self: SourceSyntax):
        manager = open_phase(self)

        class _Phase:
            def __enter__(inner) -> None:
                manager.__enter__()

            def __exit__(inner, *error: object) -> None:
                needs.append(self.work)
                manager.__exit__(*error)

        return _Phase()

    monkeypatch.setattr(SourceSyntax, "session", recording_session)
    monkeypatch.setattr(SourceSyntax, "request_allowance", recording_phase)
    unconstrained = _engine_rows(_SOURCE, reverse=False)
    needs.extend(view.work for view in views)
    consumers = [need for need in needs if need > 0]
    tight = max(consumers)

    rows, recorded = unconstrained
    assert ("domain-detector", "staging_domain", _HOST) in {row[:3] for row in rows}
    assert any(row[2] == TOKEN and row[7] == ("authentication",) for row in rows)
    assert {row[2] for row in rows if row[1] == "request_site_candidate"} == {"/beacon/ping"}
    assert any(row[2] == "/api/v2/items/${...}" and row[1] == "api_endpoint" for row in rows)
    assert not any(row[2] == "/api/dead" for row in rows)
    assert not any(component == "source_syntax" for component, *_ in recorded)
    # Several consumers spent work: one shared allowance of `tight` could not serve them all.
    assert len(consumers) >= 3 and sum(consumers) > tight

    # Give every consumer exactly the largest single need. Each still completes, in any
    # rule order, because none of them pays for the index build or for another consumer.
    monkeypatch.setattr(syntax_module, "MAX_WORK", tight)
    monkeypatch.setattr(syntax_module, "QUERY_WORK_PER_NODE", 0)
    monkeypatch.setattr(syntax_module, "REQUEST_WORK_FLOOR", tight)
    monkeypatch.setattr(syntax_module, "REQUEST_WORK_PER_NODE", 0)
    assert _engine_rows(_SOURCE, reverse=False) == unconstrained
    assert _engine_rows(_SOURCE, reverse=True) == unconstrained


# ---------------------------------------------------------------------------------------------
# The endpoint detector's completeness flag reads its own inventory only
# ---------------------------------------------------------------------------------------------

_UNCERTAIN = 'window.boot=1;fetch("/api/flagged",{method:"POST"});navigator.sendBeacon("/beacon/a");'


def _endpoint_events(context: AnalysisContext) -> list[tuple[str, bool]]:
    return [
        (event["reason"], event.get("coverage_preserved") is True)
        for event in events(context) if event.get("component") == "endpoint_detector"
    ]


def test_coverage_flag_ignores_syntax_events_of_other_consumers() -> None:
    ir, context = _prepare(_UNCERTAIN)
    results = list(EndpointDetector().match(ir, context))
    expected = _endpoint_events(context)
    assert expected and all(flag for _, flag in expected)
    assert assumed(results) == [("/api/flagged", "POST")]
    assert [value for value, _, _ in candidates(results)] == ["/beacon/a"]

    # Another consumer ran first and exhausted its own allowance.
    ir, context = _prepare(_UNCERTAIN)
    record_syntax_incomplete(context, "syntax_relation_work")
    results = list(EndpointDetector().match(ir, context))
    assert _endpoint_events(context) == expected
    assert assumed(results) == [("/api/flagged", "POST")]
    assert [value for value, _, _ in candidates(results)] == ["/beacon/a"]


def test_coverage_flag_is_revoked_when_the_candidate_lane_drops_sites(monkeypatch) -> None:
    monkeypatch.setattr(request_sites, "_MAX_SITES", 1)
    source = _UNCERTAIN + 'navigator.sendBeacon("/beacon/b");'
    ir, context = _prepare(source)
    results = list(EndpointDetector().match(ir, context))

    assert [value for value, _, _ in candidates(results)] == ["/beacon/a"]
    assert _syntax_events(context) == ["request_site_inventory_limit"]
    recorded = _endpoint_events(context)
    assert recorded and not any(flag for _, flag in recorded)


def test_dead_literal_scan_ends_at_its_allowance_without_failing_the_detector(monkeypatch) -> None:
    # The walk stops at its own bound before it reaches the constant-false branch, so
    # only the syntactic scan knows that the literal inside it is unreachable.
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 3)
    source = 'var a=1,b=2,c=3;fetch("/api/live");if(false){fetch("/api/dead")}'
    ir, context = _prepare(source)
    complete = [(row.value_type, row.extracted_value) for row in EndpointDetector().match(ir, context)]
    assert complete == [("api_endpoint", "/api/live")]
    assert _endpoint_events(context) == [("provenance_work_budget_exhausted", True)]
    assert _syntax_events(context) == []

    allowance = SourceSyntax.request_work_allowance
    calls = {"count": 0}

    def scan_phase_exhausted(self: SourceSyntax) -> int:
        calls["count"] += 1
        # The session, the inventory phase, then the dead-literal scan.
        return 1 if calls["count"] == 3 else allowance(self)

    monkeypatch.setattr(SourceSyntax, "request_work_allowance", scan_phase_exhausted)
    ir, context = _prepare(source)
    rows = [(row.value_type, row.extracted_value) for row in EndpointDetector().match(ir, context)]

    # The detector completes and the shortfall is recorded. The unreachable call is still
    # never a request or a candidate; its literal, which the scan did not reach, is a clue.
    assert rows == [("api_endpoint", "/api/live"), ("api_path", "/api/dead")]
    assert _syntax_events(context) == ["syntax_relation_work"]
    # Every site is still indexed and surfaced: the walk's event keeps its flag.
    assert _endpoint_events(context) == [("provenance_work_budget_exhausted", True)]
