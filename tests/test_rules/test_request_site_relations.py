"""Source request links retain scope, identity, order and non-execution limits."""

import json

import pytest

from bundleInspector.core.finding_semantics import is_network_request_finding
from tests.test_rules.test_request_site_inventory import findings


def candidates(source):
    return [row for row in findings(source) if row.value_type == "request_site_candidate"]


@pytest.mark.parametrize(("expression", "status"), [
    ('"/ui/${dynamic}/items"', "literal"),
    (r'`/ui/\${dynamic}/items`', "literal"),
    ('"/ui/" + "${dynamic}" + "/items"', "literal"),
    ('`/ui/${value}/items`', "template"),
    ('`${value}`', "dynamic"),
])
def test_request_trace_keeps_literal_placeholder_text_distinct_from_a_slot(expression, status):
    row, = candidates(f"navigator.sendBeacon({expression})")
    assert row.metadata["request_trace"]["target"]["status"] == status
    assert row.metadata["request_target_status"] == "unresolved"
    assert not is_network_request_finding(row)


# A computed global write may replace XMLHttpRequest inside this file: the site stays an
# unverified candidate, the lane that carries the source-order relation trace.
_MAY_REPLACE_XHR = "window[slot]=replacement;"


def test_xhr_alias_links_constructor_header_body_and_send():
    source = '''
    window[slot]=replacement;
    function submit(payload) {
        const xhr = new XMLHttpRequest();
        const alias = xhr;
        alias.open('POST', '/submit');
        xhr.setRequestHeader('X-Secret', 'private-header-canary');
        const body = JSON.stringify(payload);
        alias.send(body);
    }
    submit('private-body-canary');
    '''
    row, = candidates(source)
    trace = row.metadata["request_trace"]
    assert row.extracted_value == "/submit" and row.metadata["expected_method"] == "POST"
    assert trace["constructor"]["line"] == 4
    assert trace["target"]["status"] == "literal"
    assert [item["operation"] for item in trace["operations"]] == ["setRequestHeader", "send"]
    assert trace["operations"][1]["body"]["origin"]["kind"] == "CallExpression"
    assert trace["operations"][1]["body"]["origin"]["line"] == 8
    assert trace["incoming"][0]["relation"] == "direct_call"
    assert trace["incoming"][0]["site"]["line"] == 11
    serialized = json.dumps(trace)
    assert "private-header-canary" not in serialized and "private-body-canary" not in serialized
    assert trace["execution"] == trace["dispatch"] == "unverified"
    assert trace["ordering"] == "source_order_only"
    assert not is_network_request_finding(row) and "request_contract" not in row.metadata
    assert row.metadata["flow_path"] and "Same-object send" in row.metadata["flow_path"][-1]


def test_xhr_distinct_objects_reopen_and_nested_callbacks_remain_separate():
    source = '''
    window[slot]=replacement;
    const xhr = new XMLHttpRequest(), other = new XMLHttpRequest();
    xhr.open('GET', '/first');
    other.send('not-first');
    function later(){xhr.send('callback');}
    xhr.send('first');
    xhr.open('POST', '/second');
    xhr.send('second');
    '''
    first, second = candidates(source)
    assert first.extracted_value == "/first" and second.extracted_value == "/second"
    assert [item["site"]["line"] for item in first.metadata["request_trace"]["operations"]] == [7]
    assert [item["site"]["line"] for item in second.metadata["request_trace"]["operations"]] == [9]


def test_xhr_abort_ends_source_order_linking():
    row, = candidates(_MAY_REPLACE_XHR + "const x=new XMLHttpRequest();"
                      "x.open('GET','/x');x.abort();x.send();")
    assert row.metadata["request_trace"]["operations"] == []


def test_xhr_under_the_external_code_assumption_links_the_same_object_operations():
    # Without any in-file doubt the same sites are requests under the stated assumption.
    # Their contracts link only the same object's later header and send calls.
    source = '''
    document.createElement('iframe');
    const xhr = new XMLHttpRequest(), other = new XMLHttpRequest();
    xhr.open('GET', '/first');
    xhr.setRequestHeader('X-Mode', 'one');
    other.send('not-first');
    function later(){xhr.send('callback');}
    xhr.send('first');
    xhr.open('POST', '/second');
    xhr.send('second');
    const gone = new XMLHttpRequest();
    gone.open('GET', '/aborted');gone.abort();gone.send('never');
    '''
    assert candidates(source) == []
    rows = [row for row in findings(source) if row.value_type == "api_endpoint"]
    assert [(row.extracted_value, row.metadata["method"]) for row in rows] == [
        ("/first", "GET"), ("/second", "POST"), ("/aborted", "GET"),
    ]
    assert all("provenance-assumed" in row.tags and row.confidence.value == "medium" for row in rows)
    contracts = [row.metadata["request_contract"] for row in rows]
    assert [contract["headers"] for contract in contracts] == [{"X-Mode": "one"}, {}, {}]
    assert [contract["body"]["raw_preview"] for contract in contracts] == ["first", "second", None]
    linked = "XHR headers and body linked by source order; the path is unverified"
    assert [linked in contract["notes"] for contract in contracts] == [True, True, False]


def test_anonymous_callback_and_beacon_argument_declarations_are_traced():
    source = '''
    register(function(event){
        const endpoint=`/events/${event.kind}`;
        const data=JSON.stringify(event);
        navigator.sendBeacon(endpoint, data);
    });
    '''
    row, = candidates(source)
    trace = row.metadata["request_trace"]
    assert trace["incoming"][0]["relation"] == "callback_argument"
    assert trace["incoming"][0]["argument_index"] == 0
    assert trace["target"]["status"] == "template"
    assert trace["target"]["origin"]["line"] == 3
    assert trace["body"]["origin"]["line"] == 4
    assert row.meaning.execution == "unverified"


_FRAMEWORK_OPTIONS_SOURCE = '''
    function configure(){
        const load=async locale=>{
            const options={method:'POST',body:'private-canary',baseURL:'/api'};
            return CLIENT(`/lang/${locale}`,options);
        };
        return {loader:load};
    }
    '''


def test_framework_method_options_and_property_callback_reference():
    # A name alone (`ofetch`) is the unverified candidate that carries the relation trace.
    row, = candidates(_FRAMEWORK_OPTIONS_SOURCE.replace("CLIENT", "ofetch"))
    trace = row.metadata["request_trace"]
    assert row.metadata["expected_method"] == "POST"
    assert set(trace["options"]) == {"method", "body", "baseURL"}
    assert trace["incoming"][0]["relation"] == "property_reference"
    assert trace["target"]["status"] == "template"
    assert "private-canary" not in json.dumps(trace)


@pytest.mark.parametrize("mutation", [
    "options.method='DELETE'", "const alias=options;alias.method='DELETE'",
    "delete options.method", "options[key]='DELETE'",
])
def test_mutated_options_do_not_reuse_stale_method(mutation):
    row, = candidates("const options={method:'POST'};" + mutation + ";ofetch('/x',options)")
    assert row.metadata["expected_method"] == "UNKNOWN"
    assert "method" not in row.metadata["request_trace"]["options"]


def test_an_unbound_dollar_fetch_with_framework_options_is_an_assumed_request():
    # The global Nuxt installs is ofetch under a named assumption: a Lane A request.
    rows = [
        row for row in findings(_FRAMEWORK_OPTIONS_SOURCE.replace("CLIENT", "$fetch"))
        if row.value_type in {"api_endpoint", "request_site_candidate"}
    ]
    assert [(row.value_type, row.extracted_value, row.metadata["method"]) for row in rows] == [
        ("api_endpoint", "/api/lang/${...}", "POST"),
    ]
    assert rows[0].metadata["provenance_assumptions"] == [
        "nuxt_global_fetch_is_ofetch", "external_code_preserves_network_globals",
    ]
    assert rows[0].metadata["request_contract"]["method"] == "POST"


@pytest.mark.parametrize("mutation", [
    "options.method='DELETE'", "const alias=options;alias.method='DELETE'",
    "delete options.method", "options[key]='DELETE'",
])
def test_mutated_options_never_give_an_assumed_dollar_fetch_the_stale_method(mutation):
    rows = [
        row for row in findings("const options={method:'POST'};" + mutation + ";$fetch('/x',options)")
        if row.value_type in {"api_endpoint", "request_site_candidate"}
    ]
    assert [(row.value_type, row.metadata["method"]) for row in rows] == [("api_endpoint", "UNKNOWN")]
    assert rows[0].metadata["request_contract"]["method"] == "UNKNOWN"


def test_shadowed_functions_do_not_borrow_outer_callers():
    rows = candidates('''
    function outer(){function send(){navigator.sendBeacon('/outer')};send();}
    function inner(){function send(){navigator.sendBeacon('/inner')};return send;}
    ''')
    by_value = {row.extracted_value: row.metadata["request_trace"] for row in rows}
    assert [link["relation"] for link in by_value["/outer"]["incoming"]] == ["direct_call"]
    assert [link["relation"] for link in by_value["/inner"]["incoming"]] == ["returned_reference"]


def test_caller_parameter_targets_keep_each_call_site_and_original_queries():
    row, = candidates('''
    function send(path){const target=`/api/${path}`;navigator.sendBeacon(target);}
    send('one');send('two?token=private-canary');
    ''')
    targets = row.metadata["request_trace"]["caller_targets"]
    assert len(targets) == 2
    assert targets[0]["target"] == "/api/one"
    assert targets[1]["target"] == "/api/two?token=private-canary"
    assert targets[0]["site"] != targets[1]["site"]
    assert row.extracted_value == "/api/${dynamic}"


def test_multiple_requests_in_one_function_do_not_accumulate_caller_links():
    rows = candidates('''
    function send(path){
        navigator.sendBeacon(`/first/${path}`);
        navigator.sendBeacon(`/second/${path}`);
    }
    send('one');send('two');
    ''')
    assert len(rows) == 2
    for row, prefix in zip(rows, ("first", "second"), strict=True):
        trace = row.metadata["request_trace"]
        assert len(trace["incoming"]) == 2
        assert [item["target"] for item in trace["caller_targets"]] == [
            f"/{prefix}/one", f"/{prefix}/two",
        ]


def test_outputs_preserve_request_relations_and_original_caller_values():
    import copy
    import re

    from bundleInspector.reporter.dashboard_reporter import DashboardReporter
    from bundleInspector.reporter.json_reporter import JSONReporter
    from bundleInspector.storage.models import Category, Confidence, Finding, Report, Severity

    secret = "synthetic-private-caller-target-9876"
    row, = candidates(
        "function send(path){navigator.sendBeacon(`/collect/${path}`)}"
        f"send('{secret}');"
    )
    credential = Finding(
        rule_id="authored-secret", category=Category.SECRET,
        severity=Severity.INFO, confidence=Confidence.LOW, title="Authored credential",
        evidence=row.evidence.model_copy(deep=True),
        extracted_value=secret, value_type="potential_secret",
    )
    report = Report(job_id="original-request-links", findings=[row, credential])
    before = copy.deepcopy(row.metadata["request_trace"])
    assert secret in before["caller_targets"][0]["target"]

    raw_json = JSONReporter().generate(report)
    raw_html = DashboardReporter().generate(report)
    assert secret in raw_json and secret in raw_html
    json_data = json.loads(raw_json)
    island = re.search(
        r'<script[^>]*id="bundleInspector-report-data"[^>]*>(.*?)</script>',
        raw_html, re.DOTALL,
    )
    assert island is not None
    html_data = json.loads(island[1])
    for rendered in (json_data, html_data):
        by_id = {finding["id"]: finding for finding in rendered["findings"]}
        assert by_id[credential.id]["extracted_value"] == secret
        assert by_id[row.id]["metadata"]["request_trace"] == before
    assert row.metadata["request_trace"] == before


@pytest.mark.parametrize("source", [
    "function send(path){path=unknown;navigator.sendBeacon(path)}send('/wrong')",
    "function send(path){navigator.sendBeacon(path)}send(...unknown,'/wrong')",
    "function send(path){navigator.sendBeacon(path)}send=custom;send('/wrong')",
    "function send(path){navigator.sendBeacon(path)}function send(){}send('/wrong')",
])
def test_ambiguous_caller_arguments_do_not_become_target_values(source):
    row, = candidates(source)
    assert row.metadata["request_trace"]["caller_targets"] == []


def test_trace_budget_failure_preserves_already_collected_site(monkeypatch):
    from bundleInspector.rules.request_trace import RequestRelations
    from bundleInspector.rules.source_syntax import SyntaxBudgetExceeded

    def exhausted(*args, **kwargs):
        raise SyntaxBudgetExceeded("syntax_relation_work")

    monkeypatch.setattr(RequestRelations, "trace", exhausted)
    row, = candidates('navigator.sendBeacon("/metrics");')
    assert row.extracted_value == "/metrics"
    assert row.metadata["request_trace_incomplete"] is True
    assert "request_trace" not in row.metadata


def test_request_relations_are_available_as_unverified_mcp_flow():
    from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
    from bundleInspector.storage.models import Report

    row, = candidates("function send(url){navigator.sendBeacon(url,'private-body-canary')}send('/metrics')")
    report = Report(job_id="request-links", findings=[row])
    report.compute_summary()
    view = PrivilegedAnalysisProjector(b"r" * 32).flow_path(
        report, row, raw_analysis_key="request-links",
    )
    assert view is not None and view.state == "source_syntax"
    assert view.source.kind == "request_target_expression"
    assert view.sink.kind == "beacon_call_syntax"
    assert any("/metrics" in step.description for step in view.steps)
    assert "private-body-canary" not in view.model_dump_json()
    assert row.meaning.execution == "unverified" and row.meaning.basis == "syntax"
