"""WP-D domain regressions: DOM-01/DOM-04 internal naming, DOM-02 replacement fragments,
DOM-05 host arrays passed through a binding, and the PERF-03 network-operand pre-filter."""

from __future__ import annotations

import time

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import domains as domains_module
from bundleInspector.rules.detectors.domains import DomainDetector, _NetworkOperandOracle


def _run(source: str):
    ir = build_ir(parse_js(source).ast, "domain.js", "hash")
    context = AnalysisContext(file_url="domain.js", file_hash="hash", source_content=source)
    return list(DomainDetector().match(ir, context)), context


def _detect(source: str):
    return _run(source)[0]


def _pairs(source: str, value_type: str | None = None) -> set[tuple[str, str]]:
    return {
        (item.value_type, item.extracted_value)
        for item in _detect(source)
        if value_type is None or item.value_type == value_type
    }


def _events(context: AnalysisContext) -> list[dict]:
    return [event for event in context.metadata.get("analysis_incomplete", []) if isinstance(event, dict)]


# --------------------------------------------------------------------------- DOM-01 / DOM-04


BENCH_DOMAINS = (
    'var e={jenkins:"https://jenkins.corp.umbrella-internal.net/job/deploy",'
    'grafana:"http://10.20.30.40:3000/d/abc",staging:"https://staging-api.umbrella.com/v1",'
    'dev:"https://dev.umbrella.com",bucket:"https://umbrella-prod-backups.s3.amazonaws.com/db/",'
    'gcs:"https://storage.googleapis.com/umbrella-private-assets/",'
    'local:"http://admin.umbrella.local:8080",'
    'k8s:"http://payments.default.svc.cluster.local:8443/charge",ip:"http://192.168.1.15/admin"};'
    "window.__ENV=e;"
)


def test_bench_internal_domains_are_all_reported():
    findings = _detect(BENCH_DOMAINS)
    values = {item.extracted_value for item in findings}
    for expected in (
        "jenkins.corp.umbrella-internal.net",
        "10.20.30.40",
        "staging-api.umbrella.com",
        "dev.umbrella.com",
        "https://umbrella-prod-backups.s3.amazonaws.com/db/",
        "https://storage.googleapis.com/umbrella-private-assets/",
        "admin.umbrella.local",
        "payments.default.svc.cluster.local",
        "192.168.1.15",
    ):
        assert expected in values, expected
    jenkins = next(item for item in findings if item.extracted_value == "jenkins.corp.umbrella-internal.net")
    assert jenkins.value_type == "internal_domain"
    assert jenkins.severity.value == "medium"
    assert jenkins.metadata["internal_naming"] == "zone_label"


@pytest.mark.parametrize(
    "source,host,naming",
    [
        ('const a={baseURL:"https://api.shopcorp-internal.io/v2"};', "api.shopcorp-internal.io", "hyphen_token"),
        ('fetch("https://internal-api.acme-tools.com/v1/x");', "internal-api.acme-tools.com", "hyphen_token"),
        ('const u="https://build.int.acme-tools.com/job";', "build.int.acme-tools.com", "zone_label"),
        ('const u="//wiki.intranet.acme.io/page";', "wiki.intranet.acme.io", "zone_label"),
        ('const cfg={apiHost:"ci.lan.acme.io"};', "ci.lan.acme.io", "zone_label"),
        ('const cfg={serverUrl:"vault.priv.acme.io:8200"};', "vault.priv.acme.io", "zone_label"),
        ('const u="https://corp.acme.io/sso";', "corp.acme.io", "zone_label"),
    ],
)
def test_internal_network_naming_is_reported_with_address_provenance(source, host, naming):
    findings = [item for item in _detect(source) if item.extracted_value == host]
    assert [(item.value_type, item.metadata.get("internal_naming")) for item in findings] == [
        ("internal_domain", naming)
    ]
    assert findings[0].severity.value == "medium"


@pytest.mark.parametrize(
    "source",
    [
        'const u="https://who.int/news";',  # .int TLD
        'const u="https://www.nato.int/";',
        'const u="https://international.org/about";',
        'const u="https://corporate.com/";',
        'const u="https://corp.com/x";',  # registrable SLD, not a sub-zone
        'const u="https://www.private.com/";',
        'const u="https://acme-corp.com/v1/admin/reports";',
        'const u="https://internalmedicine.org/";',  # no hyphen token
        'const u="https://api.internals-blog.com/";',  # "internals" is not the token
        'const key="errors.internal.message";',  # dotted key without address provenance
        'const key="state.private.value.label";',
        'const cfg={title:"build.int.acme-tools.com"};',  # bare host in a non-network field
    ],
)
def test_public_look_alikes_and_dotted_keys_stay_silent(source):
    assert not [item for item in _detect(source) if item.value_type == "internal_domain"]


def test_internal_suffix_rule_keeps_its_existing_ungated_contract():
    assert _pairs('const service = "orders.corp.internal";') == {("internal_domain", "orders.corp.internal")}


# --------------------------------------------------------------------------- DOM-02


def test_replacement_backreference_is_not_an_internal_host():
    source = (
        "e=e.replace(/\\,set([\\w]+)\\(([^)]+)\\)/g,(e,t,n)=>`,`+t.toLowerCase()+`=`+n.toLowerCase())"
        ".replace(/framelocator\\(([^)]+)\\)/g,`$1.internal:control=enter-frame`)"
        ".replace(/contentframe(\\(\\))?/g,`internal:control=enter-frame`);"
    )
    assert _detect(source) == []


@pytest.mark.parametrize(
    "source",
    [
        's.replace(/x/, "$1.corp.acme.com");',
        's.replace(/x/, "$&.corp.local");',
        's.replace(/(?<h>x)/, "$<h>.corp.local");',
        'const tpl = "\\\\1.internal";',  # sed-style back-reference
        's.replace(/x/g, "1.internal");',  # digit-first label inside a replacement pattern
        "const tpl = `${n}1.internal`;",  # digit-first label inside a template element
        'const sel = "$ctrl.corp.local";',  # glued to "$": identifier, not a host
        "if(/svc\\.corp\\.internal/.test(h)){}",  # regex literals are not string literals
    ],
)
def test_replacement_template_fragments_are_rejected(source):
    assert _detect(source) == []


def test_real_hosts_next_to_replacement_syntax_are_still_reported():
    assert ("internal_domain", "api.corp.acme.com") in _pairs(
        's.replace(/^/, "https://api.corp.acme.com/");'
    )
    assert ("internal_domain", "admin.corp.local") in _pairs('const note = "costs $5 at admin.corp.local";')
    assert ("internal_domain", "10.corp.internal") in _pairs('const host = "10.corp.internal";')


# --------------------------------------------------------------------------- DOM-05


def _staging(source: str):
    return [item for item in _detect(source) if item.value_type == "staging_domain"]


def test_host_array_through_a_binding_matches_the_direct_array():
    direct_source = 'const opts = {hosts: ["dev.service.corpnet"]};'
    indirect_source = 'const entries = ["dev.service.corpnet"]; const opts = {hosts: entries};'
    direct = _staging(direct_source)
    indirect = _staging(indirect_source)
    assert [(item.extracted_value, item.line, item.column) for item in direct] == [
        ("dev.service.corpnet", 1, direct_source.index('"dev'))
    ]
    assert [(item.extracted_value, item.line, item.column) for item in indirect] == [
        ("dev.service.corpnet", 1, indirect_source.index('"dev'))
    ]
    assert "host_provenance" not in direct[0].metadata
    assert indirect[0].metadata == {
        "host_provenance": "indirect_host_array",
        "host_array_binding": "entries",
        "network_use_line": 1,
        "network_use_column": indirect_source.index("entries}"),
    }


def test_multiline_host_array_points_at_the_element_literal():
    source = (
        "const entries = [\n"
        '  "dev.service.corpnet",\n'
        "];\n"
        "const opts = {\n"
        "  hosts: entries,\n"
        "};\n"
    )
    findings = _staging(source)
    assert [(item.extracted_value, item.line, item.column) for item in findings] == [
        ("dev.service.corpnet", 2, 2)
    ]
    assert findings[0].metadata["network_use_line"] == 5


@pytest.mark.parametrize(
    "source",
    [
        'function f(){ var e=["dev.service.corpnet"]; return {hosts: e}; }',  # function-local var
        'let e=["dev.service.corpnet"]; const o={hosts: e};',
        'const e=[`dev.service.corpnet`]; const o={hosts: e};',  # expression-free template
        'const e=["dev.service.corpnet"]; log(e.length, e.join(","), e[0]); const o={hosts: e};',
        'const e=["dev.service.corpnet"]; if(e.includes("x")){} const o={hosts: e};',
        'const e=["dev.service.corpnet"]; const o={hosts: e}; e.push("qa.later.corpnet");',  # later change
        'const e=["dev.service.corpnet"]; fetch(e);',
    ],
)
def test_stable_host_array_shapes_are_recovered(source):
    assert [item.extracted_value for item in _staging(source)] == ["dev.service.corpnet"]


@pytest.mark.parametrize(
    "source,unresolved",
    [
        ('const e=["dev.service.corpnet"]; e[0]="qa.other.corpnet"; const o={hosts: e};', False),
        ('const e=["dev.service.corpnet"]; e.push("x"); const o={hosts: e};', False),
        ('const e=["dev.service.corpnet"]; e.length=0; const o={hosts: e};', False),
        ('const e=["dev.service.corpnet"]; delete e[0]; const o={hosts: e};', False),
        ('const e=["dev.service.corpnet"]; e.splice(0,1,"x"); const o={hosts: e};', False),
        ('const e=["dev.service.corpnet"]; const alias=e; alias[0]="x"; const o={hosts: e};', True),
        ('const e=["dev.service.corpnet"]; opaque(e); const o={hosts: e};', True),
        ('const e=["dev.service.corpnet"]; e.forEach(cb); const o={hosts: e};', True),
        ('const e=["dev.service.corpnet"]; const f=()=>({hosts: e});', True),  # use inside a closure
        # A closure that mutates the array is an in-file mutation whose timing is unknown.
        ('const e=["dev.service.corpnet"]; function m(){e[0]="x"} m(); const o={hosts: e};', False),
        ('const e=["dev.service.corpnet"]; for(;;){ const o={hosts: e}; e.pop(); }', False),
        ('var e=["dev.service.corpnet"]; const o={hosts: e};', True),  # script-global var
        ('export const e=["dev.service.corpnet"]; const o={hosts: e};', True),  # importers may mutate
        # Declared in a branch, read outside it: the value at the use depends on the branch.
        ('if(c){ var e=["dev.service.corpnet"]; } const o={hosts: e};', True),
        ('let e=["dev.service.corpnet"]; e=["qa.other.corpnet"]; const o={hosts: e};', False),
        ('const e=[, "dev.service.corpnet"]; const o={hosts: e};', False),  # hole
        ('const e=[...base, "dev.service.corpnet"]; const o={hosts: e};', False),  # spread
        ('const e=["dev.service.corpnet", host]; const o={hosts: e};', False),  # computed element
        ('const o={hosts: e}; const e=["dev.service.corpnet"];', False),  # use before declaration
    ],
)
def test_mutated_aliased_or_uncertain_host_arrays_are_withheld(source, unresolved):
    findings, context = _run(source)
    assert not [item for item in findings if item.extracted_value == "dev.service.corpnet"]
    reasons = {event["reason"] for event in _events(context) if event.get("component") == "domain_detector"}
    assert reasons == ({"host_array_alias_unresolved"} if unresolved else set())


def test_neighbour_strings_and_other_blocks_do_not_borrow_a_network_use():
    source = (
        'const entries=["dev.service.corpnet"]; const label="test.ui.label";'
        "const opts={hosts: entries};"
        '{ const other=["qa.block.corpnet"]; } { const other=["/ui/path"]; const o={hosts: other}; }'
    )
    assert [(item.extracted_value, item.column) for item in _staging(source)] == [
        ("dev.service.corpnet", source.index('"dev'))
    ]


def test_withheld_explicit_url_array_is_not_disclosed_as_a_coverage_loss():
    findings, context = _run('const e=["https://dev.service.corpnet/x"]; opaque(e); const o={hosts: e};')
    assert [item.extracted_value for item in findings] == ["dev.service.corpnet"]
    assert not [event for event in _events(context) if event.get("component") == "domain_detector"]


def test_host_array_budget_is_disclosed_separately(monkeypatch):
    monkeypatch.setattr(domains_module, "_MAX_HOST_ARRAY_REFERENCES", 0)
    findings, context = _run('const e=["dev.service.corpnet"]; const o={hosts: e};')
    assert not findings
    assert [event["reason"] for event in _events(context) if event.get("component") == "domain_detector"] == [
        "host_array_budget_exhausted"
    ]


def test_regex_fallback_keeps_the_direct_operand_contract_only():
    source = 'const entries = ["dev.service.corpnet"]; const opts = {hosts: entries}; fetch("qa.service.corpnet");'
    parsed = JSParser()._parse_regex_fallback(source)
    assert parsed.partial
    ir = build_ir(parsed.ast, "domain.js", "hash")
    context = AnalysisContext(file_url="domain.js", file_hash="hash", source_content=source)
    findings = list(DomainDetector().match(ir, context))
    assert {item.extracted_value for item in findings} == {"qa.service.corpnet"}


# --------------------------------------------------------------------------- PERF-03


ORACLE_SOURCES = (
    'const key="test.user.profile";fetch("/ping");\n'
    'const pair=["qa.other.profile",fetch("/ping")];\n'
    'const apiHost=\n"staging.service.corpnet";\n'
    'const opts={origin: "qa.service.corpnet",label:"test.label.profile"};\n'
    'const address="dev.service.corpnet";\nfetch(address);\n'
    'new URL("/ping", "test.service.corpnet");\n'
    'fetch("/ping", {label:"qa.unrelated.profile"});\n'
    'if(e.method===`test.step`){}\n'
    'let candidate="test.stale.corpnet";candidate="qa.current.corpnet";const cfg={hostname:candidate};\n'
    'const hosts=c?"dev.a.corpnet":"qa.b.corpnet"; axios.get("stage.c.corpnet" + p);\n'
    'const entries=["dev.d.corpnet"]; const o2={hosts: entries};\n',
    'const hosts="title"; const options={[hosts]:["dev.service.corpnet"]};',
    'function display(fetch){fetch("dev.service.corpnet");}',
    'const options={["hosts"]:["dev.service.corpnet"]};',
)


@pytest.mark.parametrize("source", ORACLE_SOURCES)
def test_prefilter_never_changes_the_exact_network_operand_answer(source):
    ir = build_ir(parse_js(source).ast, "domain.js", "hash")
    exact_context = AnalysisContext(file_url="domain.js", file_hash="hash", source_content=source)
    exact = DomainDetector._network_literal_sites(ir, exact_context).sites
    possible = DomainDetector._possible_ast_network_sites(ir.raw_ast)
    assert possible is not None and exact <= possible
    for literal in ir.string_literals:
        site = (literal.line, literal.column)
        oracle_context = AnalysisContext(file_url="domain.js", file_hash="hash", source_content=source)
        oracle = _NetworkOperandOracle(DomainDetector, ir, oracle_context)
        assert oracle.provenance(site)[0] is (site in exact), site


def test_non_operand_candidate_does_not_build_the_syntax_index(monkeypatch):
    from bundleInspector.rules import source_syntax as source_syntax_module

    calls = []

    def counting(ir, context):
        calls.append(1)
        raise AssertionError("whole-file syntax index requested for a non-operand candidate")

    monkeypatch.setattr(source_syntax_module, "source_syntax", counting)
    findings, context = _run('function t(e){return e.class===`Test`&&e.method===`test.step`}')
    assert findings == [] and calls == []
    assert not _events(context)


def test_prefilter_walk_bound_falls_back_to_the_exact_answer(monkeypatch):
    source = ORACLE_SOURCES[0]
    expected = sorted((item.value_type, item.extracted_value, item.line, item.column) for item in _detect(source))
    monkeypatch.setattr(domains_module, "_MAX_PREFILTER_NODES", 1)
    assert DomainDetector._possible_ast_network_sites(parse_js(source).ast) is None
    actual = sorted((item.value_type, item.extracted_value, item.line, item.column) for item in _detect(source))
    assert actual == expected


def test_new_domain_regexes_are_linear_on_adversarial_input():
    adversarial = "$" + "1." * 20_000 + "internal" + "\\1." * 20_000
    started = time.perf_counter()
    _detect(f'const s = "{adversarial}";')
    DomainDetector._BACKREFERENCE_PREFIX.search(adversarial, 0, len(adversarial))
    assert time.perf_counter() - started < 5.0
