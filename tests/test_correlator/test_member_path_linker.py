"""F-03 §9.1 item 4: global member paths resolved across the scripts of one page.

``a.js`` writes ``NX.direct.api.PROVIDER_BASE_URL``; ``b.js``, loaded by the same document, sends
its request there. Each file is analyzed alone; the linker merges the member-path summaries of
the scripts of each page and re-templates the reader the way the location lane re-templates an
in-file request.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.correlator.member_path_linker import (
    RESOLUTION_METADATA_KEY,
    SUMMARY_REJECTED_REASON,
    link_member_paths,
    parse_member_path_summary,
)
from bundleInspector.correlator.module_export_linker import ModuleExportSummaries
from bundleInspector.rules import location_urls
from bundleInspector.rules.location_urls import (
    MAX_LINK_PROGRAM_CHARS,
    MAX_MEMBER_PATHS,
    MAX_PATH_WRITES,
    MEMBER_PATH_BUDGET_EXHAUSTED,
    MEMBER_PATH_LAST_WRITE_UNKNOWN,
    MEMBER_PATH_NOT_ALIASED,
    MEMBER_PATH_SUMMARY_KEY,
    MEMBER_PATH_SUMMARY_VERSION,
)
from bundleInspector.storage.models import AssetProvenance, Confidence, Finding, JSAsset

PAGE = "https://example.com/nexus/"
ROOT = "https://example.com/"
OTHER = "https://other.example.com/app/"
A = "https://example.com/static/a.js"
B = "https://example.com/static/b.js"
C = "https://example.com/static/c.js"
DEFINE = (
    "NX.direct.api.PROVIDER_BASE_URL =\n"
    "window.location.protocol + '//' + window.location.host + '/' +\n"
    "(window.location.pathname.split('/').length > 2 ?\n"
    "window.location.pathname.replace(/^\\/|\\/$/g, '') + '/' : '') + 'service/extdirect';\n"
)
READ = "fetch(NX.direct.api.PROVIDER_BASE_URL, {method: 'POST', body: '{}'});\n"
TEMPLATE = "${location.origin}/${contextPath}service/extdirect"
BASE_READ = "fetch(NX.api.BASE + '/users', {method: 'POST'});\n"

Files = dict[str, tuple[str, tuple[str, ...]]]


def _asset(url: str, source: str, pages: tuple[str, ...]) -> JSAsset:
    content = source.encode("utf-8")
    first, *rest = pages or ("",)
    return JSAsset(
        url=url,
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        initiator=first,
        load_context=first,
        provenance=[AssetProvenance(url=url, initiator=page, load_context=page) for page in rest],
    )


class _Run:
    """Per-asset analysis of the files (in the given order); nothing linked yet."""

    def __init__(self, files: Files, analyzer: AssetAnalyzer | None = None) -> None:
        analyzer = analyzer or _build_analyzer(Config())
        self.summaries = ModuleExportSummaries()
        self.findings: list[Finding] = []
        self.events: list[dict[str, Any]] = []
        for url, (source, pages) in files.items():
            analyzed = analyzer.analyze_asset_standalone(
                _asset(url, source, pages), None, None, incomplete_events=self.events,
            )
            self.summaries.add(getattr(analyzed, "module_export_summary", None))
            self.findings.extend(analyzed)

    def link(self) -> tuple[int, list[dict[str, Any]], list[Finding]]:
        copies = [finding.model_copy(deep=True) for finding in self.findings]
        linked, events = link_member_paths(copies, self.summaries.to_state())
        return linked, events, copies

    def member_summary(self, url: str) -> dict[str, Any]:
        (summary,) = [item for item in self.summaries.to_state() if item["file_url"] == url]
        member = summary[MEMBER_PATH_SUMMARY_KEY]
        assert isinstance(member, dict)
        return member


def _request(findings: list[Finding], url: str = B) -> Finding:
    (finding,) = [
        item for item in findings
        if item.value_type == "api_endpoint" and item.evidence.file_url == url
    ]
    return finding


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(mode="json", exclude={"created_at", "id"})


def _unlinked(run: _Run) -> None:
    linked, _events, findings = run.link()
    assert linked == 0
    before = _request(run.findings)
    after = _request(findings)
    assert _stable(after) == _stable(before)
    assert RESOLUTION_METADATA_KEY not in after.metadata


def test_summary_records_writes_reads_and_definitions_as_json() -> None:
    run = _Run({A: (DEFINE, (PAGE,)), B: (READ, (PAGE,))})

    definer, reader = run.member_summary(A), run.member_summary(B)

    assert definer["pages"] == [
        {"page_url": PAGE, "base_url": PAGE, "basis": "page_relative", "confidence": "high"},
    ]
    (entry,) = [item for item in definer["paths"] if item["path"] == ["NX", "direct", "api", "PROVIDER_BASE_URL"]]
    (write,) = entry["writes"]
    assert (write["line"], write["column"]) == (1, 0)
    assert any(node == {"op": "loc", "part": "protocol"} for node in write["program"]["items"])
    assert "reads" not in definer
    (definition,) = definer["definitions"]
    assert definition["path"] == ["NX", "direct", "api", "PROVIDER_BASE_URL"]
    assert definition["finding_id"] in {finding.id for finding in run.findings if finding.value_type == "base_url"}

    (read,) = reader["reads"]
    assert read["finding_id"] == _request(run.findings).id
    assert read["value"] == _request(run.findings).extracted_value
    assert read["program"]["member_path"] == ["NX", "direct", "api", "PROVIDER_BASE_URL"]
    assert read["readers"] == [
        {"path": ["NX", "direct", "api", "PROVIDER_BASE_URL"], "line": 1, "column": 6, "kind": "fetch"},
    ]
    for member in (definer, reader):
        json.dumps(member, ensure_ascii=False, allow_nan=False).encode("utf-8")
        assert parse_member_path_summary({"file_url": A, "file_hash": "h", MEMBER_PATH_SUMMARY_KEY: member})


def test_files_without_pages_or_global_paths_have_no_member_summary() -> None:
    run = _Run({A: (DEFINE, ()), B: ("fetch('/api/v1/users');", (PAGE,))})

    assert all(MEMBER_PATH_SUMMARY_KEY not in summary for summary in run.summaries.to_state())
    _unlinked(run)


def test_location_value_resolves_in_every_page_in_any_order() -> None:
    files: Files = {
        A: (DEFINE, (PAGE, ROOT)),
        B: (READ, (PAGE, ROOT)),
        C: ("NX.other.flag = 'on';", (PAGE, ROOT)),
    }
    outcomes = []
    for order in itertools.permutations(files):
        run = _Run({url: files[url] for url in order})
        assert _request(run.findings).extracted_value == "${dynamic}"
        for summaries in (run.summaries.to_state(), list(reversed(run.summaries.to_state()))):
            copies = [finding.model_copy(deep=True) for finding in reversed(run.findings)]
            assert link_member_paths(copies, summaries) == (1, [])
            outcomes.append((_stable(_request(copies)), [
                _stable(item) for item in copies if item.value_type == "base_url"
            ]))

    request, definitions = outcomes[0]
    assert request["extracted_value"] == TEMPLATE
    assert request["title"] == f"API Endpoint: POST {TEMPLATE}"
    assert request["confidence"] == "medium"
    metadata = request["metadata"]
    resolution = metadata["url_resolution"]
    assert resolution["resolution"] == "location"
    assert metadata["request_reconstruction"]["url"] == resolution
    # the resolved read is no longer an open placeholder of the request
    assert "{{NX.direct.api.PROVIDER_BASE_URL}}" not in {
        item["token"] for item in metadata["request_reconstruction"]["placeholders"]
    }
    assert metadata["request_contract"]["url"] == TEMPLATE
    assert [variant["id"] for variant in resolution["variants"]] == ["V1", "V2"]
    assert {(item["page_url"], item["url"], item["condition"]) for item in resolution["absolute"]} == {
        (PAGE, "https://example.com/nexus/service/extdirect", "V1"),
        (ROOT, "https://example.com/service/extdirect", "V2"),
    }
    assert {item["basis"] for item in resolution["absolute"]} == {"page_location"}
    (reference,) = metadata[RESOLUTION_METADATA_KEY]["references"]
    assert reference["basis"] == "member_path"
    assert reference["path"] == ["NX", "direct", "api", "PROVIDER_BASE_URL"]
    assert reference["location"] == {"asset_url": A, "line": 1, "column": 0}
    assert "path_parameter" not in request["tags"]
    (definition,) = definitions
    assert {"asset_url": B, "line": 1, "column": 6, "kind": "fetch"} in definition["metadata"]["readers"]
    assert all(outcome == outcomes[0] for outcome in outcomes)


def test_cross_asset_result_matches_the_in_file_result() -> None:
    linked_run = _Run({A: (DEFINE, (PAGE,)), B: (READ, (PAGE,))})
    _linked, _events, findings = linked_run.link()
    in_file = _Run({B: (DEFINE + READ, (PAGE,))})

    cross, local = _request(findings).metadata, _request(in_file.findings).metadata
    assert _request(findings).extracted_value == _request(in_file.findings).extracted_value == TEMPLATE
    for key in ("template", "parts", "resolution", "variants", "program", "absolute", "absolute_total"):
        assert cross["url_resolution"][key] == local["url_resolution"][key]


def test_requests_of_one_file_to_two_servers_are_linked_apart() -> None:
    run = _Run({
        A: ('window.USERS = "https://users.example"; window.PAY = "https://pay.example";', (PAGE,)),
        B: (
            'function f(id) { return fetch(window.USERS + "/v1/" + id); }\n'
            'function g(id) { return fetch(window.PAY + "/v1/" + id); }\n'
            'function h(user) { return fetch(USERS + "/v1/" + user); }\n', (PAGE,),
        ),
    })
    linked, _events, findings = run.link()
    requests = [item for item in findings if item.value_type == "api_endpoint" and item.evidence.file_url == B]
    assert linked == 2
    assert [(item.extracted_value, len(item.metadata["call_sites"])) for item in requests] == [
        ("https://users.example/v1/${id}", 2), ("https://pay.example/v1/${id}", 1),
    ]


def test_scripts_of_different_pages_do_not_link() -> None:
    _unlinked(_Run({A: (DEFINE, (PAGE,)), B: (READ, (OTHER,))}))
    # the reader runs in a page whose scripts never write the path: that page decides nothing
    _unlinked(_Run({A: (DEFINE, (PAGE,)), B: (READ, (PAGE, OTHER))}))
    # the definer also runs elsewhere: the reader's page still has the value
    _linked, _events, findings = _Run({A: (DEFINE, (PAGE, OTHER)), B: (READ, (PAGE,))}).link()
    request = _request(findings)
    assert request.extracted_value == TEMPLATE
    assert {item["page_url"] for item in request.metadata["url_resolution"]["absolute"]} == {PAGE}


def test_conflicting_values_become_variants_with_an_assumption() -> None:
    run = _Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        C: ("NX.api.BASE = 'https://b.example.com/v1';", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    })

    linked, events, findings = run.link()

    assert (linked, events) == (1, [])
    request = _request(findings)
    resolution = request.metadata["url_resolution"]
    assert [variant["template"] for variant in resolution["variants"]] == [
        "https://a.example.com/v1/users", "https://b.example.com/v1/users",
    ]
    assert [(item["url"], item["basis"], item["condition"], item["confidence"]) for item in resolution["absolute"]] == [
        ("https://a.example.com/v1/users", "member_path", "V1", "medium"),
        ("https://b.example.com/v1/users", "member_path", "V2", "medium"),
    ]
    assert MEMBER_PATH_LAST_WRITE_UNKNOWN in request.metadata["analysis_assumptions"]
    assert MEMBER_PATH_LAST_WRITE_UNKNOWN in request.metadata["request_reconstruction"]["analysis_assumptions"]
    assert request.confidence is not Confidence.HIGH
    (reference,) = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert [write["asset_url"] for write in reference["writes"]] == [A, C]
    assert reference["confidence"] == "medium"

    # the same value written by two scripts is one value
    same = _Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        C: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    })
    _linked, _events, findings = same.link()
    request = _request(findings)
    assert request.extracted_value == "https://a.example.com/v1/users"
    assert "analysis_assumptions" not in request.metadata
    assert request.metadata["url_resolution"]["absolute"] == [{
        "url": "https://a.example.com/v1/users", "basis": "member_path",
        "basis_location": {"asset_url": A, "line": 1, "column": 0},
        "target_ids": [], "confidence": "high",
    }]
    assert request.metadata["url_resolution"]["resolution"] == "resolved"
    assert "program" not in request.metadata["url_resolution"]


@pytest.mark.parametrize(
    "poison",
    [
        "Object.defineProperty(NX.api, 'BASE', {get: function () { return x; }});",
        "Object.defineProperty(NX, 'api', {value: {}});",
        "delete NX.api.BASE;",
        "delete NX.api;",
        "NX.api.BASE += '/v2';",
        "with (config) { api.BASE = 'https://evil.example.com'; }",
        "with (config) { BASE = 'https://evil.example.com'; }",
        "with (config) { var BASE = 'https://evil.example.com'; }",
        "with (config) { Object.assign(api, other); }",
        "NX.api.BASE = readBase();",
    ],
)
def test_unsound_writes_anywhere_in_the_page_block_the_path(poison: str) -> None:
    _unlinked(_Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        C: (poison, (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    }))
    # in the reader's own file as well
    _unlinked(_Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        B: (poison + "\n" + BASE_READ, (PAGE,)),
    }))


def test_a_with_body_that_cannot_touch_the_path_does_not_block_it() -> None:
    run = _Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        C: ("with (config) { other.value = 1; }", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    })

    _linked, _events, findings = run.link()

    assert _request(findings).extracted_value == "https://a.example.com/v1/users"


@pytest.mark.parametrize(
    ("other", "assumption"),
    [
        ("NX.api = {timeout: 5};", MEMBER_PATH_LAST_WRITE_UNKNOWN),
        ("NX.other = 1; register(NX.api);", MEMBER_PATH_NOT_ALIASED),
        ("NX.api = createApi();", MEMBER_PATH_NOT_ALIASED),
    ],
)
def test_an_ancestor_another_script_may_replace_lowers_confidence(other: str, assumption: str) -> None:
    run = _Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        C: (other, (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    })

    _linked, _events, findings = run.link()

    request = _request(findings)
    assert request.extracted_value == "https://a.example.com/v1/users"
    assert assumption in request.metadata["analysis_assumptions"]
    assert request.confidence is not Confidence.HIGH
    (entry,) = request.metadata["url_resolution"]["absolute"]
    assert entry["confidence"] == "medium"
    assert request.metadata[RESOLUTION_METADATA_KEY]["confidence"] == "medium"


def test_namespace_guards_and_object_literals_of_the_definer_resolve() -> None:
    for definer in (
        "var NX = NX || {}; NX.api = NX.api || {}; NX.api.BASE = 'https://a.example.com/v1';",
        "var NX = {api: {BASE: 'https://a.example.com/v1'}};",
        "NX.api = {}; NX.api.BASE = 'https://a.example.com/v1';",
    ):
        _linked, _events, findings = _Run({A: (definer, (PAGE,)), B: (BASE_READ, (PAGE,))}).link()
        request = _request(findings)
        assert request.extracted_value == "https://a.example.com/v1/users", definer
        assert "analysis_assumptions" not in request.metadata


def test_the_readers_own_write_takes_precedence() -> None:
    run = _Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        B: ("NX.api.BASE = 'https://own.example.com/v1';\n" + BASE_READ, (PAGE,)),
    })

    assert "reads" not in run.member_summary(B)
    _unlinked(run)


def test_relative_values_resolve_against_the_readers_pages() -> None:
    _linked, _events, findings = _Run({
        A: ("NX.rest.BASE = '/rest/v2';", (PAGE,)),
        B: ("fetch(NX.rest.BASE + '/items', {method: 'POST'});", (PAGE,)),
    }).link()

    request = _request(findings)
    assert request.extracted_value == "/rest/v2/items"
    resolution = request.metadata["url_resolution"]
    assert resolution["resolution"] == "page_relative"
    assert resolution["absolute"] == [{
        "url": "https://example.com/rest/v2/items", "basis": "page_relative", "page_url": PAGE,
        "confidence": "high", "target_ids": [],
    }]
    assert request.metadata["request_reconstruction"]["url"] == resolution


def test_a_url_read_through_another_global_resolves() -> None:
    _linked, _events, findings = _Run({
        A: ("NX.api.BASE = NX.host + '/v1';", (PAGE,)),
        C: ("NX.host = 'https://h.example.com';", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    }).link()

    request = _request(findings)
    assert request.extracted_value == "https://h.example.com/v1/users"
    resolution = request.metadata["url_resolution"]
    assert resolution["resolution"] == "resolved"
    assert [item["url"] for item in resolution["absolute"]] == ["https://h.example.com/v1/users"]
    (reference,) = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert reference["path"] == ["NX", "api", "BASE"]
    assert reference["writes"] == [{"asset_url": A, "line": 1, "column": 0}]
    assert reference["through"] == [
        {"path": ["NX", "host"], "writes": [{"asset_url": C, "line": 1, "column": 0}]},
    ]


def test_a_url_read_through_a_path_no_script_writes_keeps_its_placeholder() -> None:
    _linked, _events, findings = _Run({
        A: ("NX.api.BASE = NX.host + '/v1';", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    }).link()

    request = _request(findings)
    assert request.extracted_value == "${NX.host}/v1/users"
    assert request.metadata["url_resolution"]["resolution"] == "unresolved"
    assert request.metadata["url_resolution"]["absolute"] == []


def test_an_unresolved_operand_keeps_its_placeholder_and_path_parameters() -> None:
    _linked, _events, findings = _Run({
        A: ("NX.api.BASE = 'https://api.example.com/v1';", (PAGE,)),
        B: ("fetch(NX.api.BASE + '/users/' + userId, {headers: {'X-Base': NX.api.BASE}});", (PAGE,)),
    }).link()

    request = _request(findings)
    assert request.extracted_value == "https://api.example.com/v1/users/${userId}"
    reconstruction = request.metadata["request_reconstruction"]
    assert reconstruction["url"]["template"] == "https://api.example.com/v1/users/{{userId}}"
    # the header reads the path too: its value is written in, so only `userId` stays open
    assert reconstruction["headers"][0]["value"] == "https://api.example.com/v1"
    assert {item["token"] for item in reconstruction["placeholders"]} == {"{{userId}}"}
    assert [param["segment"] for param in request.metadata["path_params"]] == ["${userId}"]

    # A form body encodes the value as `URLSearchParams` does; the URL read resolves as before.
    _linked, _events, findings = _Run({
        A: ("NX.api.BASE = 'https://api.example.com/v1';", (PAGE,)),
        B: (
            "fetch(NX.api.BASE + '/users/' + userId, "
            "{method: 'POST', body: new URLSearchParams({base: NX.api.BASE})});",
            (PAGE,),
        ),
    }).link()
    reconstruction = _request(findings).metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == "base=https%3A%2F%2Fapi.example.com%2Fv1"
    assert {item["token"]: item["candidates"] for item in reconstruction["placeholders"]} == {"{{userId}}": []}


def test_budgets_and_incomplete_scripts_are_disclosed() -> None:
    many = "\n".join(f"NX.api.BASE = 'https://h{index}.example.com';" for index in range(9))
    _linked, events, findings = _Run({A: (many, (PAGE,)), B: (BASE_READ, (PAGE,))}).link()
    assert _request(findings).extracted_value == "${...}/users"
    assert events == [{
        "component": "location_urls", "phase": "member_paths", "reason": MEMBER_PATH_BUDGET_EXHAUSTED,
        "partial_results": True, "coverage_preserved": True, "limit": MAX_PATH_WRITES, "affected_count": 1,
    }]

    # nine scripts with one write each: more than 8 writes of the path in the page
    files: Files = {
        f"https://example.com/static/w{index}.js": (f"NX.api.BASE = 'https://h{index}.example.com';", (PAGE,))
        for index in range(9)
    }
    files[B] = (BASE_READ, (PAGE,))
    linked, events, _findings = _Run(files).link()
    assert linked == 0
    assert [(event["reason"], event["limit"]) for event in events] == [(MEMBER_PATH_BUDGET_EXHAUSTED, MAX_PATH_WRITES)]

    # a script of the page that did not parse may write anything
    run = _Run({
        A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)),
        C: ("var broken = ;", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    })
    assert run.member_summary(C) == {
        "version": MEMBER_PATH_SUMMARY_VERSION, "pages": run.member_summary(A)["pages"], "truncated": True,
    }
    linked, events, _findings = run.link()
    assert linked == 0
    assert [(event["reason"], event["limit"], event["affected_count"]) for event in events] == [
        (MEMBER_PATH_BUDGET_EXHAUSTED, MAX_MEMBER_PATHS, 1),
    ]


def test_values_beyond_the_summary_budget_are_not_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(location_urls, "MAX_LINK_PROGRAM_CHARS", 10)
    run = _Run({A: ("NX.api.BASE = 'https://a.example.com/v1';", (PAGE,)), B: (BASE_READ, (PAGE,))})

    (entry,) = [item for item in run.member_summary(A)["paths"] if item["path"] == ["NX", "api", "BASE"]]
    assert entry["state"] == "unrecorded" and "writes" not in entry
    assert {"limit": 10, "reason": MEMBER_PATH_BUDGET_EXHAUSTED} in [
        {"limit": event.get("limit"), "reason": event.get("reason")} for event in run.events
    ]
    linked, events, _findings = run.link()
    assert linked == 0
    assert [(event["reason"], event["limit"]) for event in events] == [
        (MEMBER_PATH_BUDGET_EXHAUSTED, MAX_LINK_PROGRAM_CHARS),
    ]


def test_value_programs_beyond_the_summary_budget_are_not_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    # The written value of APP_A fits; the program of the request's own APP_B does not.
    monkeypatch.setattr(location_urls, "MAX_LINK_PROGRAM_CHARS", 60)
    run = _Run({
        A: ('window.APP_A = "acme";', (PAGE,)),
        B: ('window.APP_B = window.APP_A + "-x";\n' + VALUE_B_READ, (PAGE,)),
    })

    assert "values" not in run.member_summary(B)
    assert {"limit": 60, "reason": MEMBER_PATH_BUDGET_EXHAUSTED} in [
        {"limit": event.get("limit"), "reason": event.get("reason")} for event in run.events
    ]
    _unlinked(run)


def test_linking_again_or_a_changed_finding_changes_nothing() -> None:
    run = _Run({A: (DEFINE, (PAGE,)), B: (READ, (PAGE,))})
    linked, _events, findings = run.link()
    assert linked == 1
    snapshot = [_stable(finding) for finding in findings]

    assert link_member_paths(findings, run.summaries.to_state()) == (0, [])
    assert [_stable(finding) for finding in findings] == snapshot

    changed = [finding.model_copy(deep=True) for finding in run.findings]
    reader = _request(changed)
    reader.extracted_value = "https://elsewhere.example.com/rpc"
    before = _stable(reader)
    link_member_paths(changed, run.summaries.to_state())
    assert _stable(reader) == before


def test_a_damaged_summary_links_nothing() -> None:
    run = _Run({A: (DEFINE, (PAGE,)), B: (READ, (PAGE,))})
    state = copy.deepcopy(run.summaries.to_state())
    for summary in state:
        if summary["file_url"] == A:
            summary[MEMBER_PATH_SUMMARY_KEY]["paths"] = "not a list"
    findings = [finding.model_copy(deep=True) for finding in run.findings]

    linked, events = link_member_paths(findings, state)

    assert linked == 0
    assert [(event["component"], event["reason"], event["affected_count"]) for event in events] == [
        ("location_urls", SUMMARY_REJECTED_REASON, 1),
    ]
    assert _stable(_request(findings)) == _stable(_request(run.findings))


def test_a_failed_summary_is_disclosed_and_blocks_its_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("summary failed")

    analyzer = _build_analyzer(Config())
    healthy = _Run({B: (READ, (PAGE,))}, analyzer)
    monkeypatch.setattr(location_urls, "member_path_summary", _fail)
    failed = _Run({A: (DEFINE, (PAGE,))}, analyzer)

    assert {
        "component": "location_urls", "phase": "member_paths", "reason": "summary_failed", "partial_results": True,
    } in failed.events
    assert failed.member_summary(A)["truncated"] is True
    # the findings of the file are kept
    assert [finding.value_type for finding in failed.findings if finding.value_type == "base_url"] == ["base_url"]
    findings = [finding.model_copy(deep=True) for finding in (*healthy.findings, *failed.findings)]
    linked, events = link_member_paths(findings, [*healthy.summaries.to_state(), *failed.summaries.to_state()])
    assert linked == 0
    assert [event["limit"] for event in events] == [MAX_MEMBER_PATHS]


def test_local_files_share_the_base_url_page() -> None:
    analyzer = _build_analyzer(Config(parser={"local_base_url": PAGE}))
    files: Files = {"file:///dist/a.js": (DEFINE, ()), "file:///dist/b.js": (READ, ())}

    run = _Run(files, analyzer)
    _linked, _events, findings = run.link()

    assert run.member_summary("file:///dist/a.js")["pages"] == [
        {"page_url": PAGE, "base_url": PAGE, "basis": "user_base_url", "confidence": "medium"},
    ]
    request = _request(findings, "file:///dist/b.js")
    assert request.extracted_value == TEMPLATE
    assert [
        (item["url"], item["basis"], item["condition"]) for item in request.metadata["url_resolution"]["absolute"]
    ] == [("https://example.com/nexus/service/extdirect", "user_base_url", "V1")]


# ------------------------------------------------------------- header, query and body values

VALUE_READ = (
    'fetch("/api/orders", {method: "POST", headers: {"X-Client-Id": window.APP_CLIENT_ID}, '
    "body: JSON.stringify({tenant: window.APP_TENANT})});\n"
)
VALUE_WRITE = 'window.APP_CLIENT_ID = "web-portal"; window.APP_TENANT = "acme";\n'


def _reconstruction(finding: Finding) -> dict[str, Any]:
    reconstruction = finding.metadata["request_reconstruction"]
    assert isinstance(reconstruction, dict)
    return reconstruction


def test_values_another_script_writes_fill_header_and_body() -> None:
    files: Files = {A: (VALUE_WRITE, (PAGE,)), B: (VALUE_READ, (PAGE,))}
    run = _Run(files)

    (row,) = run.member_summary(B)["values"]
    assert row["finding_id"] == _request(run.findings).id
    assert row["value"] == "/api/orders"
    assert row["reads"] == [
        {"token": "{{window.APP_CLIENT_ID}}", "path": ["APP_CLIENT_ID"]},
        {"token": "{{window.APP_TENANT}}", "path": ["APP_TENANT"]},
    ]
    assert "reads" not in run.member_summary(B)
    assert {tuple(entry["path"]) for entry in run.member_summary(A)["paths"]} >= {("APP_CLIENT_ID",), ("APP_TENANT",)}

    outcomes = []
    for order in itertools.permutations(files):
        linked, events, findings = _Run({url: files[url] for url in order}).link()
        assert (linked, events) == (1, [])
        outcomes.append(_stable(_request(findings)))
    request = outcomes[0]
    assert all(outcome == request for outcome in outcomes)
    assert request["extracted_value"] == "/api/orders"
    reconstruction = request["metadata"]["request_reconstruction"]
    assert reconstruction["headers"] == [
        {"name": "X-Client-Id", "value": "web-portal", "source": "member_path", "expr": "window.APP_CLIENT_ID"},
    ]
    assert reconstruction["body"]["text"] == '{"tenant":"acme"}'
    assert reconstruction["placeholders"] == []
    contract = request["metadata"]["request_contract"]
    assert contract["headers"] == {"X-Client-Id": "web-portal"}
    assert contract["body"]["raw_preview"] == '{"tenant":"acme"}'
    assert contract["body"]["shape"] == {"tenant": "string"}
    resolution = request["metadata"][RESOLUTION_METADATA_KEY]
    assert resolution["confidence"] == "high"
    assert [(item["expr"], item["path"], item["target"], item["location"]) for item in resolution["references"]] == [
        ("window.APP_CLIENT_ID", ["APP_CLIENT_ID"], "header", {"asset_url": A, "line": 1, "column": 0}),
        ("window.APP_TENANT", ["APP_TENANT"], "body", {"asset_url": A, "line": 1, "column": 37}),
    ]

    # Linking again changes nothing.
    _linked, _events, findings = run.link()
    again = [finding.model_copy(deep=True) for finding in findings]
    assert link_member_paths(again, run.summaries.to_state()) == (0, [])
    assert _stable(_request(again)) == _stable(_request(findings))


def test_values_several_scripts_write_differently_are_candidates() -> None:
    run = _Run({
        A: ('window.APP_CLIENT_ID = "one";', (PAGE,)),
        C: ('window.APP_CLIENT_ID = "two";', (PAGE,)),
        B: (VALUE_READ, (PAGE,)),
    })

    linked, events, findings = run.link()

    assert (linked, events) == (1, [])
    request = _request(findings)
    reconstruction = _reconstruction(request)
    assert reconstruction["headers"][0]["value"] == "{{window.APP_CLIENT_ID}}"
    assert {item["token"]: item["candidates"] for item in reconstruction["placeholders"]} == {
        "{{window.APP_CLIENT_ID}}": ["one", "two"], "{{window.APP_TENANT}}": [],
    }
    assert request.metadata["request_contract"]["headers"] == {"X-Client-Id": "${...}"}
    assert RESOLUTION_METADATA_KEY not in request.metadata
    again = [finding.model_copy(deep=True) for finding in findings]
    assert link_member_paths(again, run.summaries.to_state()) == (0, [])


@pytest.mark.parametrize(
    "writer",
    [
        "window.APP_CLIENT_ID = location.host;",
        "window.APP_CLIENT_ID = readConfig();",
        "window.APP_CLIENT_ID = 10n;",
        'Object.defineProperty(window, "APP_CLIENT_ID", {value: "x"}); window.APP_CLIENT_ID = "x";',
        'with (cfg) { APP_CLIENT_ID = "x"; } window.APP_CLIENT_ID = "x";',
    ],
)
def test_values_that_are_not_one_constant_value_stay_placeholders(writer: str) -> None:
    run = _Run({A: (writer, (PAGE,)), B: (VALUE_READ.replace("window.APP_TENANT", '"t"'), (PAGE,))})
    _unlinked(run)


def test_numbers_booleans_and_encodings_another_script_writes_fill_values() -> None:
    run = _Run({
        A: ('window.APP_CLIENT_ID = "web portal"; window.APP_TENANT = true; window.APP_SIZE = 7;', (PAGE,)),
        B: (
            'fetch("/api/orders", {method: "POST", headers: {"X-Client-Id": encodeURIComponent(window.APP_CLIENT_ID), '
            '"X-Size": window.APP_SIZE}, body: JSON.stringify({tenant: window.APP_TENANT, size: window.APP_SIZE})});',
            (PAGE,),
        ),
    })
    writes = {
        tuple(entry["path"]): entry["writes"] for entry in run.member_summary(A)["paths"] if "writes" in entry
    }
    assert [item.get("kind") for item in writes[("APP_SIZE",)]] == ["number"]
    assert [item.get("kind") for item in writes[("APP_TENANT",)]] == ["boolean"]
    assert [item.get("kind") for item in writes[("APP_CLIENT_ID",)]] == [None]

    linked, events, findings = run.link()

    assert (linked, events) == (1, [])
    request = _request(findings)
    reconstruction = _reconstruction(request)
    assert [(item["name"], item["value"]) for item in reconstruction["headers"]] == [
        ("X-Client-Id", "web%20portal"), ("X-Size", "7"),
    ]
    assert reconstruction["body"]["text"] == '{"tenant":true,"size":7}'
    assert reconstruction["placeholders"] == []
    contract = request.metadata["request_contract"]
    assert contract["headers"] == {"X-Client-Id": "web%20portal", "X-Size": "7"}
    assert contract["body"]["shape"] == {"tenant": "boolean", "size": "number"}
    assert sorted(
        (item["expr"], item["target"]) for item in request.metadata[RESOLUTION_METADATA_KEY]["references"]
    ) == [
        ("window.APP_CLIENT_ID", "header"), ("window.APP_SIZE", "body"), ("window.APP_SIZE", "header"),
        ("window.APP_TENANT", "body"),
    ]


def test_a_number_another_script_writes_never_completes_a_url() -> None:
    run = _Run({A: ("NX.api.BASE = 9;", (PAGE,)), B: (BASE_READ, (PAGE,))})
    (entry,) = [item for item in run.member_summary(A)["paths"] if item["path"] == ["NX", "api", "BASE"]]
    assert entry["writes"][0]["kind"] == "number" and "opaque" not in entry
    _unlinked(run)


def test_writes_of_different_kinds_are_candidates() -> None:
    run = _Run({
        A: ('window.APP_CLIENT_ID = "one";', (PAGE,)),
        C: ("window.APP_CLIENT_ID = 2;", (PAGE,)),
        B: (VALUE_READ, (PAGE,)),
    })
    _linked, _events, findings = run.link()
    reconstruction = _reconstruction(_request(findings))
    assert reconstruction["headers"][0]["value"] == "{{window.APP_CLIENT_ID}}"
    candidates = {item["token"]: item["candidates"] for item in reconstruction["placeholders"]}
    assert sorted(candidates["{{window.APP_CLIENT_ID}}"]) == ["2", "one"]


def test_a_malformed_write_kind_rejects_the_summary() -> None:
    run = _Run({A: ("window.APP_CLIENT_ID = 7;", (PAGE,)), B: (VALUE_READ, (PAGE,))})
    states = copy.deepcopy(run.summaries.to_state())
    (state,) = [item for item in states if item["file_url"] == A]
    (entry,) = [item for item in state[MEMBER_PATH_SUMMARY_KEY]["paths"] if item["path"] == ["APP_CLIENT_ID"]]
    entry["writes"][0]["kind"] = "function"

    with pytest.raises(ValueError):
        parse_member_path_summary(state)
    findings = [finding.model_copy(deep=True) for finding in run.findings]
    linked, events = link_member_paths(findings, states)
    assert linked == 0
    assert [event["reason"] for event in events] == [SUMMARY_REJECTED_REASON]


def test_values_need_a_shared_page() -> None:
    _unlinked(_Run({A: (VALUE_WRITE, (OTHER,)), B: (VALUE_READ, (PAGE,))}))
    _unlinked(_Run({A: (VALUE_WRITE, ()), B: (VALUE_READ, (PAGE,))}))


def test_url_and_value_reads_of_one_request_link_together() -> None:
    run = _Run({
        A: ('NX.base = "https://api.example.com/v1"; NX.key = "k-123";', (PAGE,)),
        B: ('fetch(NX.base + "/users", {headers: {"X-Key": NX.key}});', (PAGE,)),
    })
    member = run.member_summary(B)
    assert [row["readers"][0]["path"] for row in member["reads"]] == [["NX", "base"]]
    assert [row["reads"] for row in member["values"]] == [[{"token": "{{NX.key}}", "path": ["NX", "key"]}]]

    linked, events, findings = run.link()

    assert (linked, events) == (1, [])
    request = _request(findings)
    assert request.extracted_value == "https://api.example.com/v1/users"
    assert _reconstruction(request)["headers"] == [
        {"name": "X-Key", "value": "k-123", "source": "member_path", "expr": "NX.key"},
    ]
    assert _reconstruction(request)["placeholders"] == []
    assert [(item["expr"], item["target"]) for item in request.metadata[RESOLUTION_METADATA_KEY]["references"]] == [
        ("NX.base", "url"), ("NX.key", "header"),
    ]


def test_a_changed_reader_is_not_given_values() -> None:
    run = _Run({A: (VALUE_WRITE, (PAGE,)), B: (VALUE_READ, (PAGE,))})
    findings = [finding.model_copy(deep=True) for finding in run.findings]
    _request(findings).extracted_value = "/api/elsewhere"
    before = _stable(_request(findings))

    assert link_member_paths(findings, run.summaries.to_state()) == (0, [])
    assert _stable(_request(findings)) == before


@pytest.mark.parametrize(
    "rows",
    [
        [{"finding_id": "f", "value": "/x", "reads": []}],
        [{"finding_id": "f", "value": "/x", "reads": [{"token": "window.X", "path": ["X"]}]}],
        [{"finding_id": "f", "value": "/x", "reads": [{"token": "{{X}}", "path": []}]}],
        [{"finding_id": "f", "value": "/x", "reads": [{"token": "{{X}}", "path": ["X"]}, {"token": "{{X}}", "path": ["X"]}]}],
        [{"finding_id": 3, "value": "/x", "reads": [{"token": "{{X}}", "path": ["X"]}]}],
        ["not a row"],
    ],
)
def test_malformed_value_rows_reject_the_summary(rows: list[Any]) -> None:
    run = _Run({A: (VALUE_WRITE, (PAGE,)), B: (VALUE_READ, (PAGE,))})
    states = copy.deepcopy(run.summaries.to_state())
    (state,) = [item for item in states if item["file_url"] == B]
    state[MEMBER_PATH_SUMMARY_KEY]["values"] = rows

    with pytest.raises(ValueError):
        parse_member_path_summary(state)
    findings = [finding.model_copy(deep=True) for finding in run.findings]
    linked, events = link_member_paths(findings, states)
    assert linked == 0
    assert [event["reason"] for event in events] == [SUMMARY_REJECTED_REASON]


# --- values read through other global paths, structured values, URL-level encoding -------------

VALUE_B_READ = (
    'fetch("/api/x", {method: "POST", headers: {"X-V": window.APP_B}, body: JSON.stringify({v: window.APP_B})});\n'
)


def test_a_value_read_through_another_global_resolves() -> None:
    linked, _events, findings = _Run({
        A: ('window.APP_A = "acme";', (PAGE,)),
        C: ('window.APP_B = window.APP_A + "-x";', (PAGE,)),
        B: (VALUE_B_READ, (PAGE,)),
    }).link()

    assert linked == 1
    request = _request(findings)
    reconstruction = _reconstruction(request)
    assert reconstruction["headers"][0]["value"] == "acme-x"
    assert reconstruction["body"]["text"] == '{"v":"acme-x"}'
    assert reconstruction["placeholders"] == []
    references = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert [(item["path"], item["target"]) for item in references] == [(["APP_B"], "body"), (["APP_B"], "header")]
    assert references[0]["writes"] == [{"asset_url": C, "line": 1, "column": 0}]
    assert references[0]["through"] == [{"path": ["APP_A"], "writes": [{"asset_url": A, "line": 1, "column": 0}]}]
    assert references[0]["confidence"] == "high"


def test_a_request_s_own_write_that_reads_another_global_resolves() -> None:
    run = _Run({
        A: ('window.APP_A = "acme";', (PAGE,)),
        B: ('window.APP_B = window.APP_A + "-x";\n' + VALUE_B_READ, (PAGE,)),
    })
    (row,) = run.member_summary(B)["values"]
    (read,) = row["reads"]
    assert read["path"] == ["APP_B"] and read["token"] == "{{window.APP_B}}"
    assert read["program"]["op"] == "concat"
    linked, _events, findings = run.link()

    assert linked == 1
    reconstruction = _reconstruction(_request(findings))
    assert reconstruction["headers"][0]["value"] == "acme-x"
    assert reconstruction["body"]["text"] == '{"v":"acme-x"}'


def test_assumptions_and_variants_of_paths_read_through_carry_over() -> None:
    _linked, _events, findings = _Run({
        A: ('window.APP_A = "one";', (PAGE,)),
        C: ('window.APP_A = "two"; window.APP_B = window.APP_A2 + "-x";', (PAGE,)),
        "https://example.com/static/d.js": ('window.APP_A2 = window.APP_A;', (PAGE,)),
        B: (VALUE_B_READ, (PAGE,)),
    }).link()
    reconstruction = _reconstruction(_request(findings))
    # Which script wrote APP_A last is not known: both values are candidates.
    assert reconstruction["headers"][0]["value"] == "{{window.APP_B}}"
    (placeholder,) = reconstruction["placeholders"]
    assert sorted(placeholder["candidates"]) == ["one-x", "two-x"]


@pytest.mark.parametrize(
    "files",
    [
        # A cycle: each value reads the other.
        {A: 'window.APP_A = window.APP_B + "a";', C: 'window.APP_B = window.APP_A + "b";'},
        # No script writes the path read through.
        {C: 'window.APP_B = window.APP_A + "-x";'},
        # The path read through is not one constant value.
        {A: "window.APP_A = readConfig();", C: 'window.APP_B = window.APP_A + "-x";'},
    ],
)
def test_a_value_read_through_a_path_that_does_not_resolve_stays_a_placeholder(files: dict[str, str]) -> None:
    run = _Run({**{url: (source, (PAGE,)) for url, source in files.items()}, B: (VALUE_B_READ, (PAGE,))})
    _unlinked(run)


def test_reads_through_global_paths_stop_at_eight_paths() -> None:
    def chain(depth: int) -> Files:
        files: Files = {f"https://example.com/static/p{index}.js": (
            f'window.APP_P{index} = window.APP_P{index + 1} + "{index}";', (PAGE,),
        ) for index in range(depth)}
        files[f"https://example.com/static/p{depth}.js"] = (f'window.APP_P{depth} = "end";', (PAGE,))
        files[B] = ('fetch("/api/x", {method: "POST", headers: {"X-V": window.APP_P0}});\n', (PAGE,))
        return files

    _linked, _events, findings = _Run(chain(7)).link()
    assert _reconstruction(_request(findings))["headers"][0]["value"] == "end6543210"
    _unlinked(_Run(chain(8)))


def test_a_path_resolves_alike_however_deep_another_read_reached_it() -> None:
    files: Files = {f"https://example.com/static/p{index}.js": (
        f'window.APP_P{index} = window.APP_P{index + 1} + "{index}";', (PAGE,),
    ) for index in range(8)}
    files["https://example.com/static/p8.js"] = ('window.APP_P8 = "end";', (PAGE,))
    # APP_P0 is read first: its chain reaches APP_P5 five paths deep, where APP_P8 is past the limit.
    files[B] = ('fetch("/api/x", {method: "POST", headers: {"X-A": window.APP_P0, "X-B": window.APP_P5}});\n', (PAGE,))

    _linked, _events, findings = _Run(files).link()
    headers = _reconstruction(_request(findings))["headers"]
    assert [(item["name"], item["value"]) for item in headers] == [("X-A", "{{window.APP_P0}}"), ("X-B", "end765")]


def test_a_url_read_through_another_global_resolves_only_through_strings() -> None:
    _linked, _events, findings = _Run({
        A: ("NX.api.BASE = NX.host + '/v' + NX.version;", (PAGE,)),
        C: ("NX.host = 'https://h.example.com'; NX.version = 2;", (PAGE,)),
        B: (BASE_READ, (PAGE,)),
    }).link()
    # A number never completes a URL, at any depth: that read stays a placeholder.
    assert _request(findings).extracted_value == "https://h.example.com/v${NX.version}/users"


def test_objects_arrays_null_and_fractions_from_another_script_fill_values() -> None:
    linked, _events, findings = _Run({
        A: ('window.APP_O = {a: "x", n: 0.5, t: ["a", null], on: true, z: null};', (PAGE,)),
        B: (
            'fetch("/api/x", {method: "POST", headers: {"X-O": JSON.stringify(window.APP_O)}, '
            "body: JSON.stringify({o: window.APP_O})});\n",
            (PAGE,),
        ),
    }).link()

    assert linked == 1
    request = _request(findings)
    reconstruction = _reconstruction(request)
    text = '{"a":"x","n":0.5,"t":["a",null],"on":true,"z":null}'
    assert reconstruction["headers"][0]["value"] == text
    assert reconstruction["body"]["text"] == '{"o":' + text + "}"
    assert request.metadata["request_contract"]["body"]["shape"] == {"o": "object"}
    references = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert {item["confidence"] for item in references} == {"medium"}
    assert MEMBER_PATH_NOT_ALIASED in request.metadata["analysis_assumptions"]


def test_an_object_with_a_member_read_from_another_global_resolves() -> None:
    _linked, _events, findings = _Run({
        A: ('window.APP_O = {api: window.APP_BASE, v: 2};', (PAGE,)),
        C: ('window.APP_BASE = "https://b.test";', (PAGE,)),
        B: ('fetch("/api/x", {method: "POST", body: JSON.stringify({o: window.APP_O})});\n', (PAGE,)),
    }).link()
    assert _reconstruction(_request(findings))["body"]["text"] == '{"o":{"api":"https://b.test","v":2}}'


@pytest.mark.parametrize(
    "change",
    [
        "window.APP_O.b = 1;",
        "window.APP_O[key] = 1;",
        "delete window.APP_O.a;",
        "Object.assign(window.APP_O, {b: 1});",
        "window.APP_O.t.push(1);",
        'with (scope) { other = 1; }',
    ],
)
def test_an_object_another_script_changes_stays_a_placeholder(change: str) -> None:
    run = _Run({
        A: ('window.APP_O = {a: "x", t: []};', (PAGE,)),
        C: (change, (PAGE,)),
        B: ('fetch("/api/x", {method: "POST", body: JSON.stringify({o: window.APP_O})});\n', (PAGE,)),
    })
    _unlinked(run)


def test_variants_of_object_literals_in_two_scripts_resolve_as_candidates() -> None:
    _linked, _events, findings = _Run({
        A: ('window.APP_O = {a: 1};', (PAGE,)),
        C: ('window.APP_O = {a: 2};', (PAGE,)),
        B: ('fetch("/api/x", {method: "POST", body: JSON.stringify({o: window.APP_O})});\n', (PAGE,)),
    }).link()
    (placeholder,) = _reconstruction(_request(findings))["placeholders"]
    assert sorted(placeholder["candidates"]) == ['{"a":1}', '{"a":2}']


def test_summary_records_value_kinds_members_and_mutations() -> None:
    run = _Run({A: (
        'window.APP_O = {a: "x", n: null}; window.APP_R = 0.5; window.APP_B = window.APP_X;\n'
        "window.APP_L = []; window.APP_L.push(1);\n",
        (PAGE,),
    )})
    entries = {tuple(item["path"]): item for item in run.member_summary(A)["paths"]}
    assert entries[("APP_O",)]["writes"][0]["kind"] == "object"
    assert entries[("APP_O", "a")]["writes"][0]["member"] is True
    assert entries[("APP_O", "n")]["writes"][0]["kind"] == "null"
    assert entries[("APP_R",)]["writes"][0]["kind"] == "number"
    assert entries[("APP_B",)]["writes"][0]["kind"] == "unknown"
    assert entries[("APP_B",)]["writes"][0]["program"][location_urls.MEMBER_PATH_READ_KEY] == ["APP_X"]
    # The file changes the array after writing it: the write is not linkable.
    assert entries[("APP_L",)] == {"path": ["APP_L"], "opaque": True, "mutated": True, "aliased": True}


def test_an_encoded_global_in_a_url_resolves_across_scripts() -> None:
    linked, _events, findings = _Run({
        A: ('window.APP_Q = "acme corp/é";', (PAGE,)),
        B: ('fetch("/search?q=" + encodeURIComponent(window.APP_Q), {method: "POST"});\n', (PAGE,)),
    }).link()

    assert linked == 1
    request = _request(findings)
    assert request.extracted_value == "/search?q=acme%20corp%2F%C3%A9"
    reconstruction = _reconstruction(request)
    assert reconstruction["url"]["template"] == "/search?q=acme%20corp%2F%C3%A9"
    # The call's placeholder stood only in the replaced URL.
    assert reconstruction["placeholders"] == []
    assert [item["url"] for item in request.metadata["url_resolution"]["absolute"]] == [
        "https://example.com/search?q=acme%20corp%2F%C3%A9",
    ]
