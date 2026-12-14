"""F02-8: request URLs made absolute in every page their asset executed in (F02 §13.3)."""

from __future__ import annotations

import copy

import pytest

from bundleInspector.core.request_urls import (
    MAX_ABSOLUTE_URLS,
    ExecutionPage,
    absolutize_findings,
    absolutize_from_target_pages,
    execution_pages,
    user_base_pages,
)
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    LoadMethod,
    Report,
    Severity,
)

ASSET_URL = "https://cdn.example.net/static/app.js"

# F03 §7.2: the URL program of the user example, with its two variants (F03 §6.2).
PROGRAM = {"op": "concat", "items": [
    {"op": "loc", "part": "protocol"}, {"op": "lit", "text": "//"},
    {"op": "loc", "part": "host"}, {"op": "lit", "text": "/"},
    {"op": "cond",
     "test": {"op": "gt",
              "left": {"op": "len", "of": {"op": "split", "of": {"op": "loc", "part": "pathname"},
                                           "sep": "/"}},
              "right": {"op": "num", "value": 2}},
     "then": {"op": "concat", "items": [
         {"op": "replace", "of": {"op": "loc", "part": "pathname"},
          "pattern": {"regex": "^\\/|\\/$", "flags": "g"}, "with": ""},
         {"op": "lit", "text": "/"}]},
     "else": {"op": "lit", "text": ""}},
    {"op": "lit", "text": "service/extdirect"}]}


def _finding(value: str, *, value_type: str = "api_endpoint", **metadata: object) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="endpoint",
        evidence=Evidence(file_url=ASSET_URL, file_hash="h", line=1),
        extracted_value=value,
        value_type=value_type,
        metadata=dict(metadata),
    )


def _asset(*documents: str, initiator_only: tuple[str, ...] = (), **fields: object) -> JSAsset:
    provenance = [
        AssetProvenance(url=ASSET_URL, initiator=page, load_context=page) for page in documents
    ] + [AssetProvenance(url=ASSET_URL, initiator=page) for page in initiator_only]
    return JSAsset(url=ASSET_URL, provenance=provenance, **fields)


def _program_finding() -> Finding:
    return _finding(
        "${location.origin}/${contextPath}service/extdirect",
        value_type="base_url",
        url_resolution={
            "template": "${location.origin}/${contextPath}service/extdirect",
            "parts": [],
            "resolution": "page_location",
            "program": copy.deepcopy(PROGRAM),
            "variants": [
                {"id": "V1", "condition": "pathname depth > 2", "template": "${location.origin}/${contextPath}/service/extdirect"},
                {"id": "V2", "condition": "pathname depth <= 2", "template": "${location.origin}/service/extdirect"},
            ],
            "variants_truncated": False,
            "absolute": [],
            "absolute_total": 0,
        },
    )


def _absolute(finding: Finding) -> list[dict[str, object]]:
    return finding.metadata["url_resolution"]["absolute"]


def test_two_pages_on_two_origins_give_two_absolute_urls() -> None:
    finding = _finding("/api/x")
    pages = execution_pages(_asset("https://one.example.com/app/", "https://two.example.org/"))
    absolutize_findings([finding], pages)
    resolution = finding.metadata["url_resolution"]
    assert finding.extracted_value == "/api/x"  # the reported value never changes
    assert [(e["url"], e["basis"], e["page_url"], e["confidence"]) for e in resolution["absolute"]] == [
        ("https://one.example.com/api/x", "page_relative", "https://one.example.com/app/", "high"),
        ("https://two.example.org/api/x", "page_relative", "https://two.example.org/", "high"),
    ]
    assert resolution["absolute_total"] == 2 and resolution["resolution"] == "page_relative"


def test_path_relative_url_resolves_against_the_page_directory() -> None:
    finding = _finding("x")
    absolutize_findings([finding], execution_pages(_asset("https://h.example/app/page")))
    assert [e["url"] for e in _absolute(finding)] == ["https://h.example/app/x"]


def test_document_base_url_is_the_resolution_base() -> None:
    page = "https://h.example/app/page"
    asset = JSAsset(
        url=ASSET_URL,
        provenance=[AssetProvenance(
            url=ASSET_URL, load_context=page, document_base_url="https://h.example/static/v2/",
        )],
    )
    relative, rooted = _finding("next"), _finding("/api/x")
    absolutize_findings([relative, rooted], execution_pages(asset))
    assert [(e["url"], e["page_url"]) for e in _absolute(relative)] == [
        ("https://h.example/static/v2/next", page),
    ]
    assert [e["url"] for e in _absolute(rooted)] == ["https://h.example/api/x"]


def test_worker_urls_resolve_against_the_worker_script() -> None:
    worker_url = "https://h.example/static/js/worker.js"
    asset = JSAsset(
        url=worker_url,
        load_method=LoadMethod.WORKER,
        provenance=[AssetProvenance(
            url=worker_url, initiator="https://h.example/app/", load_context="https://h.example/app/",
            method=LoadMethod.WORKER,
        )],
    )
    finding = _finding("compute")
    pages = execution_pages(asset)
    assert [(p.page_url, p.basis, p.confidence) for p in pages] == [
        (worker_url, "worker_relative", "high"),
    ]
    absolutize_findings([finding], pages)
    assert [(e["url"], e["basis"]) for e in _absolute(finding)] == [
        ("https://h.example/static/js/compute", "worker_relative"),
    ]


def test_page_confidence_follows_the_page_url_source() -> None:
    pages = execution_pages(_asset("https://a.example/", initiator_only=("https://b.example/",)))
    assert [(p.page_url, p.confidence) for p in pages] == [
        ("https://a.example/", "high"),
        ("https://b.example/", "medium"),
    ]
    # A scan target's final URL stands in only when no discovery path names a page (F-01).
    assert execution_pages(JSAsset(url=ASSET_URL), fallback_page_urls=["https://t.example/"]) == (
        ExecutionPage("https://t.example/", "https://t.example/", "https://t.example",
                      "page_relative", "medium"),
    )
    labelled = execution_pages(_asset("https://a.example/"), target_ids_of=lambda url: ["t-2", "t-1"])
    assert labelled[0].target_ids == ("t-1", "t-2")


def test_absolute_literal_is_one_literal_entry_and_other_schemes_are_left_alone() -> None:
    literal, socket, dynamic = _finding("https://api.example.com/v1/x"), _finding("wss://h/x"), _finding("/api/{id}")
    absolutize_findings([literal, socket, dynamic], execution_pages(_asset("https://a.example/", "https://b.example/")))
    assert _absolute(literal) == [{
        "url": "https://api.example.com/v1/x", "basis": "literal", "confidence": "high", "target_ids": [],
    }]
    assert literal.metadata["url_resolution"]["resolution"] == "exact"
    assert "url_resolution" not in socket.metadata and "url_resolution" not in dynamic.metadata


def test_without_pages_nothing_is_concretized() -> None:
    finding = _finding("/api/x")
    absolutize_findings([finding], execution_pages(JSAsset(url="file:///dist/app.js")))
    absolutize_findings([finding], user_base_pages(None))
    assert finding.metadata == {}


@pytest.mark.parametrize(
    ("page", "absolute", "condition"),
    [
        ("https://repo.example.com/", "https://repo.example.com/service/extdirect", "V2"),
        ("https://example.com/nexus/", "https://example.com/nexus/service/extdirect", "V1"),
        ("https://example.com/nexus/#browse/welcome", "https://example.com/nexus/service/extdirect", "V1"),
        ("https://example.com/nexus", "https://example.com/service/extdirect", "V2"),
        ("https://example.com:8443/a/b/", "https://example.com:8443/a/b/service/extdirect", "V1"),
    ],
)
def test_base_url_program_is_concretized_for_each_page(page: str, absolute: str, condition: str) -> None:
    """F03 §7.4: the table of the user example, evaluated per execution page."""
    finding = _program_finding()
    absolutize_findings([finding], execution_pages(_asset(page)))
    assert _absolute(finding) == [{
        "url": absolute, "basis": "page_location", "page_url": page, "confidence": "high",
        "target_ids": [], "condition": condition,
    }]
    assert finding.extracted_value == "${location.origin}/${contextPath}service/extdirect"


def test_program_pages_merge_by_url_and_keep_the_most_confident_page() -> None:
    finding = _program_finding()
    pages = execution_pages(_asset(
        "https://example.com/nexus/", initiator_only=("https://example.com/nexus/#browse/welcome",),
    ))
    absolutize_findings([finding], pages)
    ((url, page, confidence),) = [(e["url"], e["page_url"], e["confidence"]) for e in _absolute(finding)]
    assert (url, page, confidence) == (
        "https://example.com/nexus/service/extdirect", "https://example.com/nexus/", "high",
    )


def test_user_base_url_is_its_own_basis() -> None:
    (page,) = user_base_pages("https://app.example.com/")
    assert (page.basis, page.confidence) == ("user_base_url", "medium")
    endpoint, definition = _finding("/api/x"), _program_finding()
    absolutize_findings([endpoint, definition], (page,))
    assert [(e["url"], e["basis"], e["confidence"]) for e in _absolute(endpoint)] == [
        ("https://app.example.com/api/x", "user_base_url", "medium"),
    ]
    assert [(e["url"], e["basis"], e["condition"]) for e in _absolute(definition)] == [
        ("https://app.example.com/service/extdirect", "user_base_url", "V2"),
    ]


def test_cap_keeps_the_total_and_recomputation_keeps_other_producers_entries() -> None:
    documents = [f"https://h{index:02d}.example/" for index in range(20)]
    foreign = {"url": "https://api.example.com/x", "basis": "static_binding", "confidence": "high"}
    finding = _finding("/x", url_resolution={
        "template": "/x", "parts": [{"kind": "literal", "text": "/x"}], "resolution": "page_relative",
        "variants": [], "variants_truncated": False, "absolute": [foreign], "absolute_total": 1,
    })
    pages = execution_pages(_asset(*documents))
    absolutize_findings([finding], pages)
    resolution = finding.metadata["url_resolution"]
    assert len(resolution["absolute"]) == MAX_ABSOLUTE_URLS and resolution["absolute_total"] == 21
    # README §4.3: basis rank first, then page URL.
    assert resolution["absolute"][0] == foreign
    assert [e["page_url"] for e in resolution["absolute"][1:]] == documents[: MAX_ABSOLUTE_URLS - 1]
    before = copy.deepcopy(resolution)
    absolutize_findings([finding], pages)
    assert finding.metadata["url_resolution"] == before


def test_request_reconstruction_url_receives_the_absolute_urls() -> None:
    """Cross-workstream contract C1: a reconstruction's ``url`` holds them, not ``url_resolution``."""
    reconstruction = {"url": {"template": "/api/x", "parts": [{"kind": "literal", "text": "/api/x"}]}}
    finding = _finding("/api/x", request_reconstruction=reconstruction)
    absolutize_findings([finding], execution_pages(_asset("https://a.example/")))
    assert "url_resolution" not in finding.metadata
    assert reconstruction["url"]["absolute"] == [{
        "url": "https://a.example/api/x", "basis": "page_relative", "page_url": "https://a.example/",
        "confidence": "high", "target_ids": [],
    }]
    assert reconstruction["url"]["absolute_total"] == 1


@pytest.mark.parametrize(
    ("template", "parts", "contract_url", "absolute"),
    [
        # `const p = "/api/x"; fetch(p)`: the template names the binding the URL resolved through.
        ("{{p}}", [{"kind": "placeholder", "token": "{{p}}", "expr": "p"}], "/api/x",
         ["https://a.example/api/x"]),
        ("/api/{{v}}/t", [{"kind": "literal", "text": "/api/"},
                          {"kind": "placeholder", "token": "{{v}}", "expr": "v"},
                          {"kind": "literal", "text": "/t"}], "/api/v2/t",
         ["https://a.example/api/v2/t"]),
        # An unresolved part keeps the URL out of every page.
        ("/api/{{id}}", [{"kind": "literal", "text": "/api/"},
                         {"kind": "placeholder", "token": "{{id}}", "expr": "id"}], "/api/${...}", []),
    ],
)
def test_a_resolved_page_relative_url_is_absolute_although_its_template_names_bindings(
    template: str, parts: list[dict[str, object]], contract_url: str, absolute: list[str],
) -> None:
    """F02-8 §13.2: a known relative request URL resolves in its page, however its template spells it."""
    reconstruction = {"url": {"template": template, "parts": parts, "resolution": "page_relative"}}
    finding = _finding(
        contract_url, request_reconstruction=reconstruction,
        request_contract={"url": contract_url, "method": "GET"},
    )
    absolutize_findings([finding], execution_pages(_asset("https://a.example/")))
    assert [entry["url"] for entry in reconstruction["url"].get("absolute") or []] == absolute


def test_a_template_with_bindings_is_absolute_only_when_the_reconstruction_proved_it_relative() -> None:
    reconstruction = {"url": {
        "template": "{{u}}", "parts": [{"kind": "placeholder", "token": "{{u}}", "expr": "u"}],
        "resolution": "unresolved",
    }}
    finding = _finding(
        "/api/x", request_reconstruction=reconstruction, request_contract={"url": "/api/x", "method": "GET"},
    )
    absolutize_findings([finding], execution_pages(_asset("https://a.example/")))
    assert not reconstruction["url"].get("absolute")


def test_a_manifest_or_script_is_never_the_page_an_asset_ran_in() -> None:
    manifest = "https://h.example/asset-manifest.json"
    asset = JSAsset(
        url=ASSET_URL,
        provenance=[
            AssetProvenance(url=ASSET_URL, initiator=manifest, load_context=manifest,
                            method=LoadMethod.MANIFEST),
            AssetProvenance(url=ASSET_URL, initiator="https://h.example/static/main.js",
                            method=LoadMethod.DYNAMIC_IMPORT),
        ],
    )
    assert execution_pages(asset) == ()
    asset.provenance.append(AssetProvenance(url=ASSET_URL, load_context="https://h.example/app"))
    assert [page.page_url for page in execution_pages(asset)] == ["https://h.example/app"]


def test_merged_paths_keep_a_recorded_document_base() -> None:
    from bundleInspector.storage.models import merge_provenance

    bare = AssetProvenance(url=ASSET_URL, initiator="https://h.example/", load_context="https://h.example/")
    based = bare.model_copy(update={"document_base_url": "https://h.example/v2/"})
    other = AssetProvenance(url=ASSET_URL, load_context="https://g.example/")
    assert merge_provenance([bare, other, based, bare]) == [other, based]
    assert "document_base_url" not in bare.model_dump()


def test_a_chunk_inherits_the_document_base_of_its_loader_and_a_worker_does_not() -> None:
    from bundleInspector.core.orchestrator import _asset_document_base

    page = "https://h.example/app/"
    loader = JSAsset(
        url=ASSET_URL,
        load_context=page,
        provenance=[
            AssetProvenance(url=ASSET_URL, load_context=page, document_base_url="https://h.example/b/"),
            AssetProvenance(url=ASSET_URL, load_context="https://g.example/", document_base_url="https://g.example/a/"),
        ],
    )
    assert _asset_document_base(loader) == "https://h.example/b/"
    worker = loader.model_copy(update={"load_method": LoadMethod.WORKER})
    assert _asset_document_base(worker) == ""


# F02 §13.2 (multi-target): an asset with no recorded page resolves in its targets' final URLs.


def _target_report(*findings: Finding, asset: JSAsset | None = None) -> Report:
    return Report(assets=[asset or JSAsset(url=ASSET_URL)], findings=list(findings))


def test_target_final_urls_are_the_pages_of_an_asset_with_no_recorded_page() -> None:
    finding = _finding("/api/x")
    finding.target_ids = ["t-one", "t-two"]
    report = _target_report(finding)
    absolutize_from_target_pages(report, {
        "t-one": ("https://one.example/home", "https://one.example/static/app.js"),
        "t-two": ("https://two.example/",),
        "t-other": ("https://other.example/",),
    })
    resolution = finding.metadata["url_resolution"]
    assert resolution["absolute"] == [
        {"url": "https://one.example/api/x", "basis": "page_relative",
         "page_url": "https://one.example/home", "confidence": "medium", "target_ids": ["t-one"]},
        {"url": "https://two.example/api/x", "basis": "page_relative",
         "page_url": "https://two.example/", "confidence": "medium", "target_ids": ["t-two"]},
    ]
    assert resolution["absolute_total"] == 2
    assert finding.extracted_value == "/api/x"


def test_target_fallback_leaves_recorded_pages_listed_urls_and_unattributed_findings() -> None:
    final_urls = {"t-one": ("https://one.example/home",)}
    # The asset names the document it ran in: its own pages decide, not the fallback.
    paged = _finding("/api/x")
    paged.target_ids = ["t-one"]
    report = _target_report(paged, asset=_asset("https://one.example/page"))
    absolutize_from_target_pages(report, final_urls)
    assert "url_resolution" not in paged.metadata
    # A URL a recorded page produced (in another target's sub-job) is never replaced.
    listed = _finding("/api/y", url_resolution={
        "template": "/api/y", "parts": [], "resolution": "page_relative", "variants": [],
        "variants_truncated": False, "absolute_total": 1,
        "absolute": [{"url": "https://two.example/api/y", "basis": "page_relative",
                      "page_url": "https://two.example/", "confidence": "high",
                      "target_ids": ["t-two"]}],
    })
    listed.target_ids = ["t-one", "t-two"]
    before = copy.deepcopy(listed.metadata)
    # A finding no target claims has no final URLs to resolve in.
    unattributed = _finding("/api/z")
    absolutize_from_target_pages(_target_report(listed, unattributed), final_urls)
    assert listed.metadata == before
    assert "url_resolution" not in unattributed.metadata


def test_target_fallback_evaluates_a_location_program_in_each_final_url() -> None:
    finding = _program_finding()
    finding.target_ids = ["t-one"]
    absolutize_from_target_pages(
        _target_report(finding), {"t-one": ("https://one.example/app/main/",)},
    )
    absolute = finding.metadata["url_resolution"]["absolute"]
    assert absolute and {entry["confidence"] for entry in absolute} == {"medium"}
    assert {entry["page_url"] for entry in absolute} == {"https://one.example/app/main/"}
    assert all(entry["target_ids"] == ["t-one"] for entry in absolute)
    assert all(entry["url"].startswith("https://one.example/") for entry in absolute)


def test_a_multi_target_runner_uses_the_target_page_fallback_by_default() -> None:
    from bundleInspector.config import Config
    from bundleInspector.core.multi_target import MultiTargetRunner
    from bundleInspector.core.targets import build_targets

    plan = build_targets(["https://one.example/", "https://two.example/"])
    runner = MultiTargetRunner(plan, Config(job_id="fallback-default"))
    assert runner._page_url_fallback is absolutize_from_target_pages
