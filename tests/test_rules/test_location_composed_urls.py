import hashlib

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.url_program import resolve_document_url
from bundleInspector.rules.base import AnalysisContext

SOURCE = r"""NX.direct.api.PROVIDER_BASE_URL =
window.location.protocol + '//' + window.location.host + '/' +
(window.location.pathname.split('/').length > 2 ?
window.location.pathname.replace(/^\/|\/$/g, '') + '/' : '') + 'service/extdirect';"""


def analyze(source, page, file="file:///dist/index.js"):
    analyzer = _build_analyzer(Config(parser={"local_base_url": page}))
    context = AnalysisContext(file, hashlib.sha256(source.encode()).hexdigest(), source)
    ir = analyzer.ir_builder.build(analyzer.parser.parse(source).ast, file, context.file_hash)
    return analyzer.analyze_prebuilt_ir(ir, context)


@pytest.mark.parametrize(
    ("page", "absolute", "condition"),
    [
        ("https://example.com/", "https://example.com/service/extdirect", "V2"),
        ("https://example.com/nexus/", "https://example.com/nexus/service/extdirect", "V1"),
        (
            "https://example.com/nexus/#browse/welcome",
            "https://example.com/nexus/service/extdirect",
            "V1",
        ),
        ("https://example.com/nexus", "https://example.com/service/extdirect", "V2"),
        ("https://example.com:8443/a/b/", "https://example.com:8443/a/b/service/extdirect", "V1"),
        (None, None, None),
    ],
)
def test_location_definition(page, absolute, condition):
    (finding,) = [f for f in analyze(SOURCE, page) if f.value_type == "base_url"]
    assert finding.metadata["definition_target"] == "NX.direct.api.PROVIDER_BASE_URL"
    assert finding.extracted_value == "${location.origin}/${contextPath}service/extdirect"
    resolution = finding.metadata["url_resolution"]
    assert finding.meaning.kind == "string_clue"
    assert finding.severity.value == "info" and len(resolution["variants"]) == 2
    if absolute:
        (entry,) = resolution["absolute"]
        assert (entry["url"], entry["condition"], entry["page_url"]) == (absolute, condition, page)
    else:
        assert resolution["absolute"] == []


def test_relative_url_uses_document_without_guessing_a_dynamic_path():
    source = 'fetch("./notes"); fetch("/notes/" + id);'
    found = analyze(source, "https://example.test/manual/index.html")
    assert [
        f.metadata["url_resolution"]["absolute"][0]["url"]
        for f in found
        if "url_resolution" in f.metadata
    ] == ["https://example.test/manual/notes"]
    assert not any("url_resolution" in f.metadata for f in analyze(source, None))
    assert not any(
        "url_resolution" in f.metadata
        for f in analyze(source, "https://example.test/", "https://cdn.test/a.js")
    )


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ('location.pathname.slice(0, -5) + ".txt"', "/manual/index.txt"),
        (
            'location.pathname.substring(0, location.pathname.lastIndexOf("/") + 1) + "guide"',
            "/manual/guide",
        ),
        ("location.pathname.slice(0, location.pathname.length - 5)", "/manual/index"),
        ('"/" + location.pathname.substr(-10, 5)', "/index"),
        ('location.pathname.substring(7, 0) + "/guide"', "/manual/guide"),
    ],
)
def test_local_path_string_indices(expr, expected):
    source = f"const baseUrl = location.origin + {expr};"
    (definition,) = [
        f
        for f in analyze(source, "https://example.test/manual/index.html")
        if f.value_type == "base_url"
    ]
    (absolute,) = definition.metadata["url_resolution"]["absolute"]
    assert absolute["url"] == "https://example.test" + expected


def test_unsupported_index_precision_is_reported_under_the_file_threshold():
    source = "const baseUrl = location.origin + location.pathname.slice(0, 9007199254740991 + 1);"
    analyzer = _build_analyzer(
        Config(parser={"local_base_url": "https://example.test/"}, rules={"min_confidence": "high"})
    )
    context = AnalysisContext(
        "file:///dist/manual.js", hashlib.sha256(source.encode()).hexdigest(), source
    )
    ir = analyzer.ir_builder.build(
        analyzer.parser.parse(source).ast, context.file_url, context.file_hash
    )
    findings = analyzer.analyze_prebuilt_ir(ir, context)
    assert not any(f.value_type == "base_url" for f in findings)
    (note,) = [
        e
        for e in context.metadata["analysis_incomplete"]
        if e["reason"] == "confidence_threshold_filtered"
    ]
    assert note["filtered_by_rule"]["endpoint-extractor"] == 1
    assert note["filtered_by_lane"]["lane_c"] >= 1


@pytest.mark.parametrize(
    "source",
    [
        "function doc(window) { const base = window.location.origin + '/notes'; }",
        "import location from 'mock'; const base = location.origin + '/notes';",
        "const base = location.origin + location.pathname.unknown();",
    ],
)
def test_shadowed_or_unknown_code_is_never_materialized(source):
    assert not any(f.value_type == "base_url" for f in analyze(source, "https://example.test/"))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("../a//b", "https://example.test/a//b"),
        ("%2e%2e/chapter?", "https://example.test/chapter?"),
        ("?p=1", "https://example.test/guide/page?p=1"),
        ("#n", "https://example.test/guide/page?q=1#n"),
        ("//[::1]:443/a", "https://[::1]/a"),
        ("javascript:void(0)", None),
        ("http://name:pass@example.test/", None),
    ],
)
def test_http_reference_semantics(value, expected):
    assert resolve_document_url(value, "https://example.test/guide/page?q=1#before") == expected
