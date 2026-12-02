"""FIX-RX: target text that is not Unicode-scalar-clean never crashes collection, analysis or output.

Before FIX-RX:
* a server-declared `charset=` naming a codec that raises (`rot13`, `hex`, `idna`, BOM-less `utf-16`,
  `undefined`) or `utf-7` (lone surrogates -> lxml UnicodeEncodeError) made the static collector
  raise: every script of the page was lost;
* JSON `\\uD800` escapes in `sourcesContent` reached the parser and the detectors as lone
  surrogates (parse UnicodeEncodeError: the virtual source was lost);
* a finding value holding a surrogate (legacy parse path) made `Finding.model_dump_json`, the
  JSON/SARIF writers and `Finding.value_hash` raise: the whole report was lost;
* any exception in the context filter escaped `RuleEngine.analyze`: every finding of the file lost;
* a malformed authority in a source-map `sources` name made `language_hint_from_path` raise.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import StaticCollector
from bundleInspector.config import Config, CrawlerConfig, RuleConfig
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.safe_http import response_text
from bundleInspector.core.text_decode import has_surrogate_code_point, usv_text
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.parser.ir_builder import IRBuilder, build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Report
from tests.fixtures.fixrx_hostile_corpus import ENDPOINT, SECRET

_HIGH = chr(0xD800)
_LOW = chr(0xDC00)
_REPLACEMENT = chr(0xFFFD)
_ASTRAL = chr(0x1F600)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain ascii", "plain ascii"),
        ("caf" + chr(0xE9), "caf" + chr(0xE9)),
        (_ASTRAL, _ASTRAL),
        ("a" + _HIGH + "b", "a" + _REPLACEMENT + "b"),
        (chr(0xD83D) + chr(0xDE00), _ASTRAL),
        (chr(0xDE00) + chr(0xD83D), _REPLACEMENT * 2),
        (_LOW, _REPLACEMENT),
        ("", ""),
    ],
    ids=["ascii", "latin1", "astral", "lone-high", "pair", "reversed-pair", "lone-low", "empty"],
)
def test_usv_text_combines_pairs_and_replaces_lone_surrogates(value: str, expected: str) -> None:
    result = usv_text(value)
    assert result == expected
    assert not has_surrogate_code_point(result)
    result.encode("utf-8")
    if not has_surrogate_code_point(value):
        assert result is value


def test_sourcemap_strings_are_scalar_values_with_unchanged_offsets() -> None:
    content = "var odd = '" + _HIGH + "';\nvar key = '" + SECRET + "';\nfetch('" + ENDPOINT + "');\n"
    raw = json.dumps(
        {
            "version": 3,
            "sources": ["src/a" + _LOW + ".ts", "webpack://[::1/app.ts"],
            "sourceRoot": "root" + _HIGH,
            "sourcesContent": [content, None],
            "mappings": "AAAA",
        }
    )

    info = SourceMapResolver().parse_content(raw, is_inline=True)

    assert info is not None
    assert info.sources[0] == "src/a" + _REPLACEMENT + ".ts"
    assert info.source_root == "root" + _REPLACEMENT
    assert info.sources_content[0] == content.replace(_HIGH, _REPLACEMENT)
    assert len(info.sources_content[0]) == len(content)
    assert info.sources_content[1] is None


@pytest.mark.parametrize("name", ["app.ts", "app.js", "app.tsx"])
def test_virtual_source_with_json_surrogates_is_analyzed(name: str) -> None:
    content = (
        "const odd: string = '" + _HIGH + "';\n"
        if name.endswith(("ts", "tsx"))
        else "var odd = '" + _HIGH + "';\n"
    ) + f"var key = '{SECRET}';\nfetch('{ENDPOINT}');\n"
    raw = json.dumps(
        {"version": 3, "sources": [f"src/{name}"], "sourcesContent": [content], "mappings": ""}
    )
    info = SourceMapResolver().parse_content(raw, is_inline=True)
    config = Config()
    engine = RuleEngine(config.rules)
    engine.register_defaults()
    analyzer = AssetAnalyzer(
        JSParser.from_parser_config(config.parser),
        IRBuilder.from_parser_config(config.parser),
        engine,
        DedupCache(),
    )
    events: list[dict] = []

    findings = analyzer._analyze_virtual_sources(info, True, incomplete_events=events)

    values = {(finding.value_type, finding.extracted_value) for finding in findings}
    assert ("github_pat", SECRET) in values
    assert ("api_endpoint", ENDPOINT) in values
    assert not any(event.get("component") == "virtual_source_analysis" for event in events)


@pytest.mark.parametrize(
    ("value", "hint"),
    [
        ("webpack://[::1/app.ts", "typescript"),
        ("http://[zz::1]/src/app.jsx", "jsx"),
        ("https://example.com/static/app.js?v=1#x", "javascript"),
        ("C:\\src\\app.tsx", "tsx"),
        ("", None),
    ],
)
def test_language_hint_from_path_is_total(value: str, hint: str | None) -> None:
    assert language_hint_from_path(value) == hint


_PAGE = (
    b"<html><head><script src='/static/app.js'></script></head><body>"
    b"<script>var odd = '+2AA-'; var t = 1 + 2 - 3; fetch('/api/v1/users');</script>"
    b"</body></html>"
)


def _response(charset: str, body: bytes = _PAGE) -> httpx.Response:
    return httpx.Response(
        200,
        headers={"content-type": f"text/html; charset={charset}"},
        content=body,
        request=httpx.Request("GET", "https://example.com/"),
    )


@pytest.mark.parametrize(
    "charset",
    [
        "utf-7",
        "rot13",
        "hex",
        "zlib",
        "base64",
        "idna",
        "punycode",
        "utf-32",
        "undefined",
        "cp037",
        "unicode_escape",
    ],
)
def test_response_text_decodes_hostile_charsets_like_a_browser(charset: str) -> None:
    text = response_text(_response(charset))

    assert not has_surrogate_code_point(text)
    assert "var t = 1 + 2 - 3; fetch('/api/v1/users');" in text


@pytest.mark.parametrize("charset", ["utf-8", "iso-8859-1", "windows-1252", "shift_jis"])
def test_response_text_keeps_httpx_decoding_for_ordinary_charsets(charset: str) -> None:
    body = "<p>caf\u00e9</p>".encode(charset, "replace") if charset != "shift_jis" else _PAGE
    response = _response(charset, body)
    assert response_text(response) == response.text


@pytest.mark.parametrize("charset", ["utf-7", "rot13", "hex", "idna", "undefined", "cp037"])
def test_static_collector_keeps_every_script_of_a_hostile_charset_page(
    charset: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    collector = StaticCollector(CrawlerConfig())
    response = _response(charset)

    async def fake_request(url: str, scope: ScopePolicy) -> httpx.Response:
        return response

    monkeypatch.setattr(collector, "_request", fake_request)

    async def collect() -> list:
        refs = []
        async for ref in collector.collect(
            "https://example.com/", ScopePolicy.from_seed_urls(["https://example.com/"])
        ):
            refs.append(ref)
        return refs

    refs = asyncio.run(collect())

    urls = [ref.url for ref in refs]
    assert "https://example.com/static/app.js" in urls
    inline = [ref for ref in refs if ref.inline_content]
    assert inline and "fetch('/api/v1/users')" in inline[0].inline_content


# FIX-RX2 item 4: a declared label resolves through the WHATWG Encoding Standard, as in a browser.
_EURO = chr(0x20AC)
_E_ACUTE = chr(0xE9)


@pytest.mark.parametrize(
    ("label", "body", "expected"),
    [
        pytest.param("iso-8859-1", b"\x80", _EURO, id="latin1_is_windows_1252"),
        pytest.param("us-ascii", b"caf\xe9", "caf" + _E_ACUTE, id="ascii_is_windows_1252"),
        pytest.param("  LATIN1\t", b"\x80", _EURO, id="label_trimmed_and_case_folded"),
        pytest.param("unicode-1-1-utf-8", _E_ACUTE.encode(), _E_ACUTE, id="utf8_alias"),
        pytest.param("utf-16", "<p>".encode("utf-16-le"), "<p>", id="utf16_is_utf16le"),
        pytest.param(
            "utf-16", b"<p>", b"<p>".decode("utf-16-le", "replace"), id="ascii_body_labelled_utf16"
        ),
        pytest.param("utf-16be", "<p>".encode("utf-16-be"), "<p>", id="utf16be"),
        pytest.param("iso-2022-kr", b"<p>x</p>", chr(0xFFFD), id="replacement_encoding"),
        pytest.param(
            "x-user-defined", b"a\x80\xff", "a" + chr(0xF780) + chr(0xF7FF), id="x_user_defined"
        ),
        pytest.param("windows-1252", b"\xef\xbb\xbfcaf\xc3\xa9", "caf" + _E_ACUTE, id="bom_wins"),
        pytest.param("utf-8", b"\xff\xfe<\x00p\x00>\x00", "<p>", id="utf16le_bom_wins"),
        pytest.param("x-unknown-label", _E_ACUTE.encode(), _E_ACUTE, id="unknown_label_is_utf8"),
    ],
)
def test_response_text_resolves_charset_labels_like_a_browser(
    label: str, body: bytes, expected: str
) -> None:
    assert response_text(_response(label, body)) == expected


@pytest.mark.parametrize(
    ("label", "character", "superset"),
    [
        pytest.param("gb2312", chr(0x73FA), "gb18030", id="gb2312_is_gbk"),
        pytest.param("shift_jis", chr(0x2460), "cp932", id="shift_jis_is_windows_31j"),
        pytest.param("euc-kr", chr(0xB620), "cp949", id="euc_kr_is_windows_949"),
    ],
)
def test_legacy_cjk_labels_decode_with_the_standard_superset(
    label: str, character: str, superset: str
) -> None:
    body = character.encode(superset)
    with pytest.raises(UnicodeDecodeError):
        body.decode(label)  # Python's codec of the same name is a strict subset

    assert response_text(_response(label, body)) == character


def _collect_page(response: httpx.Response, monkeypatch: pytest.MonkeyPatch) -> list:
    collector = StaticCollector(CrawlerConfig())

    async def fake_request(url: str, scope: ScopePolicy) -> httpx.Response:
        return response

    monkeypatch.setattr(collector, "_request", fake_request)

    async def collect() -> list:
        scope = ScopePolicy.from_seed_urls(["https://example.com/"])
        return [ref async for ref in collector.collect("https://example.com/", scope)]

    return asyncio.run(collect())


def test_static_collector_reads_a_utf16_labelled_page_as_the_browser_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    utf16_page = _response("utf-16", _PAGE.decode("ascii").encode("utf-16-le"))
    ascii_page = _response("utf-16", _PAGE)

    assert "https://example.com/static/app.js" in [
        ref.url for ref in _collect_page(utf16_page, monkeypatch)
    ]
    # A browser decodes this ASCII body as UTF-16LE too: no markup, so no script to load.
    assert _collect_page(ascii_page, monkeypatch) == []


def _legacy_findings(source: str) -> tuple[list, dict]:
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "https://example.com/page", "fixrx")
    context = AnalysisContext(
        file_url="https://example.com/page",
        file_hash="fixrx",
        source_content=source,
        is_first_party=True,
    )
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    return engine.analyze(ir, context), context.metadata


def test_surrogate_finding_values_reach_every_report_writer(tmp_path: Path) -> None:
    source = (
        "var k = 'gh' + 'p_\\ud800A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6';\n"
        "var odd = 'token_\\uD83D\\uDE00_\\udc00_ABCDEFGHIJKLMNOPQRSTUVWX';\n"
        f"var key = '{SECRET}';\n"
        f"fetch('{ENDPOINT}');\n"
    )

    findings, _metadata = _legacy_findings(source)

    assert ("github_pat", SECRET) in {(item.value_type, item.extracted_value) for item in findings}
    for finding in findings:
        dumped = finding.model_dump_json()
        assert not has_surrogate_code_point(dumped)
        assert finding.value_hash
    report = Report(findings=findings, seed_urls=["https://example.com/page"])
    for reporter, name in ((JSONReporter(), "report.json"), (SARIFReporter(), "report.sarif")):
        path = asyncio.run(reporter.write(report, tmp_path / name))
        payload = path.read_bytes()
        payload.decode("utf-8")
        assert SECRET.encode() in payload


def test_context_filter_failure_keeps_the_files_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(self, findings, **_kwargs):
        raise RuntimeError("hostile filter input")

    monkeypatch.setattr(ContextFilter, "filter_findings", explode)
    source = f"var key = '{SECRET}';\nfetch('{ENDPOINT}');\n"

    findings, metadata = _legacy_findings(source)

    values = {(item.value_type, item.extracted_value) for item in findings}
    assert ("github_pat", SECRET) in values
    assert ("api_endpoint", ENDPOINT) in values
    events = [event for event in metadata.get("analysis_incomplete", []) if isinstance(event, dict)]
    assert {
        "component": "context_filter",
        "phase": "post_process",
        "reason": "context_filter_failed",
        "partial_results": True,
        "coverage_preserved": True,
        "error_type": "RuntimeError",
    } in events
