"""FIX-RX3 item 2: documents and scripts decode as a browser decodes them (WHATWG).

HTML documents: byte order mark, then the transport ``charset``, then the prescan of the first 1024
bytes (``<meta charset>``, ``<meta http-equiv=content-type content=...charset=...>``), then UTF-8.
Classic scripts: byte order mark, then the HTTP ``Content-Type`` charset, then the referring
``<script charset>``, then the referring document's encoding; module scripts are UTF-8. Every decode
of an asset body uses the declared encoding of its raw body; a normalized body is UTF-8 text.

The cases are windows-1252, Shift_JIS, EUC-KR and GB18030 bodies whose findings (an endpoint URL, a
route) carry non-ASCII text, and bodies that are valid UTF-8 but mean something else in the declared
encoding. Before the fix every one of them decoded as UTF-8: U+FFFD in the findings, or text the
browser never executes. All values are synthetic; no network (httpx.MockTransport).
"""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
import pytest
from bs4 import BeautifulSoup

from bundleInspector.collector import static as static_module
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import StaticCollector
from bundleInspector.config import Config, CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.core import isolated_normalization as normalization
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core import remote_asset_parse
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.safe_http import response_html_text
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.core.web_encoding import (
    charset_parameter,
    decode_html_document,
    prescan_html_encoding,
    script_encoding,
    web_encoding_name,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import JSAsset, JSReference, LoadMethod

ORIGIN = "https://example.test"

# (WHATWG name, Python codec to build the bytes, source text with non-ASCII URL + route)
LEGACY_SCRIPTS = {
    "windows-1252": (
        "cp1252",
        'fetch("/api/caf\u00e9/menu",{method:"POST"});'
        'const c=[{path:"/r\u00e9sum\u00e9/edit",component:o}];',
        "/api/caf\u00e9/menu",
        "/r\u00e9sum\u00e9/edit",
    ),
    "Shift_JIS": (
        "cp932",
        'fetch("/api/\u8a2d\u5b9a/profile",{method:"POST"});'
        'const c=[{path:"/\u30d7\u30ed\u30d5\u30a3\u30fc\u30eb/edit",component:o}];',
        "/api/\u8a2d\u5b9a/profile",
        "/\u30d7\u30ed\u30d5\u30a3\u30fc\u30eb/edit",
    ),
    "EUC-KR": (
        "cp949",
        'fetch("/api/v1/\uc0c1\ud488/list",{method:"POST"});'
        'const c=[{path:"/\uc124\uc815/billing",component:o}];',
        "/api/v1/\uc0c1\ud488/list",
        "/\uc124\uc815/billing",
    ),
    "gb18030": (
        "gb18030",
        'fetch("/api/\u8ba2\u5355/list",{method:"POST"});'
        'const c=[{path:"/\u8bbe\u7f6e/billing",component:o}];',
        "/api/\u8ba2\u5355/list",
        "/\u8bbe\u7f6e/billing",
    ),
}


def _findings(source: str) -> dict[str, list[str]]:
    parsed = parse_js(source)
    digest = hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()
    context = AnalysisContext(
        file_url=f"{ORIGIN}/a.js", file_hash=digest, source_content=source, is_first_party=True
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    grouped: dict[str, list[str]] = {}
    for finding in engine.analyze(build_ir(parsed.ast, f"{ORIGIN}/a.js", digest), context):
        grouped.setdefault(finding.value_type, []).append(finding.extracted_value)
    return grouped


# ------------------------------------------------------------------ labels and resolution


@pytest.mark.parametrize(
    ("label", "name"),
    [
        (" EUC-KR ", "EUC-KR"),
        ("ks_c_5601-1987", "EUC-KR"),
        ("Shift_JIS", "Shift_JIS"),
        ("x-sjis", "Shift_JIS"),
        ("gb2312", "GBK"),
        ("GB18030", "gb18030"),
        ("latin1", "windows-1252"),
        ("utf8", "UTF-8"),
        ("utf-7", None),
        ("rot13", None),
        ("", None),
    ],
)
def test_labels_resolve_to_whatwg_names(label: str, name: str | None) -> None:
    assert web_encoding_name(label) == name


@pytest.mark.parametrize(
    ("content_type", "charset"),
    [
        ("application/javascript; charset=euc-kr", "euc-kr"),
        ('text/javascript;CHARSET="Shift_JIS"', "Shift_JIS"),
        ("text/javascript; foo=bar; charset=gb18030; charset=utf-8", "gb18030"),
        ("text/javascript; xcharset=euc-kr", None),
        ("text/javascript", None),
        ("nonsense; charset=euc-kr", None),
        (None, None),
    ],
)
def test_charset_parameter_reads_the_mime_type(content_type: Any, charset: str | None) -> None:
    assert charset_parameter(content_type) == charset


def test_script_encoding_follows_the_classic_script_order() -> None:
    js = "application/javascript"
    assert script_encoding(f"{js}; charset=euc-kr", element_encoding="Shift_JIS") == "EUC-KR"
    assert script_encoding(js, element_encoding="Shift_JIS") == "Shift_JIS"
    assert script_encoding(f"{js}; charset=bogus", element_encoding="gb18030") == "gb18030"
    assert script_encoding(f"{js}; charset=utf-8", element_encoding="Shift_JIS") is None
    assert script_encoding(js, element_encoding=None) is None
    assert script_encoding(js, element_encoding="not-a-name") is None
    # A module script is UTF-8 decoded: its transport charset is ignored.
    assert script_encoding(f"{js}; charset=euc-kr", module=True) is None


# ------------------------------------------------------------------ HTML encoding sniffing


@pytest.mark.parametrize(
    ("document", "encoding"),
    [
        (b'<html><head><meta charset="euc-kr">', "EUC-KR"),
        (b"<META CHARSET=Shift_JIS>", "Shift_JIS"),
        (b"<meta/charset=gb18030>", "gb18030"),
        (
            b'<meta http-equiv="Content-Type" content="text/html; charset=windows-1252">',
            "windows-1252",
        ),
        (b'<meta content="text/html; charset=euc-kr" http-equiv=content-type>', "EUC-KR"),
        (b'<meta content="text/html; charset=euc-kr">', None),
        (b'<meta charset="bogus" content="text/html; charset=euc-kr" http-equiv="content-type">', None),
        (b"<!-- <meta charset=gbk> --><meta charset=windows-1252>", "windows-1252"),
        (b"<!--><meta charset=euc-kr>", "EUC-KR"),
        (b'<div data-x="<meta charset=koi8-r>"><meta charset=gb18030>', "gb18030"),
        (b"<meta charset=utf-16>", "UTF-8"),
        (b"<meta charset=x-user-defined>", "windows-1252"),
        (b'<?xml version="1.0" encoding="EUC-JP"?><html>', "EUC-JP"),
        (b'<?xml version="1.0" encoding="EUC-JP"?><meta charset=euc-kr>', "EUC-KR"),
        (b"<\x00?\x00x\x00m\x00l\x00", "UTF-16LE"),
        (b"<html>" + b" " * 1100 + b"<meta charset=euc-kr>", None),
        (b"<html><body>plain</body></html>", None),
    ],
)
def test_prescan_finds_the_declared_document_encoding(document: bytes, encoding: str | None) -> None:
    assert prescan_html_encoding(document) == encoding


def test_document_decoding_order_is_bom_transport_prescan_default() -> None:
    korean = "\uc548\ub155"
    meta = b"<meta charset=euc-kr>"
    body = meta + korean.encode("cp949")

    assert decode_html_document(body, None) == (meta.decode() + korean, "EUC-KR")
    assert decode_html_document(b"\xef\xbb\xbf" + meta + korean.encode("utf-8"), "euc-kr") == (
        meta.decode() + korean,
        "UTF-8",
    )
    shift_jis = "\u8a2d\u5b9a"
    assert decode_html_document(meta + shift_jis.encode("cp932"), "Shift_JIS") == (
        meta.decode() + shift_jis,
        "Shift_JIS",
    )
    assert decode_html_document(b"<p>caf\xc3\xa9</p>", None) == ("<p>caf\u00e9</p>", "UTF-8")


class _Response:
    def __init__(self, content: bytes, content_type: str, url: str = f"{ORIGIN}/") -> None:
        self.status_code = 200
        self.content = content
        self.headers = {"content-type": content_type}
        self.url = url

    def raise_for_status(self) -> None:
        return None


def test_response_html_text_reports_the_document_encoding() -> None:
    document = '<meta charset="gb18030"><p>\u8ba2\u5355</p>'.encode("gb18030")

    assert response_html_text(_Response(document, "text/html")) == (
        '<meta charset="gb18030"><p>\u8ba2\u5355</p>',
        "gb18030",
    )
    windows = "<p>caf\u00e9</p>".encode("cp1252")
    assert response_html_text(_Response(windows, "text/html; charset=windows-1252")) == (
        "<p>caf\u00e9</p>",
        "windows-1252",
    )


# ------------------------------------------------------------------ script decoding


@pytest.mark.parametrize("encoding", sorted(LEGACY_SCRIPTS))
def test_a_declared_legacy_encoding_decodes_the_script_and_its_findings(encoding: str) -> None:
    codec, text, url, route = LEGACY_SCRIPTS[encoding]
    raw = text.encode(codec)

    decoded = decode_js_bytes(raw, encoding=encoding)
    findings = _findings(decoded)

    assert decoded == text
    assert findings.get("api_endpoint") == [url]
    assert findings.get("route_path") == [route]
    # UTF-8 (what every decode used before) gives text the browser never runs.
    assert decode_js_bytes(raw) != text


@pytest.mark.parametrize(
    ("encoding", "codec"),
    [("Shift_JIS", "cp932"), ("EUC-JP", "euc_jp"), ("gb18030", "gb18030"), ("windows-1252", "cp1252")],
)
def test_a_declared_legacy_encoding_keeps_a_non_ascii_flag_key(encoding: str, codec: str) -> None:
    # A key finding: the LaunchDarkly flag key read by `variation(...)`.
    key = "\u65b0\u6a5f\u80fd-\u30d9\u30fc\u30bf" if codec != "cp1252" else "pr\u00e9f\u00e9rences-b\u00eata"
    source = 'const c=LDClient.initialize("x",{});if(c.variation("' + key + '",false)){show()}'
    raw = source.encode(codec)

    decoded = decode_js_bytes(raw, encoding=encoding)

    assert decoded == source
    assert _findings(decoded).get("flag_sdk") == [key]
    assert _findings(decode_js_bytes(raw)).get("flag_sdk") != [key]


@pytest.mark.parametrize(
    ("encoding", "raw"),
    [
        # Valid UTF-8 for "cafe\u0301"-like text, but windows-1252 when declared so.
        ("windows-1252", 'fetch("/api/caf\u00e9/menu");'.encode("utf-8")),
        # Valid UTF-8 for a Hangul syllable; EUC-KR (windows-949) reads other characters.
        ("EUC-KR", 'fetch("/api/\uac00\ub098/list");'.encode("utf-8")),
        ("Shift_JIS", 'fetch("/api/\u00e9t\u00e9/list");'.encode("utf-8")),
    ],
)
def test_utf8_valid_bytes_mean_what_the_declared_encoding_says(encoding: str, raw: bytes) -> None:
    from bundleInspector.core.web_encoding import decode_with_web_encoding

    decoded = decode_js_bytes(raw, encoding=encoding)

    assert decoded == decode_with_web_encoding(raw, encoding)
    assert decoded != raw.decode("utf-8")
    endpoint = _findings(decoded).get("api_endpoint") or _findings(decoded).get("api_path")
    assert endpoint is not None and endpoint[0] in decoded


def test_byte_order_marks_and_utf16_recognition_win_over_the_declared_encoding() -> None:
    text = 'fetch("/api/caf\u00e9");'
    assert decode_js_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"), encoding="EUC-KR") == text
    assert decode_js_bytes(b"\xff\xfe" + text.encode("utf-16-le"), encoding="Shift_JIS") == text
    assert decode_js_bytes(text.encode("utf-16-le"), encoding="windows-1252") == text


@pytest.mark.parametrize("encoding", [None, "UTF-8", "not-a-name"])
def test_no_declared_legacy_encoding_keeps_the_utf8_default(encoding: str | None) -> None:
    raw = 'fetch("/api/caf\u00e9");'.encode("cp1252") + b"\xff"

    assert decode_js_bytes(raw, encoding=encoding) == raw.decode("utf-8", "replace")


def test_the_declared_encoding_applies_to_the_raw_body_only() -> None:
    raw = JSAsset(url=f"{ORIGIN}/a.js", content=b"x", script_encoding="Shift_JIS")
    normalized = raw.model_copy(update={"normalized_hash": "0" * 64})
    unknown = raw.model_copy(update={"script_encoding": "rot13"})

    assert asset_text_encoding(raw) == "Shift_JIS"
    assert asset_text_encoding(normalized) is None
    assert asset_text_encoding(unknown) is None
    assert asset_text_encoding(JSAsset(url=f"{ORIGIN}/b.js")) is None


# ------------------------------------------------------------------ collection


def _scope() -> ScopePolicy:
    return ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE))


class _Client:
    def __init__(self, response: _Response) -> None:
        self.response = response

    async def get(self, url: str) -> _Response:
        return self.response


async def test_script_references_carry_the_element_and_document_encoding() -> None:
    document = (
        '<html><head><meta charset="euc-kr"><title>\uc0c1\ud488</title>'
        '<script src="/classic.js"></script>'
        '<script src="/sjis.js" charset="shift_jis"></script>'
        '<script src="/utf8.js" charset="utf-8"></script>'
        '<script type="module" src="/module.js" charset="shift_jis"></script>'
        '<link rel="preload" as="script" href="/preload.js">'
        '<link rel="modulepreload" href="/modulepreload.js">'
        "</head></html>"
    ).encode("cp949")
    collector = StaticCollector(CrawlerConfig())
    collector._client = _Client(_Response(document, "text/html", f"{ORIGIN}/index.html"))

    refs = {ref.url: ref for ref in [r async for r in collector.collect(f"{ORIGIN}/", _scope())]}

    assert (refs[f"{ORIGIN}/classic.js"].script_encoding, refs[f"{ORIGIN}/classic.js"].module_script) == ("EUC-KR", False)
    assert refs[f"{ORIGIN}/sjis.js"].script_encoding == "Shift_JIS"
    assert refs[f"{ORIGIN}/utf8.js"].script_encoding is None
    assert (refs[f"{ORIGIN}/module.js"].script_encoding, refs[f"{ORIGIN}/module.js"].module_script) == (None, True)
    assert refs[f"{ORIGIN}/preload.js"].script_encoding == "EUC-KR"
    assert refs[f"{ORIGIN}/modulepreload.js"].script_encoding is None


async def test_a_utf8_document_leaves_its_references_unchanged() -> None:
    document = b'<html><head><meta charset="utf-8"><script src="/a.js"></script></head></html>'
    collector = StaticCollector(CrawlerConfig())
    collector._client = _Client(_Response(document, "text/html", f"{ORIGIN}/index.html"))

    refs = [r async for r in collector.collect(f"{ORIGIN}/", _scope())]

    assert [(ref.script_encoding, ref.module_script) for ref in refs] == [(None, False)]
    assert static_module._serialize_reference(refs[0]) == {
        "url": f"{ORIGIN}/a.js",
        "initiator": f"{ORIGIN}/index.html",
        "load_context": f"{ORIGIN}/index.html",
    }


def test_script_tag_collection_applies_the_document_encoding() -> None:
    soup = BeautifulSoup('<script src="/a.js"></script><script type="Module" src="/m.js"></script>', "lxml")

    async def collect() -> list[JSReference]:
        collector = StaticCollector(CrawlerConfig())
        return [
            ref
            async for ref in collector._collect_script_tags(
                soup, f"{ORIGIN}/", _scope(), document_encoding="windows-1252"
            )
        ]

    import asyncio

    refs = asyncio.run(collect())
    assert [(ref.script_encoding, ref.module_script) for ref in refs] == [
        ("windows-1252", False),
        (None, True),
    ]


def test_reference_encoding_survives_a_resume_round_trip() -> None:
    ref = JSReference(url=f"{ORIGIN}/a.js", script_encoding="Shift_JIS")
    module = JSReference(url=f"{ORIGIN}/m.js", module_script=True)
    forged = {"url": f"{ORIGIN}/f.js", "script_encoding": "rot13", "module_script": "yes"}

    restored = static_module._deserialize_reference(static_module._serialize_reference(ref))
    restored_module = static_module._deserialize_reference(static_module._serialize_reference(module))
    restored_forged = static_module._deserialize_reference(forged)

    assert restored is not None and restored.script_encoding == "Shift_JIS"
    assert restored_module is not None and restored_module.module_script is True
    assert restored_forged is not None
    assert (restored_forged.script_encoding, restored_forged.module_script) == (None, False)


# ------------------------------------------------------------------ download and later stages


def _config(tmp_path: Any, name: str) -> Config:
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=name,
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"use_headless": False, "rate_limit": 0, "max_retries": 0},
        parser={"beautify": False},
        performance={"execution": "legacy", "workers": 1},
    )


async def test_download_resolves_the_script_encoding_and_persists_it(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner = Orchestrator(_config(tmp_path, "charset-download"))
    owner._seed_urls = [f"{ORIGIN}/"]
    codec, text, _url, _route = LEGACY_SCRIPTS["Shift_JIS"]
    content_types = {
        "/declared.js": "application/javascript; charset=euc-kr",
        "/inherited.js": "application/javascript",
        "/module.js": "application/javascript; charset=euc-kr",
        "/utf8.js": "application/javascript; charset=utf-8",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        # One distinct body per URL: identical bodies would be de-duplicated by content.
        return httpx.Response(
            200,
            headers={"content-type": content_types[request.url.path]},
            content=(text + "//" + request.url.path).encode(codec),
            request=request,
        )

    monkeypatch.setattr(
        orchestrator_module,
        "build_pinned_transport",
        lambda **_kwargs: httpx.MockTransport(handler),
    )
    monkeypatch.setattr(orchestrator_module, "is_url_safe", lambda *_a, **_k: (True, "OK"))

    async def no_wait(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(owner.rate_limiter, "acquire", no_wait)
    refs = [
        JSReference(url=f"{ORIGIN}/declared.js", script_encoding="Shift_JIS"),
        JSReference(url=f"{ORIGIN}/inherited.js", script_encoding="Shift_JIS"),
        JSReference(url=f"{ORIGIN}/module.js", script_encoding=None, module_script=True),
        JSReference(url=f"{ORIGIN}/utf8.js", script_encoding="Shift_JIS"),
    ]

    assets = await owner._stage_download(refs)

    by_path = {asset.url.rsplit("/", 1)[-1]: asset for asset in assets}
    assert by_path["declared.js"].script_encoding == "EUC-KR"
    assert by_path["inherited.js"].script_encoding == "Shift_JIS"
    assert by_path["module.js"].script_encoding is None
    assert by_path["utf8.js"].script_encoding is None
    assert decode_js_bytes(
        by_path["inherited.js"].content,
        encoding=asset_text_encoding(by_path["inherited.js"]),
    ) == text + "//" + "/inherited.js"
    assert owner._artifact_store is not None
    restored = await owner._artifact_store.get_asset_meta(by_path["inherited.js"].content_hash)
    assert restored is not None and restored.script_encoding == "Shift_JIS"


async def test_captured_bodies_honor_the_http_charset(tmp_path: Any) -> None:
    owner = Orchestrator(_config(tmp_path, "charset-captured"))
    codec, text, _url, _route = LEGACY_SCRIPTS["gb18030"]
    captured = JSReference(
        url=f"{ORIGIN}/c.js",
        method=LoadMethod.NETWORK_CAPTURE,
        headers={"Content-Type": "text/javascript; charset=GB18030"},
        captured_content=text.encode(codec),
    )

    asset = await owner._build_captured_asset(captured)

    assert asset.script_encoding == "gb18030"
    assert decode_js_bytes(asset.content, encoding=asset_text_encoding(asset)) == text


def test_an_html_body_the_sanitizer_rewrites_is_utf8(tmp_path: Any) -> None:
    owner = Orchestrator(_config(tmp_path, "charset-sanitizer"))
    page ='<html><body><a href="/logout">caf\u00e9</a></body></html>'.encode("cp1252")
    sanitized, rewritten = owner._sanitized_received_body(page, "text/html")
    unchanged, untouched = owner._sanitized_received_body(b"var a = 1;", "text/html")

    assert rewritten is True and sanitized != page
    assert untouched is False and unchanged == b"var a = 1;"
    ref = JSReference(url=f"{ORIGIN}/x.js", script_encoding="windows-1252")
    headers = {"content-type": "text/html; charset=windows-1252"}
    assert Orchestrator._received_script_encoding(ref, headers, rewritten=True) is None
    assert Orchestrator._received_script_encoding(ref, headers, rewritten=False) == "windows-1252"


@pytest.mark.parametrize("encoding", sorted(LEGACY_SCRIPTS))
def test_remote_normalization_writes_the_declared_text_as_utf8(encoding: str) -> None:
    codec, text, _url, _route = LEGACY_SCRIPTS[encoding]
    raw = text.encode(codec)
    asset = JSAsset(
        url=f"{ORIGIN}/n.js",
        content=raw,
        size=len(raw),
        content_hash=hashlib.sha256(raw).hexdigest(),
        script_encoding=encoding,
    )
    normalization.initialize_normalization_worker(False, 0, None)

    result = normalization.normalize_asset_task(normalization._request(0, asset, None, "remote"))

    assert result.failure_code is None and result.content is not None
    assert result.content == text.encode("utf-8")
    normalized = asset.model_copy(
        update={"content": result.content, "normalized_hash": result.normalized_hash}
    )
    assert decode_js_bytes(normalized.content, encoding=asset_text_encoding(normalized)) == text


def test_remote_parse_requests_carry_the_raw_body_encoding() -> None:
    raw = JSAsset(
        url=f"{ORIGIN}/p.js", content=b"x", content_hash="a" * 64, script_encoding="EUC-KR",
    )
    normalized = raw.model_copy(update={"normalized_hash": "b" * 64})

    assert remote_asset_parse._request(0, raw).text_encoding == "EUC-KR"
    assert remote_asset_parse._request(0, normalized).text_encoding is None
    assert remote_asset_parse._request(0, raw, restore=True).text_encoding is None
