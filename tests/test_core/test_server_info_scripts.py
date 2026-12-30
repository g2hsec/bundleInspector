"""What scripts and open pages show: every script signature of the catalogue can be reached."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core import analysis_deadline
from bundleInspector.core.asset_analysis import analyze_asset_task, init_worker
from bundleInspector.core.orchestrator import BundleInspector, Orchestrator
from bundleInspector.core.server_info import script_facts
from bundleInspector.core.server_info.catalog import (
    SIGNATURE_FILES,
    load_catalog,
    read_catalog_files,
)
from bundleInspector.core.server_info.report import build_server_info
from bundleInspector.core.server_info.runtime_signals import (
    MAX_RUNTIME_SIGNALS,
    decode_runtime_signals,
)
from bundleInspector.core.server_info.script_facts import package_of, technology_summary
from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapSection
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.storage.models import JSAsset, LoadMethod
from tests.fixtures.server_info import SITE, SiteServer, new_state, observer_for, products

CATALOG = load_catalog()


def source_map(*sources: str, sections: Sequence[SourceMapInfo] = ()) -> SourceMapInfo:
    return SourceMapInfo(
        url=None, content=None, is_inline=True, sources=list(sources), sources_content=[None] * len(sources),
        mappings="", sections=[SourceMapSection(0, 0, nested) for nested in sections])


def finding(value_type: str, **metadata: str) -> Any:
    return SimpleNamespace(value_type=value_type, metadata=metadata, extracted_value="https://secret.example/token")


def summary_of(
    source: str, sourcemap: SourceMapInfo | None = None, findings: Sequence[Any] = (), *, partial: bool = False,
) -> dict[str, Any] | None:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "app.js", "hash")
    ir.partial = ir.partial or partial
    return technology_summary(source, ir, findings, sourcemap)


def script(url: str = f"{SITE}/app.js", page: str = f"{SITE}/", *, first_party: bool = True) -> JSAsset:
    return JSAsset(url=url, load_context=page, is_first_party=first_party, load_method=LoadMethod.SCRIPT_TAG)


def signatures_of(summary: dict[str, Any] | None, *assets: JSAsset) -> dict[str, set[str]]:
    """Signatures by origin after the observer has seen a script."""
    state = new_state()
    observer = observer_for(state)
    for asset in assets or (script(),):
        observer.observe_script(asset, summary)
    assert not state.incomplete
    report = build_server_info(state)
    return {} if report is None else {
        host.origin: {entry.signature_id for entry in host.evidence} for host in report.hosts}


# --- the catalogue and the reader agree --------------------------------------------------------------


def _examples() -> list[tuple[str, str, dict[str, list[str]]]]:
    rows = []
    for name in SIGNATURE_FILES:
        for entry in json.loads(read_catalog_files()[name])["signatures"]:
            if entry["field"].startswith("script:") and entry["field"] != "script:runtime":
                for example in entry["tests"]["positive"]:
                    fields = {entry["field"]: [example]} if isinstance(example, str) else example["fields"]
                    rows.append((entry["id"], entry["field"], fields))
    return rows


def _script_with(kind: str, value: str) -> tuple[str, SourceMapInfo | None, list[Any]]:
    """Source text, source map and findings that show one value of a script field."""
    if kind == "finding":
        marks = {mark: dict([pair]) for pair, mark in script_facts.ROUTE_MARKS.items()}
        return "x()", None, [finding("full_url", **marks[value]) if value in marks else finding(value)]
    if kind == "source_namespace":
        return "x()", source_map(f"webpack://{value}/./app/page.tsx"), []
    if kind == "source_package":
        name, _, version = value.partition(" ")
        path = f"node_modules/.pnpm/{name}@{version}/node_modules/{name}/index.js" if version else f"node_modules/{name}/a.js"
        return "x()", source_map(path), []
    name, _, rest = value.partition(" ")
    return {
        "global": f"window.{value}={{}}", "global_prefix": f"(self.{value}=self.{value}||[]).push([[1],{{}}])",
        "text": f"x({json.dumps(value)})", "host_suffix": f'fetch("https://project.{value}/rest/v1/items")',
        "version": f'window.{name}={{version:"{rest}",appDir:!0}}', "banner": f"/*! jQuery v{rest} | (c) OpenJS */\nx()",
    }[kind], None, []


@pytest.mark.parametrize(("identifier", "field", "fields"), [
    pytest.param(*row, id=f"{row[0]}-{number}") for number, row in enumerate(_examples())])
def test_every_script_signature_can_be_reached(identifier: str, field: str, fields: dict[str, list[str]]) -> None:
    sources, maps, findings = [], [], []
    for name, values in fields.items():
        for value in values:
            text, sourcemap, found = _script_with(name.partition(":")[2], value)
            sources.append(text)
            maps += [sourcemap] if sourcemap else []
            findings += found
    summary = summary_of("\n".join(sources), source_map(sections=maps) if maps else None, findings)
    assert identifier in signatures_of(summary)[f"{SITE}:443"]


def test_names_are_found_in_every_table_of_the_representation() -> None:
    for source in ("window.webpackJsonp=[]", 'window["webpackJsonp"]=[]', "var webpackJsonp=[]", "webpackJsonp.push(1)"):
        summary = summary_of(source)
        assert summary is not None and [signal["name"] for signal in summary["signals"]] == ["webpackJsonp"], source


def test_webpack_4_and_5() -> None:
    old = summary_of('(window["webpackJsonp"]=window["webpackJsonp"]||[]).push([[0],{1:function(){}}])')
    new = summary_of('(self["webpackChunkshop"]=self["webpackChunkshop"]||[]).push([[1],{1:()=>{}}])')
    assert old is not None and [signal["kind"] for signal in old["signals"]] == ["global"]
    assert new is not None and [(signal["kind"], signal["value"]) for signal in new["signals"]] == [("global_prefix", "shop")]
    assert "js.global.webpack5" in signatures_of(new)[f"{SITE}:443"]


def test_the_version_of_next() -> None:
    def version(source: str) -> str | None:
        summary = summary_of(source)
        found = [signal["value"] for signal in (summary or {"signals": []})["signals"] if signal["kind"] == "version"]
        return found[0] if found else None

    assert version('window.next={version:"15.3.1",appDir:!0}') == "15.3.1"
    assert version('let version="14.2.3";window.next={version,get router(){return r}}') == "14.2.3"
    assert version('var a="13.4.19";self.next={version:a}') == "13.4.19"
    assert version('var a="13.4.19";a="14.0.0";self.next={version:a}') is None
    assert version('list.next={version:"15.3.1"}') is None
    assert version("window.next={version:v}") is None


def test_packages_of_a_source_map() -> None:
    assert package_of("webpack://_N_E/./node_modules/react-dom/index.js") == ("react-dom", None)
    assert package_of("../node_modules/@scope/pkg/dist/a.js") == ("@scope/pkg", None)
    assert package_of("node_modules/a/node_modules/b/index.js") == ("b", None)
    assert package_of("node_modules/.pnpm/next@15.3.1_react@19.0.0/node_modules/next/dist/a.js") == ("next", "15.3.1")
    assert package_of("node_modules/.pnpm/@vue+shared@3.4.21/node_modules/@vue/shared/a.js") == ("@vue/shared", "3.4.21")
    assert package_of("src/app/page.tsx") is None
    long_path = "a/" * (512 * 1024) + "node_modules/vue/index.js"
    start = time.perf_counter()
    assert package_of(long_path) == ("vue", None)
    assert time.perf_counter() - start < 0.5
    summary = summary_of("x()", source_map("webpack://_N_E/a.js", sections=[source_map("node_modules/vue/index.js")]))
    assert summary is not None
    assert [(signal["kind"], signal["name"]) for signal in summary["signals"]] == [
        ("source_namespace", "_N_E"), ("source_package", "vue")]


def test_limits_are_reported() -> None:
    assert summary_of("x()") is None
    many = summary_of("x()", source_map(*(f"node_modules/p{number}/a.js" for number in range(400))))
    assert many is not None and many["truncated"] and len(many["signals"]) == script_facts.MAX_PACKAGES
    named = summary_of("window.__NUXT__={}", partial=True)
    assert named is not None and named["partial"] and not named["truncated"]


def test_no_value_leaves_a_script() -> None:
    source = 'fetch("https://project-x1.supabase.co/rest?apikey=SECRET123");var webpackJsonp=[];'
    summary = summary_of(source, None, [finding("sentry_dsn"), finding("generic_secret")])
    assert summary is not None
    text = json.dumps(summary)
    assert "SECRET123" not in text and "project-x1" not in text and "secret.example" not in text
    assert {signal["name"] for signal in summary["signals"]} == {"webpackJsonp", "sentry_dsn", "supabase.co"}


def test_scripts_speak_for_the_pages_that_load_them() -> None:
    summary = summary_of("window.__NUXT__={}")
    cdn = script("https://static.example.com/app.js")
    assert set(signatures_of(summary, cdn)) == {f"{SITE}:443"}
    assert set(signatures_of(summary, script("https://static.example.com/app.js", ""))) == {"https://static.example.com:443"}
    assert signatures_of(summary, script("https://cdn.other.test/app.js", first_party=False)) == {}


def test_scripts_name_no_server() -> None:
    state = new_state()
    observer_for(state).observe_script(script(), summary_of(
        "window.wpApiSettings={};window.__NEXT_DATA__={};window.g5_url='';window.g5_bbs_url='';", None,
        [finding("actuator_endpoint"), finding("phpinfo_endpoint")]))
    report = build_server_info(state)
    assert report is not None
    assert {name.partition("/")[0] for name in products(report)} <= {"client", "service"}
    rewrite = new_state()
    observer_for(rewrite).observe_script(script(), summary_of("x()", None, [finding("full_url", kind="next_rewrite")]))
    served = build_server_info(rewrite)
    assert served is not None and set(products(served)) == {"app/nextjs", "client/react"}


# --- the same result wherever a script is analysed --------------------------------------------------

SCRIPT = (
    "/*! jQuery v3.7.1 */(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[1],{}]);"
    'window.next={version:"15.3.1"};var d="https://o1.ingest.sentry.io/1";fetch("/api/items");')


def _asset() -> JSAsset:
    asset = script()
    asset.content = SCRIPT.encode()
    asset.compute_hash()
    return asset


def test_a_worker_reads_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    config = Config()
    init_worker(config)
    analyzer = Orchestrator(config)._analyzer
    analyzer.rule_engine.register_defaults()
    here = analyzer.analyze_asset_standalone(_asset(), None, None)
    *_, there = analyze_asset_task((0, _asset(), None, None, config))
    assert here.technology_summary == there.technology_summary and here.technology_summary["signals"]
    # A script that used up its time, or a fault of the reader, costs the summary and no finding.
    for error in (analysis_deadline.AnalysisDeadlineReached(), RuntimeError("broken")):
        def fail(*args: object, error: BaseException = error) -> None:
            raise error

        monkeypatch.setattr(script_facts, "technology_summary", fail)
        failed = analyzer.analyze_asset_standalone(_asset(), None, None)
        assert getattr(failed, "technology_summary", None) is None and len(failed) == len(here) > 0


@pytest.mark.parametrize("mode", ["serial", "isolated"])
def test_every_way_to_analyse_gives_the_same_evidence(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def evidence(name: str, config: Config) -> list[tuple[Any, ...]]:
        config.crawler.use_headless = False
        config.cache_dir, config.job_id = tmp_path / name, name
        report = asyncio.run(BundleInspector(config).scan([site.url]))
        assert report.server_info is not None
        return [(entry.signature_id, entry.value, entry.supports) for host in report.server_info.hosts
                for entry in host.evidence if entry.signature_id.startswith("js.")]

    with SiteServer() as site:
        expected = evidence("default", Config())
        assert expected
        if mode == "isolated":
            config = Config(performance={"execution": "isolated", "workers": 1})
        else:
            config = Config()
            start = Orchestrator.__init__

            def in_process(self: Orchestrator, *args: Any, **options: Any) -> None:
                start(self, *args, **options)
                analyze = self.rule_engine.analyze
                self.rule_engine.analyze = lambda ir, context: analyze(ir, context)  # type: ignore[method-assign]

            monkeypatch.setattr(Orchestrator, "__init__", in_process)
        assert evidence(mode, config) == expected


def test_a_large_script_is_read_quickly() -> None:
    unit = 'function f(a){return a.b("/api/v1/items",{method:"POST"})};window.x1=f;'
    source = unit * (5 * 1024 * 1024 // len(unit)) + "window.next={version:v};"
    ir = build_ir(parse_js(unit).ast, "app.js", "hash")

    def run() -> float:
        start = time.perf_counter()
        technology_summary(source, ir, [], None)
        return time.perf_counter() - start

    assert min(run() for _ in range(3)) < 1.0


# --- pages in the browser --------------------------------------------------------------------------


def test_the_answer_of_a_page_is_not_trusted() -> None:
    assert decode_runtime_signals([["React", "18.3.1"], ["dom:vue_app", "3.4.21"], ["webpackChunkshop", None]]) == [
        "React 18.3.1", "dom:vue_app 3.4.21", "webpackChunkshop"]
    for payload in (None, {}, "React", 5, [None], [["React"]], [["React", "1", "2"]], [[1, 2]], [["evil", "1.2"]]):
        assert decode_runtime_signals(payload) == []
    assert decode_runtime_signals([["React", "<script>"], ["next", "1" * 40], ["Vue", {"a": 1}]]) == ["React", "Vue", "next"]
    flood = [[f"webpackChunk{number}", None] for number in range(1000)]
    assert len(decode_runtime_signals(flood)) == MAX_RUNTIME_SIGNALS


def test_signals_of_a_page_are_evidence() -> None:
    state = new_state()
    observer = observer_for(state)
    observer.observe_runtime(f"{SITE}/x?token=1", ["dom:vue_app 3.4.21", "jQuery 3.7.1", "drupalSettings"])
    observer.observe_runtime("https://other.test/", ["React 18.3.1"])
    report = build_server_info(state)
    assert report is not None and len(report.hosts) == 1
    found = products(report)
    assert found["client/vue"].version.text == "3.4.21" and found["client/jquery"].version.text == "3.7.1"
    assert set(found) == {"client/vue", "client/jquery", "client/drupal"}
    assert "token" not in report.model_dump_json()
