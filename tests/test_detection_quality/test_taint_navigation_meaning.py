"""Retain navigation flow while separating it from a demonstrated injection risk."""

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Severity


def flows(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    ctx = AnalysisContext(file_url="nav.js", file_hash="source", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return [row for row in engine.analyze(build_ir(parsed.ast, ctx.file_url, ctx.file_hash), ctx)
            if row.value_type == "taint_flow"]


@pytest.mark.parametrize("source", [
    "top.location=self.location;",
    "top.location.href=self.location.href;",
    "window.location=location.href;",
    "window.location.href=globalThis.location.href;",
    'top.location=self["location"]["href"];',
    "top.location=document.location;",
    "location.assign(window.location.href);",
    "location.replace(location.href);",
])
def test_current_document_navigation_is_information_with_flow_retained(source):
    rows = flows(source)
    assert len(rows) == 1
    row = rows[0]
    assert row.severity == Severity.INFO
    assert row.metadata["navigation_target"] == "current_document_url"
    assert row.metadata["security_impact"] == "not_established"
    assert row.meaning.kind == "data_flow"
    assert "dataflow_navigation" in row.tags and "dataflow_xss" not in row.tags


@pytest.mark.parametrize("source", [
    "location.href=location.hash.slice(1);",
    "location.replace(location.search);",
    "top.location=self.location.href.slice(1);",
    "top.location=parent.location.href;",
    "const self={location:location.hash};top.location=self.location;",
    "function move(self){top.location=self.location}move({location:location.hash});",
])
def test_components_transformations_and_shadowed_hosts_are_not_current_url_proofs(source):
    rows = flows(source)
    assert rows and all(row.severity == Severity.HIGH for row in rows)
    assert all(row.metadata.get("navigation_target") != "current_document_url" for row in rows)
    assert all("dataflow_navigation" in row.tags for row in rows)


def test_current_url_can_still_be_unsafe_as_html():
    row = flows("el.innerHTML=location.href;")[0]
    assert row.severity == Severity.HIGH
    assert "dataflow_xss" in row.tags
    assert "dataflow_navigation" not in row.tags
