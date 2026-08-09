"""Semantic route-enum parity for ordinary TypeScript compiler output."""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Confidence, Finding


def _analyze_with_context(
    source: str,
) -> tuple[list[Finding], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "semantic-compiled-enum.js", "semantic-enum-hash")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    context = AnalysisContext(
        file_url="semantic-compiled-enum.js",
        file_hash="semantic-enum-hash",
        source_content=source,
    )
    return engine.analyze(ir, context), context


def _analyze(source: str) -> list[Finding]:
    return _analyze_with_context(source)[0]


def _compiled_routes(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.value_type == "client_route"
        and finding.metadata.get("framework") == "transpiled-enum"
        and finding.metadata.get("kind") == "route_enum"
    ]


def _named_catalog_values(findings: list[Finding], name: str) -> set[str]:
    return {
        finding.extracted_value
        for finding in findings
        if finding.value_type == "client_route"
        and finding.metadata.get("declaration_name") == name
        and finding.metadata.get("kind") in {"route_catalog", "route_enum"}
    }


def _standard_enum(name: str, entries: list[tuple[str, str]]) -> str:
    writes = "".join(f'{name}["{member}"]="{value}";' for member, value in entries)
    return f"var {name};(function({name}){{{writes}}})({name}||({name}={{}}));"


@pytest.mark.parametrize(
    "name",
    [
        "Pages",
        "PATHS",
        "AppNavigation",
        "client_nav_routes",
    ],
)
def test_named_tsc_semantic_route_enums_are_recovered(name: str) -> None:
    findings = _analyze(
        _standard_enum(
            name,
            [
                ("Admin", "/admin"),
                ("Settings", "/settings"),
            ],
        )
    )
    routes = _compiled_routes(findings)

    assert {finding.extracted_value for finding in routes} == {
        "/admin",
        "/settings",
    }
    assert {finding.metadata.get("declaration_name") for finding in routes} == {name}
    assert {finding.confidence for finding in routes} == {Confidence.MEDIUM}


def test_exported_named_tsc_semantic_route_enum_is_recovered() -> None:
    source = (
        "export var Pages;"
        '(function(Pages){Pages["Admin"]="/admin";'
        'Pages["Settings"]="/settings";})(Pages||(Pages={}));'
    )

    assert {finding.extracted_value for finding in _compiled_routes(_analyze(source))} == {
        "/admin",
        "/settings",
    }


@pytest.mark.parametrize(
    "source",
    [
        (
            "var PATHS;"
            '(0,function(PATHS){PATHS["Admin"]="/admin";'
            'PATHS["Settings"]="/settings";})(PATHS||(PATHS={}));'
        ),
        (
            "const Pages=(function(value){"
            'value.Admin="/admin";value.Settings="/settings";return value;'
            "})({});"
        ),
        ('const PATHS=(value=>(value.Admin="/admin",value.Settings="/settings",value))({});'),
        (
            "var Pages=((value)=>{"
            'value.Admin="/admin";value.Settings="/settings";return value;'
            "})(Pages||{});"
        ),
        (
            "class Registry {"
            "static AppNavigation=(function(value){"
            'value.Admin="/admin";value.Settings="/settings";return value;'
            "})({});"
            "}"
        ),
    ],
)
def test_supported_compiler_wrappers_inherit_semantic_route_name(
    source: str,
) -> None:
    assert {finding.extracted_value for finding in _compiled_routes(_analyze(source))} == {
        "/admin",
        "/settings",
    }


def test_named_tsc_enum_uses_only_the_last_effective_member_value() -> None:
    source = (
        "var Pages;"
        '(function(Pages){Pages["Admin"]="/stale";'
        'Pages["Admin"]="/final";Pages["Settings"]="/settings";'
        "})(Pages||(Pages={}));"
    )

    assert {finding.extracted_value for finding in _compiled_routes(_analyze(source))} == {
        "/final",
        "/settings",
    }


def test_post_wrapper_member_write_replaces_the_compiled_value() -> None:
    source = (
        _standard_enum(
            "Pages",
            [("Admin", "/stale"), ("Settings", "/settings")],
        )
        + 'Pages.Admin="/final";'
    )

    assert _named_catalog_values(_analyze(source), "Pages") == {
        "/final",
        "/settings",
    }


def test_post_wrapper_delete_removes_the_compiled_member() -> None:
    source = (
        _standard_enum(
            "Pages",
            [("Admin", "/stale"), ("Settings", "/settings")],
        )
        + "delete Pages.Admin;"
    )

    assert _named_catalog_values(_analyze(source), "Pages") == {"/settings"}


def test_post_wrapper_whole_reassignment_replaces_all_compiled_members() -> None:
    source = (
        _standard_enum(
            "Pages",
            [("Admin", "/stale"), ("Settings", "/stale-settings")],
        )
        + 'Pages={Admin:"/final",Billing:"/billing"};'
    )

    assert _named_catalog_values(_analyze(source), "Pages") == {
        "/billing",
        "/final",
    }


def test_post_wrapper_dynamic_write_abstains_with_incompleteness() -> None:
    source = (
        _standard_enum(
            "Pages",
            [("Admin", "/stale"), ("Settings", "/settings")],
        )
        + 'Pages[dynamicKey]="/dynamic";'
    )
    findings, context = _analyze_with_context(source)

    assert _named_catalog_values(findings, "Pages") == set()
    reasons = {
        event.get("reason")
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    }
    assert "route_catalog_dynamic_mutation" in reasons


@pytest.mark.parametrize(
    ("name", "entries"),
    [
        ("Status", [("Admin", "/admin"), ("Settings", "/settings")]),
        ("Pages", [("Only", "/single-incidental")]),
        ("Pages", [("Admin", "/admin"), ("Ready", "ready")]),
        (
            "PATHS",
            [
                ("Logo", "/assets/logo.svg"),
                ("Font", "/assets/app.woff2"),
            ],
        ),
        (
            "AppNavigation",
            [
                ("Json", "application/json"),
                ("Color", "#fff"),
            ],
        ),
    ],
)
def test_named_non_route_compiler_enums_remain_silent(
    name: str,
    entries: list[tuple[str, str]],
) -> None:
    assert _compiled_routes(_analyze(_standard_enum(name, entries))) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            "var Pages;"
            '(function(Pages){console.log(Pages);Pages["Admin"]="/admin";'
            'Pages["Settings"]="/settings";})(Pages||(Pages={}));'
        ),
        (
            "const Pages=(function(value){"
            'value.Admin="/admin";value.Settings="/settings";return other;'
            "})({});"
        ),
    ],
)
def test_non_compiler_or_wrong_return_semantic_iifes_remain_silent(
    source: str,
) -> None:
    assert _compiled_routes(_analyze(source)) == []


def test_dynamic_named_tsc_enum_abstains_with_incompleteness() -> None:
    source = (
        "var Pages;"
        '(function(Pages){Pages["Admin"]="/admin";'
        'Pages[dynamicKey]="/dynamic";Pages["Settings"]="/settings";'
        "})(Pages||(Pages={}));"
    )
    findings, context = _analyze_with_context(source)

    assert _compiled_routes(findings) == []
    reasons = {
        event.get("reason")
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    }
    assert "route_catalog_dynamic_mutation" in reasons
