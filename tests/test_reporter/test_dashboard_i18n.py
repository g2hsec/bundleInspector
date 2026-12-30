"""Pure contracts for the packaged dashboard localization foundation."""

from __future__ import annotations

import ast
import copy
import inspect
import json
import re
from importlib.resources import files
from types import ModuleType

import pytest
from pydantic import ValidationError

from bundleInspector.config import OutputConfig, normalize_output_locale
from bundleInspector.reporter import poc
from bundleInspector.reporter.dashboard_i18n import (
    DashboardCatalogError,
    build_i18n_contract,
    dashboard_js_message_keys,
    load_dashboard_catalogs,
    normalize_locale,
    resolve_locale,
    translate,
    validate_dashboard_catalogs,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.explain import BUILTIN_EXPLANATION_IDS, BUILTIN_FLOW_SOURCE_KINDS
from bundleInspector.rules import location_urls, request_reconstruction
from bundleInspector.storage.models import Report

_REPORT_RE = re.compile(
    r'<script id="bundleInspector-report-data" type="application/json">(.*?)</script>',
    re.DOTALL,
)
_MODEL_RE = re.compile(
    r'<script id="bundleInspector-dashboard-model" type="application/json">(.*?)</script>',
    re.DOTALL,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("en", "en"),
        ("EN-us", "en"),
        ("ko_KR", "ko"),
        ("auto", "auto"),
    ],
)
def test_config_and_reporter_locale_normalization_are_identical(raw: str, expected: str) -> None:
    assert normalize_output_locale(raw) == expected
    assert normalize_locale(raw) == expected
    assert OutputConfig(locale=raw).locale == expected


@pytest.mark.parametrize("raw", ["", "fr", "english", 7, None])
def test_invalid_configured_locale_is_rejected(raw: object) -> None:
    with pytest.raises((ValueError, ValidationError)):
        OutputConfig(locale=raw)  # type: ignore[arg-type]


def test_auto_and_unsupported_runtime_locale_fallback_are_deterministic() -> None:
    assert resolve_locale("auto", ("fr-FR", "ko-KR")) == "ko"
    assert resolve_locale("auto", ("fr-FR",)) == "en"
    assert resolve_locale("unsupported") == "en"
    assert resolve_locale(None) == "en"


def _documents(messages_en: dict, messages_ko: dict) -> dict[str, dict]:
    return {
        "en": {"schema": 1, "locale": "en", "messages": messages_en},
        "ko": {"schema": 1, "locale": "ko", "messages": messages_ko},
    }


def test_packaged_catalogs_have_key_placeholder_and_plural_parity() -> None:
    catalogs = load_dashboard_catalogs()

    assert set(catalogs) == {"en", "ko"}
    assert set(catalogs["en"]) == set(catalogs["ko"])
    assert set(catalogs["en"]) == set(dashboard_js_message_keys()) | {"kpi.candidate_occurrences"}
    assert set(catalogs["en"]["kpi.candidate_occurrences"]) == {"one", "other"}
    serialized = json.dumps(catalogs, ensure_ascii=False).lower()
    assert "<script" not in serialized
    assert "</script" not in serialized


def test_packaged_catalogs_cover_all_builtin_explanations_sources_and_titles() -> None:
    catalogs = load_dashboard_catalogs()
    explanation_keys = {
        f"finding.explanation.{explanation_id}.{field}"
        for explanation_id in BUILTIN_EXPLANATION_IDS
        for field in ("why", "impact", "fix")
    }
    title_keys = {
        f"finding.type.{explanation_id}" for explanation_id in BUILTIN_EXPLANATION_IDS
    }
    source_keys = {
        f"flow.source.{source_kind}" for source_kind in BUILTIN_FLOW_SOURCE_KINDS
    }
    expected = explanation_keys | title_keys | source_keys

    for locale in ("en", "ko"):
        assert expected <= set(catalogs[locale])
        assert all(catalogs[locale][key] for key in expected)


def _spelled_reasons(module: ModuleType) -> set[str]:
    """The reasons a module spells for a placeholder: `reason=...`, `"reason": ...`, `unknown(node, ...)`."""
    values: list[ast.expr] = []
    for node in ast.walk(ast.parse(inspect.getsource(module))):
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            values += [item.value for item in node.keywords if item.arg == "reason"]
            if name == "unknown":
                values += node.args[1:2]
            elif name == "Placeholder":
                values += node.args[2:3]
        elif isinstance(node, ast.Dict):
            keys = [getattr(key, "value", None) for key in node.keys]
            if "token" in keys and "reason" in keys:
                values.append(node.values[keys.index("reason")])
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "reason":
            values.append(node.value)
    found: set[str] = set()
    for value in values:
        for part in ast.walk(value):
            text = getattr(module, part.id, None) if isinstance(part, ast.Name) else getattr(part, "value", None)
            if isinstance(text, str):
                found.add(text)
    return found - {"reason"}  # `node.get("reason")` passes one on


def test_every_reason_of_a_placeholder_has_a_text() -> None:
    script = (files("bundleInspector.reporter.dashboard") / "assets/js/request.js").read_text("utf-8")
    body = script[script.index("function reasonLabel("):script.index("function readerKindLabel(")]
    labels = dict(re.findall(r'^      (\w+): msg\(\s*"(request\.reason\.\w+)"', body, re.MULTILINE))
    spelled = set().union(*map(_spelled_reasons, (request_reconstruction, location_urls, poc)))
    # `parameter_of:<function>#<index>` has a pattern of its own.
    assert spelled - set(labels) == {"parameter_of:", "#"}
    assert {"external_value", "location_condition", "rpc_action", "body_serialization"} <= spelled
    assert set(labels.values()) <= set(load_dashboard_catalogs()["ko"])


@pytest.mark.parametrize(
    "documents",
    [
        _documents({"used": "Hello {name}"}, {"used": "안녕하세요 {value}"}),
        _documents(
            {"used": {"one": "{count} item", "other": "items"}},
            {"used": {"one": "항목 {count}개", "other": "항목 {count}개"}},
        ),
        _documents({"used": "safe"}, {"used": "</script><script>alert(1)</script>"}),
        _documents({"used": "safe", "orphan": "unused"}, {"used": "안전", "orphan": "미사용"}),
    ],
    ids=["placeholder-parity", "plural-parity", "script-breakout", "unused-key"],
)
def test_catalog_validator_fails_closed(documents: dict[str, dict]) -> None:
    with pytest.raises(DashboardCatalogError):
        validate_dashboard_catalogs(
            documents,
            used_keys=frozenset({"used"}),
            unused_allowlist=frozenset(),
        )


def test_catalog_translation_falls_back_to_english_then_key() -> None:
    catalogs = {"en": {"greeting": "Hello {name}"}, "ko": {}}

    assert (
        translate("greeting", locale="ko", params={"name": "Ada"}, catalogs=catalogs) == "Hello Ada"
    )
    assert translate("missing", locale="ko", catalogs=catalogs) == "missing"
    assert translate("greeting", locale="ko", catalogs=catalogs) == "greeting"


def test_i18n_contract_is_isolated_and_contains_catalog_once() -> None:
    first = build_i18n_contract("ko-KR")
    first["catalogs"]["en"]["app.title"] = "mutated"
    second = build_i18n_contract("ko")

    assert second["schema"] == 1
    assert second["default_locale"] == "ko"
    assert second["supported_locales"] == ["en", "ko"]
    assert second["catalogs"]["en"]["app.title"] == "BundleInspector Dashboard"


def test_locale_changes_only_the_dashboard_model_island() -> None:
    report = Report()
    english = DashboardReporter(locale="en").generate(report)
    korean = DashboardReporter(locale="ko-KR").generate(report)
    english_report = _REPORT_RE.search(english)
    korean_report = _REPORT_RE.search(korean)
    english_model = _MODEL_RE.search(english)
    korean_model = _MODEL_RE.search(korean)

    assert english_report is not None and korean_report is not None
    english_report_data = json.loads(english_report.group(1))
    korean_report_data = json.loads(korean_report.group(1))
    english_binding = english_report_data.pop("dashboard_binding")
    korean_binding = korean_report_data.pop("dashboard_binding")
    assert english_report_data == korean_report_data
    assert english_binding["report_revision"] == korean_binding["report_revision"]
    assert english_binding["projection_revision"] != korean_binding["projection_revision"]
    assert english_model is not None and korean_model is not None
    english_model_data = json.loads(english_model.group(1))
    korean_model_data = json.loads(korean_model.group(1))
    assert english_model_data["i18n"]["default_locale"] == "en"
    assert korean_model_data["i18n"]["default_locale"] == "ko"
    assert "catalogs" in english_model_data["i18n"]
    assert "catalogs" in korean_model_data["i18n"]
    assert not {"en", "ko"} <= set(english_model_data["catalogs"])
    assert not {"en", "ko"} <= set(korean_model_data["catalogs"])


def test_validator_does_not_mutate_supplied_documents() -> None:
    documents = _documents({"used": "Hello"}, {"used": "안녕하세요"})
    before = copy.deepcopy(documents)

    validate_dashboard_catalogs(
        documents,
        used_keys=frozenset({"used"}),
        unused_allowlist=frozenset(),
    )

    assert documents == before


def test_request_view_messages_are_bilingual_and_registered() -> None:
    """F02 §15.6: the request, base URL, decoded-source and copy messages exist in both locales."""
    from importlib.resources import files

    catalogs = load_dashboard_catalogs()
    source = (files("bundleInspector.reporter.dashboard") / "assets" / "js" / "request.js").read_text(
        encoding="utf-8"
    )
    used = set(re.findall(r'msg\("([^"]+)"', source))
    assert {"request.heading", "request.copy", "base_url.heading"} <= used
    assert {"copy.done", "copy.failed", "copy.manual"} <= dashboard_js_message_keys()
    for key in used:
        assert key in catalogs["en"] and key in catalogs["ko"], key
        assert catalogs["en"][key] != catalogs["ko"][key] or key in {
            "request.confidence_axis", "request.axis.url", "request.url_option", "request.body_kind.json",
            "request.col.url", "request.query", "aria.request_rpc_action",
        }, key
    english = list(catalogs["en"])
    block = [key for key in english if key.startswith(("request.", "base_url.", "copy.", "decoded."))]
    start = english.index(block[0])
    assert english[start:start + len(block)] == block
    assert catalogs["en"]["request.count"] == {"one": "{count} request", "other": "{count} requests"}
    assert "drawer.replayable_poc" not in catalogs["en"]
