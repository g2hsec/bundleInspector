"""WP-L L-04: display labels for the taint source kinds cookie / referrer / window_name / history_state.

The kinds were added by the taint detector (TNT-03 / TNT-07); the report explanation and both
dashboard locales now name them instead of falling back to the raw kind id. Existing labels and
ids are unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import bundleInspector.reporter.dashboard as dashboard_package
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.explain import BUILTIN_FLOW_SOURCE_KINDS, flow_steps
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.taint import _SOURCE_SEVERITY, TaintFlowDetector
from bundleInspector.storage.models import Finding

_NEW_KINDS = {
    "cookie": "Cookie (document.cookie)",
    "referrer": "Referrer URL (document.referrer)",
    "window_name": "Window name (window.name)",
    "history_state": "History state (history.state)",
}
# Labels that existed before this change, pinned so the addition cannot alter them.
_EXISTING_LABELS = {
    "filereader": "Uploaded file (FileReader)",
    "ajax_response": "Server response (AJAX/fetch)",
    "server_response": "Server response",
    "dom_input": "DOM input field",
    "location": "URL / location",
    "url": "URL / location",
    "postmessage": "postMessage data",
    "storage": "localStorage / cookie",
}
_LOCALES = Path(dashboard_package.__file__).resolve().parent / "locales"


def _messages(locale: str) -> dict[str, str]:
    catalog = json.loads((_LOCALES / f"{locale}.json").read_text(encoding="utf-8"))
    messages = catalog["messages"]
    assert isinstance(messages, dict)
    return messages


def _flow_finding(source: str) -> Finding:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "wpl-labels.js", "wpl-labels-hash")
    context = AnalysisContext(
        file_url="wpl-labels.js",
        file_hash="wpl-labels-hash",
        source_content=source,
    )
    detector = TaintFlowDetector()
    results = list(detector.match(ir, context))
    assert len(results) == 1
    return detector.to_finding(results[0], context)


@pytest.mark.parametrize(("kind", "label"), sorted(_NEW_KINDS.items()))
def test_new_source_kinds_have_a_label_and_a_locale_key(kind: str, label: str) -> None:
    finding = Finding.model_construct(
        value_type="taint_flow",
        metadata={"source_kind": kind, "source_line": 3, "sink": "innerhtml=", "sink_line": 4},
    )

    source_step = flow_steps(finding)[0]

    assert source_step == {
        "kind": "source",
        "label": label,
        "line": 3,
        "label_key": f"flow.source.{kind}",
    }
    assert kind in BUILTIN_FLOW_SOURCE_KINDS
    # the kind is one the taint detector really emits
    assert kind in _SOURCE_SEVERITY


@pytest.mark.parametrize("locale", ["en", "ko"])
def test_both_locales_translate_every_builtin_source_kind(locale: str) -> None:
    messages = _messages(locale)

    for kind in BUILTIN_FLOW_SOURCE_KINDS:
        text = messages.get(f"flow.source.{kind}")
        assert isinstance(text, str) and text.strip(), (locale, kind)
    for kind in _NEW_KINDS:
        # each new label names the browser API it stands for
        api = {
            "cookie": "document.cookie",
            "referrer": "document.referrer",
            "window_name": "window.name",
            "history_state": "history.state",
        }[kind]
        assert api in messages[f"flow.source.{kind}"]


def test_english_locale_matches_the_report_labels() -> None:
    messages = _messages("en")

    for kind, label in {**_EXISTING_LABELS, **_NEW_KINDS}.items():
        assert messages[f"flow.source.{kind}"] == label


def test_existing_labels_and_ids_are_unchanged() -> None:
    for kind, label in _EXISTING_LABELS.items():
        finding = Finding.model_construct(
            value_type="taint_flow",
            metadata={"source_kind": kind, "sink": "innerhtml="},
        )
        step = flow_steps(finding)[0]
        assert (step["label"], step["label_key"]) == (label, f"flow.source.{kind}")
    assert set(_EXISTING_LABELS) | set(_NEW_KINDS) == set(BUILTIN_FLOW_SOURCE_KINDS)


def test_unknown_kind_still_degrades_to_its_readable_id() -> None:
    finding = Finding.model_construct(
        value_type="taint_flow",
        metadata={"source_kind": "browser_storage", "sink": "innerhtml="},
    )

    step = flow_steps(finding)[0]

    assert step["label"] == "browser storage"
    assert "label_key" not in step


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ('document.getElementById("o").innerHTML=document.cookie;', "cookie"),
        ('document.getElementById("o").innerHTML=document.referrer;', "referrer"),
        ('document.getElementById("o").innerHTML=window.name;', "window_name"),
        ('document.getElementById("o").innerHTML=history.state;', "history_state"),
    ],
)
def test_detected_flows_use_the_new_labels_end_to_end(source: str, kind: str) -> None:
    finding = _flow_finding(source)

    assert finding.metadata["source_kind"] == kind
    step = flow_steps(finding)[0]
    assert step["label"] == _NEW_KINDS[kind]
    assert step["label_key"] == f"flow.source.{kind}"
