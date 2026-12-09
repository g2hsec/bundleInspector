import base64
import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.fp_annotate import annotate_false_positives
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.models import Report


def _encode(value):
    return base64.b64encode(value.encode()).decode()


def _inspect(source, *, min_confidence="low", **settings):
    config = Config(rules={"base64_rescan": settings, "min_confidence": min_confidence})
    analyzer = _build_analyzer(config)
    ctx = AnalysisContext(
        "file:///build/app.js", hashlib.sha256(source.encode()).hexdigest(), source
    )
    parsed = analyzer.parser.parse(source)
    ir = analyzer.ir_builder.build(parsed.ast, ctx.file_url, ctx.file_hash)
    findings = analyzer.analyze_prebuilt_ir(ir, ctx)
    annotate_false_positives(Report(findings=findings))
    return findings, ctx.metadata.get("analysis_incomplete", [])


def test_data_carriers_preserve_parent_location_and_do_not_export_plaintext():
    token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
    cfg = _encode(json.dumps({"apiBase": "https://cfg.example.com/api", "token": token}))
    code = _encode('fetch("/api/example",{method:"POST"});')
    raw = f'const cfg="{cfg}";\nconst script="{code}";'
    found, _ = _inspect(raw)
    assert token not in "".join(f.model_dump_json() for f in found)
    items = [f for f in found if "decoded-base64" in f.tags]
    secret = next(f for f in items if f.value_type == "github_pat")
    assert secret.extracted_value.startswith("[encoded credential ")
    assert cfg not in secret.model_dump_json()
    assert secret.confidence.value == "medium"
    assert "decoded_snippet" not in secret.metadata["decoded_payload"]
    endpoint = next(f for f in items if f.value_type == "api_endpoint")
    assert (endpoint.extracted_value, endpoint.metadata["method"]) == ("/api/example", "POST")
    assert endpoint.evidence.file_url == "file:///build/app.js"
    assert endpoint.evidence.line == 2 and not endpoint.evidence.snippet
    assert endpoint.metadata["decoded_payload"]["decoded_snippet"] == "/api/example"
    assert any(f.extracted_value == "https://cfg.example.com/api" for f in items)


def test_parent_and_child_threshold_counts_share_a_single_note():
    code = _encode('const DEBUG=true; debugger; fetch("/api/reference");')
    raw = f'const blob="{code}";'
    rows, events = _inspect(raw, min_confidence="high")
    assert not any("decoded_payload" in f.metadata for f in rows)
    (note,) = [e for e in events if e.get("reason") == "confidence_threshold_filtered"]
    # One debug finding was below threshold in the child engine. The other was lowered
    # while projecting its evidence back to the encoded source.
    assert note["min_confidence"] == "high" and note["filtered_by_rule"]["debug-detector"] == 2
    assert note["filtered_by_lane"].get("lane_c", 0) > 0
    assert "lane_a" not in note["filtered_by_lane"]
    for key in ("filtered_by_lane", "filtered_by_category", "filtered_by_rule"):
        assert sum(note[key].values()) == note["filtered_count"]
    assert code not in json.dumps(note)


def test_depth_limits_mime_and_decoder_precedence():
    url = "https://docs.example.com/docs"
    once = _encode(url)
    triple = _encode(_encode(once))
    source = (
        f'let a=atob("{once}"); let b="{once}";\n'
        f'let c="{triple}"; let svg="data:image/svg+xml;base64,{once}";'
    )
    found, events = _inspect(source)
    assert not [f for f in found if f.evidence.line == 1 and "decoded-base64" in f.tags]
    assert any(
        e.get("reason") == "base64_rescan_depth_limit" and e["affected_count"] == 1 for e in events
    )
    found, _ = _inspect(
        f'const c="data:application/javascript;base64,{_encode("var x=1;")}";', enabled=False
    )
    assert not any("decoded-base64" in f.tags for f in found)


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        ({"max_candidates_per_asset": 0}, "base64_rescan_candidate_cap"),
        ({"max_literal_bytes": 12}, "base64_rescan_literal_too_large"),
        ({"max_decoded_bytes_per_asset": 2}, "base64_rescan_decoded_bytes_cap"),
        ({"max_code_payloads_per_asset": 0}, "base64_rescan_code_payload_cap"),
    ],
)
def test_budget_losses_are_counted_and_projected_without_payloads(settings, reason):
    from bundleInspector.reporter.public_view import PublicReportProjector
    from bundleInspector.storage.models import CompletenessIssue

    encoded = _encode('fetch("/api/manual");')
    found, events = _inspect(f'const a="{encoded}";', **settings)
    assert not any("decoded_payload" in f.metadata for f in found)
    (event,) = [e for e in events if e.get("component") == "base64_rescan"]
    assert event["reason"] == reason and event["affected_count"] == 1 and event["partial_results"]
    issue = CompletenessIssue(
        code="rule_analysis_incomplete",
        stage="analyze",
        message=encoded,
        details={**event, "source": encoded},
    )
    view = PublicReportProjector._public_issue_payload(issue)
    assert view["details"]["reason"] == reason and encoded not in json.dumps(view)


def test_html_creates_no_request_or_fuzzing_output_for_a_decoded_string_clue():
    from bundleInspector.core.finding_semantics import is_replayable_http_finding
    from bundleInspector.reporter.wordlist_reporter import generate_wordlists

    private = "local-preview-canary"
    code = _encode(f'fetch("/api/notes?token={private}");')
    rows, _ = _inspect(f'const cfg="{code}";')
    children = [f for f in rows if "decoded_payload" in f.metadata]
    assert children and private not in "".join(f.model_dump_json() for f in children)
    assert not any(is_replayable_http_finding(f) for f in children)
    assert not any(v.strip() for v in generate_wordlists(Report(findings=children)).values())
