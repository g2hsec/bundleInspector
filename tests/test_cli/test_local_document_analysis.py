import base64
import json

import pytest
from click.testing import CliRunner

from bundleInspector import cli


def _absolute(finding):
    """README §4.2 (C1): a request's URL lives in `request_reconstruction.url`, others in `url_resolution`."""
    metadata = finding["metadata"]
    container = (metadata.get("request_reconstruction") or {}).get("url") or metadata.get("url_resolution") or {}
    return container.get("absolute", [])


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
def test_local_urls_and_encoded_evidence_reach_cli_output(tmp_path, execution):
    source = tmp_path / "docs.js"
    encoded = base64.b64encode(b"https://cfg.example.com/api").decode()
    source.write_text(
        f'const root = location.origin + "/help";\nfetch("./next");\nconst text="{encoded}";',
        encoding="utf-8",
    )
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "cache_dir": str(tmp_path / "cache"),
                "temp_dir": str(tmp_path / "temp"),
                "performance": {"execution": execution},
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "report.json"
    args = [
        "analyze",
        str(source),
        "--config",
        str(config),
        "--base-url",
        "https://example.test/guide/",
        "--quiet",
        "--no-banner",
        "--format",
        "json",
        "--output",
        str(out),
    ]
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, (result.output, result.exception)
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert {
        u["url"]
        for f in findings
        for u in _absolute(f)
    } == {
        "https://example.test/help",
        "https://example.test/guide/next",
    }
    assert any(
        f["extracted_value"] == "https://cfg.example.com/api" and f["evidence"]["line"] == 3
        for f in findings
        if "decoded-base64" in f["tags"]
    )


def test_invalid_local_document_url_is_a_cli_option_error(tmp_path):
    source = tmp_path / "empty.js"
    source.write_text("const a = 1;", encoding="utf-8")
    result = CliRunner().invoke(cli.main, ["analyze", str(source), "--base-url", "file:///local"])
    assert result.exit_code == 2 and "--base-url" in result.output


def test_oversized_optional_ast_preserves_findings_and_coverage(tmp_path, monkeypatch):
    from bundleInspector.core.source_limits import AstStorageLimit
    from bundleInspector.storage.artifact_store import ArtifactStore

    async def beyond_cache_budget(self, ast, content_hash):
        raise AstStorageLimit()

    monkeypatch.setattr(ArtifactStore, "store_ast", beyond_cache_budget)
    source = tmp_path / "local.js"
    source.write_text('fetch("/api/manual");', encoding="utf-8")
    cfg = tmp_path / "local.json"
    cfg.write_text(json.dumps({"cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp")}),
                   encoding="utf-8")
    output = tmp_path / "result.json"
    result = CliRunner().invoke(cli.main, ["analyze", str(source), "--config", str(cfg), "--quiet",
                                           "--format", "json", "--output", str(output)])
    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["assets"][0]["parse_success"] and not report["assets"][0].get("ast_hash")
    assert any(f["extracted_value"] == "/api/manual" for f in report["findings"])
    note, = [i for i in report["completeness"]["issues"] if i["code"] == AstStorageLimit.code]
    assert note["details"]["coverage_preserved"] and report["completeness"]["is_complete"]


@pytest.mark.parametrize("base_url", ["https://app.example.com/", None])
def test_analyze_base_url_is_the_page_of_local_request_urls(tmp_path, base_url):
    """F02 §13.3: `analyze --base-url` concretizes request URLs; without it nothing is guessed."""
    source = tmp_path / "app.js"
    source.write_text('fetch("/api/x");\nfetch("v2/items");\nfetch("https://api.example.org/v1/y");',
                      encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp")}),
        encoding="utf-8",
    )
    out = tmp_path / "report.json"
    args = ["analyze", str(source), "--config", str(config), "--quiet", "--no-banner",
            "--format", "json", "--output", str(out)]
    if base_url:
        args += ["--base-url", base_url]
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, (result.output, result.exception)
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    absolute = {
        f["extracted_value"]: [
            (u["url"], u["basis"], u["confidence"])
            for u in _absolute(f)
        ]
        for f in findings
        if f["value_type"] == "api_endpoint" and _absolute(f)
    }
    if base_url is None:
        # Relative URLs are never guessed; an absolute literal is its own URL (F02 §14.1 example).
        assert absolute == {"https://api.example.org/v1/y": [("https://api.example.org/v1/y", "literal", "high")]}
        return
    assert absolute == {
        "/api/x": [("https://app.example.com/api/x", "user_base_url", "medium")],
        "v2/items": [("https://app.example.com/v2/items", "user_base_url", "medium")],
        "https://api.example.org/v1/y": [("https://api.example.org/v1/y", "literal", "high")],
    }
    assert {f["extracted_value"] for f in findings if f["value_type"] == "api_endpoint"} >= {
        "/api/x", "v2/items", "https://api.example.org/v1/y",
    }


def test_unpublished_request_sites_reach_the_report_completeness(tmp_path):
    """F02 §18: calls no lane could publish are counted in the report, not dropped silently."""
    source = tmp_path / "deep.js"
    concat = "+".join(['"x"'] * 2000)
    source.write_text(f'fetch("/api/normal");fetch({concat});fetch("/api/second");', encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp")}),
        encoding="utf-8",
    )
    out = tmp_path / "report.json"
    result = CliRunner().invoke(cli.main, [
        "analyze", str(source), "--config", str(config), "--quiet", "--no-banner",
        "--format", "json", "--output", str(out),
    ])
    assert result.exit_code == 0, (result.output, result.exception)
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["completeness"]["status"] == "partial"
    (issue,) = [
        issue for issue in report["completeness"]["issues"]
        if issue["code"] == "rule_analysis_incomplete"
        and issue["details"].get("reason") == "request_sites_unpublished"
    ]
    assert issue["details"]["component"] == "endpoint_detector"
    assert issue["details"]["phase"] == "request_site_recovery"
    assert issue["details"]["affected_count"] == 2
    assert len(issue["details"]["sample_locations"]) == 2
    assert {f["extracted_value"] for f in report["findings"]} >= {"/api/normal", "/api/second"}


def test_dashboard_shows_where_a_real_decoded_finding_came_from(tmp_path):
    """F04 §14: the dashboard locates a finding inside a data-only base64 literal."""
    payload = base64.b64encode(b'{"endpoint":"https://cfg.example.com/api/hidden/export","mode":"x"}').decode()
    source = tmp_path / "blob.js"
    source.write_text(f'const a = 1;\nconst blob = "{payload}";\n', encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"cache_dir": str(tmp_path / "cache"), "temp_dir": str(tmp_path / "temp")}),
        encoding="utf-8",
    )
    out = tmp_path / "report.html"
    result = CliRunner().invoke(cli.main, [
        "analyze", str(source), "--config", str(config), "--quiet", "--no-banner",
        "--format", "html", "--output", str(out),
    ])
    assert result.exit_code == 0, (result.output, result.exception)
    html = out.read_text(encoding="utf-8")

    def island(name):
        marker = f'<script id="{name}" type="application/json">'
        start = html.index(marker) + len(marker)
        return json.loads(html[start:html.index("</script>", start)])

    findings = island("bundleInspector-report-data")["findings"]
    decoded = [index for index, f in enumerate(findings) if "decoded-base64" in f["tags"]]
    (index,) = [i for i in decoded if findings[i]["extracted_value"] == "https://cfg.example.com/api/hidden/export"]
    detail = findings[index]["metadata"]["decoded_payload"]
    # The drawer's "Base64 source" location is the encoded literal in the original source.
    assert (detail["literal_line"], detail["literal_column"]) == (2, len("const blob = "))
    assert source.read_text(encoding="utf-8").splitlines()[1][detail["literal_column"]] == '"'
    # The drawer highlights snippet[match - snippet_start] (request.js highlightRange): the value.
    offset = detail["snippet_start"]
    highlighted = detail["decoded_snippet"][detail["match_start"] - offset:detail["match_end"] - offset]
    assert highlighted == findings[index]["extracted_value"]
    # The "Found in decoded text" filter is the tag facet.
    model = island("bundleInspector-dashboard-model")
    assert index in model["facets"]["tag"]["decoded-base64"]
