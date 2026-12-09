import base64
import json

import pytest
from click.testing import CliRunner

from bundleInspector import cli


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
        for u in f["metadata"].get("url_resolution", {}).get("absolute", [])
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
