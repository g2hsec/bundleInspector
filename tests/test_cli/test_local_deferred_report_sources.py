"""Stored-source lifetime through native isolated local report publication."""

import json

import httpx
import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.journal_command import JournalCommandReport
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.finding_store import FindingStore
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE


def _config(tmp_path, job, *, isolated=True):
    return Config(
        cache_dir=tmp_path / "cache", job_id=job,
        performance={"execution": "isolated" if isolated else "legacy"},
    )


def _sources(tmp_path):
    sources = []
    for index in range(2):
        path = tmp_path / f"source-{index}.js"
        path.write_text(
            f'const apiKey="{FAKE_STRIPE_LIVE}";fetch("/source-{index}");'
            f'\n//# sourceMappingURL=source-{index}.js.map', encoding="utf-8",
        )
        path.with_suffix(".js.map").write_text(json.dumps({
            "version": 3, "file": path.name, "names": [], "sources": [f"original-{index}.js"],
            "sourcesContent": [f'fetch("/original-{index}");'], "mappings": "AAAA",
        }), encoding="utf-8")
        sources.append(path)
    return sources


async def _run(paths, config, **kwargs):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config, **kwargs,
    )


def _signature(report):
    return sorted(
        (finding.rule_id, finding.extracted_value, finding.evidence.file_url,
         finding.evidence.line, finding.evidence.column, finding.evidence.original_line)
        for finding in report.findings
    )


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("local source fixture must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


async def test_local_raw_off_publication_preserves_original_findings(tmp_path):
    paths = _sources(tmp_path)
    raw = await _run(paths, _config(tmp_path, "raw"))
    config = _config(tmp_path, "deferred")
    deferred = await _run(paths, config, retain_asset_bodies=False)
    assert raw.completeness.is_complete and deferred.completeness.is_complete
    assert all(asset.content and asset.sourcemap_content for asset in raw.assets)
    assert all(asset.content == b"" and asset.sourcemap_content is None for asset in deferred.assets)
    assert _signature(raw) == _signature(deferred)
    for report in (raw, deferred):
        stored = await FindingStore(config.cache_dir / report.job_id).get_report(report.id)
        assert stored.source_redaction_authority is None
        assert stored.completeness.is_complete
        assert FAKE_STRIPE_LIVE in stored.model_dump_json()

    # Compare the same identities/configs so only the body-retention choice differs.
    comparable = deferred.model_copy(deep=True)
    sources = {asset.content_hash: asset for asset in raw.assets}
    for asset in comparable.assets:
        asset.content = sources[asset.content_hash].content
        asset.sourcemap_content = sources[asset.content_hash].sourcemap_content
    for reporter in (JSONReporter(), SARIFReporter(), DashboardReporter()):
        assert reporter.generate(deferred) == reporter.generate(comparable)


@pytest.mark.parametrize("isolated", [False, True])
async def test_custom_store_and_legacy_keep_full_report_bodies(tmp_path, monkeypatch, isolated):
    paths = _sources(tmp_path)
    original = FindingStore.store_report
    observed = []

    async def custom(store, report):
        observed.append(all(asset.content and asset.sourcemap_content for asset in report.assets))
        return await original(store, report)

    monkeypatch.setattr(FindingStore, "store_report", custom)
    report = await _run(paths, _config(tmp_path, "custom", isolated=isolated), retain_asset_bodies=False)
    assert report.completeness.is_complete
    assert observed == [True] and all(asset.content for asset in report.assets)


@pytest.mark.parametrize("raw,include_ast", [(False, True), (True, True), (False, False)])
def test_native_local_cli_selects_body_retention_from_output_policy(
    tmp_path, monkeypatch, raw, include_ast,
):
    path = tmp_path / "simple.js"
    path.write_text('fetch("/kept");', encoding="utf-8")
    config_path = tmp_path / "config.json"
    config = _config(tmp_path, "cli")
    config.output.format = "json"
    config.output.include_raw_content = raw
    config.output.include_ast = include_ast
    config_path.write_text(json.dumps(config.to_dict()), encoding="utf-8")
    original = cli._run_local_analysis
    reports = []

    async def capture(*args, **kwargs):
        report = await original(*args, **kwargs)
        reports.append(report)
        return report

    monkeypatch.setattr(cli, "_run_local_analysis", capture)
    output = tmp_path / "out.json"
    result = CliRunner().invoke(cli.main, [
        "analyze", str(path), "--config", str(config_path), "--quiet", "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    assert len(reports) == 1 and bool(reports[0].assets[0].content) is raw
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert ("content" in payload["assets"][0]) is raw


async def test_missing_prepared_generation_restores_projected_local_sources(tmp_path, monkeypatch):
    from bundleInspector.reporter import prepared_snapshot

    paths = _sources(tmp_path)
    paths[1].write_bytes(paths[0].read_bytes())
    monkeypatch.setattr(prepared_snapshot, "has_prepared_generation", lambda _report: False)
    report = await _run(paths, _config(tmp_path, "fallback"), retain_asset_bodies=False)
    assert report.completeness.is_complete
    assert len(report.assets) == 2
    assert len({asset.id for asset in report.assets}) == 2
    assert all(asset.content and asset.sourcemap_content for asset in report.assets)


@pytest.mark.parametrize("output_format", ["json", "sarif", "html"])
def test_cli_filtered_output_with_snapshot_miss_reads_sources_until_render_finishes(
    tmp_path, monkeypatch, output_format,
):
    from bundleInspector.reporter import prepared_snapshot
    from bundleInspector.reporter.source_session import report_source_reader
    from bundleInspector.storage.artifact_store import ArtifactStore

    path = tmp_path / "escaped.js"
    escaped = "".join(f"\\x{ord(char):02x}" for char in FAKE_STRIPE_LIVE)
    path.write_text(f'const apiKey="{escaped}";fetch("/kept");', encoding="utf-8")
    config = _config(tmp_path, "filtered")
    config.output.format = output_format
    config.output.include_ast = False
    config.output.snippet_context_lines = 1
    config.rules.secret_visible_chars = 2
    config_path = tmp_path / "filtered.json"
    config_path.write_text(json.dumps(config.to_dict()), encoding="utf-8")
    monkeypatch.setattr(prepared_snapshot, "prepared_report_copy", lambda *args, **kwargs: None)
    original = cli._run_local_analysis
    reports = []
    baselines = []

    async def capture(*args, **kwargs):
        report = await original(*args, **kwargs)
        assert all(asset.content == b"" for asset in report.assets)
        if isinstance(report, JournalCommandReport):
            comparable = report.header.model_copy(deep=True)
            comparable.findings = list(report.findings)
        else:
            assert report_source_reader(report) is not None
            comparable = report.model_copy(deep=True)
        store = ArtifactStore(kwargs["config"].cache_dir / report.job_id / "artifacts")
        for asset in comparable.assets:
            asset.content = await store.get_js_exact(asset.normalized_hash or asset.content_hash, asset.size)
        reports.append(report)
        baselines.append(comparable)
        return report

    monkeypatch.setattr(cli, "_run_local_analysis", capture)
    output = tmp_path / f"out.{output_format}"
    result = CliRunner().invoke(cli.main, [
        "analyze", str(path), "--config", str(config_path), "--quiet", "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    assert len(reports) == 1 and report_source_reader(reports[0]) is None
    baseline = baselines[0]
    cli.finalize_report_for_output(baseline)
    expected = cli._build_reporter(config).generate(cli._apply_output_filters(baseline, config))
    assert output.read_text(encoding="utf-8") == expected
    if output_format != "sarif":
        assert FAKE_STRIPE_LIVE in expected
    # SARIF selects the source snippet, preserving its original escaped spelling.
    assert escaped.replace("\\", "\\\\") in expected
