"""Offline report-source ownership and native persistence parity contracts."""

import httpx
import pytest

from bundleInspector.cli import _apply_output_filters
from bundleInspector.core import orchestrator as orchestration
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.reporter import prepared_snapshot
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.source_session import report_source_reader, report_source_session
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.source_redaction_authority import (
    source_redaction_authority_structure,
)
from tests.test_core.test_remote_asset_lifetime import _config, _map
from tests.test_storage.test_source_redaction_authority_v2_recipes import (
    _escaped_report,
    _legacy_report,
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("deferred report-source fixtures must remain offline")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


async def _prepared(tmp_path, *, isolated=True, fixture=None):
    owner = orchestration.Orchestrator(_config(tmp_path, "report", isolated=isolated))
    source_report = (fixture if fixture is not None else _legacy_report()[2]).model_copy(deep=True)
    parsed_map = _map()
    for asset in source_report.assets:
        asset.has_sourcemap = True
        asset.sourcemap_content = parsed_map.content.encode()
        owner._sourcemaps[asset.content_hash] = parsed_map
        assert await owner._persist_asset(asset)
    return owner, source_report.assets, source_report.findings


def _authority_structure(report):
    structure = source_redaction_authority_structure(report.source_redaction_authority)
    assert structure is None
    return structure


@pytest.mark.parametrize("kind", ["literal", "escaped"])
async def test_deferred_report_preserves_metadata_findings_without_masking_authority(
    tmp_path, kind,
):
    fixture = _legacy_report()[2] if kind == "literal" else _escaped_report()[2]
    snapshots = []
    for retain in (True, False):
        owner, assets, findings = await _prepared(tmp_path / str(retain), fixture=fixture)
        assert all(asset.content == b"" and asset.sourcemap_content is None for asset in assets)
        source_references = dict(owner._asset_bodies.sources)
        map_references = dict(owner._asset_bodies.maps)

        report = await owner._stage_report(
            ["https://example.test/"], assets, findings, CorrelationGraph(),
            retain_asset_bodies=retain,
        )
        assert report.completeness.is_complete
        # Legacy mask options no longer force eager source-body hydration.
        expected_full = retain
        assert all(bool(asset.content) is expected_full for asset in report.assets)
        assert all((asset.sourcemap_content is not None) is expected_full for asset in report.assets)
        if not expected_full:
            assert owner._asset_bodies.sources == source_references
            assert owner._asset_bodies.maps == map_references
        stored = await owner._finding_store.get_report(report.id)
        assert stored is not None
        assert stored.source_redaction_authority is None
        snapshots.append((
            [asset.model_dump(exclude={"content", "sourcemap_content"}) for asset in report.assets],
            [finding.model_dump() for finding in report.findings],
            [finding.model_dump() for finding in stored.findings],
            stored.completeness,
            _authority_structure(stored),
        ))
    assert snapshots[0] == snapshots[1]


@pytest.mark.parametrize("missing", ["source", "raw_map"])
async def test_deferred_report_marks_unavailable_source_or_raw_map_partial(tmp_path, missing):
    owner, assets, findings = await _prepared(tmp_path, fixture=_escaped_report()[2])
    asset = assets[0]
    root = owner._artifact_store.base_path
    if missing == "source":
        source = owner._asset_bodies.sources[asset.id]
        path = root / "js" / f"{source.source_hash}.js"
        expected = "asset_source_unavailable"
    else:
        raw_map = owner._asset_bodies.maps[asset.id]
        path = root / "sourcemap" / f"{asset.content_hash}_{raw_map.map_digest[:16]}.map"
        expected = "asset_sourcemap_unavailable"
    path.unlink()  # Only this fixture's generated encrypted artifact.

    report = await owner._stage_report(
        [], assets, findings, CorrelationGraph(), retain_asset_bodies=False,
    )

    assert not report.completeness.is_complete
    assert expected in {issue.code for issue in report.completeness.issues}
    assert any(issue.stage == "report" and issue.retryable for issue in report.completeness.issues)
    assert report.findings
    assert asset.content == b"" and asset.sourcemap_content is None
    assert asset.id in owner._asset_bodies.sources
    assert asset.id in owner._asset_bodies.maps


def _fake_upstream(monkeypatch, owner, assets, findings):
    async def crawl(*_args):
        return []

    async def download(*_args):
        return assets

    async def normalize(*_args):
        owner._normalize_stage_state = {
            "normalize_complete_hashes": [asset.content_hash for asset in assets],
        }

    async def parse(*_args):
        owner._parse_stage_state = {
            "parse_complete_hashes": [asset.content_hash for asset in assets],
        }

    async def expand(refs, current):
        return refs, current

    async def analyze(*_args):
        owner._analyze_stage_state = {
            "analyze_complete_hashes": [asset.content_hash for asset in assets],
        }
        return findings

    for name, function in (
        ("_stage_crawl", crawl), ("_stage_download", download),
        ("_stage_normalize", normalize), ("_stage_parse", parse),
        ("_expand_dependency_frontier", expand), ("_stage_analyze", analyze),
    ):
        monkeypatch.setattr(owner, name, function)


@pytest.mark.parametrize("entry,isolated,retain", [
    ("run", True, None), ("scan", True, None), ("scan", True, True),
    ("scan", True, False), ("scan", False, False),
])
async def test_public_api_defaults_and_legacy_keep_full_asset_bodies(
    tmp_path, monkeypatch, entry, isolated, retain,
):
    owner, assets, findings = await _prepared(
        tmp_path, isolated=isolated, fixture=_escaped_report()[2],
    )
    _fake_upstream(monkeypatch, owner, assets, findings)
    options = {} if retain is None else {"retain_asset_bodies": retain}
    if entry == "run":
        report = await owner.run(["https://example.test/"], **options)
    else:
        monkeypatch.setattr(orchestration, "Orchestrator", lambda _config: owner)
        report = await orchestration.BundleInspector(owner.config).scan(
            ["https://example.test/"], **options,
        )
    expected_full = not isolated or retain is not False
    assert all(bool(asset.content) is expected_full for asset in report.assets)
    assert all((asset.sourcemap_content is not None) is expected_full for asset in report.assets)
    assert report.completeness.is_complete


async def test_custom_report_store_keeps_existing_full_body_contract(tmp_path):
    owner, assets, findings = await _prepared(tmp_path)
    received = []

    class CustomStore(FindingStore):
        async def store_report(self, report):
            received.append([(asset.content, asset.sourcemap_content) for asset in report.assets])
            return await super().store_report(report)

    owner._finding_store = CustomStore(owner._finding_store.base_path)
    report = await owner._stage_report(
        [], assets, findings, CorrelationGraph(), retain_asset_bodies=False,
    )

    assert received and all(body and raw_map for body, raw_map in received[0])
    assert all(asset.content and asset.sourcemap_content for asset in report.assets)
    assert report.completeness.is_complete


async def test_missing_prepared_generation_restores_bodies_without_changing_stored_authority(
    tmp_path, monkeypatch,
):
    fixture = _escaped_report()[2]
    expected_bodies = [asset.content for asset in fixture.assets]
    expected_map = _map().content.encode()
    owner, assets, findings = await _prepared(tmp_path, fixture=fixture)
    inspected_reports = []

    def unavailable(report, **_options):
        inspected_reports.append(report)
        return False

    monkeypatch.setattr(prepared_snapshot, "has_prepared_generation", unavailable)

    report = await owner._stage_report(
        [], assets, findings, CorrelationGraph(), retain_asset_bodies=False,
    )

    assert inspected_reports == [report]
    assert [asset.content for asset in report.assets] == expected_bodies
    assert all(asset.sourcemap_content == expected_map for asset in report.assets)
    assert report.completeness.is_complete
    stored = await owner._finding_store.get_report(report.id)
    assert stored is not None
    assert stored.source_redaction_authority is None
    assert stored.completeness.is_complete
    assert all(asset.content == b"" and asset.sourcemap_content is None for asset in stored.assets)


async def test_source_session_preserves_filtered_custom_mask_output_without_body_hydration(tmp_path):
    owner, assets, findings = await _prepared(tmp_path, fixture=_escaped_report()[2])
    sources = dict(owner._asset_bodies.sources)
    config = owner.config.model_copy(deep=True)
    config.output.include_ast = False
    config.rules.secret_visible_chars = 2
    reporter = JSONReporter(
        secret_visible_chars=config.rules.secret_visible_chars, recordwise_redaction=True,
    )

    with report_source_session():
        report = await owner._stage_report(
            [], assets, findings, CorrelationGraph(), retain_asset_bodies=False,
        )
        reader = report_source_reader(report)
        assert reader is not None
        assert all(asset.content == b"" and asset.sourcemap_content is None for asset in report.assets)

        rendered = _apply_output_filters(report, config)
        assert rendered is not report
        assert report_source_reader(rendered) is reader
        assert all(asset.content == b"" for asset in rendered.assets)
        assert not prepared_snapshot.has_prepared_generation(rendered)
        assert report.source_redaction_authority is None
        assert rendered.source_redaction_authority is None

        expected_report = rendered.model_copy(deep=True)
        assert report_source_reader(expected_report) is None
        for asset in expected_report.assets:
            asset.content = await sources[asset.id].load(owner._artifact_store, asset)
        actual = reporter.generate(rendered)
        assert reader._cache is None
        reader.content_for_asset(0)
        assert reader._cache is not None

    assert reader._cache is None
    assert report_source_reader(report) is None
    assert report_source_reader(rendered) is None
    assert actual == reporter.generate(expected_report)
