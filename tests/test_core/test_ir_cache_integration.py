"""Native worker adapters rebind cached facts before rules and source mapping."""

import hashlib

from bundleInspector.config import Config
from bundleInspector.core import local_asset_execution as local
from bundleInspector.core import remote_asset_lifetime as remote
from bundleInspector.core import remote_asset_parse as parsing
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.ir_cache import IR_CACHE_BACKEND
from bundleInspector.storage.models import JSAsset
from tests.test_core.test_ir_cache_runtime import _cache_reads


def _config(tmp_path, enabled, *, categories=None):
    return Config(
        cache_dir=tmp_path,
        performance={"execution": "isolated", "ir_cache_enabled": enabled},
        rules={} if categories is None else {"enabled_categories": categories},
    )


def _asset(url="https://first.test/bundle.js"):
    body = b'import value from "./dependency.js"; fetch("/api/current");'
    return JSAsset(
        id="asset", url=url, content=body,
        content_hash=hashlib.sha256(body).hexdigest(), size=len(body),
    )


def _findings(findings):
    return [finding.model_dump(exclude={"id", "created_at"}) for finding in findings]


def test_local_cache_rebinds_current_url_maps_and_rule_configuration(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    reads = _cache_reads(monkeypatch)
    for index, categories in enumerate((None, None, [])):
        asset = _asset(f"https://site{index}.test/bundle.js")
        mapper = LineMapper()
        mapper.add_mapping(LineMapping(1, index, 1, 0))
        sourcemap = SourceMapInfo(
            url=f"https://map{index}.test/source.map", content=None, is_inline=False,
            sources=["original.js"], sources_content=[None], mappings="AAAA",
        )
        expected_config = _config(tmp_path, False, categories=categories)
        local.initialize_local_asset_worker(expected_config, tmp_path / "reference")
        expected = local.analyze_local_asset_task((index, asset.model_copy(deep=True), mapper, sourcemap))
        config = _config(tmp_path, True, categories=categories)
        local.initialize_local_asset_worker(config, tmp_path / "cached")
        actual = local.analyze_local_asset_task((index, asset, mapper, sourcemap))
        assert actual.analyzed and expected.analyzed
        assert _findings(actual.findings) == _findings(expected.findings)
        assert actual.parse_errors == expected.parse_errors
        assert actual.ast_hash == expected.ast_hash and actual.ast_persisted
        assert local._analyzer.ir_builder._current_ir is None
        if index == 1:
            assert actual.findings
            assert all(f.evidence.file_url == asset.url for f in actual.findings)
            assert any("map1.test" in (f.evidence.original_file_url or "") for f in actual.findings)
        if categories == []:
            assert not actual.findings
    assert [identity.parser_backend for identity, _ in reads] == [IR_CACHE_BACKEND] * 3
    assert [hit for _, hit in reads] == [False, True, True]


def test_remote_frontier_seeds_restarted_analysis_and_virtual_source_rebind(tmp_path, monkeypatch):
    monkeypatch.delenv("BUNDLEINSPECTOR_NATIVE_PARSER", raising=False)
    config = _config(tmp_path, True)
    reads = _cache_reads(monkeypatch)
    parsing.initialize_remote_parse_worker(config, tmp_path / "cached")
    summary = parsing.parse_remote_asset_task(parsing._request(0, _asset()))
    assert summary.success and summary.ast_persisted and summary.imports == ("./dependency.js",)
    for index in range(2):
        asset = _asset(f"https://site{index}.test/bundle.js")
        source_map = SourceMapInfo(
            url=f"https://map{index}.test/source.map", content=None, is_inline=False,
            sources=["original.js"], sources_content=['fetch("/api/original");'], mappings="AAAA",
        )
        expected_config = _config(tmp_path, False)
        remote.initialize_remote_analysis_worker(expected_config, tmp_path / "reference")
        expected = remote.analyze_remote_referenced_asset(remote.RemoteAnalysisRequest(
            (index, asset.model_copy(deep=True), None, source_map, expected_config), None,
        ))
        remote.initialize_remote_analysis_worker(config, tmp_path / "cached")
        actual = remote.analyze_remote_referenced_asset(remote.RemoteAnalysisRequest(
            (index, asset, None, source_map, config), None,
        ))
        assert actual[:5] == expected[:5]
        assert _findings(actual[5]) == _findings(expected[5])
        assert actual[6:] == expected[6:]
        assert any(f.metadata.get("virtual_source") for f in actual[5])
    assert [hit for _, hit in reads] == [False, True, False, True, True]
