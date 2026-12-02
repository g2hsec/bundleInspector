"""Native remote map preparation preserves downstream analysis evidence offline."""

import json

import httpx

from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from tests.test_core.test_remote_sourcemap_preparation import _asset, _config, _map


async def test_native_two_provenance_maps_preserve_findings_and_completeness(tmp_path, monkeypatch):
    original_client = httpx.AsyncClient
    requests = []

    def handler(request):
        requests.append(str(request.url))
        assert request.url.host == "example.test"
        label = "primary" if "/a0/" in request.url.path else "supplemental"
        # Both maps name the same rooted original source, but contain different
        # text. The second sectioned map must survive supplemental collision handling.
        return httpx.Response(200, text=_map(label, sections=label == "supplemental"), request=request)

    def client(**kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_client(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    results = []
    for isolated in (False, True):
        owner = Orchestrator(_config(tmp_path, f"analysis-map-{int(isolated)}", isolated=isolated))
        asset, _raw = _asset()
        assert await owner._persist_asset(asset)
        await owner._stage_normalize([asset])
        info = owner._sourcemaps[asset.content_hash]
        if isolated:
            assert type(info) is SourceMapSnapshotReference
            assert asset.content == b"" and asset.sourcemap_content is None
            info = await info.load(owner._artifact_store, asset)
        assert any("/supplemental" in text for text in info.supplemental_sources.values())
        await owner._stage_parse([asset])
        findings = await owner._stage_analyze([asset])
        assert asset.parse_success
        assert {"/primary", "/supplemental"} <= {finding.extracted_value for finding in findings}
        if isolated:
            assert asset.content == b"" and asset.sourcemap_content is None
        results.append((
            sorted(json.dumps(finding.model_dump(mode="json", exclude={"id", "created_at"}), sort_keys=True)
                   for finding in findings),
            owner._build_completeness(),
            owner._parse_stage_state,
            # Isolated checkpoints also carry their private journal grouping.
            owner._analyze_stage_state["analyze_complete_hashes"],
        ))
    assert results[0] == results[1]
    assert requests == [
        "https://example.test/a0/app.js.map", "https://example.test/b0/app.js.map",
    ] * 2
