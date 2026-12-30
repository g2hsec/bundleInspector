"""SARIF and dashboard file streams preserve the existing artifact contract."""

import asyncio
import hashlib
import json
import weakref
from datetime import datetime, timezone

import pytest

from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE


def _report(count=3):
    instant = datetime(2026, 10, 1, tzinfo=timezone.utc)
    findings = [Finding(
        id=f"finding-{index}", rule_id="custom-fixture", category=Category.ENDPOINT,
        severity=Severity.LOW, confidence=Confidence.HIGH, title=f"한글🙂 {index}",
        created_at=instant, extracted_value=f"/fixture/{index}",
        evidence=Evidence(
            file_url="https://example.test/app.js", file_hash="a" * 64,
            line=index + 1, column=2, snippet=f"/*{FAKE_STRIPE_LIVE}*/\nfetch('/fixture');",
            snippet_lines=(index + 1, index + 2),
            original_file_url="https://example.test/src.ts", original_line=index + 3,
        ),
        metadata={"original_snippet": f"<{FAKE_STRIPE_LIVE}>🙂", "fixture": "</script><!--"},
    ) for index in range(count)]
    findings.append(Finding(
        id="secret", rule_id="secret-detector", category=Category.SECRET,
        severity=Severity.HIGH, confidence=Confidence.HIGH, title="fixture secret",
        created_at=instant, extracted_value=FAKE_STRIPE_LIVE,
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="a" * 64,
                          line=1, snippet=FAKE_STRIPE_LIVE),
    ))
    return Report(
        id="report", job_id="job", created_at=instant, completed_at=instant,
        config={"fixture": "汉字🙂"}, findings=findings,
        errors=["fixture error"], warnings=["fixture warning"],
        assets=[JSAsset(id="asset", url="https://example.test/app.js", content_hash="a" * 64,
                        content=FAKE_STRIPE_LIVE.encode(), size=123, fetch_time=instant)],
    )


# Shared-meaning migration: explicit SARIF kind and bounded flow anchors. The
# 2026-11-19 native HTML encoding stores meaning once, reuses matching catalog
# prose and labels static flow precisely. Fixed timestamps keep byte checks.
_GOLDEN = {
    ("sarif", False): "6ded492ecbf7c7a7cc35fcc21817b04719de329827dff7c52ba56be92ec1ca7a",
    ("sarif", True): "6ded492ecbf7c7a7cc35fcc21817b04719de329827dff7c52ba56be92ec1ca7a",
    # FIX-R3A (R3-06): the dashboard assets carry the confidence-threshold banner and its en/ko keys.
    # FIX-RX3: the new JSAsset field `script_encoding` joins the access scope's withheld asset
    # fields (fail-closed projection); no other byte of the page changed.
    # FIX-UD9: the embedded en / ko catalogs gain the `graphql_document` type label and its
    # why / impact / fix explanation (8 keys) with their derived sizes and binding revisions; no
    # byte outside the embedded JSON changed (wp/FIX-UD9_renderer_digest_evidence.md).
    # Multi-target attribution, document-URL resolution and the decoded-base64 facet. The rendered
    # page was diffed unit by unit against the previous revision: 9 blocks changed, every one of
    # them accounted for below, and the report payload itself is byte-identical apart from the two
    # derived revision digests.
    #   - embedded catalogs gain 19 keys per locale: `target.*` (overview, groups, coverage, the
    #     five status names, shared / unattributed), `drawer.document_url` + `field.definition`,
    #     and `drawer.decoded_source` + `field.{encoding,encoding_depth,payload_mode}` +
    #     `filter.decoded_base64`;
    #   - the dashboard script gains the target overview, the target facet dimension, the
    #     `targetStatus` labels, the attributed-model schema 2 check with its completeness guard,
    #     the document-URL drawer section and the decoded-base64 filter label;
    #   - selecting a target clears the first-party focus, as a demoted status already did;
    #   - `access_scope` withholds three further fields — `target_ids` on a finding,
    #     `target_ids` / `first_party_target_ids` on an asset and `snippet_column_offset` on nested
    #     evidence — so the projection stays fail-closed; the remaining list entries only shift
    #     position because the names are kept sorted;
    #   - `dashboard_binding.*` and `size.*` are derived from the two changes above.
    # The decoded-credential drawer block. The rendered page was diffed against the previous
    # revision with the derived digests and byte counts normalized: exactly five regions changed,
    # every one of them accounted for here, and no other byte of the page moved.
    #   - the embedded `en` and `ko` catalogs each gain one key, `field.decoded_credential`;
    #   - the dashboard drawer script gains the block that prints `metadata.decoded_credential`
    #     after the value, for a finding whose credential was decoded statically;
    #   - `size.i18n` and `view_model_json_bytes_estimate` each rise by the same 103 bytes the two
    #     catalog entries add, and the two revision digests are derived from the above.
    # The request section, the Targets page and base URL definitions (2026-12-14). Both pages were
    # diffed against the previous revision block by block; the SARIF output is unchanged and every
    # changed byte of the two HTML pages is accounted for here.
    #   - the script block changes only by its asset files: `request.js` is new (the drawer's
    #     request section, the four PoC formats, placeholder styles, copy and export), and
    #     `app.js` (Targets page, scope selector, request and base URL tables), `components.js`
    #     (copy button), `drawer.js` (the request section replaces the request-contract and
    #     replayable-PoC blocks; targets row) and `vtable.js` change; with every asset replaced by a
    #     marker, the rest of the block differs only where `request.js` is inserted;
    #   - the style block changes only by `base.css`;
    #   - the embedded `en` and `ko` catalogs each gain 165 keys (`request.*` 97, `targets.*` 30,
    #     `aria.*` 20, `base_url.*` 10, `copy.*` 3, `decoded.*` 2, `field.*` 2, `nav.targets`) and
    #     lose 16 that no script reads: `target.*` (11, now `targets.*`), `drawer.replayable_poc`,
    #     `drawer.request_contract`, `field.body`, `field.content_type` and `field.method`;
    #   - the model gains `catalogs.base_urls`, empty for this report;
    #   - the report payload is byte-identical apart from the two derived revision digests, and
    #     `size.*` and the revision digests of the model are derived from the above.
    # The drawer's list rows (2026-12-14): 'Evidence limits' and 'Declared source context' render
    # each label as its own translated element instead of joining message objects (which printed
    # "[object Object]"). Both pages were rendered with the previous and the new `drawer.js`; with
    # the embedded `drawer.js` text replaced by a marker the two renders are byte-identical, so the
    # asset text is the only change.
    # The server information panel (2026-12-28). Both pages were compared with the previous revision
    # block by block; the HTML outside the four embedded blocks and the SARIF output are unchanged.
    #   - the script block changes only by its asset files: `server.js` is new (the panel), and
    #     `app.js` (navigation, search, scope, the Overview line) and `drawer.js` (a panel drawer)
    #     change; the style block changes only by `base.css`;
    #   - the embedded `en` and `ko` catalogs each gain 234 keys (`server.*` 228, `aria.*` 5,
    #     `nav.server`) and lose none;
    #   - the fourth entry of `access_scope.withheld_classes` now also names server information,
    #     which the model leaves out and the page reads from the report itself;
    #   - the report payload is byte-identical apart from the two derived revision digests, and
    #     `size.*` and the revision digests of the model are derived from the above. This report has
    #     no server information, so the model has no `server` entry.
    # Related findings of a server (2026-12-28): `server.js` reads the delivered file of a finding
    # from the finding itself. With the previous `server.js` both pages keep their previous digests.
    ("html-en", False): "b7df0530856393b377ce977ca916d17c6de7959797bbc7ab6e4f433e8da13094",
    ("html-en", True): "b7df0530856393b377ce977ca916d17c6de7959797bbc7ab6e4f433e8da13094",
    ("html-ko", False): "b5bb80fd877a9ad6a3c776d0dc0f8942899c3efcca434cccfd47830668ac6122",
    ("html-ko", True): "b5bb80fd877a9ad6a3c776d0dc0f8942899c3efcca434cccfd47830668ac6122",
}


@pytest.mark.parametrize("kind", ["sarif", "html-en", "html-ko"])
@pytest.mark.parametrize("masked", [False, True])
@pytest.mark.parametrize("recordwise", [False, True])
async def test_bytes_match_unmasked_artifact_with_legacy_options(tmp_path, kind, masked, recordwise):
    report = _report()
    before = report.model_dump()
    reporter = (
        SARIFReporter(mask_secrets=masked, recordwise_redaction=recordwise)
        if kind == "sarif" else DashboardReporter(
            mask_secrets=masked, locale=kind.split("-")[1], recordwise_redaction=recordwise,
        )
    )
    expected = reporter.generate(report)
    assert hashlib.sha256(expected.encode()).hexdigest() == _GOLDEN[kind, masked]
    parts = list(reporter.iter_generate(report))
    assert max(map(len, parts)) <= 4096
    assert "".join(parts) == expected
    path = await reporter.write(report, tmp_path / ("output" + reporter.extension))
    assert path.read_bytes() == expected.encode()
    assert report.model_dump() == before
    assert FAKE_STRIPE_LIVE in expected


@pytest.mark.parametrize("reporter_type", [SARIFReporter, DashboardReporter])
async def test_custom_generate_keeps_string_fallback(tmp_path, reporter_type):
    class CustomReporter(reporter_type):
        def generate(self, report):
            return "custom:" + super().generate(report)

    reporter = CustomReporter()
    report = _report()
    expected = reporter.generate(report)
    path = await reporter.write(report, tmp_path / "custom.out")
    assert path.read_bytes() == expected.encode()


@pytest.mark.parametrize("reporter_type", [SARIFReporter, DashboardReporter])
async def test_instance_generate_override_keeps_string_fallback(tmp_path, reporter_type):
    reporter = reporter_type()
    reporter.generate = lambda _report: "custom instance"
    path = await reporter.write(_report(), tmp_path / "custom.out")
    assert path.read_text() == "custom instance"


@pytest.mark.parametrize("reporter_type", [SARIFReporter, DashboardReporter])
def test_empty_report_matches_legacy(reporter_type):
    report = Report(id="empty")
    reporter = reporter_type()
    assert "".join(reporter.iter_generate(report)) == reporter.generate(report)


def test_sarif_duplicate_ids_and_ambiguous_artifact_versions_are_preserved():
    report = _report()
    report.findings[1].id = report.findings[0].id
    report.assets.append(report.assets[0].model_copy(deep=True))
    reporter = SARIFReporter()
    expected = reporter.generate(report)
    assert "".join(reporter.iter_generate(report)) == expected
    run = json.loads(expected)["runs"][0]
    assert run["results"][0]["fingerprints"] == run["results"][1]["fingerprints"]
    assert "index" not in run["results"][0]["relatedLocations"][0]["physicalLocation"]["artifactLocation"]


@pytest.mark.parametrize("method", ["_generate_run", "_generate_results", "_generate_artifacts"])
def test_sarif_custom_collection_helpers_keep_fallback(method):
    reporter = SARIFReporter()
    original = getattr(reporter, method)

    def customized(*args, **kwargs):
        value = original(*args, **kwargs)
        if isinstance(value, dict):
            value["properties"] = {"fixture": True}
        else:
            value.append({"properties": {"fixture": True}})
        return value

    setattr(reporter, method, customized)
    report = _report()
    assert "".join(reporter.iter_generate(report)) == reporter.generate(report)


def test_sarif_records_project_lazily_and_release_previous_dict(monkeypatch):
    report = _report(60)
    reporter = SARIFReporter(mask_secrets=False)
    projected = []
    references = []
    original = reporter._finding_to_result

    class TrackedDict(dict):
        pass

    def project(finding, *args, **kwargs):
        # JSONEncoder may hold the last record while obtaining its successor;
        # no earlier records or complete projected array may remain alive.
        assert sum(reference() is not None for reference in references) <= 1
        value = TrackedDict(original(finding, *args, **kwargs))
        references.append(weakref.ref(value))
        projected.append(finding.id)
        return value

    monkeypatch.setattr(reporter, "_finding_to_result", project)
    chunks = reporter.iter_generate(report)
    assert projected == []
    for _chunk in chunks:
        if projected:
            break
    assert projected == ["finding-0"]
    chunks.close()
    assert all(reference() is None for reference in references)
    projected.clear()
    assert json.loads("".join(reporter.iter_generate(report)))["runs"][0]["results"]
    assert projected == [finding.id for finding in report.findings]


@pytest.mark.parametrize("reporter_type", [SARIFReporter, DashboardReporter])
@pytest.mark.parametrize("failure_type", [ValueError, MemoryError, asyncio.CancelledError])
async def test_renderer_failure_preserves_previous_file(tmp_path, monkeypatch, reporter_type, failure_type):
    report = _report()
    before = report.model_dump()
    reporter = reporter_type()
    path = tmp_path / "previous.out"
    path.write_bytes(b"previous")
    failure = failure_type("fixture failure")

    def fail(*_args, **_kwargs):
        raise failure

    method = "_finding_to_result" if reporter_type is SARIFReporter else "_generate_parts"
    monkeypatch.setattr(reporter, method, fail)
    with pytest.raises(failure_type) as caught:
        await reporter.write(report, path)
    assert caught.value is failure
    assert path.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [path]
    assert report.model_dump() == before


def test_sarif_artifacts_project_lazily_with_bounded_live_records(monkeypatch):
    report = _report()
    report.assets *= 80
    reporter = SARIFReporter(mask_secrets=False)
    original = reporter._artifact_to_sarif
    references = []
    projected = []

    class TrackedDict(dict):
        pass

    def project(asset, index):
        assert sum(reference() is not None for reference in references) <= 1
        value = TrackedDict(original(asset, index))
        references.append(weakref.ref(value))
        projected.append(index)
        return value

    monkeypatch.setattr(reporter, "_artifact_to_sarif", project)
    chunks = reporter.iter_generate(report)
    assert projected == []
    result = json.loads("".join(chunks))
    assert len(result["runs"][0]["artifacts"]) == 80
    assert projected == list(range(80))
    assert all(reference() is None for reference in references)


@pytest.mark.parametrize("reporter_type", [SARIFReporter, DashboardReporter])
def test_file_stream_does_not_join_whole_string_or_sarif_arrays(monkeypatch, reporter_type):
    reporter = reporter_type()
    report = _report()
    report.findings[0].title = "汉字🙂\\\n" * 20_000
    expected = reporter.generate(report)

    def forbidden(*_args, **_kwargs):
        pytest.fail("file output must not use the one-shot serializer")

    monkeypatch.setattr(reporter_type, "generate", forbidden)
    if reporter_type is SARIFReporter:
        for name in ("_generate_run", "_generate_artifacts", "_generate_results"):
            monkeypatch.setattr(reporter_type, name, forbidden)
    pieces = list(reporter.iter_generate(report))
    assert max(map(len, pieces)) <= 4096
    assert "".join(pieces) == expected


@pytest.mark.parametrize("module,name", [
    ("test_reporters", "test_sarif_reporter_prefers_original_source_location"),
    ("test_reporters", "test_sarif_reporter_ignores_non_positive_original_lines"),
    ("test_reporters", "test_sarif_omits_ambiguous_duplicate_asset_index"),
    ("test_reporters", "test_sarif_reporter_defines_every_mapped_rule_id"),
    ("test_reporters", "test_sarif_reporter_defines_sink_and_upload_rules"),
    ("test_dashboard_reporter", "test_dashboard_islands_share_one_closed_deterministic_snapshot_binding"),
    ("test_dashboard_reporter", "test_join_context_is_private_across_reporters_but_safe_refs_reach_dashboard_model"),
    ("test_dashboard_reporter", "test_dashboard_never_leaks_raw_secret_anywhere"),
    ("test_dashboard_reporter", "test_actual_scanner_js_escape_secret_is_absent_from_report_and_dashboard"),
    ("test_dashboard_reporter", "test_dashboard_zero_visible_chars_fully_masks_secret"),
    ("test_dashboard_reporter", "test_dashboard_does_not_mutate_input_report"),
    ("test_dashboard_reporter", "test_dashboard_is_self_contained_offline"),
    ("test_dashboard_reporter", "test_dashboard_island_round_trips_through_convert_parser"),
    ("test_dashboard_reporter", "test_embedded_size_telemetry_matches_the_actual_island_bytes"),
    ("test_dashboard_reporter", "test_mask_off_dashboard_handles_malformed_seed_and_lone_surrogate"),
    ("test_route_inventory_reporting_semantics", "test_custom_sarif_rule_keeps_its_distinct_dynamic_identity"),
    ("test_route_inventory_reporting_semantics", "test_dashboard_route_catalog_retains_identity_and_stays_out_of_api_map"),
    ("test_request_contract_semantic_boundary", "test_detector_note_union_survives_both_dashboard_islands"),
])
def test_existing_semantic_contracts_through_stream(monkeypatch, module, name):
    """Replay independent assertions with both renderers forced to use streams."""
    import importlib

    def stream(self, report):
        return "".join(self.iter_generate(report))

    monkeypatch.setattr(SARIFReporter, "generate", stream)
    monkeypatch.setattr(DashboardReporter, "generate", stream)
    test = getattr(importlib.import_module(f"tests.test_reporter.{module}"), name)
    test()
