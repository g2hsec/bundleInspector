"""Stored-source snippet validation retains one decoded source at a time."""

import weakref

from bundleInspector.reporter import redaction
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceReference
from tests.test_storage.test_source_redaction_authority_v2_recipes import (
    _escaped_report,
    _template_report,
)


async def test_deferred_snippets_release_previous_decoded_context_before_next_source(
    tmp_path, monkeypatch,
):
    report = _escaped_report()[2]
    other = _template_report()[2]
    report.assets.extend(other.assets)
    report.findings.extend(other.findings)
    expected = redaction.sanitize_report_copy(report)
    store = ArtifactStore(tmp_path)
    references = []
    for asset in report.assets:
        await store.store_js(asset.content, asset.url)
        references.append(SourceReference.from_asset(asset))
        asset.content = b""
    reader = ReportSourceReader(report, store, source_references=references)

    class TrackedContext(redaction._ReportAssetJSContext):
        pass

    contexts = []

    def create_context(**kwargs):
        assert all(reference() is None for reference in contexts)
        context = TrackedContext(**kwargs)
        contexts.append(weakref.ref(context))
        return context

    monkeypatch.setattr(redaction, "_ReportAssetJSContext", create_context)
    actual = redaction.sanitize_report_copy(report, source_reader=reader)
    assert actual == expected
    assert contexts == []  # Original snippets no longer require source-wide replacement scans.
    assert reader._cache is None
    assert all(asset.content == b"" for asset in report.assets)


def test_sanitizer_does_not_invoke_external_reader_hooks():
    class Trap:
        def matches_report(self, _report):
            raise AssertionError("external reader callback invoked")

        def clear_cache(self):
            raise AssertionError("external reader cleanup invoked")

    report = _escaped_report()[2]
    assert redaction.sanitize_report_copy(report, source_reader=Trap()) == redaction.sanitize_report_copy(report)
