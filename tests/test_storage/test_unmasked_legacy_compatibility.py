"""Previously stored masks stay readable; new publication preserves available originals."""

import json

import pytest

from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.source_redaction_authority import (
    decode_report_with_source_redaction_authority,
)
from tests.fixtures.legacy_source_authority import legacy_record


@pytest.mark.parametrize("kind", ["v1", "v2"])
async def test_profile_two_report_remains_readable_and_republishes_without_inventing_originals(tmp_path, kind):
    legacy = legacy_record(kind)
    data = legacy["report"]
    report = decode_report_with_source_redaction_authority(
        json.dumps(data), report_head_key=bytes.fromhex(legacy["key_hex"]), authenticated=True,
    )
    expected = [row["extracted_value"] for row in data["findings"]]
    assert report.source_redaction_authority is not None
    assert [row.extracted_value for row in report.findings] == expected
    assert expected != legacy["original_values"]
    assert [row["extracted_value"] for row in json.loads(JSONReporter().generate(report))["findings"]] == expected
    store = FindingStore(tmp_path, stream_reports=True)
    await store.store_report(report)
    restored = await store.get_report(report.id)
    assert restored is not None
    assert [row.extracted_value for row in restored.findings] == expected
    assert restored.source_redaction_authority is None
