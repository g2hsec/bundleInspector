"""Authored profile-2 data, captured before removal of masking on 2026-11-20."""

import json
from pathlib import Path

from bundleInspector.storage.models import (
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
)


def legacy_record(kind="v1"):
    return json.loads(Path(__file__).with_name("legacy_masked_reports.json").read_text(encoding="utf-8"))[kind]


def legacy_authority(kind="v1"):
    data = legacy_record(kind)["report"]["source_redaction_authority"]
    model = SourceRedactionAuthorityV2 if data["version"] == 2 else SourceRedactionAuthority
    return model.model_validate(data)


def legacy_shadow_report(kind, report_head_key):
    """Load an authored historical report for legacy proof-reader contracts."""
    entries = json.loads(Path(__file__).with_name("legacy_shadow_reports.json").read_text(encoding="utf-8"))
    from bundleInspector.storage.source_redaction_authority import (
        decode_report_with_source_redaction_authority,
    )

    return decode_report_with_source_redaction_authority(
        json.dumps({**entries[kind], "_redaction_profile_version": 2}),
        report_head_key=report_head_key,
        authenticated=True,
    )

