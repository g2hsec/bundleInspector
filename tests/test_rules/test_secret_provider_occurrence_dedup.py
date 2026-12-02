"""Provider matches in embedded source strings own one physical occurrence."""

from __future__ import annotations

import json

import pytest

from tests.test_detection_quality.test_static_atob_execution_authority_v2 import _engine_snapshot

_TOKEN = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
_EMBEDDED = f'const token="{_TOKEN}";'


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(("source", "count"), [
    (f'eval({json.dumps(_EMBEDDED)});', 1),
    (f'const code={json.dumps(_EMBEDDED)};', 1),
    (f'const code={json.dumps("prefix token=" + chr(34) + _TOKEN + chr(34))};', 1),
    (f'const code=`token="{_TOKEN}"`;', 1),
    (f'const code="\\n token=\'{_TOKEN}\'";', 1),
    (f'const code="\\u{416:04x} token=\'{_TOKEN}\'";', 1),
    (f'const code={json.dumps(_EMBEDDED)};const token="{_TOKEN}";', 2),
    (f'const code={json.dumps(_EMBEDDED + _EMBEDDED)};', 2),
])
def test_exact_provider_occurrences_survive_without_duplicate_source_fallback(
    source: str, count: int, reverse: bool,
) -> None:
    findings, _metadata = _engine_snapshot(source, target_type="api_endpoint", reverse_rule_order=reverse)
    providers = [finding for finding in findings if finding.value_type == "github_pat"]
    assert len(providers) == count
    assert all(finding.extracted_value == _TOKEN for finding in providers)
    assert len({(finding.evidence.line, finding.evidence.column) for finding in providers}) == count
