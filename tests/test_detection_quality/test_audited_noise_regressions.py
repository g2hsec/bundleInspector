"""Session-0 characterization for the 2026-08-12 FP/i18n audit.

Only fabricated literals are committed here. The proprietary audited bundle and any request
material remain local; the JSON manifest records aggregate cohort expectations for replay.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.storage.models import Confidence, Finding
from tests.fixtures.fake_secrets import FAKE_AWS_ACCESS_KEY

_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_COHORT_MANIFEST = _REPOSITORY_ROOT / "tests" / "fixtures" / "fp_i18n_audited_cohorts.json"
_PUBLIC_CORPUS_BASELINE = _REPOSITORY_ROOT / "tests" / "corpus" / "baseline.json"
_OPAQUE_TOKEN = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"


def _load_json(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _secret_findings(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "audit-synthetic.js", "audit-synthetic-hash")
    context = AnalysisContext(
        file_url="audit-synthetic.js",
        file_hash="audit-synthetic-hash",
        source_content=source,
    )
    return list(SecretDetector().match(ir, context))


def _target_total(cohorts: list[dict[str, object]], bound: str) -> int:
    total = 0
    for cohort in cohorts:
        target = cohort["target_occurrences"]
        assert isinstance(target, dict)
        value = target[bound]
        assert isinstance(value, int) and not isinstance(value, bool)
        total += value
    return total


def test_audited_cohort_manifest_is_complete_and_source_free() -> None:
    manifest = _load_json(_COHORT_MANIFEST)
    assert manifest["schema_version"] == 1
    assert manifest["profile"] == "fp-i18n-audit-2026-08-12"

    policy = manifest["source_policy"]
    assert isinstance(policy, dict)
    assert policy["committed_input"] == "synthetic-only"
    assert policy["local_replay_required"] is True
    assert set(policy["forbidden_fields"]) == {
        "bundle_source",
        "cookie",
        "raw_secret",
        "request_token",
        "snippet",
    }

    contract = manifest["local_replay_contract"]
    assert isinstance(contract, dict)
    assert contract == {
        "required_fields": ["cohort_id", "observed_occurrences"],
        "require_exact_cohort_ids": True,
        "require_exact_input_total": 589,
    }

    cohorts = manifest["cohorts"]
    assert isinstance(cohorts, list)
    assert len(cohorts) == 15
    assert len({cohort["id"] for cohort in cohorts}) == len(cohorts)

    expected_keys = {
        "id",
        "baseline_occurrences",
        "baseline_disposition",
        "target_disposition",
        "target_occurrences",
        "session",
    }
    for cohort in cohorts:
        assert isinstance(cohort, dict)
        assert set(cohort) == expected_keys
        assert isinstance(cohort["id"], str) and cohort["id"]
        assert isinstance(cohort["baseline_occurrences"], int)
        assert cohort["baseline_occurrences"] > 0
        assert cohort["session"] in {2, 3, 4, 5}

    baseline_counts = Counter()
    for cohort in cohorts:
        baseline_counts[str(cohort["baseline_disposition"])] += int(cohort["baseline_occurrences"])

    baseline_totals = manifest["baseline_totals"]
    assert isinstance(baseline_totals, dict)
    assert dict(baseline_counts) == {
        key: value for key, value in baseline_totals.items() if key != "all_occurrences"
    }
    assert sum(baseline_counts.values()) == baseline_totals["all_occurrences"] == 589
    assert (
        sum(
            int(cohort["baseline_occurrences"])
            for cohort in cohorts
            if str(cohort["id"]).startswith("secret.")
        )
        == 519
    )

    target_totals = manifest["target_finding_occurrences"]
    assert isinstance(target_totals, dict)
    assert _target_total(cohorts, "minimum") == target_totals["minimum"] == 35
    assert _target_total(cohorts, "maximum") == target_totals["maximum"] == 38


def test_public_corpus_baseline_matches_session_zero_snapshot() -> None:
    manifest = _load_json(_COHORT_MANIFEST)
    baseline = _load_json(_PUBLIC_CORPUS_BASELINE)
    expected = manifest["public_corpus_baseline"]
    assert isinstance(expected, dict)

    for field in (
        "schema_version",
        "profile",
        "case_count",
    ):
        assert baseline[field] == expected[field]

    # Retain the historical session-zero snapshot. Only the separately reviewed
    # endpoint labels extend its denominator; its secret metrics remain exact.
    # An extension holds every label of its case, or, when `appended`, the exact
    # labels appended after the case's unchanged session-zero labels.
    extensions = manifest["public_corpus_reviewed_extensions"]
    assert isinstance(extensions, list)
    cases = {
        case["case_id"]: case
        for line in (_PUBLIC_CORPUS_BASELINE.parent / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip() for case in [json.loads(line)]
    }
    additional_labels = 0
    for extension in extensions:
        assert set(extension) <= {"case_id", "reason", "labels", "appended"}
        assert extension["reason"]
        labels = extension["labels"]
        assert labels and all(label["category"] == "endpoint" for label in labels)
        case_labels = cases[extension["case_id"]]["labels"]
        if extension.get("appended", False) is True:
            assert len(case_labels) > len(labels)
            assert case_labels[-len(labels):] == labels
        else:
            assert "appended" not in extension
            assert case_labels == labels
        additional_labels += len(labels)
    assert len({extension["case_id"] for extension in extensions}) == len(extensions)
    assert additional_labels == 127
    for field in ("label_count", "prediction_count"):
        assert baseline[field] == expected[field] + additional_labels

    metrics = baseline["metrics"]
    expected_metrics = expected["metrics"]
    assert isinstance(metrics, dict)
    assert isinstance(expected_metrics, dict)
    for metric_name, expected_values in expected_metrics.items():
        actual_values = metrics[metric_name]
        assert isinstance(actual_values, dict)
        assert isinstance(expected_values, dict)
        assert {key: actual_values[key] for key in expected_values} == expected_values


@pytest.mark.parametrize(
    ("case_id", "source"),
    [
        (
            "distant-auth-on-minified-line",
            'const authMode="public";'
            + "const ordinary=0;" * 80
            + f'const paletteLabel="{_OPAQUE_TOKEN}";',
        ),
        ("key-substring-in-monkey", f'const monkey="{_OPAQUE_TOKEN}";'),
        ("token-substring-in-tokenizer", f'const tokenizer="{_OPAQUE_TOKEN}";'),
    ],
)
def test_unrelated_or_partial_credential_words_do_not_promote_entropy_candidate(
    case_id: str,
    source: str,
) -> None:
    candidates = [
        finding
        for finding in _secret_findings(source)
        if finding.value_type == "potential_secret" and finding.extracted_value == _OPAQUE_TOKEN
    ]
    assert len(candidates) == 1, case_id
    candidate = candidates[0]
    assert candidate.confidence is Confidence.LOW, case_id
    assert "entropy-no-context" in candidate.tags, case_id
    assert candidate.metadata.get("downgrade_reason") == "no_secret_context", case_id


def test_contextless_entropy_control_is_already_downgraded() -> None:
    findings = _secret_findings(f'const paletteLabel="{_OPAQUE_TOKEN}";')
    candidate = next(
        finding
        for finding in findings
        if finding.value_type == "potential_secret" and finding.extracted_value == _OPAQUE_TOKEN
    )
    assert candidate.confidence is Confidence.LOW
    assert "entropy-no-context" in candidate.tags
    assert candidate.metadata.get("downgrade_reason") == "no_secret_context"


def test_exact_api_key_assignment_and_provider_controls_remain_detectable() -> None:
    explicit = _secret_findings(f'const apiKey="{_OPAQUE_TOKEN}";')
    provider = _secret_findings(f'const ordinary="{FAKE_AWS_ACCESS_KEY}";')

    assert any(
        finding.value_type == "api_key" and finding.extracted_value == _OPAQUE_TOKEN
        for finding in explicit
    )
    assert any(
        finding.value_type == "aws_access_key" and finding.extracted_value == FAKE_AWS_ACCESS_KEY
        for finding in provider
    )
