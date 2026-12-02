"""Every planned attempt shares budgets; only measured pairs enter estimators."""

from __future__ import annotations

import hashlib
import json

import pytest

from bundleInspector.validation import tool_comparison_evidence as evidence
from tests.test_validation.test_tool_comparison_attestation import _attested_pack, _resign
from tests.test_validation.test_tool_comparison_evidence import _json
from tests.test_validation.test_tool_comparison_statistics import _assess, _samples


@pytest.mark.parametrize("side", ["candidate", "comparator"])
@pytest.mark.parametrize("metric,blocker", [
    ("wall_time_ms", "COMPLETED_ATTEMPT_EXCEEDS_TIME_BUDGET"),
    ("process_tree_memory_peak_bytes", "PROCESS_TREE_MEMORY_BUDGET_EXCEEDED"),
])
def test_warmup_known_budget_excess_blocks_but_does_not_change_estimators(side, metric, blocker):
    protocol, rows = _samples()
    baseline = _assess(protocol, rows)
    row = next(row for row in rows if row["pair_id"] == "pair-0" and row["side"] == side)
    row["observation"][metric] = 2001
    result = _assess(protocol, rows)
    assert result["status"] == "INCONCLUSIVE"
    assert result["blockers"] == [blocker]
    for field in ("wall_time", "process_tree_memory", "quality", "samples"):
        assert result[field] == baseline[field]


@pytest.mark.parametrize("observation", [
    {"wall_time_ms": 2000, "process_tree_memory_peak_bytes": 2000},
    {"process_tree_memory_peak_bytes": None, "process_tree_sampling_complete": False},
    {"process_tree_memory_peak_bytes": 1000, "process_tree_sampling_complete": False},
])
def test_warmup_boundary_and_unrequired_memory_completeness_remain_allowed(observation):
    protocol, rows = _samples()
    baseline = _assess(protocol, rows)
    rows[0]["observation"].update(observation)
    result = _assess(protocol, rows)
    assert result == baseline
    assert result["status"] == "SUPERIOR"


@pytest.mark.parametrize("phase_pair", ["pair-0", "pair-2"])
def test_known_peak_over_budget_is_not_hidden_by_incomplete_sampling(phase_pair):
    protocol, rows = _samples()
    row = next(row for row in rows if row["pair_id"] == phase_pair and row["side"] == "candidate")
    row["observation"].update(process_tree_memory_peak_bytes=2001, process_tree_sampling_complete=False)
    result = _assess(protocol, rows)
    assert "PROCESS_TREE_MEMORY_BUDGET_EXCEEDED" in result["blockers"]
    assert ("PROCESS_TREE_MEMORY_INCOMPLETE" in result["blockers"]) == (phase_pair == "pair-2")


@pytest.mark.parametrize("case,phase,expected", [
    ("known_overage", "warmup", "INCONCLUSIVE"),
    ("memory_unknown", "warmup", "SUPERIOR"),
    ("known_overage", "measured", "INCONCLUSIVE"),
])
def test_signed_observation_cannot_override_known_warmup_budget_violation(tmp_path, case, phase, expected):
    value, pack, artifacts, policy, attestations, keys = _attested_pack(tmp_path, with_keys=True)
    attempt = next(row for row in pack["attempts"]
                   if row["pair_id"].startswith(phase + "-") and row["side"] == "candidate")
    observation = json.loads((artifacts / (attempt["observation_sha256"] + ".artifact")).read_bytes())
    budget = value["candidate"]["run"]["budget"]
    if case == "known_overage":
        observation["wall_time_ms"] = budget["wall_time_ms"] + 1
        observation["process_tree_memory_peak_bytes"] = budget["process_tree_memory_bytes"] + 1
    else:
        observation.update(process_tree_memory_peak_bytes=None, process_tree_sampling_complete=False)
    raw = _json(observation)
    attempt["observation_sha256"] = hashlib.sha256(raw).hexdigest()
    (artifacts / (attempt["observation_sha256"] + ".artifact")).write_bytes(raw)
    _resign(pack, policy, attestations, keys)
    result = evidence.validate_comparison_evidence(
        value, pack, artifacts, trust_policy=policy, attestations=attestations,
    )
    assert result["claim_status"] == expected
    assert result["attestation"]["status"] == "VERIFIED_UNDER_SUPPLIED_TRUST_POLICY"
    assert result["release_approved"] is False and result["execution_authorized"] is False
    if case == "known_overage":
        assert {"COMPLETED_ATTEMPT_EXCEEDS_TIME_BUDGET", "PROCESS_TREE_MEMORY_BUDGET_EXCEEDED"} <= set(result["blockers"])
    else:
        assert result["blockers"] == []
