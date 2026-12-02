"""Sampling eligibility is narrower than memory/overhead gate approval."""

import copy
import json

import pytest

from scripts import benchmark_pipeline as benchmark


def observations():
    sampler = {
        "metric": "windows_working_set_bytes",
        "sample_interval_ns": 100_000_000,
        "sample_count": 99,
        "complete_sample_count": 99,
        "incomplete_sample_count": 0,
        "snapshot_window_count": 99,
        "max_snapshot_window_ns": 20_000_000,
        "slow_snapshot_count": 0,
        "complete": True,
        "stopped": True,
        "thread_stopped": True,
        "incomplete_codes": [],
    }
    memory = {
        "sample_interval_ns": 100_000_000,
        "sample_count": 99,
        "observed_sample_slots": 99,
        "expected_sample_slots": 100,
        "missing_sample_slots": 1,
        "max_sample_gap_ns": 1_000_000_000,
        "complete": True,
    }
    return sampler, memory


def test_exact_one_percent_and_one_second_boundaries_are_eligible_without_mutation():
    sampler, memory = observations()
    before = copy.deepcopy((sampler, memory))
    result = benchmark._sampling_assessment(sampler, memory)
    assert result == {"status": "PASS", "reasons": [], "scope": "receipt_window_sampling_only"}
    assert (sampler, memory) == before


@pytest.mark.parametrize(
    "side,changes,reason",
    [
        ("memory", {"expected_sample_slots": 101, "missing_sample_slots": 2}, "missing_slots_exceeded"),
        ("memory", {"max_sample_gap_ns": 1_000_000_001}, "sample_gap_exceeded"),
        ("memory", {"complete": False}, "receipt_memory_incomplete"),
        ("sampler", {"complete": False}, "sampler_incomplete"),
        ("sampler", {"incomplete_codes": ["PRIVATE_CODE_CANARY"]}, "sampler_incomplete"),
        ("sampler", {"max_snapshot_window_ns": 100_000_001}, "snapshot_window_exceeded"),
        ("sampler", {"slow_snapshot_count": 1}, "snapshot_window_exceeded"),
        ("sampler", {"thread_stopped": False}, "sampler_not_stopped"),
        ("sampler", {"stopped": False}, "sampler_not_stopped"),
        ("sampler", {"metric": "unsupported"}, "unsupported_metric"),
    ],
)
def test_known_violations_fail_even_if_other_complete_flags_are_true(side, changes, reason):
    sampler, memory = observations()
    (sampler if side == "sampler" else memory).update(changes)
    result = benchmark._sampling_assessment(sampler, memory)
    assert result["status"] == "FAIL"
    assert reason in result["reasons"]
    assert "PRIVATE_" not in json.dumps(result)


@pytest.mark.parametrize(
    "side,key,value",
    [
        ("memory", "sample_count", True),
        ("memory", "sample_count", 98),
        ("memory", "observed_sample_slots", 101),
        ("memory", "missing_sample_slots", 0),
        ("memory", "expected_sample_slots", None),
        ("memory", "max_sample_gap_ns", -1),
        ("memory", "sample_interval_ns", 200_000_000),
        ("sampler", "snapshot_window_count", 98),
        ("sampler", "incomplete_sample_count", 1),
        ("sampler", "complete", None),
        ("sampler", "incomplete_codes", "PRIVATE_BAD_CODES"),
    ],
)
def test_missing_or_inconsistent_evidence_is_invalid(side, key, value):
    sampler, memory = observations()
    (sampler if side == "sampler" else memory)[key] = value
    result = benchmark._sampling_assessment(sampler, memory)
    assert result["status"] == "INVALID"
    assert result["reasons"] == ["inconsistent_sampling_evidence"]


@pytest.mark.parametrize("absent_side", ["both", "sampler", "memory", "samples"])
def test_unobserved_is_never_a_zero_cost_success(absent_side):
    sampler, memory = observations()
    if absent_side in {"both", "sampler"}:
        sampler = None
    if absent_side in {"both", "memory"}:
        memory = None
    if absent_side == "samples":
        sampler["sample_count"] = memory["sample_count"] = 0
    assert benchmark._sampling_assessment(sampler, memory)["status"] == "UNOBSERVED"


def test_duplicate_samples_cannot_fill_missing_slots():
    sampler, memory = observations()
    sampler.update(sample_count=200, complete_sample_count=200, snapshot_window_count=200)
    memory.update(sample_count=200, observed_sample_slots=50, missing_sample_slots=50)
    assert benchmark._sampling_assessment(sampler, memory)["status"] == "FAIL"
