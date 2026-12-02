"""Stage-neutral durable checkpoint scheduling contracts."""

import pytest

from bundleInspector.config import PerformanceConfig
from bundleInspector.core import checkpoint_schedule
from bundleInspector.core.checkpoint_schedule import DurableCheckpointSchedule


def test_checkpoint_schedule_uses_exact_power_of_two_and_final_boundaries() -> None:
    schedule = DurableCheckpointSchedule()
    published: list[int] = []

    for count in range(1, 101):
        assert schedule.observe() == (count & (count - 1) == 0)
        if schedule.publication_due:
            published.append(schedule.observed_count)
            schedule.acknowledge()

    if schedule.has_unpublished_progress:
        published.append(schedule.observed_count)
        schedule.acknowledge()

    assert published == [1, 2, 4, 8, 16, 32, 64, 100]
    assert schedule.observed_count == 100
    assert schedule.durable_count == 100
    assert not schedule.has_unpublished_progress


def test_checkpoint_schedule_does_not_publish_before_durable_acknowledgement() -> None:
    schedule = DurableCheckpointSchedule()

    assert schedule.observe()
    assert schedule.publication_due
    assert schedule.durable_count == 0
    assert schedule.has_unpublished_progress

    failure = RuntimeError("synthetic durable writer failure")
    try:
        raise failure
    except RuntimeError as error:
        assert error is failure

    assert schedule.durable_count == 0
    assert schedule.has_unpublished_progress
    schedule.acknowledge()
    assert schedule.durable_count == 1
    assert not schedule.has_unpublished_progress


def test_geometric_full_state_serialized_item_work_is_subquadratic() -> None:
    def serialized_item_work(total_items: int) -> int:
        schedule = DurableCheckpointSchedule()
        work = 0
        for _ in range(total_items):
            schedule.observe()
            if schedule.publication_due:
                work += total_items
                schedule.acknowledge()
        if schedule.has_unpublished_progress:
            work += total_items
            schedule.acknowledge()
        return work

    work_50 = serialized_item_work(50)
    work_100 = serialized_item_work(100)

    assert work_50 == 350
    assert work_100 == 800
    assert work_100 < work_50 * 3


def test_elapsed_checkpoint_waits_for_durable_acknowledgement(monkeypatch) -> None:
    now = [0.0]
    monkeypatch.setattr(checkpoint_schedule.time, "monotonic", lambda: now[0])
    schedule = DurableCheckpointSchedule(observed_count=4, durable_count=4, max_interval_s=30)
    now[0] = 15
    assert not schedule.observe()
    now[0] = 30
    assert schedule.publication_due
    assert schedule.durable_count == 4
    with pytest.raises(RuntimeError, match="acknowledgement"):
        schedule.observe()
    # Writer failure leaves the same outstanding snapshot; a later successful
    # write resets the interval from its durable ACK, not its request time.
    now[0] = 100
    assert schedule.publication_due
    schedule.acknowledge()
    now[0] = 129
    assert not schedule.observe()
    now[0] = 130
    assert schedule.observe()
    assert schedule.observed_count == 7 and schedule.durable_count == 5


def test_elapsed_checkpoint_does_not_publish_without_new_work(monkeypatch) -> None:
    now = [0.0]
    monkeypatch.setattr(checkpoint_schedule.time, "monotonic", lambda: now[0])
    schedule = DurableCheckpointSchedule(max_interval_s=30)
    now[0] = 90
    assert not schedule.publication_due
    assert schedule.observe()
    schedule.acknowledge()
    now[0] = 180
    assert not schedule.publication_due


def test_checkpoint_interval_is_opt_in_and_ignored_by_legacy() -> None:
    assert DurableCheckpointSchedule.for_performance(PerformanceConfig()).max_interval_s is None
    assert DurableCheckpointSchedule.for_performance(
        PerformanceConfig(checkpoint_interval_s=30),
    ).max_interval_s is None
    schedule = DurableCheckpointSchedule.for_performance(
        PerformanceConfig(execution="isolated", checkpoint_interval_s=30),
        observed_count=8, durable_count=8,
    )
    assert schedule.max_interval_s == 30 and schedule.durable_count == 8
