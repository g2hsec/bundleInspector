"""Stage-neutral durable checkpoint scheduling contracts."""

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
