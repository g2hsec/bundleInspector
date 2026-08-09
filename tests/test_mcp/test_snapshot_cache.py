from __future__ import annotations

import pytest

from bundleInspector.mcp_server.snapshot_cache import (
    SnapshotBudgetExceeded,
    SnapshotCacheLimits,
    WeightedSnapshotCache,
)


def _key(index: int) -> str:
    return f"{index:064x}"


def test_weighted_cache_enforces_lru_entries_items_and_bytes() -> None:
    cache = WeightedSnapshotCache[str](
        SnapshotCacheLimits(max_entries=3, max_items=6, max_bytes=12)
    )
    cache.put(_key(1), "one", estimated_items=2, estimated_bytes=4)
    cache.put(_key(2), "two", estimated_items=2, estimated_bytes=4)
    cache.put(_key(3), "three", estimated_items=2, estimated_bytes=4)
    assert cache.get(_key(1)) == "one"

    cache.put(_key(4), "four", estimated_items=2, estimated_bytes=4)

    assert cache.get(_key(2)) is None
    assert [cache.get(_key(index)) for index in (1, 3, 4)] == [
        "one",
        "three",
        "four",
    ]
    assert cache.entry_count == 3
    assert cache.estimated_items == 6
    assert cache.estimated_bytes == 12

    cache.put(_key(4), "four-replaced", estimated_items=4, estimated_bytes=8)

    assert cache.get(_key(1)) is None
    assert cache.get(_key(3)) == "three"
    assert cache.get(_key(4)) == "four-replaced"
    assert cache.entry_count == 2
    assert cache.estimated_items == 6
    assert cache.estimated_bytes == 12


def test_oversized_admission_is_atomic_and_invalid_keys_weights_reject() -> None:
    cache = WeightedSnapshotCache[object](
        SnapshotCacheLimits(max_entries=2, max_items=5, max_bytes=10)
    )
    retained = object()
    cache.put(_key(1), retained, estimated_items=2, estimated_bytes=4)

    with pytest.raises(SnapshotBudgetExceeded):
        cache.put(_key(2), object(), estimated_items=6, estimated_bytes=4)
    with pytest.raises(SnapshotBudgetExceeded):
        cache.put(_key(2), object(), estimated_items=2, estimated_bytes=11)

    assert cache.get(_key(1)) is retained
    assert cache.entry_count == 1
    assert cache.estimated_items == 2
    assert cache.estimated_bytes == 4

    for malformed in ("raw-job-id", "A" * 64, "a" * 63, "a" * 65):
        with pytest.raises(ValueError, match="cache key"):
            cache.put(malformed, object(), estimated_items=1, estimated_bytes=1)
    for items, size in ((True, 1), (-1, 1), (1, True), (1, -1)):
        with pytest.raises(ValueError, match="cache weight"):
            cache.put(_key(2), object(), estimated_items=items, estimated_bytes=size)


def test_discard_and_clear_remove_all_accounted_references() -> None:
    cache = WeightedSnapshotCache[str](
        SnapshotCacheLimits(max_entries=4, max_items=20, max_bytes=20)
    )
    cache.put(_key(1), "one", estimated_items=1, estimated_bytes=3)
    cache.put(_key(2), "two", estimated_items=2, estimated_bytes=4)

    assert cache.discard(_key(1)) is True
    assert cache.discard(_key(1)) is False
    assert cache.entry_count == 1
    assert cache.estimated_items == 2
    assert cache.estimated_bytes == 4

    cache.clear()

    assert cache.entry_count == 0
    assert cache.estimated_items == 0
    assert cache.estimated_bytes == 0
    assert cache.get(_key(2)) is None
