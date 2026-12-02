"""Bounded process-local storage for immutable MCP projection snapshots."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Generic, TypeVar

_T = TypeVar("_T")

MAX_SNAPSHOT_CACHE_ENTRIES = 32
MAX_SNAPSHOT_CACHE_ITEMS = 100_000
MAX_SNAPSHOT_CACHE_BYTES = 64 * 1024 * 1024


class SnapshotBudgetExceeded(LookupError):
    """One immutable snapshot cannot fit inside the fixed cache budget."""


@dataclass(frozen=True, slots=True)
class SnapshotCacheLimits:
    max_entries: int = MAX_SNAPSHOT_CACHE_ENTRIES
    max_items: int = MAX_SNAPSHOT_CACHE_ITEMS
    max_bytes: int = MAX_SNAPSHOT_CACHE_BYTES

    def __post_init__(self) -> None:
        values = (self.max_entries, self.max_items, self.max_bytes)
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
            for value in values
        ):
            raise ValueError("snapshot cache limits must be positive integers")


@dataclass(frozen=True, slots=True)
class _CacheEntry(Generic[_T]):
    value: _T
    estimated_items: int
    estimated_bytes: int


class WeightedSnapshotCache(Generic[_T]):
    """LRU bounded simultaneously by entries, retained rows, and logical bytes."""

    def __init__(self, limits: SnapshotCacheLimits | None = None) -> None:
        self._limits = limits if limits is not None else SnapshotCacheLimits()
        self._entries: OrderedDict[str, _CacheEntry[_T]] = OrderedDict()
        self._estimated_items = 0
        self._estimated_bytes = 0

    @property
    def entry_count(self) -> int:
        return len(self._entries)

    @property
    def estimated_items(self) -> int:
        return self._estimated_items

    @property
    def estimated_bytes(self) -> int:
        return self._estimated_bytes

    def get(self, key: str) -> _T | None:
        self._validate_key(key)
        entry = self._entries.get(key)
        if entry is None:
            return None
        self._entries.move_to_end(key)
        return entry.value

    def put(
        self,
        key: str,
        value: _T,
        *,
        estimated_items: int,
        estimated_bytes: int,
    ) -> None:
        self._validate_key(key)
        self._validate_weight(estimated_items, estimated_bytes)
        if (
            estimated_items > self._limits.max_items
            or estimated_bytes > self._limits.max_bytes
        ):
            raise SnapshotBudgetExceeded("snapshot exceeds the cache budget")

        self.discard(key)
        while self._entries and (
            len(self._entries) >= self._limits.max_entries
            or self._estimated_items + estimated_items > self._limits.max_items
            or self._estimated_bytes + estimated_bytes > self._limits.max_bytes
        ):
            _oldest_key, oldest = self._entries.popitem(last=False)
            self._estimated_items -= oldest.estimated_items
            self._estimated_bytes -= oldest.estimated_bytes

        self._entries[key] = _CacheEntry(
            value=value,
            estimated_items=estimated_items,
            estimated_bytes=estimated_bytes,
        )
        self._estimated_items += estimated_items
        self._estimated_bytes += estimated_bytes

    def discard(self, key: str) -> bool:
        self._validate_key(key)
        entry = self._entries.pop(key, None)
        if entry is None:
            return False
        self._estimated_items -= entry.estimated_items
        self._estimated_bytes -= entry.estimated_bytes
        return True

    def clear(self) -> None:
        self._entries.clear()
        self._estimated_items = 0
        self._estimated_bytes = 0

    @staticmethod
    def _validate_key(key: object) -> None:
        if (
            not isinstance(key, str)
            or len(key) != 64
            or any(character not in "0123456789abcdef" for character in key)
        ):
            raise ValueError("snapshot cache key must be 64 lowercase hexadecimal characters")

    @staticmethod
    def _validate_weight(estimated_items: object, estimated_bytes: object) -> None:
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 0
            for value in (estimated_items, estimated_bytes)
        ):
            raise ValueError("snapshot cache weight must use non-negative integers")
