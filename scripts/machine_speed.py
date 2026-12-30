"""How fast this machine runs Python, so that benchmark times of two processors can be compared.

The release benchmarks compare their times with a reference measured on one machine, while the same code takes
1.2 to 2.4 times as long on the processors a hosted runner may have. This module times a fixed workload of the
standard library alone: a change of the product cannot change it, so what it takes longer is the machine.
Time budgets and the allowed regression are those of the reference machine, times the measured slowdown.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import statistics
import time
from collections import defaultdict, deque
from typing import Any

SPEED_RUNS = 31
SPEED_WARMUPS = 3
WORKLOAD_SHA256 = "a686b35429e0a12c9cd6f8ad032af7650a82d38f02a23befe7caf0bf970f3da7"
_RECORDS = 2_400
_WORD = re.compile(r"[a-z]+-(\d+)")


class _Record:
    def __init__(self, number: int) -> None:
        self.key = f"record-{number}"
        self.group = f"group-{number % 97}"
        self.links = [f"record-{(number * step + 7) % _RECORDS}" for step in (3, 5, 11)]
        self.metadata: dict[str, Any] = {"number": number, "name": self.key.upper(), "links": list(self.links)}


def _workload() -> str:
    """Objects, strings, dictionaries, sets, sorting, a graph walk, patterns and JSON, as in the benchmarks."""
    records = [_Record(number) for number in range(_RECORDS)]
    by_key = {record.key: record for record in records}
    groups: defaultdict[str, set[str]] = defaultdict(set)
    for record in records:
        groups[record.group].update(record.links)
    shared = [
        (len(groups[left] & groups[right]), left, right)
        for left in sorted(groups) for right in sorted(groups) if left < right
    ]
    shared.sort(key=lambda row: (-row[0], row[1], row[2]))
    distance = {records[0].key: 0}
    queue = deque([records[0].key])
    while queue:
        key = queue.popleft()
        for link in by_key[key].links:
            if link not in distance:
                distance[link] = distance[key] + 1
                queue.append(link)
    document = json.dumps([record.metadata for record in records], sort_keys=True)
    numbers = sum(int(match[1]) for match in _WORD.finditer(document))
    result = [shared[:50], sorted(distance.items()), numbers, len(json.loads(document))]
    return hashlib.sha256(json.dumps(result).encode()).hexdigest()


def reference_speed_ms() -> float:
    """The median time of the workload in milliseconds; a slower machine has a larger value."""
    samples = []
    for index in range(SPEED_WARMUPS + SPEED_RUNS):
        started = time.perf_counter()
        digest = _workload()
        elapsed = (time.perf_counter() - started) * 1_000
        if digest != WORKLOAD_SHA256:
            raise RuntimeError("the machine speed workload is not the one the reference used")
        if index >= SPEED_WARMUPS:
            samples.append(elapsed)
    return round(statistics.median(samples), 3)


def validated_speed(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError("measurement_environment reference speed is malformed")
    return float(value)


def mean_speed(before: Any, after: Any) -> float:
    """The speed during a benchmark, from the values before and after it: other work on the machine changes it."""
    return round((validated_speed(before) + validated_speed(after)) / 2, 3)


def slowdown(current: Any, reference: Any) -> float:
    """How many times longer this machine needs than the reference machine, and never less than one.

    A faster machine gets no smaller limit, because a time that is a waiting period does not shrink with it.
    """
    return max(1.0, validated_speed(current) / validated_speed(reference))
