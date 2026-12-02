"""WP-BF (D6): count the work the production package does instead of timing it.

A wall-clock budget measures the machine as much as the code: with every core saturated the same
work takes several times longer and the budget fails without any regression. The number of calls
made by or into ``bundleInspector`` frames is a deterministic function of the code and its input:
it is identical on an idle and on a saturated machine, and it grows with the work the code does.

Resource contracts therefore compare counted work *relatively*: a ladder of runs that differ only
in the size the contract is about (an index magnitude, an entry count, a graph width or depth) must
grow by at most a stated factor per step. That keeps what the authored wall-clock budgets guarded
against (scans proportional to a numeric magnitude, quadratic loops, exponential re-traversal)
without encoding how fast the machine is or how many units any one implementation spends.

Counted calls cannot see constant-factor work inside a single C call (for example a list scan in
place of a set lookup); such a slowdown is caught only when it is catastrophic, by the hang guards
of the tests that run the work in a subprocess.
"""

from __future__ import annotations

import cProfile
import functools
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeVar

import bundleInspector

_T = TypeVar("_T")

PRODUCTION_PACKAGE_ROOT = Path(bundleInspector.__file__).resolve().parent
_PRODUCTION_PREFIX = os.path.normcase(str(PRODUCTION_PACKAGE_ROOT)) + os.sep


@functools.cache
def _is_production_file(filename: str) -> bool:
    return os.path.normcase(os.path.realpath(filename)).startswith(_PRODUCTION_PREFIX)


def _is_production_code(code: object) -> bool:
    # cProfile reports Python functions by their code object and C functions by a description string.
    filename = getattr(code, "co_filename", None)
    return isinstance(filename, str) and _is_production_file(filename)


def counted_production_calls(action: Callable[[], _T]) -> tuple[_T, int]:
    """Run ``action`` and return its result with the number of production calls it caused.

    Counted: every call of a function defined in the production package, plus every call that a
    production frame makes into code outside the package (builtins, the standard library, test
    doubles installed by the caller). Each recursive call counts. Work done by the caller's own
    frames is not counted, so test-side setup and oracles do not dilute the measurement.
    """
    profiler = cProfile.Profile()
    result = profiler.runcall(action)
    count = 0
    for entry in profiler.getstats():
        if not _is_production_code(entry.code):
            continue
        count += entry.callcount
        count += sum(
            callee.callcount
            for callee in entry.calls or ()
            if not _is_production_code(callee.code)
        )
    return result, count


@dataclass
class WorkLadder:
    """Counted work of runs that grow along one dimension, checked as each run completes.

    Steps are measured smallest first, so first-use initialisation can only lower a later ratio,
    and a run that grows too fast fails before any larger run starts.
    """

    label: str
    max_growth: float
    work: list[int] = field(default_factory=list)

    def measure(self, action: Callable[[], _T]) -> _T:
        """Run one step, record its counted work, and fail if it grew more than ``max_growth``."""
        result, count = counted_production_calls(action)
        if count <= 0:
            raise AssertionError(f"{self.label}: step {len(self.work)} counted no production work")
        if self.work and count > self.max_growth * self.work[-1]:
            raise AssertionError(
                f"{self.label}: counted work grew {count / self.work[-1]:.2f}x in one step "
                f"(bound {self.max_growth}x): {[*self.work, count]}"
            )
        self.work.append(count)
        return result
