"""Stage-neutral durable checkpoint scheduling."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class DurableCheckpointSchedule:
    """Request full-state snapshots at geometric progress boundaries.

    Observation never advances the durable frontier. The caller must await its writer and call
    :meth:`acknowledge` only after that write succeeds.
    """

    observed_count: int = 0
    durable_count: int = 0
    _publication_due: bool = False

    def observe(self) -> bool:
        """Record one completed work attempt and return whether a snapshot is due."""
        if self._publication_due:
            raise RuntimeError("checkpoint publication requires durable acknowledgement")
        self.observed_count += 1
        self._publication_due = (
            self.observed_count & (self.observed_count - 1)
        ) == 0
        return self._publication_due

    @property
    def publication_due(self) -> bool:
        """Whether the current geometric boundary requires publication."""
        return self._publication_due

    @property
    def has_unpublished_progress(self) -> bool:
        """Whether observed progress is newer than the durable snapshot."""
        return self.observed_count != self.durable_count

    def acknowledge(self) -> None:
        """Publish the current observed frontier after a successful durable write."""
        if not self.has_unpublished_progress:
            raise RuntimeError("checkpoint acknowledgement has no unpublished progress")
        self.durable_count = self.observed_count
        self._publication_due = False
